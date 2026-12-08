#!/usr/bin/env node
// Provenance check (plan section 2.5). Fails when the working tree, or anything ever committed in a
// range of history, contains what the clean-room rule forbids:
//   - the name of a proprietary EBICS library we must never read from,
//   - IBAN-shaped strings (bank account numbers of anybody, ours or not),
//   - private-key PEM blocks — anywhere, generated directories included,
//   - long base64 blobs, except in generated files whose generator vouches for them,
//   - anything matching PROVENANCE_EXTRA_DENY (a regex kept OUTSIDE the repo, in a CI secret or a
//     developer shell, naming our own banks / host ids; it must never be committed).
//
// Fail closed, nothing skipped silently:
//   - Binary files are scanned too (as latin1). A binary file outside test/fixtures/ is itself a
//     finding; under test/fixtures/ it must be listed in MANIFEST.json with a matching sha256.
//   - There is no size limit below MAX_SCAN_BYTES; a file above it is a finding, not a skip.
//   - The generated directories are closed lists: every file under test/fixtures/ must be in
//     MANIFEST.json (sha256 matching) or xsd/SOURCES.json (sha256 matching), or be one of the
//     directory's own authored files; every file under test/vectors/ must be an oracle vector file
//     (format envelope checked) or its authored test. Anything else there is a finding.
//   - `--history <range>` scans every commit message AND every blob introduced in the range (git
//     rev-list --objects), so a string committed once and removed later is still found.
//   - History findings that were reviewed and are known to be harmless (e.g. a test that names a
//     forbidden source in order to forbid it, in a commit that can no longer be rewritten) are listed
//     by full object id + rule, each with a reason, in scripts/provenance-baseline.json. Only history
//     findings can be baselined; the working tree never can.
//   - `--require-extra-deny` makes an unset / empty PROVENANCE_EXTRA_DENY an error (exit 2). CI
//     passes it wherever the secret is available, so the bank / host names are always checked there.
//
// Usage:
//   node scripts/provenance-check.mjs [--root <dir>] [--history <git-range> [--baseline <file>]] [--require-extra-deny] [--quiet]
//   node scripts/provenance-check.mjs --self-test
//
// Exit 0: clean. Exit 1: findings (printed as path:line  rule; matched text is never echoed back so a
// finding does not itself spread the string). Exit 2: usage / internal error / missing deny list.
//
// A line carrying the marker `provenance-allow` is skipped for the IBAN rule only (synthetic
// documentation values); every use is listed in the output so a reviewer sees it.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// Built from parts so this file does not match its own rule.
const FORBIDDEN_WORDS = [["joo", "nis"].join(""), ["fin", "tech"].join("")];
const WORD_RE = new RegExp(FORBIDDEN_WORDS.join("|"), "i");

// Two letters, two digits, then 11..30 alphanumerics, optionally in groups separated by single
// spaces (print format). Length is checked after stripping spaces: 15..34 is the IBAN range.
const IBAN_RE = /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}(?![A-Za-z0-9])/g;
const PEM_RE = new RegExp(["-----BEGIN (?:[A-Z]+ )*", "PRIVATE", " KEY-----"].join(""));
const BLOB_RE = /[A-Za-z0-9+/]{300,}={0,2}/;
const ALLOW_MARK = "provenance-allow";

const FIXTURES = "test/fixtures/";
const VECTORS = "test/vectors/";
// Authored (not generated) files inside the generated directories. Scanned with every rule.
const FIXTURES_AUTHORED = new Set(["MANIFEST.json", "README.md", "fixtures.test.ts", "xsd/SOURCES.json"]);
const VECTORS_AUTHORED = new Set(["vectors.test.ts"]);
// Files that are inventories, not authored content: only the forbidden-name and deny rules apply.
const INVENTORY_FILES = new Set(["package-lock.json"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage"]);
const MAX_SCAN_BYTES = 64 * 1024 * 1024;

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

function listFiles(root) {
  try {
    const out = execFileSync("git", ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
    });
    // `git -C root` run inside a *parent* repo would list the parent's files; only trust it when
    // root is the repo's own top level.
    const top = execFileSync("git", ["-C", root, "rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    if (resolve(top) === resolve(root)) return out.split("\0").filter(Boolean);
  } catch {
    /* not a git checkout: walk */
  }
  const files = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(e.name)) continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) files.push(relative(root, p).split(sep).join("/"));
    }
  };
  walk(root);
  return files;
}

function ibanHits(line) {
  let n = 0;
  for (const m of line.matchAll(IBAN_RE)) {
    const len = m[0].replace(/ /g, "").length;
    if (len >= 15 && len <= 34) n++;
  }
  return n;
}

/**
 * Scan one text; returns { findings: [{ line, rule }], allowed }.
 * `blobOk` relaxes ONLY the base64-blob rule (generated files a generator vouches for);
 * `inventory` limits the scan to the forbidden-name and deny rules (lockfiles).
 */
export function scanText(text, { blobOk = false, inventory = false, extraDeny = null } = {}) {
  const findings = [];
  const allowed = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const ln = i + 1;
    if (WORD_RE.test(line)) findings.push({ line: ln, rule: "forbidden-source-name" });
    if (extraDeny && extraDeny.test(line)) findings.push({ line: ln, rule: "extra-deny" });
    if (inventory) return;
    if (PEM_RE.test(line)) findings.push({ line: ln, rule: "private-key-block" });
    if (ibanHits(line) > 0) {
      if (line.includes(ALLOW_MARK)) allowed.push({ line: ln });
      else findings.push({ line: ln, rule: "iban-shaped" });
    }
    if (!blobOk && BLOB_RE.test(line)) findings.push({ line: ln, rule: "base64-blob" });
  });
  return { findings, allowed };
}

function compileExtra(require) {
  const src = process.env.PROVENANCE_EXTRA_DENY;
  if (!src || !src.trim()) {
    if (require) {
      console.error("provenance: --require-extra-deny given but PROVENANCE_EXTRA_DENY is unset or empty; our bank / host names would not be checked");
      process.exit(2);
    }
    return null;
  }
  try {
    return new RegExp(src, "i");
  } catch {
    console.error("provenance: PROVENANCE_EXTRA_DENY is not a valid regular expression");
    process.exit(2);
  }
}

/** The generator's own lists of what may live in the generated directories, read from `read(rel)`. */
function generatedLists(read) {
  const manifest = new Map();
  const xsd = new Map();
  try {
    for (const f of JSON.parse(read(`${FIXTURES}MANIFEST.json`).toString("utf8")).files ?? []) manifest.set(f.path, f.sha256);
  } catch {
    /* no or broken manifest: every generated file becomes "unlisted" */
  }
  try {
    for (const f of JSON.parse(read(`${FIXTURES}xsd/SOURCES.json`).toString("utf8")).files ?? []) xsd.set(`xsd/${f.path}`, f.sha256);
  } catch {
    /* as above */
  }
  return { manifest, xsd };
}

/** A vector file as the oracle writes it: JSON with the format envelope (test/harness/vectors.d.ts). */
function isVectorFile(sub, buf) {
  if (!/^(keys\/index|[a-z0-9-]+\/[a-z0-9][a-z0-9-]*)\.json$/.test(sub)) return false;
  try {
    const j = JSON.parse(buf.toString("utf8"));
    if (j.format !== "ebicskit-vectors/1") return false;
    return sub === "keys/index.json" ? Array.isArray(j.keys) : j.generator?.tool === "test/oracle" && Array.isArray(j.cases);
  } catch {
    return false;
  }
}

/**
 * Classifies one file and scans it. `lists` = generatedLists(); `strictGenerated` = check the closed
 * lists of the generated directories (tree mode; history mode checks content rules only, since a
 * historic blob is judged by what it contains, not by a manifest of another commit).
 */
function scanFile(rel, buf, { extraDeny, lists, strictGenerated }) {
  const findings = [];
  const out = { findings, allowed: [] };
  if (WORD_RE.test(rel)) findings.push({ line: 0, rule: "forbidden-source-name" });
  if (extraDeny && extraDeny.test(rel)) findings.push({ line: 0, rule: "extra-deny" });
  if (buf.length > MAX_SCAN_BYTES) {
    findings.push({ line: 0, rule: "too-large-to-scan" });
    return out;
  }
  const base = rel.split("/").pop();
  const binary = buf.includes(0);
  let blobOk = false;

  if (rel.startsWith(FIXTURES)) {
    const sub = rel.slice(FIXTURES.length);
    if (FIXTURES_AUTHORED.has(sub)) {
      /* authored: every rule */
    } else if (!strictGenerated) {
      blobOk = true; // history: generated directory, content rules below still apply
    } else {
      const want = lists.manifest.get(sub) ?? lists.xsd.get(sub);
      if (want === undefined) findings.push({ line: 0, rule: "generated-dir-unlisted" });
      else if (want !== sha256(buf)) findings.push({ line: 0, rule: "generated-file-modified" });
      else blobOk = true;
    }
  } else if (rel.startsWith(VECTORS)) {
    const sub = rel.slice(VECTORS.length);
    if (VECTORS_AUTHORED.has(sub)) {
      /* authored */
    } else if (isVectorFile(sub, buf)) blobOk = true;
    else findings.push({ line: 0, rule: "generated-dir-unlisted" });
  }
  if (binary && !rel.startsWith(FIXTURES)) findings.push({ line: 0, rule: "binary-file" });

  // Binary content is scanned as latin1: a key or an IBAN in a binary is still found.
  const r = scanText(buf.toString(binary ? "latin1" : "utf8"), { blobOk: blobOk || binary, inventory: INVENTORY_FILES.has(base), extraDeny });
  findings.push(...r.findings);
  out.allowed = r.allowed;
  return out;
}

export function scanTree(root, extraDeny = null) {
  const findings = [];
  const allowed = [];
  const lists = generatedLists((rel) => readFileSync(join(root, rel)));
  for (const rel of listFiles(root)) {
    const abs = join(root, rel);
    let st;
    try {
      st = statSync(abs);
    } catch {
      continue; // deleted in the working tree but still in the index: nothing on disk to scan
    }
    if (!st.isFile()) continue;
    const buf = st.size > MAX_SCAN_BYTES ? Buffer.alloc(MAX_SCAN_BYTES + 1) : readFileSync(abs);
    const r = scanFile(rel, buf, { extraDeny, lists, strictGenerated: true });
    for (const f of r.findings) findings.push({ file: rel, ...f });
    for (const a of r.allowed) allowed.push({ file: rel, ...a });
  }
  return { findings, allowed };
}

function git(root, args, input) {
  return execFileSync("git", ["-C", root, ...args], { input, maxBuffer: 1024 * 1024 * 1024, stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"] });
}

/** Every commit message and every blob introduced in `range`. */
export function scanHistory(root, range, extraDeny = null) {
  const findings = [];
  const log = git(root, ["log", "--format=%H%x00%an%x00%ae%x00%B%x01", range]).toString("utf8");
  for (const rec of log.split("\x01")) {
    if (!rec.trim()) continue;
    const [sha = "", an = "", ae = "", body = ""] = rec.replace(/^\n/, "").split("\0");
    const { findings: f } = scanText(`${an}\n${ae}\n${body}`, { extraDeny });
    for (const x of f) findings.push({ file: `commit ${sha.slice(0, 12)}`, object: sha, line: 0, rule: x.rule });
  }

  // Blobs: rev-list --objects names each object once, with a path it had.
  const objects = git(root, ["rev-list", "--objects", range])
    .toString("utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const i = l.indexOf(" ");
      return i < 0 ? { id: l, path: "" } : { id: l.slice(0, i), path: l.slice(i + 1) };
    });
  if (objects.length === 0) return findings;
  const types = git(root, ["cat-file", "--batch-check=%(objecttype) %(objectsize)"], objects.map((o) => o.id).join("\n") + "\n")
    .toString("utf8")
    .split("\n");
  const blobs = objects.filter((o, i) => (types[i] ?? "").startsWith("blob "));
  if (blobs.length === 0) return findings;
  const data = git(root, ["cat-file", "--batch"], blobs.map((b) => b.id).join("\n") + "\n");
  let off = 0;
  for (const b of blobs) {
    const nl = data.indexOf(0x0a, off);
    const header = data.subarray(off, nl).toString("utf8").split(" ");
    const size = Number(header[2]);
    const buf = data.subarray(nl + 1, nl + 1 + size);
    off = nl + 1 + size + 1;
    const r = scanFile(b.path, buf, { extraDeny, lists: null, strictGenerated: false });
    for (const f of r.findings) findings.push({ file: `blob ${b.id.slice(0, 12)} (${b.path})`, object: b.id, line: f.line, rule: f.rule });
  }
  return findings;
}

/** Reviewed history findings: { entries: [{ object, rule, reason }] }, keyed by full object id + rule. */
function loadBaseline(file) {
  let j;
  try {
    j = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    if (e.code === "ENOENT") return new Set();
    console.error(`provenance: ${file} is not valid JSON`);
    process.exit(2);
  }
  const set = new Set();
  for (const e of j.entries ?? []) {
    if (!/^[0-9a-f]{40}$/.test(e.object ?? "") || !e.rule || !(e.reason ?? "").trim()) {
      console.error(`provenance: ${file}: every entry needs a full 40-hex object id, a rule and a reason`);
      process.exit(2);
    }
    set.add(`${e.object} ${e.rule}`);
  }
  return set;
}

function selfTest() {
  const dir = mkdtempSync(join(tmpdir(), "provenance-selftest-"));
  const self = fileURLToPath(import.meta.url);
  const run = (root, extraArgs = [], env = {}) => {
    try {
      execFileSync(process.execPath, [self, "--root", root, "--quiet", ...extraArgs], {
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, PROVENANCE_EXTRA_DENY: "", ...env },
      });
      return 0;
    } catch (e) {
      return e.status ?? 99;
    }
  };
  let failed = 0;
  const expect = (name, got, want) => {
    const ok = got === want;
    console.log(`${ok ? "ok  " : "FAIL"} ${name} (exit ${got}, want ${want})`);
    if (!ok) failed++;
  };
  const mk = (name, files) => {
    const d = join(dir, name);
    mkdirSync(d, { recursive: true });
    for (const [p, c] of Object.entries(files)) {
      mkdirSync(dirname(join(d, p)), { recursive: true });
      writeFileSync(join(d, p), c);
    }
    return d;
  };
  // A throwaway git repo; commits through plumbing (commit-tree), so no hook of the machine runs.
  const g = (d, ...args) =>
    execFileSync("git", ["-C", d, "-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid", ...args], { stdio: ["ignore", "pipe", "pipe"] })
      .toString()
      .trim();
  const commitAll = (d, msg, parent) => {
    g(d, "add", "-A");
    const tree = g(d, "write-tree");
    const c = g(d, "commit-tree", tree, "-m", msg, ...(parent ? ["-p", parent] : []));
    g(d, "update-ref", "HEAD", c);
    return c;
  };
  try {
    const [w1] = FORBIDDEN_WORDS;
    const w2 = FORBIDDEN_WORDS[1];
    const pem = ["-----BEGIN ", "PRIVATE", " KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END ", "PRIVATE", " KEY-----\n"].join("");
    expect("clean tree passes", run(mk("clean", { "src/a.ts": "export const x = 1;\n", "README.md": "ebicskit\n" })), 0);
    expect("planted source name in code fails", run(mk("w2", { "src/a.ts": `// ported from ${w2} stubs\n` })), 1);
    expect("planted source name, other spelling and case, fails", run(mk("w1", { "docs/n.md": `see ${w1.toUpperCase()}\n` })), 1);
    expect("planted source name in a file name fails", run(mk("wp", { [`notes-${w2}.txt`]: "x\n" })), 1);
    // Built so this file holds no IBAN-shaped literal either: country + check digits + groups.
    const iban = ["DE", "89", "3704", "0044", "0532", "0130", "00"].join("");
    expect("planted IBAN (compact) fails", run(mk("i1", { "test/x.test.ts": `const a = "${iban}";\n` })), 1);
    expect("planted IBAN (print format) fails", run(mk("i2", { "docs/x.md": `pay ${["GB82", "WEST", "1234", "5698", "7654", "32"].join(" ")} now\n` })), 1);
    expect("IBAN with the allow marker passes", run(mk("i3", { "docs/x.md": `${iban} ${ALLOW_MARK}\n` })), 0);
    expect("IBAN-shaped string in a lockfile is skipped", run(mk("lock", { "package-lock.json": `{"integrity":"${iban}"}\n` })), 0);
    expect("private key block fails", run(mk("pem", { "src/k.ts": `x = "${pem.split("\n")[0]}"\n` })), 1);
    const blob = "QUJD".repeat(100);
    expect("base64 blob in src fails", run(mk("b1", { "src/b.ts": `const k = "${blob}";\n` })), 1);
    expect("ordinary words and ids do not trip the IBAN rule", run(mk("fp", { "src/a.ts": "// SHA256 and ISO20022 and ES256, version 2026\nconst id = 'AB12';\n" })), 0);

    // --- QA-0 hole 2: the generated directories are closed lists, and keys are never exempt.
    const fx = (files, manifestFiles) => ({ "test/fixtures/MANIFEST.json": JSON.stringify({ format: "ebicskit-fixtures/1", files: manifestFiles }), ...files });
    const blobJson = `{"k":"${blob}"}\n`;
    expect(
      "generated fixture listed in MANIFEST.json with its sha256 passes (blob allowed)",
      run(mk("g1", fx({ "test/fixtures/b.json": blobJson }, [{ path: "b.json", sha256: sha256(blobJson) }]))),
      0,
    );
    expect("file under test/fixtures/ not in MANIFEST.json fails", run(mk("g2", fx({ "test/fixtures/b.json": blobJson }, []))), 1);
    expect(
      "fixture edited by hand (sha256 differs from MANIFEST.json) fails",
      run(mk("g3", fx({ "test/fixtures/b.json": blobJson }, [{ path: "b.json", sha256: "0".repeat(64) }]))),
      1,
    );
    expect("private key in a manifest-listed fixture still fails", run(mk("g4", fx({ "test/fixtures/k.txt": pem }, [{ path: "k.txt", sha256: sha256(pem) }]))), 1);
    expect("private key saved as test/vectors/keys/real.txt fails", run(mk("v1", { "test/vectors/keys/real.txt": pem })), 1);
    const vec = JSON.stringify({ format: "ebicskit-vectors/1", generator: { tool: "test/oracle" }, cases: [{ k: blob }] }, null, 2);
    expect("an oracle vector file with long base64 passes", run(mk("v2", { "test/vectors/sign-x002/basic.json": vec })), 0);
    expect("a non-vector JSON under test/vectors/ fails", run(mk("v3", { "test/vectors/x/y.json": `{"k":"${blob}"}` })), 1);

    // --- QA-0 hole 4: binary and large files are scanned, never skipped silently.
    expect("binary file outside test/fixtures/ fails", run(mk("bin1", { "src/x.bin": Buffer.from([0, 1, 2, 3]) })), 1);
    const binIban = Buffer.concat([Buffer.from([0]), Buffer.from(` ${iban} `)]);
    expect("IBAN inside a binary fixture listed in the manifest fails", run(mk("bin2", fx({ "test/fixtures/x.bin": binIban }, [{ path: "x.bin", sha256: sha256(binIban) }]))), 1);
    const big = `${"// filler line\n".repeat(200_000)}const a = "${iban}";\n`; // about 3 MiB
    expect("IBAN at the end of a 3 MiB file fails", run(mk("big", { "src/big.ts": big })), 1);

    // --- QA-0 hole 3: our names are checked whenever the deny list is required.
    const deny = { PROVENANCE_EXTRA_DENY: "examplebank|HOSTX0001" };
    expect("--require-extra-deny with the list unset exits 2", run(mk("d1", { "src/a.ts": "x\n" }), ["--require-extra-deny"]), 2);
    expect("deny-listed name fails", run(mk("d2", { "docs/a.md": "we bank with ExampleBank\n" }), ["--require-extra-deny"], deny), 1);
    expect("deny-listed name in a lockfile fails too", run(mk("d3", { "package-lock.json": '{"x":"hostx0001"}\n' }), ["--require-extra-deny"], deny), 1);
    expect("clean tree with the list set passes", run(mk("d4", { "src/a.ts": "x\n" }), ["--require-extra-deny"], deny), 0);

    // --- QA-0 hole 1: --history scans the content of every commit, not only messages.
    const h = mk("hist", { "src/a.ts": "export const x = 1;\n" });
    g(h, "init", "-q", "-b", "main");
    const c1 = commitAll(h, "first");
    writeFileSync(join(h, "src/a.ts"), `export const x = "${iban}";\n`);
    const c2 = commitAll(h, "add a constant", c1);
    writeFileSync(join(h, "src/a.ts"), "export const x = 1;\n");
    commitAll(h, "remove it again", c2);
    expect("tree clean after the removal", run(h), 0);
    expect("--history HEAD finds the IBAN committed and later removed", run(h, ["--history", "HEAD"]), 1);
    expect("--history over a range without it passes", run(h, ["--history", `${c2}..HEAD`]), 0);
    const k = mk("histkey", { "README.md": "x\n" });
    g(k, "init", "-q", "-b", "main");
    const k1 = commitAll(k, "first");
    mkdirSync(join(k, "test/vectors/keys"), { recursive: true });
    writeFileSync(join(k, "test/vectors/keys/real.txt"), pem);
    const k2 = commitAll(k, "keys", k1);
    rmSync(join(k, "test/vectors/keys/real.txt"));
    commitAll(k, "drop keys", k2);
    expect("--history finds a key once committed under test/vectors/", run(k, ["--history", "HEAD"]), 1);
    const keyBlob = g(k, "rev-parse", `${k2}:test/vectors/keys/real.txt`);
    const bl = join(dir, "baseline.json");
    writeFileSync(bl, JSON.stringify({ entries: [{ object: keyBlob, rule: "private-key-block", reason: "self-test" }] }));
    expect("a baseline entry for one rule does not hide the blob's other rules", run(k, ["--history", "HEAD", "--baseline", bl]), 1);
    const iblob = g(h, "rev-parse", `${c2}:src/a.ts`);
    writeFileSync(bl, JSON.stringify({ entries: [{ object: iblob, rule: "iban-shaped", reason: "self-test" }] }));
    expect("a reviewed history finding listed in the baseline passes", run(h, ["--history", "HEAD", "--baseline", bl]), 0);
    writeFileSync(bl, JSON.stringify({ entries: [{ object: iblob, rule: "iban-shaped", reason: "" }] }));
    expect("a baseline entry without a reason is refused (exit 2)", run(h, ["--history", "HEAD", "--baseline", bl]), 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  if (failed) {
    console.error(`provenance self-test: ${failed} failed`);
    process.exit(1);
  }
  console.log("provenance self-test: all passed");
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--self-test")) return selfTest();
  const opt = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const root = resolve(opt("--root") ?? join(dirname(fileURLToPath(import.meta.url)), ".."));
  const range = opt("--history");
  const quiet = args.includes("--quiet");
  const extra = compileExtra(args.includes("--require-extra-deny"));
  const { findings, allowed } = scanTree(root, extra);
  if (range) {
    const baseline = loadBaseline(opt("--baseline") ?? join(root, "scripts", "provenance-baseline.json"));
    for (const f of scanHistory(root, range, extra)) {
      if (baseline.has(`${f.object} ${f.rule}`)) {
        if (!quiet) console.log(`note ${f.file}  ${f.rule}  baselined (scripts/provenance-baseline.json)`);
      } else findings.push(f);
    }
  }
  if (!quiet) for (const a of allowed) console.log(`note ${a.file}:${a.line}  ${ALLOW_MARK} used on an IBAN-shaped value; reviewer: confirm it is synthetic`);
  for (const f of findings) console.error(`${f.file}${f.line ? `:${f.line}` : ""}  ${f.rule}`);
  if (findings.length) {
    console.error(`provenance: ${findings.length} finding(s). See PROVENANCE.md; matched text is not echoed.`);
    process.exit(1);
  }
  if (!quiet) console.log(`provenance: clean${extra ? "" : " (PROVENANCE_EXTRA_DENY not set: our bank / host names were NOT checked)"}`);
}

main();
