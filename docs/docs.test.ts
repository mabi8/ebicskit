/**
 * Acceptance of package R's documentation (plan section 12.1: "every code block in the docs is
 * extracted and type-checked"), plus the claims the first screen must keep making.
 */
import { readFile, access } from "node:fs/promises";
import { dirname, join } from "node:path";
import { describe, expect, test } from "vitest";
import { ROOT, checkFences, extractBlocks, format, markdownFiles, readBlocks, typecheckBlocks } from "./tools/blocks.js";

const read = (path: string) => readFile(join(ROOT, path), "utf8");

describe("the block extractor", () => {
  test("finds fenced blocks with their language and line", () => {
    const md = ["# T", "", "```ts", "const a = 1;", "```", "", "````text", "```", "````", ""].join("\n");
    expect(extractBlocks(md, "x.md")).toEqual([
      { file: "x.md", line: 3, lang: "ts", code: "const a = 1;" },
      { file: "x.md", line: 7, lang: "text", code: "```" },
    ]);
  });

  test("an unclosed fence is an error, not a skipped block", () => {
    expect(() => extractBlocks("```ts\nconst a = 1;\n", "x.md")).toThrow(/never closed/);
  });

  test("a fence without a language, or with an unknown one, is refused; bad JSON is refused", () => {
    const blocks = extractBlocks(["```", "x", "```", "```yaml", "a: 1", "```", "```json", "{", "```"].join("\n"), "x.md");
    expect(format(checkFences(blocks))).toEqual([
      expect.stringContaining('x.md:1: fence language ""'),
      expect.stringContaining('x.md:4: fence language "yaml"'),
      expect.stringContaining("x.md:7: json block does not parse"),
    ]);
  });

  test("a type error in a block is reported at its Markdown line, and a good block passes", () => {
    const bad = extractBlocks(["# T", "```ts", "import { profiles } from \"ebicskit\";", "const n: number = profiles.de.id;", "```"].join("\n"), "x.md");
    const problems = typecheckBlocks(bad);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatchObject({ file: "x.md", line: 4 });
    expect(problems[0]?.message).toMatch(/TS2322/);

    const good = extractBlocks(["```ts", "import { profiles } from \"ebicskit\";", "export const id: string = profiles.de.id;", "```"].join("\n"), "y.md");
    expect(typecheckBlocks(good)).toEqual([]);
  });

  test("two blocks may declare the same name", () => {
    const blocks = extractBlocks(["```ts", "const a = 1;", "```", "```ts", "const a = 'x';", "```"].join("\n"), "x.md");
    expect(typecheckBlocks(blocks)).toEqual([]);
  });
});

describe("the documentation", () => {
  test("every fence names a known language and every json block parses", async () => {
    expect(format(checkFences(await readBlocks()))).toEqual([]);
  });

  test("every ts block type-checks against the library's types", async () => {
    const blocks = await readBlocks();
    expect(blocks.filter((b) => b.lang === "ts").length).toBeGreaterThan(10);
    expect(format(typecheckBlocks(blocks))).toEqual([]);
  });

  test("the nav lists every page once, and every listed page exists", async () => {
    const nav = JSON.parse(await read("docs/nav.json")) as { items: { title: string; path: string }[] }[] | { items: { title: string; path: string }[] };
    const items = Array.isArray(nav) ? nav.flatMap((s) => s.items) : nav.items;
    const listed = items.map((i) => `docs/${i.path}`);
    expect(new Set(listed).size).toBe(listed.length);
    for (const path of listed) await access(join(ROOT, path));
    const pages = (await markdownFiles()).filter((f) => f.startsWith("docs/") && f !== "docs/index.md");
    expect(pages.sort()).toEqual([...listed].sort());
  });

  test("every relative link points at a file that exists", async () => {
    for (const file of await markdownFiles()) {
      const text = await read(file);
      for (const m of text.matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = (m[1] ?? "").split("#")[0] ?? "";
        if (target === "" || /^[a-z]+:/i.test(target)) continue;
        await expect(access(join(ROOT, dirname(file), target)), `${file} links to ${target}`).resolves.toBeUndefined();
      }
    }
  });

  test("every page has one H1", async () => {
    for (const file of await markdownFiles()) {
      const withoutFences = (await read(file)).replace(/^(`{3,})[\s\S]*?^\1/gm, "");
      expect(withoutFences.match(/^# /gm)?.length, file).toBe(1);
    }
  });
});

describe("what the README must keep saying", () => {
  const needles = [
    "not affiliated with",
    "EBICS SCRL",
    "pre-1.0",
    "not externally reviewed",
    "run against one bank family so far",
    "signature is always verified",
    "every authenticated response",
    "B8N Pty Ltd",
    // VEU (veu-plan § 1): the exact claim, and the status it ships with.
    "never signs a release",
    "forwards a signature made somewhere else",
    "experimental and not run against a bank",
  ];
  // Whitespace is collapsed: a needle may be wrapped across lines in the source.
  test.each(needles)("README says: %s", async (needle) => {
    expect((await read("README.md")).replace(/\s+/g, " ").toLowerCase()).toContain(needle.toLowerCase());
  });

  test("the signature promise is the contract's: every AUTHENTICATED response, never every response", async () => {
    // types.ts: "verified on every authenticated response". HEV, INI, HIA and HPB carry no bank
    // signature; a page saying "every response" promises what the library cannot do.
    const overclaim = /(every|each|all|any) (response|answer|reply)s?( from the bank)?,? (has|have|is|are) (its |their )?signatures? verified|(?<!authenticated )response is never trusted unless the bank signed it/i;
    for (const file of await markdownFiles()) {
      expect((await read(file)).replace(/\s+/g, " "), file).not.toMatch(overclaim);
    }
  });

  test("the first screen and the security model name the unsigned responses and their trust anchor", async () => {
    for (const file of ["README.md", "docs/security-model.md"]) {
      const text = (await read(file)).replace(/\s+/g, " ");
      const intro = file === "README.md" ? text.slice(0, text.indexOf("## ")) : text;
      for (const order of ["HEV", "INI", "HIA", "HPB"]) expect(intro, `${file} names ${order}`).toContain(order);
      expect(intro.toLowerCase(), file).toMatch(/not signed|no bank signature|unsigned/);
      expect(intro.toLowerCase(), file).toMatch(/hash(es)? you type|typed hash/);
    }
  });

  test("the quick start is short: the first ts block is at most 20 lines", async () => {
    const first = extractBlocks(await read("README.md"), "README.md").find((b) => b.lang === "ts");
    expect(first).toBeDefined();
    expect(first?.code.split("\n").length).toBeLessThanOrEqual(20);
  });

  test("no page claims what the code does not do: no pain.001 builder, no 'tested against' a real bank", async () => {
    for (const file of await markdownFiles()) {
      const text = (await read(file)).toLowerCase();
      expect(text, file).not.toMatch(/bank-confirmed by|verified against (a|our|the) (real )?bank|production.ready/);
    }
  });
});

describe("what the VEU pages must keep saying (veu-plan § 1, § 2)", () => {
  /** The claim of § 1, in the words the pages share. */
  const claim = "forwards a signature made somewhere else";
  const flat = async (file: string) => (await read(file)).replace(/\s+/g, " ").toLowerCase();

  test.each(["README.md", "docs/security-model.md", "docs/uploads.md", "docs/faq.md", "docs/veu.md"])("%s makes the exact claim: the library forwards a signature made somewhere else", async (file) => {
    expect(await flat(file), file).toContain(claim);
  });

  test.each(["README.md", "docs/security-model.md", "docs/faq.md", "docs/veu.md"])("%s says the library never signs a release", async (file) => {
    expect(await flat(file), file).toMatch(/never signs a release/);
  });

  test("docs/veu.md keeps its status and its refusals in view", async () => {
    const text = await flat("docs/veu.md");
    for (const needle of [
      "experimental",
      "not run against a bank",
      "unverified",
      "no private half",
      "veu_needs_external_signer",
      "external_signature_key",
      "invalid_signature",
      "unknown_signature_request",
      "before any network i/o",
      "what this does not protect",
      "what is not verified",
    ]) expect(text, needle).toContain(needle);
  });

  test("every page that names ebicskit/veu calls it experimental", async () => {
    for (const file of await markdownFiles()) {
      const text = await flat(file);
      if (text.includes("ebicskit/veu")) expect(text, file).toContain("experimental");
    }
  });

  test("no page still says the old thing: that VEU is absent, or that the library has no signing-for-release call at all", async () => {
    const stale = /(does not|doesn't|cannot|can't|will not) do veu|no veu \(distributed|why no veu|no call that releases|cannot release a payment on its own|veu \(distributed signatures\)[^.]{0,40}out of scope|out of scope for 0\.x:[^.]*veu/i;
    for (const file of [...(await markdownFiles()), "ROADMAP.md", "AGENTS.md", "CONTRIBUTING.md", "llms.txt"]) {
      expect((await read(file)).replace(/\s+/g, " "), file).not.toMatch(stale);
    }
  });

  test("no page claims an upload cannot release a payment: what an A006 signature authorises is the bank's class", async () => {
    // An A006 signature carries no class; an upload with signatureFlag "present" / "request-eds" from a
    // subscriber with E / A / B rights may release the order (src/types.ts SignatureClass). Only a
    // keyring with an EXTERNAL A006 key makes "nothing in the library can release" true.
    const overclaim =
      /an upload cannot release|uploads? (carry|carries) a transport signature only|a keyring cannot make any other kind|nothing in the library can release an order|transport-signed \(class t\) only|cannot release a payment|can never release a payment/i;
    for (const file of [...(await markdownFiles()), "AGENTS.md", "llms.txt", "src/types.ts", "src/veu/types.ts", "examples/upload-payment.ts"]) {
      const sentences = (await read(file)).replace(/\s+/g, " ").replace(/ \* /g, " ").split(/(?<=[.!?:]) /);
      const hits = sentences.filter((x) => overclaim.test(x) && !/external|that keyring|such a keyring|with it\b/i.test(x));
      expect(hits, file).toEqual([]);
    }
  });

  test.each(["README.md", "docs/security-model.md", "docs/uploads.md", "docs/faq.md", "docs/veu.md"])("%s states the limit: the bank's class decides what an upload's signature releases", async (file) => {
    const text = await flat(file);
    expect(text, file).toMatch(/class/);
    expect(text, file).toMatch(/(e, a or b|e \/ a \/ b)/);
  });

  test("the security model says an external-key keyring cannot sign, and a private-key keyring is the bank's class", async () => {
    const text = await flat("docs/security-model.md");
    expect(text).toContain("a keyring whose a006 key is external cannot sign anything");
    expect(text).toContain("whether an upload releases a payment is the bank's per-subscriber class, not the library's");
    expect(text).toContain("authorisationlevel");
  });

  test("no page says VEU was tested against, or confirmed by, a bank", async () => {
    const claimed = /(tested|run|verified|confirmed)( against| by| with) (a|the|our|any) (real )?bank/i;
    const denied = /\b(not|never|no|until|nor|without|unverified|only a bank)\b/i;
    for (const file of [...(await markdownFiles()), "ROADMAP.md", "llms.txt"]) {
      const sentences = (await read(file)).replace(/\s+/g, " ").split(/(?<=[.!?]) /);
      // A sentence that denies it ("not run against a bank") is the point of the pages, not a claim.
      const claims = sentences.filter((x) => /veu|distributed signature/i.test(x) && claimed.test(x) && !denied.test(x));
      expect(claims, file).toEqual([]);
    }
  });
});
