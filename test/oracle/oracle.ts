/**
 * Runs the PHP oracle (test/oracle/docker) from TypeScript.
 *
 * - `runOracle` — the {@link RunOracle} of test/harness/oracle.d.ts: one `docker run --rm -i` per
 *   call, the seed-derived test keys (test-keys.ts) mounted read-only, `--network none`.
 * - `startOracle` — a session for many calls (the generator, the oracle tests): one container,
 *   one `docker exec -i` per call. Same protocol, roughly ten times faster.
 *
 * The image is built on first use from test/oracle/docker and tagged by a hash of that directory,
 * so an edit to the Dockerfile, the patch or the CLI yields a new image and never a stale one.
 * Needs Docker. Never part of `npm test`.
 */
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { OracleCommand, OracleRequest, OracleResponse, RunOracle } from "../harness/oracle.js";
import { TEST_KEYS_DIR, materializeTestKeys } from "./test-keys.js";

export const ORACLE_DIR = fileURLToPath(new URL("./", import.meta.url));
export const DOCKER_DIR = fileURLToPath(new URL("./docker/", import.meta.url));
export const VECTORS_DIR = fileURLToPath(new URL("../vectors/", import.meta.url));

/** Repository-relative path of the one patch applied to ebics-client-php. */
export const PATCH_FILE = "test/oracle/docker/ebics-client-php.patch";

/** The pinned reference commit (also in the Dockerfile; a test checks they agree). */
export const REFERENCE_COMMIT = "6f6d430c4adb2d93fd485abe36f20767bc8444bd";

/**
 * The default key directory the container mounts: the seed-derived PEMs, plus the committed
 * `test/vectors/keys/index.json` when it exists — build-request reads the certificates of KeyRefs
 * from it (H005 needs them), so without it every H005 build-request by KeyRef is refused.
 */
function prepareDefaultKeys(): void {
  materializeTestKeys(TEST_KEYS_DIR);
  const index = `${VECTORS_DIR}keys/index.json`;
  if (existsSync(index)) {
    copyFileSync(index, `${TEST_KEYS_DIR}index.json`);
    chmodSync(`${TEST_KEYS_DIR}index.json`, 0o644);
  }
}

const sha256 = (b: Buffer | string): string => createHash("sha256").update(b).digest("hex");

/** Image tag: a hash over every file of the build context, so a change means a new image. */
export function imageTag(): string {
  const h = createHash("sha256");
  for (const f of readdirSync(DOCKER_DIR).sort()) {
    h.update(f).update("\0").update(readFileSync(DOCKER_DIR + f)).update("\0");
  }
  return `ebicskit-oracle:${h.digest("hex").slice(0, 16)}`;
}

/** The base image of the oracle, by digest, as written in the Dockerfile's FROM line. */
export function baseImage(): string {
  const m = /^FROM\s+(php:[^\s@]+@sha256:[0-9a-f]{64})\b/m.exec(readFileSync(DOCKER_DIR + "Dockerfile", "utf8"));
  if (!m?.[1]) throw new Error("Dockerfile has no FROM php:…@sha256:… line");
  return m[1];
}

/** The patch, by path and SHA-256 of its bytes. */
export function patchInfo(): { readonly file: string; readonly sha256: string } {
  return { file: PATCH_FILE, sha256: sha256(readFileSync(DOCKER_DIR + "ebics-client-php.patch")) };
}

export interface Done {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function run(cmd: string, args: readonly string[], stdin?: string): Promise<Done> {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    p.stdout.on("data", (d: Buffer) => out.push(d));
    p.stderr.on("data", (d: Buffer) => err.push(d));
    p.on("error", reject);
    p.on("close", (code) =>
      resolve({ code, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") }),
    );
    p.stdin.end(stdin ?? "");
  });
}

function docker(args: readonly string[], stdin?: string): Promise<Done> {
  return run("docker", args, stdin);
}

let built: Promise<string> | undefined;

/** Builds the image if this tag does not exist yet; resolves to the tag. */
export function ensureImage(): Promise<string> {
  built ??= (async () => {
    const tag = imageTag();
    const inspect = await docker(["image", "inspect", "--format", "{{.Id}}", tag]);
    if (inspect.code === 0) return tag;
    const b = await docker(["build", "--quiet", "--tag", tag, DOCKER_DIR]);
    if (b.code !== 0) throw new Error(`docker build failed:\n${b.stderr}${b.stdout}`);
    return tag;
  })();
  return built;
}

function parseResponse<C extends OracleCommand>(done: Done): OracleResponse<C> {
  const line = done.stdout.trim();
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new Error(`oracle wrote no JSON (exit ${String(done.code)}):\n${done.stderr}${done.stdout}`);
  }
  const r = parsed as { v?: unknown; ok?: unknown };
  if (r.v !== 1 || typeof r.ok !== "boolean") throw new Error(`oracle answered outside the protocol: ${line}`);
  // Exit 0 with ok:true; exit 1 (refused input) or 2 (broken envelope) with ok:false.
  if (r.ok ? done.code !== 0 : done.code !== 1 && done.code !== 2) {
    throw new Error(`oracle exit code ${String(done.code)} does not match ok=${String(r.ok)}:\n${done.stderr}`);
  }
  return parsed as OracleResponse<C>;
}

/**
 * One call, one container (`docker run --rm -i --network none`), test keys mounted. Rejects
 * only when the process could not be run or broke the protocol; `ok: false` is returned.
 */
export const runOracle: RunOracle = async <C extends OracleCommand>(request: OracleRequest<C>) => {
  const tag = await ensureImage();
  prepareDefaultKeys();
  const done = await docker(
    ["run", "--rm", "-i", "--network", "none", "-v", `${TEST_KEYS_DIR}:/vectors/keys:ro`, tag],
    JSON.stringify(request),
  );
  return parseResponse<C>(done);
};

export interface OracleSession {
  /** Container id. */
  readonly id: string;
  /** Raw call: `stdin` as given, the process result as is (protocol tests). */
  raw(stdin: string, deterministic?: boolean): Promise<Done>;
  /** The protocol, as {@link runOracle}, over `docker exec`. */
  readonly run: RunOracle;
  /** The same, with the reference's randomness seeded from the request (reproducible vectors). */
  readonly runDeterministic: RunOracle;
  /** Any command inside the container (used for `openssl req -x509` of the test certificates). */
  exec(args: readonly string[]): Promise<Done>;
  close(): Promise<void>;
}

/**
 * Starts one long-lived container (`sleep infinity`, `--network none`) with `keysDir` mounted
 * read-only at /vectors/keys (default: the seed-derived test keys, written to test/oracle/.work/keys/,
 * with the committed keys/index.json beside them)
 * and runs every call in it.
 */
export async function startOracle(options: { readonly keysDir?: string } = {}): Promise<OracleSession> {
  const tag = await ensureImage();
  const keysDir = options.keysDir ?? TEST_KEYS_DIR;
  if (options.keysDir === undefined) prepareDefaultKeys();
  const started = await docker([
    "run", "--detach", "--rm", "--network", "none",
    "-v", `${keysDir}:/vectors/keys:ro`,
    "--entrypoint", "sleep", tag, "infinity",
  ]);
  if (started.code !== 0) throw new Error(`docker run failed:\n${started.stderr}`);
  const id = started.stdout.trim();
  const raw = (stdin: string, deterministic = false): Promise<Done> => {
    const env = deterministic ? ["-e", "EBICS_ORACLE_DETERMINISTIC=1"] : [];
    return docker(
      ["exec", "-i", ...env, id, "php", "-d", "display_errors=stderr", "-d", "error_reporting=-1", "/oracle/oracle.php"],
      stdin,
    );
  };
  const call =
    (deterministic: boolean): RunOracle =>
    async <C extends OracleCommand>(request: OracleRequest<C>) =>
      parseResponse<C>(await raw(JSON.stringify(request), deterministic));
  return {
    id,
    raw,
    run: call(false),
    runDeterministic: call(true),
    exec: (args) => docker(["exec", id, ...args]),
    close: async () => {
      await new Promise<void>((resolve) => execFile("docker", ["rm", "--force", id], () => resolve()));
    },
  };
}

/** Unwraps an `ok: true` response or throws with the oracle's error. */
export function okOutput<C extends OracleCommand>(r: OracleResponse<C>): Extract<OracleResponse<C>, { ok: true }>["output"] {
  if (!r.ok) throw new Error(`oracle refused: ${r.error.code}: ${r.error.message}`);
  return (r as Extract<OracleResponse<C>, { ok: true }>).output;
}
