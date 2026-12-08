/**
 * Loads a committed golden-vector file (test/harness/vectors.d.ts, `LoadVectors`).
 *
 * Usable from the normal suite: it reads files only, never starts the oracle. It checks the
 * envelope (format, command, suite, generator, unique case names, a known `compare`) so a test
 * that consumes the vectors fails loudly on a malformed file instead of passing vacuously.
 */
import { readFile } from "node:fs/promises";
import type { OracleCommand } from "../harness/oracle.js";
import type { LoadVectors, VectorFile, VectorKeyIndex } from "../harness/vectors.js";
import { testKeyPem } from "./test-keys.js";

export const VECTORS_URL = new URL("../vectors/", import.meta.url);

const COMMANDS: readonly OracleCommand[] = [
  "hash", "sign-x002", "verify-x002", "sign-a006", "verify-a006", "wrap-e002", "unwrap-e002", "c14n", "build-request",
];

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`malformed vector file: ${msg}`);
}

export const loadVectors: LoadVectors = async <C extends OracleCommand>(command: C, suite: string) => {
  assert(COMMANDS.includes(command), `unknown command ${command}`);
  assert(/^[a-z0-9][a-z0-9-]*$/.test(suite), `bad suite name ${suite}`);
  const raw = await readFile(new URL(`${command}/${suite}.json`, VECTORS_URL), "utf8");
  const f = JSON.parse(raw) as VectorFile<C>;
  assert(f.format === "ebicskit-vectors/1", "format");
  assert(f.command === command, "command");
  assert(f.suite === suite, "suite");
  assert(f.generator?.tool === "test/oracle", "generator.tool");
  assert(/^[0-9a-f]{40}$/.test(f.generator.reference.commit), "generator.reference.commit");
  assert(Array.isArray(f.cases) && f.cases.length > 0, "no cases");
  const names = new Set<string>();
  for (const c of f.cases) {
    assert(typeof c.name === "string" && !names.has(c.name), `duplicate or missing case name ${String(c.name)}`);
    names.add(c.name);
    assert(c.compare === "byte-equal" || c.compare === "verify" || c.compare === "structural", `compare of ${c.name}`);
    assert(c.input !== null && typeof c.input === "object" && c.output !== null && typeof c.output === "object", `input/output of ${c.name}`);
  }
  return f;
};

/** Loads test/vectors/keys/index.json. */
export async function loadKeyIndex(): Promise<VectorKeyIndex> {
  const f = JSON.parse(await readFile(new URL("keys/index.json", VECTORS_URL), "utf8")) as VectorKeyIndex;
  assert(f.format === "ebicskit-vectors/1" && Array.isArray(f.keys) && f.keys.length > 0, "keys/index.json");
  return f;
}

/**
 * The PKCS#8 PEM of a test key, by name. Derived from its seed (`keys/index.json` records it; see
 * test-keys.ts), never read from a file: no private key is committed.
 */
export async function loadKeyPem(name: string): Promise<string> {
  assert(/^rsa-(2048|3072|4096)-[a-e]$/.test(name), `bad key name ${name}`);
  return Promise.resolve(testKeyPem(name));
}
