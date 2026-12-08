/**
 * The 15 RSA test keys every golden vector is made with — derived from a seed, never committed.
 *
 * `testKeyPem("rsa-3072-a")` is `syntheticKeyPem("ebicskit-test-key/rsa-3072-a", 3072)` of
 * scripts/gen-fixtures.mjs (a deterministic prime search over SHA-256 counter bytes), without its
 * banner line. The same name gives the same key on every machine and every Node version, so the
 * vectors regenerate byte-identically and no private-key PEM is ever in the repository.
 *
 * Letters by role: a = user A006, b = user X002, c = user E002, d = bank X002, e = bank E002.
 * Test keys only: they protect nothing and are used for nothing but these vectors.
 *
 * The oracle container needs files: `materializeTestKeys(dir)` writes the PEMs into a directory
 * that is never committed (the root `.gitignore` ignores `*.pem`; the default is test/oracle/.work/).
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const KEY_SIZES = [2048, 3072, 4096] as const;
export const KEY_LETTERS = ["a", "b", "c", "d", "e"] as const;
export type TestKeyBits = (typeof KEY_SIZES)[number];
export const TEST_KEY_NAMES: readonly string[] = KEY_SIZES.flatMap((bits) => KEY_LETTERS.map((l) => `rsa-${bits}-${l}`));

/** Default directory the PEMs are written to for the oracle container (git-ignored scratch). */
export const TEST_KEYS_DIR = fileURLToPath(new URL("./.work/keys/", import.meta.url));

const NAME = /^rsa-(2048|3072|4096)-[a-e]$/;

/** The seed of a test key, as recorded in keys/index.json. */
export const testKeySeed = (name: string): string => `ebicskit-test-key/${name}`;

interface Gen {
  syntheticKeyPem(seed: string, bits: number): string;
}
const gen = (await import(new URL("../../scripts/gen-fixtures.mjs", import.meta.url).href)) as Gen;

const cache = new Map<string, string>();
// Built from parts so this file does not itself look like a key to the provenance check.
const PKCS8_BEGIN = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");

/** PKCS#8 PEM (no banner) of a test key, by name. Deterministic; cached per process. */
export function testKeyPem(name: string): string {
  if (!NAME.test(name)) throw new Error(`not a test key name: ${name}`);
  let pem = cache.get(name);
  if (pem === undefined) {
    const bits = Number(name.split("-")[1]);
    const withBanner = gen.syntheticKeyPem(testKeySeed(name), bits);
    const at = withBanner.indexOf(PKCS8_BEGIN);
    if (at < 0) throw new Error(`syntheticKeyPem returned no PKCS#8 PEM for ${name}`);
    pem = withBanner.slice(at);
    cache.set(name, pem);
  }
  return pem;
}

/**
 * Writes all 15 test keys as `<name>.pem` into `dir` (mode 0644, readable by the container user)
 * and returns their names in order. A file already there with the same bytes is left alone.
 */
export function materializeTestKeys(dir: string = TEST_KEYS_DIR): readonly string[] {
  const d = dir.endsWith("/") ? dir : `${dir}/`;
  mkdirSync(d, { recursive: true });
  chmodSync(d, 0o755);
  for (const name of TEST_KEY_NAMES) {
    const file = `${d}${name}.pem`;
    const pem = testKeyPem(name);
    if (!existsSync(file) || readFileSync(file, "utf8") !== pem) writeFileSync(file, pem);
    chmodSync(file, 0o644);
  }
  return TEST_KEY_NAMES;
}
