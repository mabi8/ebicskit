/**
 * The golden-vector file format — what package D commits under `test/vectors/` and what the
 * normal test suite (packages A, B, C, J, K, L, P) reads.
 *
 * ## Layout
 *
 * ```
 * test/vectors/
 *   keys/<name>.pem                 committed test keys (PKCS#8), see VectorKeyFile
 *   keys/index.json                 VectorKeyIndex: every key with its derived public data
 *   <command>/<suite>.json          one VectorFile per suite, e.g. sign-x002/basic.json
 * ```
 *
 * ## Rules
 *
 * - **Regenerates byte-identically.** No timestamps of generation, no absolute paths, no host
 *   names in a file; JSON written with 2-space indentation, keys in the order of these types, a
 *   final newline. Running the generator twice gives the same bytes (D's acceptance test).
 * - **Synthetic only.** IDs are made up (`HOSTID01`, `PARTNER1`, `USER0001` style); no real
 *   bank's host ID, partner, user, IBAN, key or response.
 * - **Every case says how it is compared** ({@link VectorCompare}): byte-equal for deterministic
 *   outputs, cross-verify for PSS signatures and PKCS#1 v1.5 encryption.
 * - The test keys are test keys: never used for anything but these vectors.
 */

import type { OracleCommand, OracleInputs, OracleOutputs } from "./oracle.js";

/** Version tag of the format. */
export type VectorFormat = "ebicskit-vectors/1";

/**
 * How a test compares its result with a case.
 *
 * - `byte-equal` — the library's output must equal `output` exactly.
 * - `verify` — the output is random by design: the library must accept the oracle's output
 *   (e.g. verify its signature, decrypt its ciphertext), and the oracle must accept the
 *   library's (checked only in `npm run test:ebics-oracle`).
 * - `structural` — equal after canonicalisation (C14N of both documents), used for whole
 *   requests whose only random parts were fixed by the input.
 */
export type VectorCompare = "byte-equal" | "verify" | "structural";

/** One case: an oracle call and its answer. */
export interface VectorCase<C extends OracleCommand = OracleCommand> {
  /** Unique within the file, kebab-case, e.g. `"x002-2048-signedinfo-1"`. */
  readonly name: string;
  /** What the case covers, one line. */
  readonly description: string;
  readonly compare: VectorCompare;
  /** The oracle input, verbatim. */
  readonly input: OracleInputs[C];
  /** The oracle output, verbatim. */
  readonly output: OracleOutputs[C];
}

/** Where the vectors came from. Enough to regenerate them. */
export interface VectorGenerator {
  /** Always `"test/oracle"`. */
  readonly tool: "test/oracle";
  /** The reference implementation. */
  readonly reference: {
    readonly name: "ebics-client-php";
    readonly url: "https://github.com/ebics-api/ebics-client-php";
    /** Full 40-character commit hash. */
    readonly commit: string;
  };
  /** Base image of the oracle container, by digest (`php:8.5-cli@sha256:…`). */
  readonly image: string;
  /** The patch applied to the reference (fixed nonce), by path and SHA-256 of its bytes; `null` if none. */
  readonly patch: { readonly file: string; readonly sha256: string } | null;
  /** The command that regenerates this file. */
  readonly regenerate: string;
}

/** One vector file. */
export interface VectorFile<C extends OracleCommand = OracleCommand> {
  readonly format: VectorFormat;
  readonly command: C;
  /** Suite name = file name without `.json`. */
  readonly suite: string;
  readonly description: string;
  readonly generator: VectorGenerator;
  readonly cases: readonly VectorCase<C>[];
}

/** One committed test key, as listed in `test/vectors/keys/index.json`. */
export interface VectorKeyFile {
  /** The {@link KeyRef} name, e.g. `"rsa-3072-a"`. */
  readonly name: string;
  readonly bits: 2048 | 3072 | 4096;
  /** Path of the PKCS#8 private key, relative to `test/vectors/`. */
  readonly privateKey: string;
  /** SPKI PEM of the public key. */
  readonly publicKey: string;
  /** A self-signed certificate for the key (for H005 forms), PEM; fixed validity so it is reproducible. */
  readonly certificate: string;
  /** EBICS public-key hash (lower-case hex), from the oracle. */
  readonly publicKeyHash: string;
  /** SHA-256 of the certificate DER (lower-case hex), from the oracle. */
  readonly certificateHash: string;
}

/** `test/vectors/keys/index.json`. */
export interface VectorKeyIndex {
  readonly format: VectorFormat;
  /** How the keys were generated (they are generated once and committed; regeneration is not expected to reproduce them). */
  readonly note: string;
  readonly keys: readonly VectorKeyFile[];
}

/** Helper used by tests (implemented by D in `test/oracle/vectors.ts`): loads and type-checks a file. */
export type LoadVectors = <C extends OracleCommand>(command: C, suite: string) => Promise<VectorFile<C>>;
