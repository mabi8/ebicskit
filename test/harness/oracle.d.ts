/**
 * The oracle CLI protocol — the contract between package D (`test/oracle/**`, a PHP 8.5
 * container around `ebics-client-php` at a pinned commit) and every test that uses its output.
 *
 * ## Wire format
 *
 * One process per call. The caller writes **one JSON object** to stdin and closes it; the CLI
 * writes **one JSON object** to stdout and exits.
 *
 * - Exit code 0 with `{"v":1,"ok":true,"output":…}` on success.
 * - Exit code 1 with `{"v":1,"ok":false,"error":{"code":…,"message":…}}` on a refused input or
 *   an exception inside PHP. Exit code 2 only for a broken envelope (not JSON, unknown `v`).
 * - Nothing else on stdout. Diagnostics go to stderr.
 *
 * ## Encodings
 *
 * - Binary values ({@link B64}) are standard base64 with padding.
 * - Hex values ({@link Hex}) are lower case unless stated.
 * - Keys are PEM: private keys as unencrypted PKCS#8, public keys as SPKI, certificates as
 *   X.509. A {@link KeyRef} names a committed
 *   test key instead of inlining it.
 * - Timestamps are ISO 8601 UTC with milliseconds (`2026-01-02T03:04:05.678Z`).
 *
 * ## Determinism
 *
 * Every command is deterministic for fixed input **except** where noted: `sign-a006` (PSS salt)
 * and the RSA part of `wrap-e002` (PKCS#1 v1.5 encryption padding). Those are checked by
 * cross-verification, not byte equality. `build-request` is deterministic because nonce and
 * timestamp are inputs (D's one patch file makes PHP accept a fixed nonce).
 *
 * No command ever contacts a network host.
 */

/** Standard base64 with padding. */
export type B64 = string;
/** Lower-case hex. */
export type Hex = string;
/** PEM text. */
export type Pem = string;

/**
 * A test key, by name: `"rsa-2048-a"` is the key derived from its seed (`loadKeyPem("rsa-2048-a")`,
 * test/oracle/test-keys.ts; no private key is committed), mounted into the oracle container as
 * `/vectors/keys/rsa-2048-a.pem` (PKCS#8; the public key and a self-signed certificate are derived
 * from it, see {@link VectorKeyFile} in `vectors.d.ts`). Inline PEM is accepted wherever a `KeyRef` is.
 */
export type KeyRef = string;

/** The protocol versions the oracle can build for. */
export type OracleProtocol = "H005" | "H004";

/** The commands. */
export type OracleCommand =
  | "hash"
  | "sign-x002"
  | "verify-x002"
  | "sign-a006"
  | "verify-a006"
  | "wrap-e002"
  | "unwrap-e002"
  | "c14n"
  | "build-request";

/** Inputs, per command. */
export interface OracleInputs {
  /**
   * Hashes as EBICS uses them.
   * - `sha256`: SHA-256 of `data`.
   * - `public-key`: the EBICS key hash of the key (SHA-256 over `"<exp hex> <mod hex>"`).
   * - `certificate`: SHA-256 of the certificate's DER.
   */
  hash:
    | { readonly kind: "sha256"; readonly data: B64 }
    | { readonly kind: "public-key"; readonly key: KeyRef | Pem }
    | { readonly kind: "certificate"; readonly certificate: Pem };
  /** X002: RSASSA-PKCS1-v1_5 SHA-256 over `data` (normally the canonical `SignedInfo`). */
  "sign-x002": { readonly privateKey: KeyRef | Pem; readonly data: B64 };
  "verify-x002": { readonly publicKey: KeyRef | Pem; readonly data: B64; readonly signature: B64 };
  /** A006: RSASSA-PSS SHA-256, salt 32, over `data`. Not deterministic. */
  "sign-a006": { readonly privateKey: KeyRef | Pem; readonly data: B64 };
  "verify-a006": { readonly publicKey: KeyRef | Pem; readonly data: B64; readonly signature: B64 };
  /**
   * E002 wrap: optionally zlib-compress `data`, AES-128-CBC encrypt it with `transactionKey`
   * (deterministic), and RSA-encrypt the transaction key for `publicKey` (not deterministic).
   */
  "wrap-e002": {
    readonly publicKey: KeyRef | Pem;
    readonly transactionKey: B64;
    readonly data: B64;
    readonly compress: boolean;
  };
  /** E002 unwrap: reverse of `wrap-e002`. */
  "unwrap-e002": {
    readonly privateKey: KeyRef | Pem;
    readonly encryptedTransactionKey: B64;
    readonly encryptedData: B64;
    readonly decompress: boolean;
  };
  /**
   * Inclusive C14N 1.0 without comments.
   * - `document`: the whole document.
   * - `authenticate`: the node-set `//*[@authenticate='true']` as EBICS signs it.
   */
  c14n: { readonly xml: string; readonly mode: "document" | "authenticate" };
  /** A complete request as `ebics-client-php` builds it, signed where the order requires. */
  "build-request": BuildRequestInput;
}

/** The orders `build-request` can produce. */
export type OracleOrder =
  | "HEV"
  | "INI"
  | "HIA"
  | "HPB"
  | "HAA"
  | "HTD"
  | "HKD"
  | "HPD"
  | "HAC"
  | "BTD"
  | "BTU"
  | "TRANSFER_DOWNLOAD"
  | "TRANSFER_UPLOAD"
  | "RECEIPT";

/** Input of `build-request`. */
export interface BuildRequestInput {
  readonly protocol: OracleProtocol;
  /**
   * The order. Business downloads / uploads are `"BTD"` / `"BTU"` for both protocols: with H005
   * the BTF is in `params.btf`, with H004 the order type is in `params.orderType`.
   */
  readonly order: OracleOrder;
  readonly host: { readonly hostId: string; readonly url?: string };
  readonly subscriber: { readonly partnerId: string; readonly userId: string; readonly systemId?: string };
  readonly product?: { readonly name: string; readonly language: string };
  /** 16 bytes as 32 hex characters; the oracle renders it as EBICS does (upper case). */
  readonly nonce: Hex;
  readonly timestamp: string;
  readonly keys: {
    readonly signature?: { readonly privateKey: KeyRef | Pem; readonly certificate?: Pem };
    readonly authentication?: { readonly privateKey: KeyRef | Pem; readonly certificate?: Pem };
    readonly encryption?: { readonly privateKey: KeyRef | Pem; readonly certificate?: Pem };
    /** Bank keys, for `BankPubKeyDigests` and encryption. */
    readonly bank?: {
      readonly authentication: KeyRef | Pem;
      readonly encryption: KeyRef | Pem;
    };
  };
  readonly params?: {
    /** H005 BTF (BTD / BTU). */
    readonly btf?: {
      readonly service: string;
      readonly scope?: string;
      readonly option?: string;
      readonly msgName: string;
      readonly msgVersion?: string;
      readonly msgVariant?: string;
      readonly msgFormat?: string;
      readonly container?: "ZIP" | "XML" | "SVC";
      readonly signatureFlag?: "absent" | "present" | "request-eds";
    };
    /** H004 order type and attribute. */
    readonly orderType?: string;
    readonly orderAttribute?: "DZHNN" | "OZHNN";
    readonly range?: { readonly from: string; readonly to: string };
    /** Upload: the order data (uncompressed). */
    readonly data?: B64;
    /** Upload: a fixed transaction key so the symmetric part is comparable. */
    readonly transactionKey?: B64;
    readonly fileName?: string;
    /** Transfer / receipt. */
    readonly transactionId?: Hex;
    readonly segmentNumber?: number;
    readonly lastSegment?: boolean;
    readonly receiptPositive?: boolean;
  };
}

/** Outputs, per command. */
export interface OracleOutputs {
  hash: { readonly hash: Hex };
  "sign-x002": { readonly signature: B64 };
  "verify-x002": { readonly valid: boolean };
  "sign-a006": { readonly signature: B64 };
  "verify-a006": { readonly valid: boolean };
  "wrap-e002": { readonly encryptedTransactionKey: B64; readonly encryptedData: B64 };
  "unwrap-e002": { readonly transactionKey: B64; readonly data: B64 };
  c14n: { readonly canonical: B64 };
  "build-request": {
    /** The request exactly as PHP serialised it. */
    readonly xml: string;
    /** The `DigestValue` of `AuthSignature`, if signed. */
    readonly digestValue?: B64;
    /** The `SignatureValue` of `AuthSignature`, if signed. */
    readonly signatureValue?: B64;
    /** The canonical `SignedInfo` bytes that were signed, if signed. */
    readonly signedInfoC14n?: B64;
  };
}

/** The stdin envelope. */
export interface OracleRequest<C extends OracleCommand = OracleCommand> {
  readonly v: 1;
  readonly command: C;
  readonly input: OracleInputs[C];
}

/** The stdout envelope. */
export type OracleResponse<C extends OracleCommand = OracleCommand> =
  | { readonly v: 1; readonly ok: true; readonly output: OracleOutputs[C] }
  | { readonly v: 1; readonly ok: false; readonly error: { readonly code: OracleErrorCode; readonly message: string } };

/** Error codes of the oracle. */
export type OracleErrorCode = "bad_input" | "unknown_command" | "unsupported" | "php_exception";

/**
 * How TypeScript tests call the oracle (implemented by D in `test/oracle/`). Rejects only when
 * the process could not be run; an `ok: false` envelope is returned, not thrown.
 */
export type RunOracle = <C extends OracleCommand>(request: OracleRequest<C>) => Promise<OracleResponse<C>>;
