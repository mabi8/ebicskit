/**
 * Interfaces between the library's packages. **Internal: not exported from the package.**
 *
 * The rule that makes parallel work possible: no package imports another package's module.
 * Every package exports one factory whose type is declared here (`Create…`), takes its
 * collaborators through the interfaces here, and is wired to the real objects only in
 * `src/internal/wire.ts` (owned by the integration step). A package may import from:
 *
 * - `src/types.ts`, `src/errors.ts`, `src/profiles/schema.ts`, `src/veu/types.ts` (public contracts),
 * - this file,
 * - Node built-ins and its own declared runtime dependency, if any.
 *
 * Owners (plan § 12.1): A crypto · B xml · C keys · E mock bank · F profiles · G letter ·
 * J request h005 · K response h005 · L key-management + admin orders · M transport ·
 * O transaction · P h004 · Q client. Changing this file is a contracts change: it goes through
 * the integration step and every affected owner is told. The VEU run (veu-plan § 6) adds VA keys ·
 * VB requests · VC order data · VD mock bank · VE vectors · VF transaction · VQ client; its section
 * is at the end of this file, and its additions to existing interfaces are optional members until
 * integration makes them required (OWNERSHIP.md, "VEU run").
 *
 * Conventions used throughout:
 *
 * - Bytes are `Uint8Array` (a `Buffer` is one). Hashes are raw bytes here; the public API turns
 *   them into lower-case hex.
 * - RSA keys are `node:crypto` `KeyObject`s. No package handles a private exponent outside
 *   `node:crypto` (no JS bignum arithmetic on private keys).
 * - Functions that read data from the bank throw {@link VerificationError} (or a bank error from
 *   `errors.ts`) — never a bare `Error` — when that data is bad. A bare `Error` means a bug.
 *
 * @packageDocumentation
 */

import type { KeyObject } from "node:crypto";
import type { Profile, QuirkName, KeyManagementForm, LetterHashForm } from "../profiles/schema.js";
import type {
  AdminDownloadOrder,
  BankKeyHashes,
  BankKeysStatus,
  ClientEvent,
  ClientOptions,
  Clock,
  ContainerType,
  CreateKeyringOptions,
  DownloadedFile,
  EbicsClient,
  EbicskitApi,
  FileMember,
  GenerateKeysOptions,
  HostConfig,
  HpdInfo,
  HaaInfo,
  HtdInfo,
  ImportKeyringOptions,
  IsoDate,
  KeyInfo,
  Keyring,
  KeyringBinding,
  KeyVersion,
  Letter,
  LetterLanguage,
  OpenKeyringOptions,
  OrderSpec,
  ProductInfo,
  ProtocolVersion,
  Rng,
  SignatureClass,
  SubscriberConfig,
  SubscriberKeyRole,
  SupportedVersion,
  TransactionPhase,
  Transport,
  UnpackLimits,
  UploadResult,
  UploadSpec,
  BankKeyRole,
  CertificateSubject,
  HttpsTransportOptions,
  VeuOrderType,
} from "../types.js";
import type {
  A006Parameters,
  EbicskitVeuApi,
  VeuDetails,
  VeuOrder,
  VeuOrderRef,
  VeuPage,
  VeuServiceFilter,
  VeuSignResult,
  VeuStatus,
} from "../veu/types.js";
import { EbicsError, TransportError, VerificationError, type ErrorContext } from "../errors.js";

export type { Transport, Rng, Clock };

// =============================================================================================
// Shared constants and helpers (runtime, owned by P0)
// =============================================================================================

/** XML namespaces used by EBICS. */
export const NS = Object.freeze({
  /** EBICS 3.0 */
  H005: "urn:org:ebics:H005",
  /** EBICS 2.5 */
  H004: "urn:org:ebics:H004",
  /** HEV (version query), protocol independent */
  H000: "http://www.ebics.org/H000",
  /** EBICS 3.0 user signature data */
  S002: "http://www.ebics.org/S002",
  /** EBICS 2.5 user signature data */
  S001: "http://www.ebics.org/S001",
  /** XML-DSig */
  DS: "http://www.w3.org/2000/09/xmldsig#",
  /** The XML namespace (`xml:` prefix). */
  XML: "http://www.w3.org/XML/1998/namespace",
  /** Namespace declarations (`xmlns`). */
  XMLNS: "http://www.w3.org/2000/xmlns/",
});

/** Algorithm URIs EBICS uses in `AuthSignature` (X002). */
export const ALGORITHMS = Object.freeze({
  c14n: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
  rsaSha256: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  sha256: "http://www.w3.org/2001/04/xmlenc#sha256",
  /** The reference URI of the authenticated content. */
  authenticateRef: "#xpointer(//*[@authenticate='true'])",
});

/** Length of the AES transaction key in bytes (AES-128). */
export const TRANSACTION_KEY_BYTES = 16;
/** Length of a request nonce in bytes (rendered as 32 hex characters). */
export const NONCE_BYTES = 16;
/**
 * Maximum size of one order-data segment, in bytes of base64 text, as EBICS fixes it (1 MB).
 *
 * EBICS segments the base64 TEXT, not the bytes it encodes. Two consequences, one per direction
 * (Fix-2, QA-2 "seam K x bank segmentation"):
 * - **Download:** a bank may cut the text at any character count (not necessarily a multiple of
 *   4), so one segment is not base64 on its own. The reader hands each segment's text over
 *   undecoded ({@link TransactionResponse.segmentBase64}); the runner joins all of them with
 *   {@link joinOrderDataSegments} and decodes once.
 * - **Upload:** the builder base64-encodes each {@link TransferParams.segment} on its own, so the
 *   runner must slice the encrypted bytes at multiples of 3 bytes (every segment but the last),
 *   or the concatenated texts would carry padding in the middle.
 */
export const MAX_SEGMENT_BYTES = 1024 * 1024;

const XML_SPACE = /[\t\n\r ]+/g;
const BASE64_TEXT = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * Joins the `OrderData` texts of every segment of a download, in segment order, and decodes the
 * whole once. XML whitespace is ignored. The joined text must be canonical base64 (length a
 * multiple of 4, padding only at the very end, zero trailing bits); anything else — a segment
 * truncated in transit, a segment lost or doubled that breaks the length, a foreign character —
 * throws `VerificationError` `invalid_base64` with `sent: true` and the given context. No segments
 * at all is refused the same way (a download always has at least one, possibly empty).
 *
 * A segment dropped or doubled whose length happens to be a multiple of 4 still decodes: that is
 * caught by the runner's segment bookkeeping and, after decryption, by the padding / zlib checks.
 */
export function joinOrderDataSegments(texts: readonly string[], context: ErrorContext): Uint8Array {
  const fail = (why: string): never => {
    throw new VerificationError("invalid_base64", `OrderData is not valid base64 once its ${texts.length} segment(s) are joined: ${why}`, context);
  };
  if (texts.length === 0) fail("there are no segments");
  const t = texts.map((x) => x.replace(XML_SPACE, "")).join("");
  if (t.length % 4 !== 0) fail(`${t.length} characters is not a multiple of 4 (truncated?)`);
  if (!BASE64_TEXT.test(t)) fail("a character outside the base64 alphabet, or padding before the end");
  const bytes = Buffer.from(t, "base64");
  if (bytes.toString("base64") !== t) fail("not canonical (non-zero trailing bits)");
  return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Thrown by every P0 stub. Integration fails loudly if a stub is still wired. Not part of the
 * public error taxonomy: reaching it is a build error, never a runtime condition.
 */
export class NotImplementedError extends Error {
  constructor(pkg: string, what: string) {
    super(`not implemented yet: ${what} (package ${pkg})`);
    this.name = "NotImplementedError";
  }
}

/**
 * Raises `sent` to `true` on an error thrown mid-operation, after a request of the same operation
 * may already have reached the bank — e.g. a segment-2 connect failure (the transport says
 * `sent: false` for *its* request) after the initialisation was sent. Packages O and Q call this on
 * everything they rethrow once the first request of an operation has left the process.
 *
 * - Only raises: the second argument is the literal `true`; there is no way to lower `sent`.
 * - An {@link EbicsError} that already says `true` is returned as is; otherwise a copy of the same
 *   class with every field kept and `sent: true` (the original is not mutated).
 * - Anything else (a bug, a foreign throw) becomes a `TransportError("transport_failed", …, true)`
 *   with the original as `cause`, so no non-EbicsError leaves an operation that may have sent.
 */
export function withSent(err: unknown, sent: true): EbicsError {
  if (!sent) throw new TypeError("withSent only raises sent to true");
  if (!(err instanceof EbicsError)) {
    const what = err instanceof Error ? err.name : typeof err;
    return new TransportError("transport_failed", `operation failed after a request was sent (${what})`, true, { cause: err });
  }
  if (err.sent) return err;
  const copy = Object.create(Object.getPrototypeOf(err) as object) as EbicsError;
  for (const k of Reflect.ownKeys(err)) {
    const d = Object.getOwnPropertyDescriptor(err, k);
    if (d) Object.defineProperty(copy, k, d);
  }
  // V8's `stack` is an accessor bound to the original object; keep its text as a value.
  Object.defineProperty(copy, "stack", { value: err.stack, enumerable: false, writable: true, configurable: true });
  Object.defineProperty(copy, "sent", { value: true, enumerable: true, writable: false, configurable: false });
  return copy;
}

/** Throws a {@link NotImplementedError}. For stubs only. */
export function notImplemented(pkg: string, what: string): never {
  throw new NotImplementedError(pkg, what);
}

/**
 * The order data as the A005/A006 ES hashes it: without the bytes 0x0D (CR), 0x0A (LF) and
 * 0x1A (Ctrl-Z). EBICS 3.0 §14 (the requirements of the ES, before §14.1): "The characters
 * restricted to the operating system (CR, LF and Ctrl-Z) are not included in the calculation of
 * hash values of the A005/A006 ES." Returns `orderData` itself when it holds none of them.
 * Only the hash input changes; the bytes uploaded stay as they are.
 */
export function esHashInput(orderData: Uint8Array): Uint8Array {
  let n = 0;
  for (const b of orderData) if (b === 0x0d || b === 0x0a || b === 0x1a) n++;
  if (n === 0) return orderData;
  const out = new Uint8Array(orderData.length - n);
  let at = 0;
  for (const b of orderData) if (b !== 0x0d && b !== 0x0a && b !== 0x1a) out[at++] = b;
  return out;
}

/**
 * The hash of the order data that an A006 order signature signs and H005 `DataDigest` carries:
 * SHA-256 of {@link esHashInput}. Not the file's own SHA-256 (`UploadResult.sha256`) when the data
 * holds line breaks.
 */
export function orderSignatureDigest(crypto: Pick<Crypto, "sha256">, orderData: Uint8Array): Uint8Array {
  return crypto.sha256(esHashInput(orderData));
}

/**
 * A short, stable, non-secret label for an order, used in events and error context:
 * `"BTD EOP/DE/camt.053"` style for BTFs, the order type for H004, the admin type otherwise.
 * Key-management orders are labelled by name (`"INI"`, `"HPB"`, `"HEV"`).
 */
export function orderLabel(order: TransactionOrder | KeyManagementOrderName, direction?: "download" | "upload"): string {
  if (typeof order === "string") return order;
  switch (order.kind) {
    case "admin":
      return order.type;
    case "orderType":
      return order.orderType;
    case "btf": {
      const parts = [order.service, order.scope ?? "", order.option ?? "", order.msgName];
      const prefix = direction === "upload" ? "BTU" : direction === "download" ? "BTD" : "BTF";
      return `${prefix} ${parts.join("/")}${order.container ? ` [${order.container}]` : ""}`;
    }
  }
}

// =============================================================================================
// A — crypto (src/crypto/**)
// =============================================================================================

/** An RSA key pair as `node:crypto` objects. */
export interface RsaKeyPair {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
}

/** The public components of an RSA key, big-endian, without leading zero bytes. */
export interface RsaPublicComponents {
  readonly modulus: Uint8Array;
  readonly exponent: Uint8Array;
}

/**
 * The cryptographic primitives. Pure functions of their inputs except where randomness is
 * explicit; every random value comes from the injected {@link Rng} (so tests can fix it), except
 * the PSS salt and the PKCS#1 v1.5 encryption padding, which `node:crypto` draws itself.
 */
export interface Crypto {
  /** Generates an RSA key pair, public exponent 65537. `bits` 2048–4096. */
  generateRsaKeyPair(bits: number): Promise<RsaKeyPair>;

  /**
   * A006 user signature: RSASSA-PSS, SHA-256, MGF1-SHA-256, salt length 32, over `message`
   * (hashed inside, as EMSA-PSS does). Any modulus size node supports.
   *
   * For an EBICS order signature, `message` is the **32-byte SHA-256 digest of the order data**
   * as the ES hashes it ({@link orderSignatureDigest}: CR, LF and Ctrl-Z left out), never the order
   * data itself: the bank hashes the order data and checks
   * the PSS signature over that digest, so SHA-256 is applied twice in total. Signing the raw order
   * data gives a signature no bank verifies (091301). Pinned by test/integration/seams.test.ts.
   */
  signA006(privateKey: KeyObject, message: Uint8Array): Uint8Array;
  /**
   * Verifies an A006 signature; `message` as for {@link Crypto.signA006} (for an order signature:
   * {@link orderSignatureDigest}). Returns `false` for any failure, never throws on bad input.
   */
  verifyA006(publicKey: KeyObject, message: Uint8Array, signature: Uint8Array): boolean;

  /** X002 authentication signature: RSASSA-PKCS1-v1_5, SHA-256, over `data` (hashed inside). */
  signX002(privateKey: KeyObject, data: Uint8Array): Uint8Array;
  /** Verifies an X002 signature. Returns `false` for any failure, never throws on bad input. */
  verifyX002(publicKey: KeyObject, data: Uint8Array, signature: Uint8Array): boolean;

  /** E002, RSA part: encrypts the 16-byte transaction key with RSAES-PKCS1-v1_5. */
  encryptTransactionKey(publicKey: KeyObject, transactionKey: Uint8Array): Uint8Array;
  /**
   * E002, RSA part: decrypts with `RSA_NO_PADDING` and removes PKCS#1 v1.5 type-2 padding
   * strictly (leading 0x00 0x02, ≥ 8 non-zero padding bytes, a 0x00 separator, exactly
   * {@link TRANSACTION_KEY_BYTES} bytes left). Any deviation: {@link VerificationError}
   * `decryption_failed`, with one message for every case.
   */
  decryptTransactionKey(privateKey: KeyObject, encrypted: Uint8Array): Uint8Array;

  /** E002, symmetric part: AES-128-CBC, zero IV, EBICS padding, over already compressed data. */
  encryptOrderData(transactionKey: Uint8Array, plaintext: Uint8Array): Uint8Array;
  /** Reverse of {@link Crypto.encryptOrderData}; bad length or padding: `VerificationError` `decryption_failed`. */
  decryptOrderData(transactionKey: Uint8Array, ciphertext: Uint8Array): Uint8Array;

  /** zlib (RFC 1950) compression as EBICS order data uses it. */
  deflate(data: Uint8Array): Uint8Array;
  /** zlib decompression; output beyond `maxBytes` or corrupt input: `VerificationError` `decompression_failed`. */
  inflate(data: Uint8Array, maxBytes: number): Uint8Array;

  /** SHA-256. */
  sha256(data: Uint8Array): Uint8Array;
  /**
   * The EBICS public-key hash: SHA-256 over the ASCII text `"<exponent hex> <modulus hex>"`,
   * lower-case hex without leading zeros, as EBICS defines it for key hashes.
   */
  publicKeyHash(publicKey: KeyObject): Uint8Array;
  /** SHA-256 over the DER of an X.509 certificate. */
  certificateHash(certificateDer: Uint8Array): Uint8Array;

  /** Modulus and exponent of an RSA public key. */
  publicComponents(publicKey: KeyObject): RsaPublicComponents;
  /** An RSA public key from modulus and exponent (as read from an `RSAKeyValue`). */
  publicKeyFromComponents(components: RsaPublicComponents): KeyObject;
  /** Modulus length in bits. */
  modulusBits(key: KeyObject): number;
}

/** Factory of package A. */
export type CreateCrypto = (deps: { readonly rng: Rng }) => Crypto;

// =============================================================================================
// B — XML (src/xml/**)
// =============================================================================================

/** A namespace declaration on an element (`xmlns` / `xmlns:p`). */
export interface XmlNamespaceDeclaration {
  /** The prefix, or `null` for the default namespace. */
  readonly prefix: string | null;
  /** The URI; `""` un-declares the default namespace. */
  readonly uri: string;
}

/** An attribute (namespace declarations are not attributes here). */
export interface XmlAttribute {
  readonly prefix: string | null;
  readonly localName: string;
  /** Resolved namespace URI, or `null` for an unprefixed attribute. */
  readonly namespaceUri: string | null;
  /** The value, entity references resolved. */
  readonly value: string;
}

/** An element. Immutable; builders make new trees. */
export interface XmlElement {
  readonly type: "element";
  readonly prefix: string | null;
  readonly localName: string;
  /** Resolved namespace URI, or `null` for none. */
  readonly namespaceUri: string | null;
  /** Attributes in document order. */
  readonly attributes: readonly XmlAttribute[];
  /** Namespace declarations made on this element, in document order. */
  readonly namespaces: readonly XmlNamespaceDeclaration[];
  /** Child nodes in document order. */
  readonly children: readonly XmlNode[];
}

/** Character data. CDATA sections are read as text. */
export interface XmlText {
  readonly type: "text";
  readonly value: string;
}

/** A comment. */
export interface XmlComment {
  readonly type: "comment";
  readonly value: string;
}

/** A processing instruction (not the XML declaration, which is not a node). */
export interface XmlProcessingInstruction {
  readonly type: "pi";
  readonly target: string;
  readonly data: string;
}

/** Any node below the document. */
export type XmlNode = XmlElement | XmlText | XmlComment | XmlProcessingInstruction;

/** A parsed document. `root` is the one element among `children`. */
export interface XmlDocument {
  readonly type: "document";
  readonly children: readonly XmlNode[];
  readonly root: XmlElement;
}

/** Parser limits. Exceeding one is a {@link XmlSyntaxError}. */
export interface XmlParseOptions {
  /** Maximum input size in bytes. Default 128 MiB. */
  readonly maxBytes?: number;
  /** Maximum element nesting depth. Default 64. */
  readonly maxDepth?: number;
}

/**
 * Thrown by {@link XmlCodec.parse} for input that is not well-formed, uses a DOCTYPE / entity
 * declaration (always refused: no XXE, no entity expansion), or exceeds a limit. Readers of bank
 * data turn it into a `VerificationError`.
 */
export class XmlSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "XmlSyntaxError";
  }
}

/** Options of {@link XmlCodec.canonicalize}. */
export interface C14nOptions {
  /**
   * Canonicalise only the subtrees whose root element matches, in document order, concatenated —
   * the node-set of an XPath like `//*[@authenticate='true']`. Each subtree is rendered as
   * inclusive C14N renders an element in its document context (in-scope namespaces and `xml:*`
   * attributes of ancestors included). Default: the whole document.
   */
  readonly subtrees?: (element: XmlElement, ancestors: readonly XmlElement[]) => boolean;
}

/** How to create an element with {@link XmlCodec.element}. */
export interface XmlElementInit {
  /** Namespace URI of the element. */
  readonly namespaceUri?: string | null;
  /** Attributes as name → value; names may be prefixed (`"ds:Algorithm"` is not used by EBICS). */
  readonly attributes?: Readonly<Record<string, string>>;
  /** Namespace declarations to put on this element. */
  readonly namespaces?: readonly XmlNamespaceDeclaration[];
  /** Children; strings become text nodes. `undefined` / `null` / `false` entries are skipped. */
  readonly children?: readonly (XmlNode | string | null | undefined | false)[];
}

/** XML parsing, serialisation, inclusive C14N 1.0, and small tree helpers. */
export interface XmlCodec {
  /** Parses UTF-8 bytes or a string. Refuses DOCTYPE and entity declarations. */
  parse(input: Uint8Array | string, options?: XmlParseOptions): XmlDocument;
  /**
   * Serialises as UTF-8. With `declaration` (default true for documents) starts with
   * `<?xml version="1.0" encoding="UTF-8"?>`. Text and attribute values escaped as C14N does.
   */
  serialize(node: XmlDocument | XmlElement, options?: { readonly declaration?: boolean }): Uint8Array;
  /** Canonical XML 1.0 (inclusive, without comments), UTF-8. */
  canonicalize(document: XmlDocument, options?: C14nOptions): Uint8Array;
  /** Makes a document from a root element. */
  document(root: XmlElement): XmlDocument;
  /** Makes an element. `qname` may be prefixed (`"ds:SignedInfo"`). */
  element(qname: string, init?: XmlElementInit): XmlElement;
  /** Returns a copy of `element` with `child` appended (or inserted at `index`). */
  withChild(element: XmlElement, child: XmlNode, index?: number): XmlElement;
  /** First child element with this namespace and local name, or `null`. */
  child(element: XmlElement, namespaceUri: string | null, localName: string): XmlElement | null;
  /** All child elements with this namespace and local name. */
  children(element: XmlElement, namespaceUri: string | null, localName: string): XmlElement[];
  /** Follows a path of local names in one namespace; `null` if any step is missing. */
  path(element: XmlElement, namespaceUri: string | null, localNames: readonly string[]): XmlElement | null;
  /** Concatenated text content of an element (descendants included). */
  text(element: XmlElement): string;
  /** An attribute value by namespace and local name, or `null`. */
  attribute(element: XmlElement, namespaceUri: string | null, localName: string): string | null;
}

/** Factory of package B. */
export type CreateXmlCodec = () => XmlCodec;

// =============================================================================================
// C — keys (src/keys/**)
// =============================================================================================

/** One of the subscriber's keys, in memory. */
export interface SubscriberKeyRecord {
  readonly version: KeyVersion;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  /** DER of its X.509 certificate, or `null`. */
  readonly certificate: Uint8Array | null;
}

/** One of the bank's keys, in memory. */
export interface BankKeyRecord {
  readonly version: "X002" | "E002";
  readonly publicKey: KeyObject;
  /** DER of its X.509 certificate, or `null`. */
  readonly certificate: Uint8Array | null;
}

/** The subscriber's three keys together. */
export interface SubscriberKeySet {
  readonly signature: SubscriberKeyRecord;
  readonly authentication: SubscriberKeyRecord;
  readonly encryption: SubscriberKeyRecord;
}

/** The bank's two keys together, in any state (pending from an unsigned HPB answer, or activated). */
export interface BankKeySet {
  readonly authentication: BankKeyRecord;
  readonly encryption: BankKeyRecord;
}

/** Brand of {@link ActivatedBankKeySet}. Type-only: no runtime value exists, so no code can build one. */
declare const ACTIVATED_BANK_KEYS: unique symbol;

/**
 * Bank keys a person has **activated** (typed hashes matched the letter). Only
 * {@link KeyringInternals.activatedBankKeys} returns one; it is minted in `src/keys/**` by a cast
 * there and nowhere else (a test greps for the cast). Everything that verifies or encrypts against
 * a bank key — {@link ResponseReader.readTransaction}, {@link RequestContext.bankKeys} — requires
 * this type, so pending keys from an unsigned HPB answer ({@link KeyringInternals.pendingBankKeys},
 * a plain {@link BankKeySet}) do not compile there.
 */
export type ActivatedBankKeySet = BankKeySet & { readonly [ACTIVATED_BANK_KEYS]: true };

/**
 * Access to an open keyring for the library's own packages. Every mutating method changes the
 * in-memory keyring only; persisting is the client's job (it seals and calls `onKeyringChange`
 * right after, and awaits it). Every method enforces its own precondition and throws the
 * `ClientError` named in its doc — the client does not have to check first.
 */
export interface KeyringInternals {
  /** The subscriber binding, or `null`. */
  binding(): KeyringBinding | null;
  /** Binds the keyring; same binding again is a no-op; a different one throws `keyring_binding_mismatch`. */
  bind(binding: KeyringBinding): void;
  /**
   * The subscriber's keys, or `null` when not (yet) generated / imported — **and `null` for a
   * keyring whose signature key is external** (VEU): {@link SubscriberKeySet} promises a private
   * A006 key, which such a keyring does not have. So every pre-VEU path that needs a user signature
   * (upload) finds no key; paths that need only X002 / E002 use {@link KeyringInternals.transportKeys}.
   *
   * **Consequence for F3 and every download (VQ in `src/client.ts`, VF in `src/transaction/**`):**
   * `requireReady`, `sendIni`, `sendHia`, `letter`, `fetchBankKeys` (client) and `fetchHpb`,
   * `download` (runner, via `Operation.subscriberKeys()`) must switch to
   * {@link KeyringInternals.transportKeys} for X002 / E002 and, for the A006 key's public facts
   * (INI, letter), to {@link KeyringInternals.externalSignatureKey} when the key is external —
   * otherwise an external keyring fails all of them with `keys_missing`. **Upload is the exception
   * and stays on `subscriberKeys()`**: its `keys_missing` on an external keyring is the backstop
   * behind `external_signature_key` (§ 1.2). Contract tests: `veu-rule.test.ts` "F3".
   */
  subscriberKeys(): SubscriberKeySet | null;
  /**
   * Stores newly generated keys. Throws `keys_exist` if the keyring already holds a signature key of
   * either kind — subscriber keys, **or an external A006 key** ({@link KeyringInternals.signatureKeyKind}
   * `!== "none"`), although `subscriberKeys()` is `null` for the latter. A private A006 key is never
   * installed next to an external one (pinned by the F1 test "generate() on it is refused").
   */
  setSubscriberKeys(keys: SubscriberKeySet): void;
  /** Records INI as accepted at `at`. */
  markIniSent(at: Date): void;
  /** Records HIA as accepted at `at`. */
  markHiaSent(at: Date): void;
  /** When INI / HIA were accepted. */
  initialisation(): { readonly iniSentAt: Date | null; readonly hiaSentAt: Date | null };
  /** Status of the bank keys. */
  bankKeysStatus(): BankKeysStatus;
  /**
   * The bank keys **only if activated**; otherwise throws `bank_keys_not_activated`. This is the
   * only way protocol code reaches a bank key, so nothing can verify against a pending key.
   */
  activatedBankKeys(): ActivatedBankKeySet;
  /**
   * The pending bank keys, or `null`. For display and activation only: a plain {@link BankKeySet},
   * which the compiler refuses wherever an {@link ActivatedBankKeySet} is required.
   */
  pendingBankKeys(): BankKeySet | null;
  /**
   * Stores keys from HPB as pending, replacing pending ones. If activated keys exist and these
   * differ, the activated ones are dropped and the status becomes `"pending"`; if they are equal,
   * nothing changes. Refuses (`VerificationError` `order_data_invalid`, nothing stored) an RSA key
   * outside 2048–16384 bits, whichever HPB form it came in; HPB code need not check the size.
   */
  setPendingBankKeys(keys: BankKeySet, fetchedAt: Date): void;
  /**
   * Activates the pending keys iff `typed` matches their hashes in `form` (case, spaces and colons
   * ignored). Throws `bank_keys_not_pending` or `bank_key_hash_mismatch`; changes nothing then.
   */
  activateBankKeys(typed: BankKeyHashes, form: LetterHashForm, at: Date): void;
  /**
   * Public facts about a key (for `KeyringState` and the letter). Takes an external A006 key's
   * public facts too ({@link SignaturePublicKey}), so the letter of an external keyring (F3) is
   * rendered from the same function. Reads `version`, `publicKey` and `certificate` only.
   */
  keyInfo(key: SubscriberKeyRecord | BankKeyRecord | SignaturePublicKey): KeyInfo;
  /** Seals with the keyring's passphrase-derived key. */
  seal(): Promise<Uint8Array>;

  // --- VEU (owner VA). Required since Int-2 (they were optional while wave 1 ran). ---

  /**
   * Which signature key the keyring holds: none yet, its own private A006 key, or an external one
   * (public facts only). Version-1 keyrings are `"none"` or `"private"`.
   */
  signatureKeyKind(): SignatureKeyKind;
  /**
   * The external A006 key, or `null` when the signature key is not external. Carries no private key
   * and no function that returns one.
   */
  externalSignatureKey(): ExternalSignatureKeyRecord | null;
  /**
   * The X002 and E002 keys, for every keyring that has them — whatever its signature key. Every
   * VEU path (and every download of a keyring with an external signature key) reaches the
   * subscriber's keys through this, never through {@link KeyringInternals.subscriberKeys}.
   */
  transportKeys(): TransportKeySet | null;
}

/**
 * The internals of every keyring package C made, keyed by the public keyring object. Module-private
 * on purpose: nothing hangs off the keyring itself, so `Reflect.ownKeys(keyring)` shows only the
 * public members, a forged object cannot pass {@link isInternalKeyring}, and code outside this
 * library cannot reach the private keys or the mutating API. (Was `Symbol.for(...)` on the object
 * until Fix-3: the global symbol registry made both reachable from anywhere in the process.)
 * Consequence: a keyring is recognised only by the copy of ebicskit that made it — two copies of
 * the library in one process do not accept each other's keyrings.
 */
const internalsByKeyring = new WeakMap<object, KeyringInternals>();

/** Type-only brand: an {@link InternalKeyring} is a {@link Keyring} whose internals are registered. */
declare const internalKeyringBrand: unique symbol;

/** A keyring as package C makes it: the public {@link Keyring}, internals registered here. */
export interface InternalKeyring extends Keyring {
  readonly [internalKeyringBrand]: true;
}

/**
 * Registers `internals` for `keyring` (package C, once, at creation). Throws if the keyring already
 * has internals, so nothing can swap them later.
 */
export function attachKeyringInternals(keyring: Keyring, internals: KeyringInternals): InternalKeyring {
  if (internalsByKeyring.has(keyring)) throw new Error("ebicskit: keyring internals are already attached");
  internalsByKeyring.set(keyring, internals);
  return keyring as InternalKeyring;
}

/** The internals of a keyring this library made; throws for any other object. */
export function keyringInternals(keyring: Keyring): KeyringInternals {
  const i = typeof keyring === "object" && keyring !== null ? internalsByKeyring.get(keyring) : undefined;
  if (i === undefined) throw new Error("ebicskit: not a keyring made by this library");
  return i;
}

/** `true` if `keyring` was made by this library's key store (this copy of it). */
export function isInternalKeyring(keyring: Keyring): keyring is InternalKeyring {
  return typeof keyring === "object" && keyring !== null && internalsByKeyring.has(keyring);
}

/** Options of {@link KeyStore.generateSubscriberKeys}, defaults resolved by the client. */
export interface ResolvedGenerateOptions {
  readonly bits: number;
  readonly certificates: boolean;
  readonly subject: CertificateSubject;
  readonly validityDays: number;
}

/**
 * Keyring creation, sealing format and key material handling.
 *
 * Sealed format (owned by C, versioned): AES-256-GCM, key from scrypt over the passphrase with a
 * random salt; the header carries format version and KDF parameters; the GCM tag authenticates
 * header and content. A wrong passphrase and a tampered blob both throw `keyring_unlock_failed`.
 */
export interface KeyStore {
  createKeyring(options: CreateKeyringOptions): Promise<InternalKeyring>;
  openKeyring(sealed: Uint8Array, options: OpenKeyringOptions): Promise<InternalKeyring>;
  importKeyring(options: ImportKeyringOptions): Promise<InternalKeyring>;
  /** Generates A006 / X002 / E002 keys and, if asked, self-signed certificates with the right key usage. */
  generateSubscriberKeys(options: ResolvedGenerateOptions): Promise<SubscriberKeySet>;
  /** Parses an X.509 certificate (DER) and returns its RSA public key; throws `VerificationError` `order_data_invalid` if unusable. */
  publicKeyFromCertificate(certificateDer: Uint8Array): KeyObject;
}

/** Factory of package C. */
export type CreateKeyStore = (deps: { readonly crypto: Crypto; readonly rng: Rng; readonly clock: Clock }) => KeyStore;

// =============================================================================================
// L — key-management and admin orders (src/orders/keymgmt.ts, src/orders/admin.ts)
// =============================================================================================

/** The key-management orders this library sends. H3K, HCS, HCA, PUB, SPR are out of scope. */
export type KeyManagementOrderName = "HEV" | "INI" | "HIA" | "HPB";

/** Input for INI / HIA order data. */
export interface KeyOrderDataInput {
  readonly protocol: ProtocolVersion;
  /** How keys are presented (profile `keyManagement[protocol]`). */
  readonly form: KeyManagementForm;
  readonly partnerId: string;
  readonly userId: string;
  readonly timestamp: Date;
}

/** The bank's keys as HPB order data presents them. */
export interface HpbKeys {
  readonly authentication: { readonly publicKey: KeyObject; readonly certificate: Uint8Array | null; readonly version: string };
  readonly encryption: { readonly publicKey: KeyObject; readonly certificate: Uint8Array | null; readonly version: string };
}

/**
 * Order data of the key-management orders (the XML inside the order data, not the request
 * envelope) and the HEV exchange, which has no envelope of its own.
 */
export interface KeyManagementOrders {
  /** The HEV request document for a host. */
  hevRequest(hostId: string): Uint8Array;
  /** Reads an HEV response; bad input: `VerificationError` `order_data_invalid` / `not_ebics_response`. */
  parseHevResponse(body: Uint8Array): readonly SupportedVersion[];
  /** INI order data: `SignaturePubKeyOrderData` for the A006 key. Uncompressed XML. */
  iniOrderData(input: KeyOrderDataInput, signatureKey: SubscriberKeyRecord): Uint8Array;
  /** HIA order data: `HIARequestOrderData` for the X002 and E002 keys. Uncompressed XML. */
  hiaOrderData(
    input: KeyOrderDataInput,
    keys: { readonly authentication: SubscriberKeyRecord; readonly encryption: SubscriberKeyRecord },
  ): Uint8Array;
  /** Reads HPB order data (decrypted, decompressed): certificate form and `RSAKeyValue` form. */
  parseHpbOrderData(protocol: ProtocolVersion, data: Uint8Array): HpbKeys;
  /**
   * VEU F3 (owner VQ, see OWNERSHIP.md): INI order data for a signature key the keyring holds as
   * public facts only ({@link ExternalSignatureKeyRecord}). Same document, byte for byte, as
   * {@link KeyManagementOrders.iniOrderData} for a key with the same public key and certificate —
   * INI never needed the private half. Required since Int-2.
   */
  iniOrderDataFromPublicKey(input: KeyOrderDataInput, signatureKey: SignaturePublicKey): Uint8Array;
}

/** Factory of package L (key management). */
export type CreateKeyManagementOrders = (deps: {
  readonly crypto: Crypto;
  readonly xml: XmlCodec;
  readonly keys: Pick<KeyStore, "publicKeyFromCertificate">;
}) => KeyManagementOrders;

/**
 * Every administrative order the internal table knows. The public subset is
 * {@link AdminDownloadOrder}. The VEU orders (HVU, HVZ, HVD, HVT, HVE, HVS) are NOT in this table:
 * they have their own request builder and reader (section "VEU" at the end of this file), so no
 * path of the core client can send one.
 */
export type AdminOrderType = AdminDownloadOrder;

/** What each admin order's data parses to. `HAC` is returned raw (ISO 20022, not parsed). */
export interface AdminOrderResults {
  readonly HAA: HaaInfo;
  readonly HTD: HtdInfo;
  readonly HKD: HtdInfo;
  readonly HPD: HpdInfo;
  readonly HAC: null;
}

/** One row of the admin-order table. */
export interface AdminOrderEntry<T extends AdminOrderType = AdminOrderType> {
  readonly type: T;
  readonly direction: "download";
  /** Reads the order data (decrypted, decompressed). Bad input: `VerificationError` `order_data_invalid`. */
  parse(protocol: ProtocolVersion, data: Uint8Array): AdminOrderResults[T];
}

/** The generic admin-order table (plan § 7.1: one `adminOrder(type, …)`, entries in a table). */
export interface AdminOrders {
  /** All entries. */
  readonly entries: readonly AdminOrderEntry[];
  /** One entry by type. */
  get<T extends AdminOrderType>(type: T): AdminOrderEntry<T>;
}

/** Factory of package L (admin orders). */
export type CreateAdminOrders = (deps: { readonly xml: XmlCodec }) => AdminOrders;

// =============================================================================================
// J / P — requests (src/protocol/h005/request.ts, user-signature.ts; src/protocol/h004/**)
// =============================================================================================

/**
 * What a transaction is about: a business order (BTF / order type) or an admin order.
 * The protocol builder refuses a spec of the other protocol (`ClientError` `spec_protocol_mismatch`).
 */
export type TransactionOrder = OrderSpec;

/** Values every request header needs. Built by the transaction runner. */
export interface RequestContext {
  readonly hostId: string;
  readonly partnerId: string;
  readonly userId: string;
  readonly systemId?: string;
  readonly product: ProductInfo;
  /** {@link NONCE_BYTES} random bytes; rendered upper-case hex. */
  readonly nonce: Uint8Array;
  /** Request timestamp; rendered in UTC with milliseconds and `Z`. */
  readonly timestamp: Date;
  /** The subscriber's X002 key that signs `AuthSignature`. Absent only for unsigned key-management requests. */
  readonly authenticationKey?: SubscriberKeyRecord;
  /** The activated bank keys (for `BankPubKeyDigests`). Absent for key-management requests. */
  readonly bankKeys?: ActivatedBankKeySet;
}

/** Initialisation of a download transaction. */
export interface DownloadInitParams {
  readonly order: TransactionOrder;
  /** Inclusive date range; both or none. */
  readonly range?: { readonly from: IsoDate; readonly to: IsoDate };
}

/** Initialisation of an upload transaction. Order data already compressed, encrypted, segmented. */
export interface UploadInitParams {
  readonly order: UploadSpec;
  /** The user signature data, compressed and encrypted with the same transaction key. */
  readonly encryptedUserSignature: Uint8Array;
  /** The transaction key encrypted for the bank's E002 key. */
  readonly encryptedTransactionKey: Uint8Array;
  /** Total number of order-data segments. */
  readonly numSegments: number;
  /**
   * H005: the hash of the order data that was signed, for `DataDigest`: {@link orderSignatureDigest}
   * (SHA-256 of the uncompressed, unencrypted order data without CR, LF and Ctrl-Z). Ignored by H004.
   */
  readonly dataDigest: Uint8Array;
  /** H005: `BTUOrderParams@fileName`. Ignored by H004. */
  readonly fileName?: string;
}

/** A transfer request (download: ask for a segment; upload: send one). */
export interface TransferParams {
  readonly transactionId: string;
  readonly segmentNumber: number;
  readonly lastSegment: boolean;
  /** Upload only: the segment's bytes (a slice of the encrypted order data; base64-encoded by the builder). */
  readonly segment?: Uint8Array;
}

/**
 * Builds complete, signed request documents for one protocol. Every method returns the final
 * UTF-8 bytes to post. Authenticated requests carry `AuthSignature` (X002 over the inclusive C14N
 * of every element with `authenticate="true"`).
 */
export interface RequestBuilder {
  readonly protocol: ProtocolVersion;
  /** `ebicsUnsecuredRequest` for INI / HIA, order data compressed + base64 inside. Unsigned. */
  keyManagement(ctx: RequestContext, order: "INI" | "HIA", orderData: Uint8Array): Uint8Array;
  /** `ebicsNoPubKeyDigestsRequest` for HPB, signed with the subscriber's X002 key. */
  hpb(ctx: RequestContext): Uint8Array;
  /** Download initialisation (BTD / admin order / H004 order type). */
  downloadInit(ctx: RequestContext, params: DownloadInitParams): Uint8Array;
  /** Upload initialisation (BTU / H004 order type). */
  uploadInit(ctx: RequestContext, params: UploadInitParams): Uint8Array;
  /** Transfer phase request. */
  transfer(ctx: RequestContext, direction: "download" | "upload", params: TransferParams): Uint8Array;
  /** Receipt request: positive (`ReceiptCode` 0) or negative (1). */
  receipt(ctx: RequestContext, transactionId: string, positive: boolean): Uint8Array;
}

/** Factory of packages J (H005) and P (H004). */
export type CreateRequestBuilder = (deps: { readonly crypto: Crypto; readonly xml: XmlCodec }) => RequestBuilder;

/** Input of {@link UserSignatureBuilder.build}. */
export interface UserSignatureInput {
  /**
   * The order data exactly as it will be uploaded (before compression). The builder signs
   * `crypto.signA006(signatureKey.privateKey, orderSignatureDigest(crypto, orderData))` — the
   * digest without CR, LF and Ctrl-Z, not these bytes (see {@link Crypto.signA006}).
   */
  readonly orderData: Uint8Array;
  /** The subscriber's A006 key. */
  readonly signatureKey: SubscriberKeyRecord;
  readonly partnerId: string;
  readonly userId: string;
  /**
   * The signature class the caller intends. Only `"transport"` exists. The S001 / S002 structure
   * has no class field, so the builder cannot make the signature "transport-only": the bank reads
   * it at the subscriber's own class (see {@link SignatureClass}). What the builder must do is emit
   * nothing beyond the schema's `OrderSignatureData` and nothing that claims a class. Room for VEU:
   * widen {@link SignatureClass} and handle the new values here.
   */
  readonly signatureClass: SignatureClass;
}

/** Builds `UserSignatureData` (S002 for H005, S001 for H004): uncompressed, unencrypted XML. */
export interface UserSignatureBuilder {
  readonly protocol: ProtocolVersion;
  build(input: UserSignatureInput): Uint8Array;
}

/** Factory of the user-signature builders (J for H005, P for H004). */
export type CreateUserSignatureBuilder = (deps: { readonly crypto: Crypto; readonly xml: XmlCodec }) => UserSignatureBuilder;

// =============================================================================================
// K / P — responses (src/protocol/h005/response.ts; src/protocol/h004/**)
// =============================================================================================

/** A return code with its text. */
export interface ReturnInfo {
  /** Six digits. */
  readonly code: string;
  /** `ReportText`, trimmed. */
  readonly text: string;
}

/** What the caller expects of a response; anything else is a `VerificationError`. */
export interface ResponseExpectation {
  /** The phase of the request this answers. */
  readonly phase: Exclude<TransactionPhase, "local" | "key-management">;
  /** Order label for error context. */
  readonly order: string;
  /** For transfer / receipt: the transaction it must belong to. */
  readonly transactionId?: string;
  /** For download transfer: the segment it must carry. */
  readonly segmentNumber?: number;
  /**
   * Return codes that are outcomes here, not errors — e.g. `["090005"]` for a download
   * initialisation (no data), `["011000", "011001"]` for a receipt. Any other non-OK code throws
   * a `TechnicalError` (header) or `FunctionalError` (body).
   */
  readonly acceptCodes?: readonly string[];
  /** Quirks of the profile in use. */
  readonly quirks: readonly QuirkName[];
}

/** A read, verified response of a transaction phase. */
export interface TransactionResponse {
  readonly technical: ReturnInfo;
  readonly business: ReturnInfo | null;
  readonly transactionId: string | null;
  /** Total segments; `null` when absent (allowed only with quirk `segment-count-absent`). */
  readonly numSegments: number | null;
  readonly segmentNumber: number | null;
  readonly lastSegment: boolean | null;
  readonly orderId: string | null;
  /** The transaction key as sent (still RSA-encrypted), first download segment only. */
  readonly encryptedTransactionKey: Uint8Array | null;
  /** Digest of the subscriber's encryption key the bank used (`EncryptionPubKeyDigest`). */
  readonly encryptionKeyDigest: Uint8Array | null;
  /**
   * This segment's `OrderData` text, XML whitespace removed, **not decoded** (still encrypted
   * underneath). EBICS segments the base64 text and a bank may cut it at any character count, so
   * one segment need not be base64 on its own: the runner joins the texts of all segments with
   * {@link joinOrderDataSegments}. The reader checks what one segment can show: only base64
   * characters, padding only at the end of the last segment, and — when this answer is the whole
   * order data (segment 1, last) — canonical base64 (`invalid_base64` otherwise).
   */
  readonly segmentBase64: string | null;
}

/** A read key-management response (INI / HIA / HPB): not signed by the bank. */
export interface KeyManagementResponse {
  readonly technical: ReturnInfo;
  readonly business: ReturnInfo | null;
  /** HPB: the encrypted transaction key and order data; `null` for INI / HIA. */
  readonly orderData: { readonly encryptedTransactionKey: Uint8Array; readonly data: Uint8Array } | null;
}

/**
 * Reads responses of one protocol. For transaction responses it **always** verifies the bank's
 * `AuthSignature` with the activated bank X002 key before returning anything, and checks every
 * `DigestValue`. Failures throw `VerificationError`; non-OK return codes outside
 * `acceptCodes` throw `TechnicalError` / `FunctionalError`. There is no parameter to skip
 * verification.
 */
export interface ResponseReader {
  readonly protocol: ProtocolVersion;
  readTransaction(body: Uint8Array, expect: ResponseExpectation, bankKeys: ActivatedBankKeySet): TransactionResponse;
  readKeyManagement(body: Uint8Array, order: "INI" | "HIA" | "HPB"): KeyManagementResponse;
}

/** Factory of packages K (H005) and P (H004). */
export type CreateResponseReader = (deps: { readonly crypto: Crypto; readonly xml: XmlCodec }) => ResponseReader;

/** Builder, reader and user signature of one protocol. */
export interface ProtocolKit {
  readonly request: RequestBuilder;
  readonly response: ResponseReader;
  readonly userSignature: UserSignatureBuilder;
}

// =============================================================================================
// M — transport (src/transport/**)
// =============================================================================================

/** Factory of package M. The returned transport honours the `sent` contract of {@link Transport}. */
export type CreateHttpsTransport = (options?: HttpsTransportOptions) => Transport;

// =============================================================================================
// G — letter (src/letter/**)
// =============================================================================================

/** One key as the letter prints it. */
export interface LetterKey {
  readonly role: SubscriberKeyRole;
  readonly info: KeyInfo;
  /** Exponent and modulus, upper-case hex, for the key-value form. */
  readonly exponentHex: string;
  readonly modulusHex: string;
  /** PEM of the certificate, for the certificate form; `null` if none. */
  readonly certificatePem: string | null;
}

/** Input of {@link LetterRenderer.render}. Everything is precomputed; the renderer does no crypto. */
export interface LetterInput {
  readonly lang: LetterLanguage;
  readonly protocol: ProtocolVersion;
  /** Which hash the letter prints (profile `letter.hash[protocol]`). */
  readonly hashForm: LetterHashForm;
  readonly host: HostConfig;
  readonly subscriber: SubscriberConfig;
  readonly keys: { readonly signature: LetterKey; readonly authentication: LetterKey; readonly encryption: LetterKey };
  /** Date printed on the letter. */
  readonly date: Date;
}

/** Renders the INI / HIA letter. */
export interface LetterRenderer {
  render(input: LetterInput): Promise<Letter>;
}

/** Factory of package G. */
export type CreateLetterRenderer = () => LetterRenderer;

// =============================================================================================
// Q — unpacking (src/unpack.ts)
// =============================================================================================

/** Resolved limits (defaults applied). */
export type ResolvedUnpackLimits = Required<UnpackLimits>;

/** Default unpack limits (see {@link UnpackLimits}). */
export const DEFAULT_UNPACK_LIMITS: ResolvedUnpackLimits = Object.freeze({
  maxMembers: 1000,
  maxMemberBytes: 256 * 1024 * 1024,
  maxTotalBytes: 1024 * 1024 * 1024,
  maxCompressionRatio: 200,
});

/** Unpacks a downloaded order's data into members. */
export interface Unpacker {
  /**
   * `container` from the order spec; `"auto"` (H004, or no container given) unpacks iff the
   * data starts with a ZIP local-file signature. Member names are kept as stored, but a name that
   * is absolute, contains `..` segments or a NUL is refused (`VerificationError`
   * `container_rejected`), as is breaking any limit.
   */
  unpack(data: Uint8Array, container: ContainerType | "auto", limits: ResolvedUnpackLimits, fallbackName: string): FileMember[];
}

/** Factory of package Q's unpacker. */
export type CreateUnpacker = () => Unpacker;

// =============================================================================================
// O — transactions (src/transaction/**)
// =============================================================================================

/** Everything a transaction runner needs for one client. */
export interface TransactionDeps {
  readonly host: HostConfig;
  readonly subscriber: SubscriberConfig;
  readonly product: ProductInfo;
  readonly protocol: ProtocolVersion;
  readonly kit: ProtocolKit;
  readonly crypto: Crypto;
  readonly transport: Transport;
  readonly rng: Rng;
  readonly clock: Clock;
  readonly keyring: KeyringInternals;
  readonly unpacker: Unpacker;
  readonly unpackLimits: ResolvedUnpackLimits;
  readonly quirks: readonly QuirkName[];
  /** Safe wrapper around `onEvent` (never throws). */
  readonly emit: (event: ClientEvent) => void;
}

/** Download parameters for {@link TransactionRunner.download}. */
export interface RunDownloadParams {
  readonly order: TransactionOrder;
  /** The profile role, or `null` for raw downloads. */
  readonly role: string | null;
  readonly range?: { readonly from: IsoDate; readonly to: IsoDate };
  /** Resolved: never undefined here. */
  readonly maxFiles: number;
  readonly signal?: AbortSignal;
}

/** Upload parameters for {@link TransactionRunner.upload}. */
export interface RunUploadParams {
  readonly order: UploadSpec;
  readonly data: Uint8Array;
  readonly fileName?: string;
  readonly signal?: AbortSignal;
}

/**
 * The transaction state machines: initialisation → transfer × n → receipt, segmentation, the
 * explicit receipt, the `sent` line. Every error it throws is an `EbicsError` with the correct
 * `sent` and `phase`.
 */
export interface TransactionRunner {
  /** Posts an unauthenticated document (HEV) and returns the HTTP body (status 200 checked). */
  exchange(body: Uint8Array, order: KeyManagementOrderName, signal?: AbortSignal): Promise<Uint8Array>;
  /** Sends INI or HIA with the given (uncompressed) order data. */
  sendKeyManagement(order: "INI" | "HIA", orderData: Uint8Array): Promise<void>;
  /** HPB: returns the decrypted, decompressed order data. */
  fetchHpb(): Promise<Uint8Array>;
  /**
   * See {@link EbicsClient.download} for the iteration and receipt rules. Joins the segments'
   * {@link TransactionResponse.segmentBase64} texts with {@link joinOrderDataSegments} before
   * decrypting; never decodes a segment on its own (see {@link MAX_SEGMENT_BYTES}).
   */
  download(params: RunDownloadParams): AsyncIterable<DownloadedFile>;
  /**
   * Uploads with an A006 transport signature. Slices the encrypted order data at multiples of 3
   * bytes (all but the last segment), so each segment's base64 text concatenates cleanly.
   */
  upload(params: RunUploadParams): Promise<UploadResult>;
}

/** Factory of package O. */
export type CreateTransactionRunner = (deps: TransactionDeps) => TransactionRunner;

// =============================================================================================
// Q — client (src/client.ts) and the wiring (src/internal/wire.ts)
// =============================================================================================

/** The real objects the client is built from. Assembled in `src/internal/wire.ts` only. */
export interface ClientDeps {
  readonly crypto: Crypto;
  readonly xml: XmlCodec;
  readonly keyStore: KeyStore;
  readonly protocols: Readonly<Record<ProtocolVersion, ProtocolKit>>;
  readonly keyManagement: KeyManagementOrders;
  readonly adminOrders: AdminOrders;
  readonly letter: LetterRenderer;
  readonly unpacker: Unpacker;
  readonly createTransactionRunner: CreateTransactionRunner;
  readonly createDefaultTransport: () => Transport;
  readonly defaultRng: Rng;
  readonly defaultClock: Clock;
  /** The library's version, for the default `Product`. */
  readonly version: string;
}

/** Factory of package Q: the public `createClient`, given real dependencies. */
export type CreateClientFactory = (deps: ClientDeps) => <P extends Profile>(options: ClientOptions<P>) => EbicsClient<P>;

/**
 * What `src/internal/wire.ts` provides to `src/index.ts`: the functions of the public API that
 * need real dependencies.
 */
export type WiredApi = Pick<EbicskitApi, "createClient" | "createKeyring" | "openKeyring" | "importKeyring"> &
  Pick<EbicskitVeuApi, "createVeuClient">;

// =============================================================================================
// VEU — distributed signatures through an external signer (veu-plan §§ 3–4, this run)
//
// Owners: VA keys (src/keys/**) · VB requests (src/protocol/h005/veu-request.ts, user-signature.ts,
// request.ts) · VC order data (src/orders/veu.ts) · VD mock bank (test/mock-bank/**) · VE vectors ·
// VF transaction (src/transaction/**) · VQ client (src/veu/**, src/client.ts, src/index.ts,
// src/orders/admin.ts; src/orders/keymgmt.ts by OWNERSHIP.md).
//
// The rule (veu-plan § 1): the library never signs a release; it forwards a signature made
// somewhere else. Nothing below takes a private A006 key: the HVE path takes the signature as
// bytes, and the only A006 operation on it is verification under the external PUBLIC key.
// =============================================================================================

/** Which A006 key a keyring holds (see {@link KeyringInternals.signatureKeyKind}). */
export type SignatureKeyKind = "none" | "private" | "external";

/** The public half of an A006 signature key: all that INI and the letter need. */
export interface SignaturePublicKey {
  readonly version: "A006";
  readonly publicKey: KeyObject;
  /** DER of its X.509 certificate, or `null`. */
  readonly certificate: Uint8Array | null;
}

/**
 * An external A006 key as the keyring holds it (VA): public key and certificate, a marker, and
 * nothing else — no `privateKey` field exists on this type or on the object.
 */
export interface ExternalSignatureKeyRecord extends SignaturePublicKey {
  /** An external key always has a certificate (it is how the key reaches the bank in H005 INI). */
  readonly certificate: Uint8Array;
  readonly external: true;
}

/** The subscriber's X002 and E002 keys: what every request needs, whatever the signature key. */
export interface TransportKeySet {
  readonly authentication: SubscriberKeyRecord;
  readonly encryption: SubscriberKeyRecord;
}

/** VA, F2 step 1 — see {@link EbicskitApi.signatureCertificateTbs}. Pure. */
export type SignatureCertificateTbs = EbicskitApi["signatureCertificateTbs"];
/** VA, F2 step 2 — see {@link EbicskitApi.assembleSignatureCertificate}. Verifies before it assembles. */
export type AssembleSignatureCertificate = EbicskitApi["assembleSignatureCertificate"];

/** Length of an A006 order digest (SHA-256), in bytes. */
export const VEU_DIGEST_BYTES = 32;

/**
 * The fixed A006 parameters every {@link SignatureRequest} carries (VQ uses this object; a test
 * compares against it). RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32 — the same reading of A006 as
 * {@link Crypto.signA006} / `verifyA006` (cross-verified with the oracle in `test/vectors/`).
 */
export const A006_PARAMETERS: A006Parameters = Object.freeze({
  version: "A006",
  scheme: "RSASSA-PSS",
  hash: "SHA-256",
  mgf: "MGF1-SHA-256",
  saltLength: 32,
  message: "toBeSigned",
});

/**
 * Bounds for VEU order data from the bank (VC). An answer beyond any of them is refused whole
 * (`VerificationError` `order_data_invalid`) — never truncated, never partly returned. The XML
 * reader's own limits (size, depth) apply first.
 */
export const VEU_LIMITS = Object.freeze({
  /** HVZ / HVU: `OrderDetails` per answer. A list longer than this is refused, not cut. */
  maxOrders: 1000,
  /** `SignerInfo` per order. */
  maxSigners: 100,
  /** HVT: `OrderInfo` per answer. */
  maxOrderInfos: 1000,
  /** HVD: decoded `DisplayFile` bytes. */
  maxDisplayFileBytes: 1024 * 1024,
  /** Decompressed VEU order data handed to the reader (HVT original files excepted: those are the caller's bytes). */
  maxOrderDataBytes: 16 * 1024 * 1024,
});

/**
 * A short, non-secret label for a VEU exchange, for events and error context: the order type, and
 * the order ID when there is one (`"HVZ"`, `"HVE A001"`).
 */
export function veuOrderLabel(type: VeuOrderType, ref?: Pick<VeuOrderRef, "orderId">): string {
  return ref ? `${type} ${ref.orderId}` : type;
}

// --- VB: requests (src/protocol/h005/veu-request.ts) ------------------------------------------

/** The VEU orders that are downloads (the bank sends order data back). */
export type VeuDownloadOrder = Extract<VeuOrderType, "HVU" | "HVZ" | "HVD" | "HVT">;

/**
 * Initialisation of a VEU download: `OrderDetails/AdminOrderType` = the order, and its
 * `…OrderParams` (orders XSD: HVZ / HVU l. 1232–1260, HVD l. 937, HVT l. 1137 with `OrderFlags`
 * l. 1102). No `DateRange`, no `StandardOrderParams`.
 */
export type VeuDownloadInitParams =
  | { readonly order: "HVZ" | "HVU"; readonly serviceFilter: readonly VeuServiceFilter[] }
  | { readonly order: "HVD"; readonly ref: VeuOrderRef }
  | {
      readonly order: "HVT";
      readonly ref: VeuOrderRef;
      /** `OrderFlags@completeOrderData`. */
      readonly completeOrderData: boolean;
      /** `OrderFlags@fetchLimit` (0 = unlimited). */
      readonly fetchLimit: number;
      /** `OrderFlags@fetchOffset`. */
      readonly fetchOffset: number;
    };

/**
 * Input of {@link VeuRequestBuilder.userSignatureData}: a signature made outside the library, as
 * bytes. **No key parameter**, by contract (§ 1; a type test pins that no field is a `KeyObject`).
 */
export interface ExternalUserSignatureInput {
  /** The A006 signature value (RSASSA-PSS), as long as the external key's modulus. */
  readonly signature: Uint8Array;
  /** The signer: this client's subscriber. */
  readonly partnerId: string;
  readonly userId: string;
}

/**
 * Initialisation of an HVE (adds a signature to an order in the bank's VEU queue). Everything
 * already encrypted by the runner; the builder only frames it. **No key parameter** beyond the
 * request context's X002 key for `AuthSignature` (§ 1).
 *
 * The frame is the upload initialisation's (`DataTransferRequestType`, orders XSD l. 332–400:
 * `DataEncryptionInfo`, `SignatureData`, `DataDigest`) with `AdminOrderType` `HVE` and
 * `HVEOrderParams` (= `HVRequestStructure`, l. 947–956, 201–230). What `NumSegments` and
 * `DataDigest` hold for HVE is **[spec] unverified** — see PROVENANCE.md "VEU facts"; the runner
 * (VF) decides from the cited spec section, or from the mock bank's reading, and says which.
 */
export interface VeuSignatureInitParams {
  /** `"HVE"` only in this version (HVS: P2, blocked on its [spec] rows). */
  readonly order: "HVE";
  readonly ref: VeuOrderRef;
  /** The `UserSignatureData` of {@link VeuRequestBuilder.userSignatureData}, compressed and encrypted under the transaction key. */
  readonly encryptedUserSignature: Uint8Array;
  /** The transaction key encrypted for the bank's E002 key. */
  readonly encryptedTransactionKey: Uint8Array;
  /** `DataDigest` content (32 bytes) with `SignatureVersion="A006"`. Which digest: [spec] unverified. */
  readonly dataDigest: Uint8Array;
  /** `NumSegments` (the schema allows 0, `NumSegmentsType` = nonNegativeInteger, types XSD l. 997). */
  readonly numSegments: number;
}

/** Builds VEU request documents (H005). Transfer and receipt requests are {@link RequestBuilder}'s. */
export interface VeuRequestBuilder {
  readonly protocol: "H005";
  /** HVZ / HVU / HVD / HVT download initialisation, signed with X002 like every authenticated request. */
  downloadInit(ctx: RequestContext, params: VeuDownloadInitParams): Uint8Array;
  /** HVE initialisation carrying only `SignatureData` (see {@link VeuSignatureInitParams}). */
  signatureInit(ctx: RequestContext, params: VeuSignatureInitParams): Uint8Array;
  /**
   * S002 `UserSignatureData` around an external signature: `OrderSignatureData` with
   * `SignatureVersion` A006, `SignatureValue` = base64 of the bytes, `PartnerID`, `UserID` — the
   * same document `UserSignatureBuilder.build` writes, with the value given instead of computed.
   * Uncompressed, unencrypted UTF-8 XML.
   */
  userSignatureData(input: ExternalUserSignatureInput): Uint8Array;
}

/** Factory of VB's VEU builder. */
export type CreateVeuRequestBuilder = (deps: { readonly crypto: VeuCrypto; readonly xml: XmlCodec }) => VeuRequestBuilder;

// --- VC: order data (src/orders/veu.ts) --------------------------------------------------------

/**
 * Reads VEU order data (decrypted, decompressed) and builds the one VEU request order data.
 * Every reader is bounded by {@link VEU_LIMITS} and the XML limits, checks the namespace and the
 * root element, and refuses a bad answer whole (`VerificationError` `order_data_invalid`): a
 * `DataDigest` that is not 32 bytes for A006, a count outside its schema type, a missing required
 * element. Nothing is guessed or defaulted.
 */
export interface VeuOrderDataReader {
  /** `HVZResponseOrderData` / `HVUResponseOrderData` → orders, in the bank's order. */
  parseOverview(order: "HVZ" | "HVU", data: Uint8Array): readonly VeuOrder[];
  /** `HVDResponseOrderData` for the order asked about. */
  parseStatus(ref: VeuOrderRef, data: Uint8Array): VeuStatus;
  /** `HVTResponseOrderData` (`completeOrderData="false"`) for the page asked for. */
  parseDetails(ref: VeuOrderRef, page: VeuPage, data: Uint8Array): VeuDetails;
  /**
   * P2: `HVSRequestOrderData` with `CancelledDataDigest` (orders XSD l. 967–981). What an HVS
   * signature covers is [spec] unverified; nothing calls this until it is cited.
   */
  hvsRequestOrderData(cancelledDigest: Uint8Array): Uint8Array;
}

/** Factory of VC. */
export type CreateVeuOrderDataReader = (deps: { readonly xml: XmlCodec }) => VeuOrderDataReader;

// --- VF: transactions (src/transaction/veu.ts) --------------------------------------------------

/** Parameters of {@link VeuTransactionRunner.veuDownload}. */
export interface RunVeuDownloadParams {
  readonly params: VeuDownloadInitParams;
  readonly signal?: AbortSignal;
}

/** Parameters of {@link VeuTransactionRunner.veuSign}. */
export interface RunVeuSignParams {
  readonly ref: VeuOrderRef;
  /** The digest the signature was made over (`SignatureRequest.toBeSigned`), 32 bytes. */
  readonly dataDigest: Uint8Array;
  /** The external A006 signature. */
  readonly signature: Uint8Array;
  readonly signal?: AbortSignal;
}

/**
 * The VEU transactions. Same `sent` line as uploads and downloads ({@link TransactionRunner}):
 * `false` only while nothing can have reached the bank; after that every failure is `sent: true`
 * and **never retried by the library** (F6). Reaches the subscriber's keys only through
 * {@link KeyringInternals.transportKeys} and {@link KeyringInternals.externalSignatureKey}.
 */
export interface VeuTransactionRunner {
  /**
   * A VEU download: initialisation → transfer × n → receipt. `read` gets the decrypted,
   * decompressed order data; the receipt is positive if `read` returns, negative if it throws
   * (and the error is rethrown with `sent: true`). Resolves `null` when the bank answers
   * 090005 (EBICS_NO_DOWNLOAD_DATA_AVAILABLE) — for HVZ / HVU "no orders". Decompression is bounded
   * by {@link VEU_LIMITS} `maxOrderDataBytes` except for HVT `completeOrderData=true`.
   */
  veuDownload<T>(params: RunVeuDownloadParams, read: (data: Uint8Array) => T): Promise<T | null>;
  /**
   * HVE. Verifies `signature` under the keyring's external A006 public key over `dataDigest` again
   * before any I/O (defence in depth: `ClientError` `invalid_signature`, `sent: false`), wraps it
   * with {@link VeuRequestBuilder.userSignatureData}, compresses and encrypts it, and sends it.
   * Refuses a keyring without an external key (`veu_needs_external_signer`, `sent: false`).
   */
  veuSign(params: RunVeuSignParams): Promise<VeuSignResult>;
}

/**
 * {@link Crypto} without `signA006`: what VEU code gets. The wiring builds the object without the
 * member (not only the type), so no VEU path can sign a release even through a cast.
 * `verifyA006` stays: it is how an external signature is checked before it is sent.
 */
export type VeuCrypto = Omit<Crypto, "signA006">;

/**
 * {@link ProtocolKit} without `userSignature` (whose `build` signs with a private A006 key): VEU
 * code gets the request builder (transfer / receipt) and the response reader only. The HVE user
 * signature comes from {@link VeuRequestBuilder.userSignatureData}, which takes bytes. Built
 * without the member by the wiring.
 */
export type VeuProtocolKit = Omit<ProtocolKit, "userSignature">;

/**
 * Everything the VEU runner needs: the core runner's dependencies with the A006 signing members
 * removed ({@link VeuCrypto}, {@link VeuProtocolKit}), plus the VEU builder.
 */
export interface VeuTransactionDeps extends Omit<TransactionDeps, "crypto" | "kit"> {
  readonly crypto: VeuCrypto;
  readonly kit: VeuProtocolKit;
  readonly veuRequest: VeuRequestBuilder;
}

/** Factory of VF's VEU runner. */
export type CreateVeuTransactionRunner = (deps: VeuTransactionDeps) => VeuTransactionRunner;

// --- VQ: the VEU client (src/veu/client.ts, src/veu/index.ts) ----------------------------------

/**
 * The real objects a VEU client is built from. Assembled in `src/internal/wire.ts` only
 * (`realVeuClientDeps`). Narrower than {@link ClientDeps} on purpose: no `signA006`, no user
 * signature builder, no core transaction runner (its `upload` signs), no key store (it generates
 * private keys), no key-management / admin tables and no letter renderer — the VEU client needs
 * none of them.
 *
 * **VQ: call `createVeuTransactionRunner` lazily** (on the first `list` / `submitSignature` / …,
 * not in `createVeuClient`): the refusals of § 1.1 and the pure `prepareSignature` must work
 * without a runner, and VF's runner is still a stub while VQ and VF build in parallel.
 */
export interface VeuClientDeps {
  readonly crypto: VeuCrypto;
  readonly xml: XmlCodec;
  /** H005 only: VEU is not built for H004 (veu-plan § 3 "Not in this run"). */
  readonly protocols: { readonly H005: VeuProtocolKit };
  readonly unpacker: Unpacker;
  readonly createDefaultTransport: () => Transport;
  readonly defaultRng: Rng;
  readonly defaultClock: Clock;
  /** The library's version, for the default `Product`. */
  readonly version: string;
  readonly veuRequest: VeuRequestBuilder;
  readonly veuOrderData: VeuOrderDataReader;
  readonly createVeuTransactionRunner: CreateVeuTransactionRunner;
}

/**
 * Factory of VQ: the public `createVeuClient`, given real dependencies. It refuses, before
 * anything else and with `sent: false`: a keyring that is not this library's (`invalid_options`),
 * a protocol other than H005 (`invalid_options`), and a keyring whose signature key is not external
 * (`veu_needs_external_signer`).
 */
export type CreateVeuClientFactory = (deps: VeuClientDeps) => EbicskitVeuApi["createVeuClient"];

/** Re-exported for packages that need these names without importing `types.ts` twice. */
export type {
  BankKeyRole,
  GenerateKeysOptions,
  KeyVersion,
  OrderSpec,
  ProtocolVersion,
  SubscriberKeyRole,
  VerificationError,
};
