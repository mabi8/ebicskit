/**
 * Public types of ebicskit — the whole surface a user of the library sees.
 *
 * Read this file top to bottom to know what the library does:
 *
 * 1. {@link ClientOptions} → {@link createClient} gives an {@link EbicsClient}.
 * 2. {@link EbicsClient.keys} sets up keys (INI / HIA / letter / HPB / activation).
 * 3. {@link EbicsClient.download} yields files; the caller stores each and calls
 *    {@link DownloadedFile.acknowledge} — the receipt is the caller's act.
 * 4. {@link EbicsClient.upload} sends a file with the subscriber's A006 signature, declared by
 *    default as authorised outside EBICS. Whether that signature releases the order is the bank's
 *    class for the subscriber, not the library's ({@link SignatureClass}).
 * 5. Every error is an {@link EbicsError} (see `errors.ts`) and says whether anything was `sent`.
 *
 * Design rules that the types encode:
 *
 * - **The bank's signature is verified on every authenticated response.** There is no option to
 *   turn it off, and none will be added.
 * - **The keyring is a value, not a path.** The library never writes to disk; it hands sealed bytes
 *   to {@link ClientOptions.onKeyringChange} and waits for that to finish before the next step.
 * - **The library moves bytes, not formats.** No ISO 20022 (pain / camt) builder or parser: an
 *   upload takes the caller's bytes, a download returns the bank's bytes (unzipped if a container).
 * - **No VEU (distributed signature) order in this entry point.** Nothing in `ebicskit` lists,
 *   signs or cancels orders waiting for signatures. Uploads default to "authorised outside EBICS"
 *   in both protocols (H005 no `SignatureFlag`, H004 `DZHNN`). What a user signature authorises is
 *   the bank's class for the subscriber, not something the library controls: check HTD's
 *   `authorisationLevel` ({@link SignatureClass}).
 * - **VEU lives in the subpath `ebicskit/veu`, and the library never signs a release there
 *   either: it forwards a signature made somewhere else** (`src/veu/types.ts`). A VEU client is
 *   made only from a keyring whose A006 key is *external* ({@link ExternalSignatureKey}: public
 *   key and certificate, no private half); such a keyring cannot {@link EbicsClient.upload}
 *   (`ClientError` `external_signature_key`) and cannot sign anything. So with such a keyring,
 *   even with its passphrase and the process, nothing in the library can release an order. With a
 *   keyring that holds its own A006 private key, an upload with `signatureFlag` `"present"` /
 *   `"request-eds"` from a subscriber with E / A / B rights may release the order: that is the
 *   bank's class, checked with HTD, not something this library prevents.
 *
 * @packageDocumentation
 */

import type { Profile, ProfileIssue } from "./profiles/schema.js";
import type {
  ClientError,
  EbicsError,
  FunctionalError,
  TechnicalError,
  TransportError,
  VerificationError,
  ReturnCodeInfo,
  ReturnCodeLocation,
} from "./errors.js";

export type {
  Profile,
  RoleSpec,
  H005RoleSpec,
  H004RoleSpec,
  ProfileSource,
  RoleSource,
  RoleStatus,
  QuirkName,
  ProfileIssue,
  KeyManagementForm,
  LetterHashForm,
} from "./profiles/schema.js";

// ---------------------------------------------------------------------------------------------
// Basic vocabulary
// ---------------------------------------------------------------------------------------------

/**
 * EBICS protocol version, by its XML schema name.
 *
 * - `"H005"` — EBICS 3.0. Orders are named by a BTF (business transaction format).
 * - `"H004"` — EBICS 2.5. Orders are named by a three-character order type.
 *
 * H003 (EBICS 2.4) and older are not supported.
 */
export type ProtocolVersion = "H005" | "H004";

/** Direction of an order, seen from the client: the client fetches (`download`) or sends (`upload`). */
export type Direction = "download" | "upload";

/**
 * A calendar date as `YYYY-MM-DD` (ISO 8601, no time, no zone) — the form EBICS uses in
 * `DateRange`. A string, not a `Date`, so that no time zone can shift the day.
 * Validated at runtime; an invalid date is a {@link ClientError} with code `invalid_options`.
 */
export type IsoDate = string;

/**
 * The container type of order data, as EBICS 3.0 names it in `Container@containerType`.
 *
 * - `"ZIP"` — a ZIP archive of one or more files (the library unpacks it, within limits).
 * - `"XML"` — an XML container.
 * - `"SVC"` — a container defined by the service.
 */
export type ContainerType = "ZIP" | "XML" | "SVC";

/**
 * The signature class the caller intends an upload to carry. Only `"transport"` exists in this
 * version: the caller means the user signature to prove who sent the file and to authorise
 * nothing, so that the bank holds the order until a person signs it in the bank's own channel.
 *
 * **The library cannot guarantee that intent; the bank decides it.** Under EBICS the signature
 * class is not in the signature: an A006 user signature carries no class. It is the bank's setting
 * for this subscriber and this order type (EBICS classes E / A / B / T). A subscriber the bank set
 * up with E, A or B rights for an order who uploads it *with* an electronic signature (H005
 * `SignatureFlag` present / `requestEDS`, H004 attribute `OZHNN`) may release that order.
 *
 * What a caller who wants transport-only does:
 *
 * - **Check the bank's setting before uploading**: HTD (`EbicsClient.info`) lists each order the
 *   subscriber may submit with its {@link OfferedOrder.authorisationLevel}; transport-only means
 *   that level is `"T"` for the order. The library does not make this check for the caller.
 * - **Keep the defaults**, which declare the order as authorised outside EBICS in both protocols:
 *   H005 {@link SignatureFlag} `"absent"`, H004 attribute `"DZHNN"` ({@link OrderTypeSpec}). The
 *   user signature is still sent (the bank authenticates the submitter with it); neither default
 *   asks the bank to treat it as an authorising signature.
 *
 * A later version may widen this type (E / A / B) for callers that want the bank to authorise.
 */
export type SignatureClass = "transport";

/**
 * How an EBICS 3.0 upload declares its signature (`BTUOrderParams/SignatureFlag`).
 *
 * - `"absent"` — no `SignatureFlag`: per the EBICS 3.0 schema the order "shall be authorised
 *   outside EBICS" (for example in the bank's app). The default.
 * - `"present"` — `SignatureFlag` without attributes.
 * - `"request-eds"` — `SignatureFlag requestEDS="true"`: the sender asks the bank to spool the
 *   order into its distributed-signature queue.
 *
 * Which value a bank expects from a transport-only subscriber is a bank fact; the profile role
 * or the raw spec says it. What a signature authorises is the bank's per-subscriber class, not
 * this flag (see {@link SignatureClass}): `"present"` or `"request-eds"` from a subscriber with
 * E / A / B rights may release the order. The H004 counterpart of the default `"absent"` is the
 * attribute `"DZHNN"`.
 */
export type SignatureFlag = "absent" | "present" | "request-eds";

/**
 * An EBICS 3.0 order, named by its BTF (`Service` element of `BTDOrderParams` / `BTUOrderParams`).
 * Field names follow the XML element / attribute names.
 */
export interface BtfSpec {
  /** Discriminator. */
  readonly kind: "btf";
  /** `ServiceName`, three upper-case letters or digits, e.g. `"EOP"`, `"SCT"`, `"MCT"`. */
  readonly service: string;
  /** `Scope`, 2–3 upper-case characters: an ISO country code (`"DE"`, `"CH"`) or an issuer code. */
  readonly scope?: string;
  /** `ServiceOption`, 3–10 upper-case letters or digits, e.g. `"VOI"`. */
  readonly option?: string;
  /** `MsgName`, 1–10 characters of `[a-z0-9.]`, e.g. `"camt.053"`, `"pain.001"`, `"pdf"`. */
  readonly msgName: string;
  /** `MsgName@version`, 2–3 digits, e.g. `"09"`. */
  readonly msgVersion?: string;
  /** `MsgName@variant`, 2–3 digits. */
  readonly msgVariant?: string;
  /** `MsgName@format`, 1–4 upper-case characters, e.g. `"XML"`, `"PDF"`. */
  readonly msgFormat?: string;
  /** `Container@containerType`. Absent means no container element is sent. */
  readonly container?: ContainerType;
  /** Uploads only: the `SignatureFlag` to send. Default `"absent"`. Ignored for downloads. */
  readonly signatureFlag?: SignatureFlag;
}

/**
 * An EBICS 2.5 order, named by its order type and order attribute.
 */
export interface OrderTypeSpec {
  /** Discriminator. */
  readonly kind: "orderType";
  /** The order type, three upper-case letters or digits, e.g. `"C53"`, `"CCT"`, `"Z53"`. */
  readonly orderType: string;
  /**
   * The order attribute. `"DZHNN"` (order data, no electronic signature to authorise it: the order
   * is authorised outside EBICS) is the default in **both** directions, so an upload's default
   * means the same as H005's {@link SignatureFlag} `"absent"`. `"OZHNN"` (order data with the
   * electronic signature) must be asked for; from a subscriber with E / A / B rights it may
   * release the order (see {@link SignatureClass}).
   */
  readonly attribute?: "DZHNN" | "OZHNN";
}

/**
 * The administrative download orders a caller may request by name. They exist in both protocols
 * (EBICS 3.0 sends them as `AdminOrderType`, EBICS 2.5 as `OrderType`).
 *
 * - `HAA` — which orders have data waiting.
 * - `HTD` — the subscriber's and partner's details: accounts, orders, permissions.
 * - `HKD` — the partner's details, all users.
 * - `HPD` — the bank's parameters.
 * - `HAC` — the customer protocol (order status report). Returned as bytes: it is ISO 20022
 *   (pain.002), which this library does not parse.
 *
 * Deliberately absent: every distributed-signature (VEU) order. Those are not raw admin downloads
 * of this entry point; they are reached only through `ebicskit/veu` ({@link VeuOrderType}).
 */
export type AdminDownloadOrder = "HAA" | "HTD" | "HKD" | "HPD" | "HAC";

/**
 * The EBICS 3.0 distributed-signature (VEU) administrative order types, as `AdminOrderType`
 * carries them (`ebics_orders_H005.xsd`: `HVUOrderParams`, `HVZOrderParams`, `HVDOrderParams`,
 * `HVTOrderParams`, `HVEOrderParams`, `HVSOrderParams`, l. 158–193).
 *
 * - `HVU` / `HVZ` — the overview of orders waiting for signatures (HVZ with the order digest and
 *   payment totals; HVU without the digest).
 * - `HVD` — one order's status, digest, display file and signers.
 * - `HVT` — one order's transaction details, or its original file.
 * - `HVE` — adds a signature to an order. In this library only ever with a signature made outside
 *   it (`ebicskit/veu`).
 * - `HVS` — cancels an order. Not offered in this version (its signed content is not yet sourced).
 *
 * Reported by {@link HtdInfo.veuOrders}; never accepted by {@link EbicsClient.downloadRaw}.
 */
export type VeuOrderType = "HVU" | "HVZ" | "HVD" | "HVT" | "HVE" | "HVS";

/** An administrative download order, for {@link EbicsClient.downloadRaw}. Valid with both protocols. */
export interface AdminOrderSpec {
  /** Discriminator. */
  readonly kind: "admin";
  /** Which order. */
  readonly type: AdminDownloadOrder;
}

/**
 * An order that can be uploaded: a {@link BtfSpec} (H005 only) or an {@link OrderTypeSpec}
 * (H004 only).
 */
export type UploadSpec = BtfSpec | OrderTypeSpec;

/**
 * An order named explicitly rather than through a profile role. A {@link BtfSpec} is valid only
 * with protocol H005, an {@link OrderTypeSpec} only with H004 (a mismatch is a
 * {@link ClientError} with code `spec_protocol_mismatch`, before anything is sent); an
 * {@link AdminOrderSpec} is valid with both.
 */
export type OrderSpec = BtfSpec | OrderTypeSpec | AdminOrderSpec;

// ---------------------------------------------------------------------------------------------
// Injectable collaborators
// ---------------------------------------------------------------------------------------------

/** One HTTP POST, as the client hands it to a {@link Transport}. */
export interface TransportRequest {
  /** The bank's EBICS URL (from {@link HostConfig.url}). */
  readonly url: string;
  /** The complete request body: one EBICS XML document, UTF-8. */
  readonly body: Uint8Array;
  /** Request headers; the client sets at least `content-type: text/xml; charset=UTF-8`. */
  readonly headers: Readonly<Record<string, string>>;
  /** Aborts the request. An abort before the first byte was written is `sent: false`. */
  readonly signal?: AbortSignal;
}

/** The bank's HTTP answer, as a {@link Transport} returns it. */
export interface TransportResponse {
  /** HTTP status code. Anything but 200 is turned into a {@link TransportError} by the client. */
  readonly status: number;
  /** Response headers, names lower-cased. */
  readonly headers: Readonly<Record<string, string>>;
  /** The complete response body. */
  readonly body: Uint8Array;
}

/**
 * Sends one request and returns the response. The default is the library's HTTPS transport
 * ({@link EbicskitApi.createHttpsTransport}); tests and unusual networks inject their own.
 *
 * **Contract on failure:** a transport throws a {@link TransportError} whose `sent` is `false`
 * only if it is certain that no byte of the body can have reached the network (for example DNS
 * failure, connection refused, TLS handshake failure). If a custom transport throws anything else,
 * the client wraps it as a `TransportError` with `sent: true` — when in doubt, the bank may have
 * the request.
 */
export interface Transport {
  /** Performs the POST. Resolves with any HTTP status; rejects only when no response was read. */
  post(request: TransportRequest): Promise<TransportResponse>;
}

/** Options of the library's own HTTPS transport. */
export interface HttpsTransportOptions {
  /** Time allowed to establish the TCP + TLS connection, in milliseconds. Default 30 000. */
  readonly connectTimeoutMs?: number;
  /** Time allowed for the whole exchange, from connect to the last response byte. Default 120 000. */
  readonly requestTimeoutMs?: number;
  /** Extra trusted CA certificates (PEM). Node's bundled roots are always used as well. */
  readonly ca?: string | readonly string[];
  /** Minimum TLS version. Default `"TLSv1.2"`. */
  readonly minTlsVersion?: "TLSv1.2" | "TLSv1.3";
  /** Largest response body accepted, in bytes. Default 64 MiB; larger is a `TransportError`. */
  readonly maxResponseBytes?: number;
  /** Extra headers sent with every request (for example a proxy token). Never logged. */
  readonly headers?: Readonly<Record<string, string>>;
}

/**
 * Source of randomness: nonces, transaction keys, PSS salts drawn by the library.
 * Default: `crypto.randomBytes`. Inject a fixed source only in tests.
 */
export interface Rng {
  /** Returns `length` random bytes. */
  randomBytes(length: number): Uint8Array;
}

/** Source of time for request timestamps and keyring records. Default: the system clock. */
export interface Clock {
  /** The current time. */
  now(): Date;
}

// ---------------------------------------------------------------------------------------------
// Keyring
// ---------------------------------------------------------------------------------------------

/**
 * The three subscriber key versions this library uses. Fixed: older versions (A004, A005, E001,
 * X001) are not supported.
 *
 * - `A006` — the user (order) signature: RSASSA-PSS, SHA-256.
 * - `X002` — the authentication signature on every request: RSA PKCS#1 v1.5, SHA-256.
 * - `E002` — encryption of the transaction key: RSA PKCS#1 v1.5 encryption + AES-128-CBC.
 */
export type KeyVersion = "A006" | "X002" | "E002";

/** The subscriber's three keys, by their role. */
export type SubscriberKeyRole = "signature" | "authentication" | "encryption";

/** The bank's two keys, by their role. */
export type BankKeyRole = "authentication" | "encryption";

/** What the keyring knows about one key. Public facts only; no key material. */
export interface KeyInfo {
  /** The key's version (`A006` / `X002` / `E002`). */
  readonly version: KeyVersion;
  /** Modulus length in bits, e.g. 3072. */
  readonly bits: number;
  /**
   * SHA-256 over the public key in the EBICS "key hash" form (exponent and modulus as hex), as
   * lower-case hex. Printed on the letter when the profile's `letter.hash` for the protocol is
   * `"public-key"` (the usual EBICS 2.5 form).
   */
  readonly publicKeyHash: string;
  /**
   * SHA-256 over the DER of the X.509 certificate, lower-case hex; `null` when the key has no
   * certificate. Printed on the letter when the profile's `letter.hash` is `"certificate"` (the
   * usual EBICS 3.0 form).
   */
  readonly certificateHash: string | null;
}

/** The subscriber half of a {@link KeyringState}. */
export interface SubscriberKeysState {
  /** The A006 signature key, or `null` before {@link KeysApi.generate} / import. */
  readonly signature: KeyInfo | null;
  /** The X002 authentication key, or `null`. */
  readonly authentication: KeyInfo | null;
  /** The E002 encryption key, or `null`. */
  readonly encryption: KeyInfo | null;
  /** When INI was accepted by the bank (ISO 8601 timestamp), or `null`. */
  readonly iniSentAt: string | null;
  /** When HIA was accepted by the bank (ISO 8601 timestamp), or `null`. */
  readonly hiaSentAt: string | null;
  /**
   * `true` when the A006 signature key is **external**: the keyring holds its public key and
   * certificate only, and the private half lives with a signer outside the library
   * ({@link ExternalSignatureKey}). Absent otherwise — so the state of every keyring that holds
   * its own signature key (all version-1 keyrings) is exactly what it was before VEU.
   */
  readonly signatureExternal?: true;
}

/**
 * Where the bank's keys stand.
 *
 * - `"none"` — no HPB yet.
 * - `"pending"` — HPB fetched; the keys are **not used** until a person compares their hashes with
 *   the bank's letter and passes them to {@link KeysApi.activateBankKeys}.
 * - `"activated"` — the hashes matched; authenticated orders are allowed.
 */
export type BankKeysStatus = "none" | "pending" | "activated";

/** The bank half of a {@link KeyringState}. */
export interface BankKeysState {
  /** See {@link BankKeysStatus}. */
  readonly status: BankKeysStatus;
  /** The bank's X002 key, pending or activated; `null` when `status` is `"none"`. */
  readonly authentication: KeyInfo | null;
  /** The bank's E002 key, pending or activated; `null` when `status` is `"none"`. */
  readonly encryption: KeyInfo | null;
  /** When HPB delivered these keys (ISO 8601), or `null`. */
  readonly fetchedAt: string | null;
  /** When they were activated (ISO 8601), or `null`. */
  readonly activatedAt: string | null;
}

/**
 * The subscriber a keyring belongs to. Set the first time a client uses the keyring; afterwards a
 * client for a different host / partner / user refuses it (`ClientError` `keyring_binding_mismatch`),
 * so one subscriber's keys are never sent under another's IDs.
 */
export interface KeyringBinding {
  /** {@link HostConfig.hostId}. */
  readonly hostId: string;
  /** {@link SubscriberConfig.partnerId}. */
  readonly partnerId: string;
  /** {@link SubscriberConfig.userId}. */
  readonly userId: string;
}

/** A read-only summary of a keyring. Contains no key material and is safe to log. */
export interface KeyringState {
  /** Version of the sealed format this keyring was opened from or will be sealed in. */
  readonly formatVersion: number;
  /** The subscriber it is bound to, or `null` before first use. */
  readonly binding: KeyringBinding | null;
  /** The subscriber's own keys. */
  readonly subscriber: SubscriberKeysState;
  /** The bank's keys. */
  readonly bank: BankKeysState;
}

/**
 * An open keyring: the subscriber's private keys and the bank's public keys, held in memory.
 *
 * Obtained from {@link EbicskitApi.createKeyring}, {@link EbicskitApi.openKeyring} or
 * {@link EbicskitApi.importKeyring}. The library never writes it anywhere: whenever its content
 * changes, the client calls {@link ClientOptions.onKeyringChange} with freshly sealed bytes.
 * Private keys never leave the object unsealed; there is no getter for them.
 */
export interface Keyring {
  /** A summary of what the keyring holds. */
  readonly state: KeyringState;
  /**
   * Encrypts the keyring with the passphrase it was created or opened with (AES-256-GCM, key from
   * scrypt). The result is what the caller stores; {@link EbicskitApi.openKeyring} reads it.
   */
  seal(): Promise<Uint8Array>;
}

/** A passphrase for sealing a keyring. Strings are taken as UTF-8. */
export type Passphrase = string | Uint8Array;

/**
 * A public key as the library accepts it: SPKI as PEM text (`-----BEGIN PUBLIC KEY-----`) or DER
 * bytes. Never a private key.
 */
export type KeyInput = string | Uint8Array;

/**
 * The subscriber's A006 signature key when its private half is held **outside the library** — in
 * a browser, a hardware token, another process. The keyring stores only these two public facts;
 * no API of the library accepts, holds or returns the private half of such a key.
 *
 * - `publicKey` — the RSA public key (2048–4096 bits, as for every subscriber key).
 * - `certificate` — its X.509 certificate (PEM or DER), self-signed by that same key
 *   (`sha256WithRSAEncryption`) and holding `publicKey`. Made with
 *   {@link EbicskitApi.signatureCertificateTbs} + the signer + {@link EbicskitApi.assembleSignatureCertificate},
 *   so that no private key ever enters the library. H005 INI sends it as `ds:X509Data`.
 */
export interface ExternalSignatureKey {
  readonly publicKey: KeyInput;
  readonly certificate: string | Uint8Array;
}

/** Options of {@link EbicskitApi.createKeyring}. */
export interface CreateKeyringOptions {
  /** The passphrase every later {@link Keyring.seal} uses. */
  readonly passphrase: Passphrase;
  /**
   * Makes a keyring whose A006 signature key is external (see {@link ExternalSignatureKey}).
   * `createKeyring` then generates the X002 and E002 keys right away (see
   * {@link CreateKeyringOptions.generate}) and stores the signature key as public facts only; the
   * keyring is sealed in content version 2. Such a keyring:
   *
   * - can do key setup (INI from the public key and certificate, HIA, the letter, HPB, activation)
   *   and every download, through `ebicskit`;
   * - **cannot upload** — `upload` / `uploadRaw` refuse with `ClientError` `external_signature_key`,
   *   `sent: false`, before any other check;
   * - is the only kind of keyring `ebicskit/veu` accepts (any other: `veu_needs_external_signer`);
   * - refuses {@link KeysApi.generate} (`keys_exist`): its keys exist from the start.
   *
   * The certificate must hold the public key and verify under it; otherwise `key_import_failed`.
   */
  readonly externalSignatureKey?: ExternalSignatureKey;
  /**
   * Only with {@link CreateKeyringOptions.externalSignatureKey} (refused otherwise,
   * `invalid_options`): how the X002 and E002 keys are generated. Defaults as for
   * {@link KeysApi.generate}, except `certificates` (default `true`: the external key has a
   * certificate, so the keyring is set up for the certificate form) and `subject` (default: the
   * subject common name of the external certificate).
   */
  readonly generate?: GenerateKeysOptions;
}

/**
 * Input of {@link EbicskitApi.signatureCertificateTbs}: what goes into the self-signed certificate
 * of an external A006 key. The fields mean what they mean for {@link KeysApi.generate}'s
 * certificates, and the encoder is the same one (key usage `nonRepudiation`, as for every A006
 * certificate the library makes).
 */
export interface SignatureCertificateInput {
  /** The external A006 public key. */
  readonly publicKey: KeyInput;
  /** Certificate subject (also the issuer: the certificate is self-signed). */
  readonly subject: CertificateSubject;
  /** Start of validity, truncated to whole seconds. Default: now. */
  readonly notBefore?: Date;
  /** Validity in days. Default 1 826 (five years). */
  readonly validityDays?: number;
  /** Serial number bytes, 1–20. Default: 16 random bytes. Give it (and `notBefore`) for a reproducible TBS. */
  readonly serial?: Uint8Array;
}

/** Options of {@link EbicskitApi.openKeyring}. */
export interface OpenKeyringOptions {
  /** The passphrase the keyring was sealed with. */
  readonly passphrase: Passphrase;
}

/** One subscriber key to import: a private key and, optionally, its certificate. */
export interface ImportedKey {
  /** The private key, PKCS#8, as PEM text or DER bytes. Encrypted PKCS#8 is not accepted. */
  readonly privateKey: string | Uint8Array;
  /** Its X.509 certificate, PEM or DER, when the subscriber was initialised with certificates. */
  readonly certificate?: string | Uint8Array;
}

/** One bank key to import: a public key or a certificate. */
export interface ImportedBankKey {
  /** The bank's public key (SPKI, PEM or DER) — or omit it and give `certificate`. */
  readonly publicKey?: string | Uint8Array;
  /** The bank's X.509 certificate, PEM or DER. */
  readonly certificate?: string | Uint8Array;
}

/**
 * Options of {@link EbicskitApi.importKeyring}: build a keyring from keys a subscriber already
 * initialised with another EBICS client, so that no new INI / HIA round is needed.
 *
 * Imported bank keys arrive **pending**: they are used only after
 * {@link KeysApi.activateBankKeys} with the hashes from the bank's letter.
 */
export interface ImportKeyringOptions {
  /** The passphrase every later {@link Keyring.seal} uses. */
  readonly passphrase: Passphrase;
  /** The subscriber's three keys. All three are required. */
  readonly subscriber: {
    readonly signature: ImportedKey;
    readonly authentication: ImportedKey;
    readonly encryption: ImportedKey;
  };
  /** The bank's keys, if known; they are stored as pending. */
  readonly bank?: {
    readonly authentication: ImportedBankKey;
    readonly encryption: ImportedBankKey;
  };
  /** Marks INI and HIA as already accepted by the bank (they were, by the other client). Default true. */
  readonly initialised?: boolean;
  /** Binds the keyring to its subscriber right away (see {@link KeyringBinding}). */
  readonly binding?: KeyringBinding;
}

// ---------------------------------------------------------------------------------------------
// Client options
// ---------------------------------------------------------------------------------------------

/** The bank's EBICS server. */
export interface HostConfig {
  /** The EBICS URL, `https://` only. */
  readonly url: string;
  /** The host ID the bank gave you (`HostID`), 1–35 characters. */
  readonly hostId: string;
}

/** Who the client acts as. */
export interface SubscriberConfig {
  /** The customer ID (`PartnerID`, German "Kunden-ID"). */
  readonly partnerId: string;
  /** The user ID (`UserID`, German "Teilnehmer-ID"). */
  readonly userId: string;
  /** The technical subscriber's system ID (`SystemID`), only for technical subscribers. */
  readonly systemId?: string;
}

/** What the client calls itself in the `Product` element of every request. */
export interface ProductInfo {
  /** Product name, max. 64 characters. Default `"ebicskit <version>"`. */
  readonly name: string;
  /** Two-letter language code of the product (`Product@Language`). Default `"en"`. */
  readonly language: string;
}

/**
 * Something the client did, for the caller's journal. Contains IDs, codes and counts —
 * never order data, keys or full XML.
 */
export type ClientEvent =
  | {
      /** A request is about to be handed to the transport. */
      readonly type: "request";
      /** The order, as `"HPB"`, `"BTD EOP/DE/camt.053"`, `"C53"` and so on. */
      readonly order: string;
      /** Transaction phase. */
      readonly phase: TransactionPhase;
      /** Segment number for transfer requests. */
      readonly segment?: number;
    }
  | {
      /** A response was read and, where applicable, its bank signature verified. */
      readonly type: "response";
      readonly order: string;
      readonly phase: TransactionPhase;
      /** Technical return code (header). */
      readonly technicalCode: string;
      /** Business return code (body), when present. */
      readonly businessCode?: string;
      /** The transaction ID, once the bank assigned one. */
      readonly transactionId?: string;
    }
  | {
      /** A receipt was sent and answered. */
      readonly type: "receipt";
      readonly order: string;
      readonly transactionId: string;
      /** `true` for a positive receipt. */
      readonly positive: boolean;
    }
  | {
      /** The keyring changed and {@link ClientOptions.onKeyringChange} returned. */
      readonly type: "keyring";
      readonly state: KeyringState;
    };

/**
 * The phase of an EBICS exchange an error or event belongs to.
 *
 * - `"local"` — nothing was sent (validation, refusal, local crypto).
 * - `"key-management"` — HEV, INI, HIA, HPB.
 * - `"initialisation"`, `"transfer"`, `"receipt"` — the three phases of a transaction.
 */
export type TransactionPhase = "local" | "key-management" | "initialisation" | "transfer" | "receipt";

/**
 * Options of {@link EbicskitApi.createClient}. Validated when the client is created; an invalid
 * option is a {@link ClientError} with code `invalid_options` (or `invalid_profile`).
 *
 * @typeParam P - The profile's type. Pass a profile declared `as const` to get its role names
 *   checked by the compiler in {@link EbicsClient.download} and {@link EbicsClient.upload}.
 */
export interface ClientOptions<P extends Profile = Profile> {
  /** The bank's EBICS server. */
  readonly host: HostConfig;
  /** The subscriber (partner + user). */
  readonly subscriber: SubscriberConfig;
  /** Protocol version to speak. Must be one of `profile.protocols`. */
  readonly protocol: ProtocolVersion;
  /**
   * The bank variant: which roles exist and which BTF / order type each maps to. Use a shipped
   * profile (`profiles.de`, `profiles.ch`), spread one and override a role, or write your own.
   */
  readonly profile: P;
  /** The open keyring. */
  readonly keyring: Keyring;
  /**
   * Called with the sealed keyring every time its content changes (keys generated, INI / HIA
   * accepted, bank keys fetched or activated). **Required, and awaited**: the client does not take
   * the next step until it returns, so a key the bank knows is never lost. If it throws, the
   * operation fails with a {@link ClientError} `keyring_persist_failed`.
   */
  readonly onKeyringChange: (sealed: Uint8Array, state: KeyringState) => void | Promise<void>;
  /** Optional journal hook. Must not throw; a throwing hook is ignored. */
  readonly onEvent?: (event: ClientEvent) => void;
  /** Transport. Default: the library's HTTPS transport with default options. */
  readonly transport?: Transport;
  /** Randomness. Default: `crypto.randomBytes`. */
  readonly rng?: Rng;
  /** Time. Default: the system clock. */
  readonly clock?: Clock;
  /** The `Product` element. */
  readonly product?: ProductInfo;
  /** Limits for unpacking containers. */
  readonly unpackLimits?: UnpackLimits;
}

/**
 * Limits applied when a downloaded container is unpacked. Exceeding one is a
 * {@link VerificationError} with code `container_rejected`, and the file is answered with a
 * negative receipt by the caller (the library never sends a receipt by itself, except on abandon).
 */
export interface UnpackLimits {
  /** Maximum number of members. Default 1 000. */
  readonly maxMembers?: number;
  /** Maximum unpacked size of one member, in bytes. Default 256 MiB. */
  readonly maxMemberBytes?: number;
  /** Maximum unpacked size of all members together, in bytes. Default 1 GiB. */
  readonly maxTotalBytes?: number;
  /** Maximum ratio of unpacked to packed size per member. Default 200. */
  readonly maxCompressionRatio?: number;
}

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

/**
 * Names of the roles of profile `P` in direction `D` — e.g. `"statement.camt053"`. With a profile
 * of the wide type {@link Profile} (not declared `as const`) this is just `string`.
 */
export type RoleName<P extends Profile, D extends Direction> = string extends keyof P["roles"]
  ? string
  : {
      [K in keyof P["roles"]]: P["roles"][K] extends { readonly direction: D } ? K : never;
    }[keyof P["roles"]] &
      string;

/**
 * An EBICS client for one subscriber at one bank. Created by {@link EbicskitApi.createClient}.
 *
 * Methods that talk to the bank are async and reject with an {@link EbicsError}. Calls on one
 * client are serialised by the caller: the client does not queue concurrent transactions.
 */
export interface EbicsClient<P extends Profile = Profile> {
  /** The protocol this client speaks. */
  readonly protocol: ProtocolVersion;
  /** The validated profile. */
  readonly profile: P;

  /** Key setup: generate, INI / HIA, letter, HPB, activation. */
  readonly keys: KeysApi;

  /**
   * HEV: which protocol versions the bank's host supports. Needs no keys.
   */
  versions(): Promise<VersionsResult>;

  /**
   * HAA / HTD / HKD / HPD: what the bank offers this subscriber. Requires activated bank keys.
   * Each order is fetched in its own transaction; one failing does not fail the others.
   */
  info(options?: InfoOptions): Promise<BankInfo>;

  /**
   * Downloads the files of a profile role (e.g. `"statement.camt053"`).
   *
   * Yields one {@link DownloadedFile} per EBICS transaction. **The caller must store the file and
   * then call `acknowledge(true)`** (or `acknowledge(false)` to have the bank keep it). Iteration:
   *
   * - ends when the bank has no (more) data — return code 090005 is not an error;
   * - ends after a negative acknowledgement (the bank would deliver the same file again);
   * - ends after {@link DownloadOptions.maxFiles} files;
   * - if the caller leaves the loop (`break`, `return`, a thrown error) with a file not yet
   *   acknowledged, the client sends a **negative** receipt for it;
   * - asking for the next file while the current one is unacknowledged sends a negative receipt
   *   and rejects with `ClientError` `unacknowledged_file`.
   *
   * A role of the wrong direction, or with no mapping for this protocol, is refused before
   * anything is sent.
   */
  download(role: RoleName<P, "download">, options?: DownloadOptions): AsyncIterable<DownloadedFile>;

  /**
   * As {@link EbicsClient.download}, for an order the profile does not name — typically the
   * bank's own BTF as HTD lists it, or an administrative order such as `HAC`.
   */
  downloadRaw(spec: OrderSpec, options?: DownloadOptions): AsyncIterable<DownloadedFile>;

  /**
   * Uploads `data` as the order of a profile role (e.g. `"payment.sepa"`) with the subscriber's
   * A006 user signature, declared by default as authorised outside EBICS. Whether the bank treats
   * the signature as authorising depends on the subscriber's class at the bank, not on this call:
   * see {@link SignatureClass}.
   *
   * The bytes are sent exactly as given: no parsing, no rewriting. Resolves when the bank has
   * accepted the last segment. A rejection says in `sent` whether the bank may have the order.
   *
   * A keyring whose signature key is external ({@link CreateKeyringOptions.externalSignatureKey})
   * cannot upload: `ClientError` `external_signature_key`, `sent: false`, checked before anything
   * else (the library holds no key to make the user signature with).
   */
  upload(role: RoleName<P, "upload">, data: Uint8Array, options?: UploadOptions): Promise<UploadResult>;

  /** As {@link EbicsClient.upload}, for an order the profile does not name. */
  uploadRaw(spec: UploadSpec, data: Uint8Array, options?: UploadOptions): Promise<UploadResult>;
}

/** Options of {@link KeysApi.generate}. */
export interface GenerateKeysOptions {
  /** RSA modulus length for all three keys. Default 3072; minimum 2048; maximum 4096. */
  readonly bits?: number;
  /**
   * Create self-signed X.509 certificates for the three keys. Default: what the profile's
   * `keyManagement` says for the client's protocol (always for H005 `x509-self-signed`).
   */
  readonly certificates?: boolean;
  /** Certificate subject. Default: common name = the user ID. */
  readonly subject?: CertificateSubject;
  /** Certificate validity in days. Default 1 826 (five years). */
  readonly validityDays?: number;
}

/** Subject of a self-signed certificate. All fields printable ASCII. */
export interface CertificateSubject {
  /** `CN`. */
  readonly commonName: string;
  /** `O`. */
  readonly organization?: string;
  /** `C`, two letters. */
  readonly country?: string;
}

/** Hashes of the subscriber's keys as the INI / HIA letter prints them, lower-case hex. */
export interface SubscriberKeyHashes {
  readonly signature: string;
  readonly authentication: string;
  readonly encryption: string;
}

/**
 * Hashes of the bank's two keys, as the bank publishes them (letter, website, phone). Compared
 * ignoring case, spaces and colons.
 */
export interface BankKeyHashes {
  readonly authentication: string;
  readonly encryption: string;
}

/** Language of an INI / HIA letter. */
export type LetterLanguage = "de" | "en" | "fr";

/** Options of {@link KeysApi.letter}. */
export interface LetterOptions {
  /** The letter's language. Must be one of the profile's `letter.langs`. */
  readonly lang: LetterLanguage;
}

/** An initialisation letter, ready to print, sign and send to the bank. */
export interface Letter {
  /** The letter as PDF. */
  readonly pdf: Uint8Array;
  /** The same content as plain text (for display and tests). */
  readonly text: string;
  /** The hashes printed on it. Equal to the keyring's — tested. */
  readonly hashes: SubscriberKeyHashes;
  /** The language. */
  readonly lang: LetterLanguage;
}

/** The bank's keys as HPB delivered them, waiting for a person to compare the hashes. */
export interface PendingBankKeys {
  /** Hashes in the form the profile's letter uses for this protocol, lower-case hex. */
  readonly hashes: BankKeyHashes;
  /** Details of each key. */
  readonly authentication: KeyInfo;
  readonly encryption: KeyInfo;
}

/** Key setup. Every method that changes the keyring awaits {@link ClientOptions.onKeyringChange}. */
export interface KeysApi {
  /** A summary of the keyring. */
  state(): KeyringState;
  /**
   * Generates the subscriber's A006 / X002 / E002 keys (and certificates). Refuses
   * (`ClientError` `keys_exist`) when the keyring already holds subscriber keys.
   */
  generate(options?: GenerateKeysOptions): Promise<KeyringState>;
  /** Sends INI (the signature key). Refuses when INI was already accepted. */
  sendIni(): Promise<void>;
  /** Sends HIA (authentication + encryption keys). Refuses when HIA was already accepted. */
  sendHia(): Promise<void>;
  /** Sends INI, then HIA, skipping whichever was already accepted. */
  sendIniHia(): Promise<void>;
  /** Renders the INI / HIA letter for the subscriber's current keys. Needs no network. */
  letter(options: LetterOptions): Promise<Letter>;
  /**
   * HPB: fetches the bank's keys and stores them as **pending**. Allowed once the bank has
   * released the subscriber after the letter. Fetching again replaces pending keys; if keys are
   * already activated and the bank now sends different ones, they become pending again and
   * authenticated orders stop until they are activated.
   */
  fetchBankKeys(): Promise<PendingBankKeys>;
  /** The hashes of the pending bank keys, or `null` when none are pending. */
  pendingBankKeyHashes(): BankKeyHashes | null;
  /**
   * Activates the pending bank keys if — and only if — `typed` equals their hashes (both of them).
   * `typed` must come from the bank (its letter or a channel the bank controls), not from
   * {@link KeysApi.pendingBankKeyHashes}. Mismatch: `ClientError` `bank_key_hash_mismatch`,
   * nothing changes.
   */
  activateBankKeys(typed: BankKeyHashes): Promise<KeyringState>;
}

/** One protocol version a host supports (HEV). */
export interface SupportedVersion {
  /** The schema name, e.g. `"H005"`; other values are passed through as the bank sends them. */
  readonly protocol: string;
  /** The version label the bank sends, e.g. `"03.00"`. */
  readonly version: string;
}

/** Result of {@link EbicsClient.versions}. */
export interface VersionsResult {
  /** What the host supports. */
  readonly supported: readonly SupportedVersion[];
  /** Whether the client's own protocol is among them. */
  readonly clientProtocolSupported: boolean;
}

/** The administrative download orders {@link EbicsClient.info} can fetch. */
export type InfoOrder = "HAA" | "HTD" | "HKD" | "HPD";

/** Options of {@link EbicsClient.info}. */
export interface InfoOptions {
  /** Which orders to fetch. Default: all four. */
  readonly include?: readonly InfoOrder[];
}

/** The outcome of one administrative order inside {@link BankInfo}. */
export type InfoPart<T> =
  | {
      readonly ok: true;
      /** The order data as the bank sent it (decrypted, decompressed). */
      readonly raw: Uint8Array;
      /** The library's reading of it. */
      readonly parsed: T;
    }
  | {
      readonly ok: false;
      /** Why this order failed. */
      readonly error: EbicsError;
    };

/** An order the bank offers, with what HTD / HKD say about the subscriber's permission. */
export interface OfferedOrder {
  /** The order (BTF for H005, order type for H004). */
  readonly spec: OrderSpec;
  /** Direction, where the bank says it. */
  readonly direction?: Direction;
  /** Authorisation level of this subscriber for the order (`E`, `A`, `B`, `T`), where given. */
  readonly authorisationLevel?: string;
  /** How many signatures the order needs, where given. */
  readonly requiredSignatures?: number;
  /** Account IDs the permission is restricted to, where given (as the bank labels them). */
  readonly accountIds?: readonly string[];
  /** Amount limit, where given. */
  readonly maxAmount?: { readonly amount: string; readonly currency: string };
}

/** An account the bank lists for the partner (HTD / HKD). */
export interface BankAccount {
  /** The bank's own ID for the account (`AccountInfo@ID`). */
  readonly id: string;
  /** Currency, ISO 4217. */
  readonly currency?: string;
  /** IBAN or national account number, as the bank sends it. */
  readonly accountNumber?: string;
  /** BIC or national bank code. */
  readonly bankCode?: string;
  /** The account holder, as the bank sends it. */
  readonly holder?: string;
  /** The bank's description. */
  readonly description?: string;
}

/** Parsed HAA: the orders for which data is waiting. */
export interface HaaInfo {
  readonly orders: readonly OrderSpec[];
}

/** Parsed HTD (subscriber + partner) or HKD (partner + all users). */
export interface HtdInfo {
  /** Partner name, as the bank sends it. */
  readonly partnerName?: string;
  /** Accounts. */
  readonly accounts: readonly BankAccount[];
  /** Orders and this subscriber's permission for each. */
  readonly orders: readonly OfferedOrder[];
  /**
   * The distributed-signature (VEU) orders HTD / HKD list for this subscriber, so a caller can
   * check "may this user list and sign" before trying (`ebicskit/veu`). Absent when the parser does
   * not read them; an empty list when it does and the bank lists none.
   */
  readonly veuOrders?: readonly OfferedVeuOrder[];
}

/** A VEU order HTD / HKD lists for the subscriber. */
export interface OfferedVeuOrder {
  /** Which VEU order. */
  readonly type: VeuOrderType;
  /** The subscriber's authorisation level for it (`E`, `A`, `B`, `T`), where the bank gives one. */
  readonly authorisationLevel?: string;
}

/** Parsed HPD: the bank's parameters. */
export interface HpdInfo {
  /** Protocol versions the bank lists. */
  readonly protocolVersions: readonly string[];
  /** Whether the bank supports transaction recovery. */
  readonly recovery?: boolean;
  /** Whether the bank supports pre-validation. */
  readonly prevalidation?: boolean;
  /** Whether the bank evaluates X.509 data. */
  readonly x509Data?: boolean;
  /** Whether the client may download without a positive receipt being required (`ClientDataDownload`). */
  readonly clientDataDownload?: boolean;
  /** Whether downloadable order data is listed (`DownloadableOrderData`). */
  readonly downloadableOrderData?: boolean;
}

/** Result of {@link EbicsClient.info}. Absent keys were not requested. */
export interface BankInfo {
  readonly HAA?: InfoPart<HaaInfo>;
  readonly HTD?: InfoPart<HtdInfo>;
  readonly HKD?: InfoPart<HtdInfo>;
  readonly HPD?: InfoPart<HpdInfo>;
}

/** Options shared by downloads. */
interface DownloadOptionsBase {
  /**
   * Stop after this many files. Default: 1 with a date range (a range request is answered with
   * the range's data, re-delivery semantics are the bank's), otherwise 100.
   */
  readonly maxFiles?: number;
  /** Aborts the download; an unacknowledged file then gets a negative receipt where possible. */
  readonly signal?: AbortSignal;
}

/**
 * Options of {@link EbicsClient.download}. Either a full date range (`from` and `to`, both
 * inclusive) or none: EBICS has no open-ended range. Without a range the bank delivers what it has
 * not yet delivered with a positive receipt.
 */
export type DownloadOptions =
  | (DownloadOptionsBase & {
      /** First day, inclusive. */
      readonly from: IsoDate;
      /** Last day, inclusive. */
      readonly to: IsoDate;
    })
  | (DownloadOptionsBase & { readonly from?: undefined; readonly to?: undefined });

/** One member of a downloaded file: the file itself, or one entry of its container. */
export interface FileMember {
  /** The member's name in the container; for a file without container, a name the library makes up from the order. */
  readonly name: string;
  /** The member's bytes. */
  readonly data: Uint8Array;
  /** SHA-256 of `data`, lower-case hex. */
  readonly sha256: string;
}

/** Outcome of a receipt. */
export interface ReceiptResult {
  /** What was sent. */
  readonly positive: boolean;
  /** The return code the bank answered the receipt with (`011000` / `011001` normally). */
  readonly returnCode: string;
}

/**
 * One downloaded transaction's order data, verified, decrypted, decompressed and — for a ZIP
 * container — unpacked.
 */
export interface DownloadedFile {
  /** The role it was requested for, or `null` for {@link EbicsClient.downloadRaw}. */
  readonly role: string | null;
  /** The order as requested. */
  readonly spec: OrderSpec;
  /** The EBICS transaction ID (hex). */
  readonly transactionId: string;
  /** The order ID, if the bank sent one. */
  readonly orderId: string | null;
  /** How many segments the bank sent. */
  readonly segments: number;
  /** The complete order data (the container itself, if any). */
  readonly data: Uint8Array;
  /** SHA-256 of `data`, lower-case hex. */
  readonly sha256: string;
  /** The members: the unpacked container, or `data` as the single member. */
  readonly members: readonly FileMember[];
  /** `null` until {@link DownloadedFile.acknowledge} was called; then what was sent. */
  readonly acknowledged: ReceiptResult | null;
  /**
   * Sends the receipt: `true` once the caller has durably stored the file, `false` to make the
   * bank keep it. Allowed once; a second call rejects with `ClientError` `already_acknowledged`.
   */
  acknowledge(positive: boolean): Promise<ReceiptResult>;
}

/** Options of {@link EbicsClient.upload}. */
export interface UploadOptions {
  /** H005 only: `BTUOrderParams@fileName`, the file name on the client. */
  readonly fileName?: string;
  /** Aborts the upload. An abort after the first request was written is `sent: true`. */
  readonly signal?: AbortSignal;
}

/** Result of a completed upload. */
export interface UploadResult {
  /** The order ID the bank assigned. */
  readonly orderId: string;
  /** The EBICS transaction ID (hex). */
  readonly transactionId: string;
  /** Always `true`: the order reached the bank. */
  readonly sent: true;
  /** How many segments were sent. */
  readonly segments: number;
  /** The business return code of the last response (normally `000000`). */
  readonly returnCode: string;
  /** The bank's report text of the last response. */
  readonly reportText: string;
  /** SHA-256 of the uploaded bytes, lower-case hex. */
  readonly sha256: string;
}

// ---------------------------------------------------------------------------------------------
// The module
// ---------------------------------------------------------------------------------------------

/**
 * The runtime exports of `ebicskit` — exactly these, nothing else. A test pins the module's
 * export list to this interface.
 */
export interface EbicskitApi {
  /** Creates a client. Validates options and profile; sends nothing. */
  createClient<P extends Profile>(options: ClientOptions<P>): EbicsClient<P>;
  /** Creates an empty keyring. */
  createKeyring(options: CreateKeyringOptions): Promise<Keyring>;
  /**
   * Opens a sealed keyring. A wrong passphrase and a tampered blob are the same error
   * (`ClientError` `keyring_unlock_failed`); a blob that is not a keyring at all is
   * `keyring_format`.
   */
  openKeyring(sealed: Uint8Array, options: OpenKeyringOptions): Promise<Keyring>;
  /** Builds a keyring from existing keys (see {@link ImportKeyringOptions}). */
  importKeyring(options: ImportKeyringOptions): Promise<Keyring>;
  /**
   * Step 1 of a certificate for an external A006 key: the DER of the certificate's
   * `TBSCertificate` (RFC 5280 4.1), signature algorithm `sha256WithRSAEncryption`. Pure; needs no
   * private key.
   *
   * The external signer signs **these bytes** with the A006 private key using
   * **RSASSA-PKCS1-v1_5 with SHA-256** (the certificate's algorithm — not the PSS of A006 order
   * signatures). With WebCrypto that is `{ name: "RSASSA-PKCS1-v1_5" }` over a key imported for
   * that algorithm: a `CryptoKey` imported for `RSA-PSS` cannot make this signature.
   * Bad input: `ClientError` `invalid_options` (`sent: false`).
   */
  signatureCertificateTbs(input: SignatureCertificateInput): Uint8Array;
  /**
   * Step 2: the certificate's DER from the TBS of step 1 and the signer's signature over it.
   * Verifies the signature under the public key inside the TBS first and refuses otherwise
   * (`ClientError` `invalid_signature`, `sent: false`); a TBS that is not one this library's step 1
   * could have made is `invalid_options`. The result is what {@link ExternalSignatureKey.certificate} takes.
   */
  assembleSignatureCertificate(tbs: Uint8Array, signature: Uint8Array): Uint8Array;
  /** The library's HTTPS transport with custom options. */
  createHttpsTransport(options?: HttpsTransportOptions): Transport;
  /** The shipped bank variants. */
  readonly profiles: { readonly de: Profile; readonly ch: Profile };
  /** Validates a profile; throws `ClientError` `invalid_profile` listing every issue. */
  validateProfile(input: unknown): Profile;
  /** Lists a profile's issues without throwing; empty means valid. */
  checkProfile(input: unknown): readonly ProfileIssue[];
  /**
   * The symbolic name and severity of an EBICS return code. `location` matters only for the few
   * codes with a different meaning in the response body; default `"header"`.
   */
  describeReturnCode(code: string, location?: ReturnCodeLocation): ReturnCodeInfo;
  /** `true` for any error this library throws. */
  isEbicsError(value: unknown): value is EbicsError;
  /** Error classes, for `instanceof`. */
  readonly EbicsError: typeof EbicsError;
  readonly TransportError: typeof TransportError;
  readonly TechnicalError: typeof TechnicalError;
  readonly FunctionalError: typeof FunctionalError;
  readonly VerificationError: typeof VerificationError;
  readonly ClientError: typeof ClientError;
}
