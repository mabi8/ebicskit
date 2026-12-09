/**
 * Error taxonomy of ebicskit.
 *
 * Every error the library throws is an {@link EbicsError} of exactly one {@link ErrorKind}, and
 * every one says in {@link EbicsError.sent} whether the request may have reached the bank:
 *
 * | kind           | meaning                                                                 | `sent`          |
 * |----------------|-------------------------------------------------------------------------|-----------------|
 * | `transport`    | no usable HTTP answer (connect, TLS, timeout, status ≠ 200, reset)      | as the transport knows it |
 * | `technical`    | the bank answered with an error in the response **header** `ReturnCode` | always `true`   |
 * | `functional`   | the bank answered with an error in the response **body** `ReturnCode`   | always `true`   |
 * | `verification` | an answer arrived but is not trusted: not EBICS, bad bank signature, wrong digest, undecryptable, broken segments, refused container | always `true` |
 * | `client`       | the library refused, by a local rule                                     | stated by every thrower (no default): `false` only before any exchange of the operation; `true` when the refusal came after one (e.g. the keyring could not be persisted after the bank accepted INI) |
 *
 * **`sent: false` is a promise**: no byte of any request of the failing operation left the
 * process, so the bank cannot have it. `sent: true` means it may have — for an upload, the order
 * may exist at the bank and must not be blindly retried.
 *
 * A message never contains key material, order data or a full XML document. {@link EbicsError.toJSON}
 * returns only the fields below, so an error can be journalled as is.
 *
 * @packageDocumentation
 */

import type { TransactionPhase } from "./types.js";

/** The five kinds of error. See the table at the top of this file. */
export type ErrorKind = "transport" | "technical" | "functional" | "verification" | "client";

/** Codes of {@link TransportError}. */
export type TransportErrorCode =
  /** DNS failure or TCP connection refused / unreachable. `sent: false`. */
  | "connect_failed"
  /** TLS handshake failed (certificate, protocol). `sent: false`. */
  | "tls_failed"
  /** A timeout. `sent` depends on whether the body was written. */
  | "timeout"
  /** The connection broke after it was established. `sent` depends on progress. */
  | "connection_reset"
  /** The bank answered with an HTTP status other than 200. `sent: true`. */
  | "http_status"
  /** The response body exceeded the transport's limit. `sent: true`. */
  | "response_too_large"
  /** The caller's `AbortSignal` fired. `sent` depends on progress. */
  | "aborted"
  /** An injected transport threw something that is not an `EbicsError`. `sent: true`. */
  | "transport_failed";

/** Codes of {@link VerificationError}. The answer is never acted on. */
export type VerificationErrorCode =
  /** Not an EBICS document at all (HTML error page, empty body, other XML). */
  | "not_ebics_response"
  /** EBICS-looking, but not well-formed, or missing a mandatory element (e.g. no `ReturnCode`). */
  | "malformed_response"
  /** An authenticated response carries no `AuthSignature`. */
  | "bank_signature_missing"
  /** The `AuthSignature` does not verify with the activated bank X002 key. */
  | "bank_signature_invalid"
  /** A `DigestValue` does not match the canonicalised signed content. */
  | "digest_mismatch"
  /** The response names an encryption key the keyring does not hold (`EncryptionPubKeyDigest`). */
  | "bank_key_unknown"
  /** The transaction key or the order data could not be decrypted, or its padding is invalid. */
  | "decryption_failed"
  /** The order data could not be decompressed, or exceeded the size limit while decompressing. */
  | "decompression_failed"
  /** A base64 field is invalid or truncated. */
  | "invalid_base64"
  /** The response belongs to a different transaction or phase than the request. */
  | "unexpected_transaction"
  /** Segment numbers or counts are inconsistent (count mismatch, last flag wrong). */
  | "segment_mismatch"
  /** The same segment arrived twice. */
  | "segment_replayed"
  /** The container could not be unpacked or broke an {@link UnpackLimits} limit. */
  | "container_rejected"
  /** Key-management order data (HPB, HEV) or admin order data could not be read. */
  | "order_data_invalid";

/** Codes of {@link ClientError}. */
export type ClientErrorCode =
  /** A {@link ClientOptions} value is invalid (URL not https, empty ID, bad date …). */
  | "invalid_options"
  /** The profile failed validation; `issues` lists why. */
  | "invalid_profile"
  /** The role is not in the profile. */
  | "unknown_role"
  /** A download role was passed to upload, or the reverse. */
  | "role_direction_mismatch"
  /** The role has no mapping for the client's protocol. */
  | "role_not_available"
  /** A BTF spec with H004, or an order-type spec with H005. */
  | "spec_protocol_mismatch"
  /** The client's protocol is not in `profile.protocols`. */
  | "protocol_not_in_profile"
  /** The operation needs subscriber keys the keyring does not hold. */
  | "keys_missing"
  /** {@link KeysApi.generate} on a keyring that already holds subscriber keys. */
  | "keys_exist"
  /** INI or HIA was already accepted. */
  | "already_initialised"
  /** An authenticated order before bank keys are activated. */
  | "bank_keys_not_activated"
  /** {@link KeysApi.activateBankKeys} with no pending keys. */
  | "bank_keys_not_pending"
  /** The typed hashes do not match the pending bank keys. Nothing changed. */
  | "bank_key_hash_mismatch"
  /** The keyring belongs to another host / partner / user. */
  | "keyring_binding_mismatch"
  /** Wrong passphrase **or** tampered keyring — indistinguishable by design. */
  | "keyring_unlock_failed"
  /** The bytes are not a sealed keyring of a known format version. */
  | "keyring_format"
  /** A key to import is not usable (not RSA, encrypted, too short, certificate does not match). */
  | "key_import_failed"
  /** {@link ClientOptions.onKeyringChange} threw. The operation's own outcome is in `sent`. */
  | "keyring_persist_failed"
  /** The next file was requested while the previous one was not acknowledged. */
  | "unacknowledged_file"
  /** {@link DownloadedFile.acknowledge} called twice. */
  | "already_acknowledged"
  /** Uploaded data is empty or exceeds the protocol's limits. */
  | "invalid_order_data"
  /** The letter language is not offered by the profile. */
  | "letter_language"
  /** The operation was aborted before anything was sent. */
  | "aborted"
  /**
   * `ebicskit/veu`: the keyring holds its own A006 private key (or none). A VEU client is made
   * only from a keyring whose signature key is external. `sent: false`.
   */
  | "veu_needs_external_signer"
  /**
   * The keyring's A006 key is external, so the library cannot make the user signature an upload
   * needs: `upload` / `uploadRaw` refuse, before any other check. `sent: false`.
   */
  | "external_signature_key"
  /**
   * A signature made outside the library does not verify under the key it must verify under —
   * checked **before** any I/O: `submitSignature` (the keyring's external A006 public key, over the
   * prepared digest) and `assembleSignatureCertificate` (the public key in the TBS). `sent: false`.
   */
  | "invalid_signature"
  /**
   * `submitSignature` got a signature request that this client's `prepareSignature` did not make,
   * or one that was changed since. `sent: false`.
   */
  | "unknown_signature_request";

/** Where a bank return code was found. */
export type ReturnCodeLocation = "header" | "body";

/**
 * Severity of a return code, from its first two digits as EBICS defines them:
 * `00` ok, `01` / `03` warning (processing continued), anything else error.
 */
export type ReturnCodeSeverity = "ok" | "warning" | "error";

/** What {@link describeReturnCode} knows about a code. */
export interface ReturnCodeInfo {
  /** The six-digit code. */
  readonly code: string;
  /** The EBICS symbolic name, e.g. `EBICS_TX_MESSAGE_REPLAY`; `null` if not in the table. */
  readonly name: string | null;
  /** See {@link ReturnCodeSeverity}. */
  readonly severity: ReturnCodeSeverity;
  /** `true` if the code is in the library's table. */
  readonly known: boolean;
}

/** Context every error may carry. All optional; none of it is secret. */
export interface ErrorContext {
  /** The phase the error happened in. Default `"local"`. */
  readonly phase?: TransactionPhase;
  /** The order as a short label (`"HPB"`, `"BTD EOP/DE/camt.053"`, `"C53"`). */
  readonly order?: string;
  /** The transaction ID, once assigned. */
  readonly transactionId?: string;
  /** Segment number, for transfer-phase errors. */
  readonly segment?: number;
  /** The underlying error, for debugging. Not serialised by `toJSON`. */
  readonly cause?: unknown;
}

/** The JSON form of an error, from {@link EbicsError.toJSON}. */
export interface EbicsErrorJson {
  readonly name: string;
  readonly kind: ErrorKind;
  readonly code: string;
  readonly message: string;
  readonly sent: boolean;
  readonly phase: TransactionPhase;
  readonly order?: string;
  readonly transactionId?: string;
  readonly segment?: number;
  readonly returnCode?: string;
  readonly reportText?: string;
  readonly httpStatus?: number;
}

/** Base class of every error ebicskit throws. Not thrown itself. */
export abstract class EbicsError extends Error {
  /** Which of the five kinds. */
  abstract readonly kind: ErrorKind;
  /** A stable code; the union per kind is in this file. */
  readonly code: string;
  /** Whether any request of the failing operation may have reached the bank. */
  readonly sent: boolean;
  /** The phase. */
  readonly phase: TransactionPhase;
  /** The order label, if known. */
  readonly order?: string;
  /** The transaction ID, if assigned. */
  readonly transactionId?: string;
  /** The segment, if relevant. */
  readonly segment?: number;

  protected constructor(code: string, message: string, sent: boolean, context: ErrorContext = {}) {
    super(message, context.cause === undefined ? undefined : { cause: context.cause });
    this.name = new.target.name;
    this.code = code;
    this.sent = sent;
    this.phase = context.phase ?? "local";
    if (context.order !== undefined) this.order = context.order;
    if (context.transactionId !== undefined) this.transactionId = context.transactionId;
    if (context.segment !== undefined) this.segment = context.segment;
  }

  /** The error as plain data, safe to log or journal. */
  toJSON(): EbicsErrorJson {
    return {
      name: this.name,
      kind: this.kind,
      code: this.code,
      message: this.message,
      sent: this.sent,
      phase: this.phase,
      ...(this.order !== undefined && { order: this.order }),
      ...(this.transactionId !== undefined && { transactionId: this.transactionId }),
      ...(this.segment !== undefined && { segment: this.segment }),
    };
  }
}

/** No usable HTTP answer. See {@link TransportErrorCode}. */
export class TransportError extends EbicsError {
  readonly kind = "transport" as const;
  declare readonly code: TransportErrorCode;
  /** The HTTP status, for `http_status`. */
  readonly httpStatus?: number;

  constructor(
    code: TransportErrorCode,
    message: string,
    sent: boolean,
    context: ErrorContext & { readonly httpStatus?: number } = {},
  ) {
    super(code, message, sent, context);
    if (context.httpStatus !== undefined) this.httpStatus = context.httpStatus;
  }

  override toJSON(): EbicsErrorJson {
    return { ...super.toJSON(), ...(this.httpStatus !== undefined && { httpStatus: this.httpStatus }) };
  }
}

/** Shared shape of the two errors that carry a bank return code. */
abstract class BankError extends EbicsError {
  /** The six-digit return code. */
  readonly returnCode: string;
  /** The bank's `ReportText`, as sent (trimmed, cut to 500 characters). */
  readonly reportText: string;

  protected constructor(
    location: ReturnCodeLocation,
    returnCode: string,
    reportText: string,
    context: ErrorContext,
  ) {
    const info = describeReturnCode(returnCode, location);
    const text = reportText.trim().slice(0, 500);
    super(
      info.name ?? `EBICS_UNKNOWN_${returnCode}`,
      `${returnCode} ${info.name ?? "(unknown code)"}${text ? `: ${text}` : ""}`,
      true,
      context,
    );
    this.returnCode = returnCode;
    this.reportText = text;
  }

  override toJSON(): EbicsErrorJson {
    return { ...super.toJSON(), returnCode: this.returnCode, reportText: this.reportText };
  }
}

/**
 * The bank answered with an error in the response header (technical return code). `code` is the
 * EBICS symbolic name, e.g. `EBICS_AUTHENTICATION_FAILED`. Always `sent: true`.
 */
export class TechnicalError extends BankError {
  readonly kind = "technical" as const;
  constructor(returnCode: string, reportText: string, context: ErrorContext = {}) {
    super("header", returnCode, reportText, context);
  }
}

/**
 * The bank answered with an error in the response body (business return code). `code` is the
 * EBICS symbolic name, e.g. `EBICS_AUTHORISATION_ORDER_TYPE_FAILED`. Always `sent: true`.
 */
export class FunctionalError extends BankError {
  readonly kind = "functional" as const;
  constructor(returnCode: string, reportText: string, context: ErrorContext = {}) {
    super("body", returnCode, reportText, context);
  }
}

/** An answer arrived but is not trusted. Always `sent: true`. See {@link VerificationErrorCode}. */
export class VerificationError extends EbicsError {
  readonly kind = "verification" as const;
  declare readonly code: VerificationErrorCode;
  constructor(code: VerificationErrorCode, message: string, context: ErrorContext = {}) {
    super(code, message, true, context);
  }
}

/**
 * The library refused by a local rule. See {@link ClientErrorCode}.
 *
 * `sent` is **required**: there is no default, because the only safe default would be `true`
 * and that would be wrong for every refusal before an exchange. A refusal after an exchange of
 * the same operation (`unacknowledged_file` after the negative receipt, `keyring_persist_failed`
 * after the bank accepted INI) must say `sent: true`; a thrower that cannot tell says `true`.
 */
export class ClientError extends EbicsError {
  readonly kind = "client" as const;
  declare readonly code: ClientErrorCode;
  /** For `invalid_profile` / `invalid_options`: every issue found, as `path: message`. */
  readonly issues: readonly string[];
  constructor(
    code: ClientErrorCode,
    message: string,
    context: ErrorContext & { readonly sent: boolean; readonly issues?: readonly string[] },
  ) {
    // Runtime guard for JavaScript callers: the type already requires `sent`.
    const given: unknown = (context as { readonly sent?: unknown } | undefined)?.sent;
    if (typeof given !== "boolean") throw new TypeError("ClientError: context.sent is required (true or false)");
    super(code, message, context.sent, context);
    this.issues = context.issues ?? [];
  }
}

/** `true` for any error this library throws. */
export function isEbicsError(value: unknown): value is EbicsError {
  return value instanceof EbicsError;
}

/**
 * Symbolic names of the EBICS return codes (EBICS specification, annex "return codes"). Where
 * the specification gives one code two meanings, the header (technical) meaning is here and the
 * body (business) meaning in {@link RETURN_CODE_BODY_OVERRIDES}.
 */
export const RETURN_CODES: Readonly<Record<string, string>> = Object.freeze({
  "000000": "EBICS_OK",
  "011000": "EBICS_DOWNLOAD_POSTPROCESS_DONE",
  "011001": "EBICS_DOWNLOAD_POSTPROCESS_SKIPPED",
  "011101": "EBICS_TX_SEGMENT_NUMBER_UNDERRUN",
  "011301": "EBICS_NO_ONLINE_CHECKS",
  "031001": "EBICS_ORDER_PARAMS_IGNORED",
  "061001": "EBICS_AUTHENTICATION_FAILED",
  "061002": "EBICS_INVALID_REQUEST",
  "061099": "EBICS_INTERNAL_ERROR",
  "061101": "EBICS_TX_RECOVERY_SYNC",
  "090003": "EBICS_AUTHORISATION_ORDER_TYPE_FAILED",
  "090004": "EBICS_INVALID_ORDER_DATA_FORMAT",
  "090005": "EBICS_NO_DOWNLOAD_DATA_AVAILABLE",
  "090006": "EBICS_UNSUPPORTED_REQUEST_FOR_ORDER_INSTANCE",
  "091001": "EBICS_DOWNLOAD_SIGNED_ONLY",
  "091002": "EBICS_INVALID_USER_OR_USER_STATE",
  "091003": "EBICS_USER_UNKNOWN",
  "091004": "EBICS_INVALID_USER_STATE",
  "091005": "EBICS_INVALID_ORDER_TYPE",
  "091006": "EBICS_UNSUPPORTED_ORDER_TYPE",
  "091007": "EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED",
  "091008": "EBICS_BANK_PUBKEY_UPDATE_REQUIRED",
  "091009": "EBICS_SEGMENT_SIZE_EXCEEDED",
  "091010": "EBICS_INVALID_XML",
  "091011": "EBICS_INVALID_HOST_ID",
  "091101": "EBICS_TX_UNKNOWN_TXID",
  "091102": "EBICS_TX_ABORT",
  "091103": "EBICS_TX_MESSAGE_REPLAY",
  "091104": "EBICS_TX_SEGMENT_NUMBER_EXCEEDED",
  "091105": "EBICS_RECOVERY_NOT_SUPPORTED",
  "091111": "EBICS_INVALID_SIGNATURE_FILE_FORMAT",
  "091112": "EBICS_INVALID_ORDER_PARAMS",
  "091113": "EBICS_INVALID_REQUEST_CONTENT",
  "091114": "EBICS_ORDERID_UNKNOWN",
  "091115": "EBICS_ORDERID_ALREADY_EXISTS",
  "091116": "EBICS_PROCESSING_ERROR",
  "091117": "EBICS_MAX_ORDER_DATA_SIZE_EXCEEDED",
  "091118": "EBICS_MAX_SEGMENTS_EXCEEDED",
  "091119": "EBICS_MAX_TRANSACTIONS_EXCEEDED",
  "091120": "EBICS_PARTNER_ID_MISMATCH",
  "091121": "EBICS_INCOMPATIBLE_ORDER_ATTRIBUTE",
  "091201": "EBICS_KEYMGMT_UNSUPPORTED_VERSION_SIGNATURE",
  "091202": "EBICS_KEYMGMT_UNSUPPORTED_VERSION_AUTHENTICATION",
  "091203": "EBICS_KEYMGMT_UNSUPPORTED_VERSION_ENCRYPTION",
  "091204": "EBICS_KEYMGMT_KEYLENGTH_ERROR_SIGNATURE",
  "091205": "EBICS_KEYMGMT_KEYLENGTH_ERROR_AUTHENTICATION",
  "091206": "EBICS_KEYMGMT_KEYLENGTH_ERROR_ENCRYPTION",
  "091207": "EBICS_KEYMGMT_NO_X509_SUPPORT",
  "091208": "EBICS_X509_CERTIFICATE_EXPIRED",
  "091209": "EBICS_X509_CERTIFICATE_NOT_VALID_YET",
  "091210": "EBICS_X509_WRONG_KEY_USAGE",
  "091211": "EBICS_X509_WRONG_ALGORITHM",
  "091212": "EBICS_X509_INVALID_THUMBPRINT",
  "091213": "EBICS_X509_CTL_INVALID",
  "091214": "EBICS_X509_UNKNOWN_CERTIFICATE_AUTHORITY",
  "091215": "EBICS_X509_INVALID_POLICY",
  "091216": "EBICS_X509_INVALID_BASIC_CONSTRAINTS",
  "091217": "EBICS_ONLY_X509_SUPPORT",
  "091218": "EBICS_KEYMGMT_DUPLICATE_KEY",
  "091219": "EBICS_CERTIFICATES_VALIDATION_ERROR",
  "091301": "EBICS_SIGNATURE_VERIFICATION_FAILED",
  "091302": "EBICS_ACCOUNT_AUTHORISATION_FAILED",
  "091303": "EBICS_AMOUNT_CHECK_FAILED",
  "091304": "EBICS_SIGNER_UNKNOWN",
  "091305": "EBICS_INVALID_SIGNER_STATE",
  "091306": "EBICS_DUPLICATE_SIGNATURE",
});

/** Codes whose meaning in the response body differs from the header meaning. */
export const RETURN_CODE_BODY_OVERRIDES: Readonly<Record<string, string>> = Object.freeze({
  "091002": "EBICS_DOWNLOAD_UNSIGNED_ONLY",
});

/**
 * Describes an EBICS return code.
 *
 * @param code - Six digits as the bank sent them.
 * @param location - Where it was found; only matters for the few codes with two meanings.
 *   Default `"header"`.
 */
export function describeReturnCode(code: string, location: ReturnCodeLocation = "header"): ReturnCodeInfo {
  const name =
    (location === "body" ? RETURN_CODE_BODY_OVERRIDES[code] : undefined) ?? RETURN_CODES[code] ?? null;
  const prefix = code.slice(0, 2);
  const severity: ReturnCodeSeverity =
    !/^\d{6}$/.test(code) ? "error" : prefix === "00" ? "ok" : prefix === "01" || prefix === "03" ? "warning" : "error";
  return { code, name, severity, known: name !== null };
}
