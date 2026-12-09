/**
 * The open keyring: subscriber keys, bank keys (pending or activated), binding, INI / HIA marks —
 * in memory, registered with {@link attachKeyringInternals} (never on the object); sealed as one JSON document (see `seal.ts`).
 *
 * Content of the sealed document (UTF-8 JSON, `content` version 1):
 *
 * ```
 * { "content": "ebicskit-keyring", "version": 1,
 *   "binding": { hostId, partnerId, userId } | null,
 *   "subscriber": { "signature" | "authentication" | "encryption":
 *                     { version, privateKey: base64 PKCS#8 DER, certificate: base64 DER | null } } | null,
 *   "initialisation": { iniSentAt: ISO | null, hiaSentAt: ISO | null },
 *   "bank": { status: "pending" | "activated", fetchedAt: ISO, activatedAt: ISO | null,
 *             "authentication" | "encryption": { version, publicKey: base64 SPKI DER, certificate: base64 DER | null } } | null }
 * ```
 *
 * Content version 2 (VEU, F1) is written **only** for a keyring whose A006 signature key is
 * external, and differs from version 1 in one place: `subscriber.signature` holds public facts and
 * a marker instead of a private key, and `subscriber` is never `null`:
 *
 * ```
 *   "subscriber": { "signature": { version: "A006", publicKey: base64 SPKI DER, certificate: base64 DER, external: true },
 *                   "authentication" | "encryption": { version, privateKey: base64 PKCS#8 DER, certificate: base64 DER | null } }
 * ```
 *
 * Every other keyring is written as version 1, byte for byte as before VEU. Opening refuses
 * (`keyring_format`) any mix: a version-2 document with a private signature key or without the
 * marker, a version-1 document without a private signature key. The seal around the content
 * (`seal.ts`) is unchanged, format version 1.
 */
import { createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from "node:crypto";
import { ClientError, VerificationError } from "../errors.js";
import {
  attachKeyringInternals,
  type ActivatedBankKeySet,
  type BankKeyRecord,
  type BankKeySet,
  type ExternalSignatureKeyRecord,
  type InternalKeyring,
  type KeyringInternals,
  type SignatureKeyKind,
  type SubscriberKeyRecord,
  type SubscriberKeySet,
  type TransportKeySet,
} from "../internal/contracts.js";
import type { LetterHashForm } from "../profiles/schema.js";
import type { BankKeyHashes, BankKeysStatus, KeyInfo, KeyringBinding, KeyringState, KeyVersion, SubscriberKeyRole } from "../types.js";
import {
  certificateHash,
  certificateHolds,
  keyInfo,
  MAX_IMPORT_BITS,
  MIN_BITS,
  pkcs8Der,
  publicKeyHash,
  samePublicKey,
  spkiDer,
  subscriberKeyProblem,
} from "./material.js";
import { SEAL_FORMAT_VERSION, seal as sealBytes, type SealKey } from "./seal.js";

const CONTENT = "ebicskit-keyring";
const CONTENT_VERSION = 1;
/** Content version of a keyring with an external signature key (F1). */
const CONTENT_VERSION_EXTERNAL = 2;

export const SUBSCRIBER_VERSIONS: Readonly<Record<SubscriberKeyRole, KeyVersion>> = {
  signature: "A006",
  authentication: "X002",
  encryption: "E002",
};
const BANK_VERSIONS = { authentication: "X002", encryption: "E002" } as const;
const SUBSCRIBER_ROLES = ["signature", "authentication", "encryption"] as const;
const BANK_ROLES = ["authentication", "encryption"] as const;
const TRANSPORT_ROLES = ["authentication", "encryption"] as const;
const HASH_FORMS: readonly LetterHashForm[] = ["public-key", "certificate"];

/** Bank-key slot: one set, pending or activated. */
interface BankSlot {
  readonly keys: BankKeySet;
  readonly status: "pending" | "activated";
  readonly fetchedAt: Date;
  readonly activatedAt: Date | null;
}

/**
 * The subscriber side of a keyring whose A006 key is external (F1): the signature key as public
 * facts, and the keyring's own X002 / E002 keys. Never present together with
 * {@link KeyringModel.subscriber}.
 */
export interface ExternalSubscriber {
  readonly signature: ExternalSignatureKeyRecord;
  readonly transport: TransportKeySet;
}

/** Everything a keyring holds. */
export interface KeyringModel {
  binding: KeyringBinding | null;
  /** Subscriber keys with a private A006 key (version-1 content). */
  subscriber: SubscriberKeySet | null;
  /** Subscriber keys with an external A006 key (version-2 content). Never both. */
  external: ExternalSubscriber | null;
  iniSentAt: Date | null;
  hiaSentAt: Date | null;
  bank: BankSlot | null;
}

export const emptyModel = (): KeyringModel => ({ binding: null, subscriber: null, external: null, iniSentAt: null, hiaSentAt: null, bank: null });

const clientError = (code: ConstructorParameters<typeof ClientError>[0], message: string): ClientError =>
  new ClientError(code, message, { sent: false });

const copyBytes = (b: Uint8Array | null): Uint8Array | null => (b ? Uint8Array.from(b) : null);
const sameBytes = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
  a === null || b === null ? a === b : Buffer.from(a).equals(Buffer.from(b));

function subscriberRecord(r: SubscriberKeyRecord): SubscriberKeyRecord {
  return Object.freeze({ version: r.version, privateKey: r.privateKey, publicKey: r.publicKey, certificate: copyBytes(r.certificate) });
}
function bankRecord(r: BankKeyRecord): BankKeyRecord {
  return Object.freeze({ version: r.version, publicKey: r.publicKey, certificate: copyBytes(r.certificate) });
}
const subscriberSet = (s: SubscriberKeySet): SubscriberKeySet =>
  Object.freeze({ signature: subscriberRecord(s.signature), authentication: subscriberRecord(s.authentication), encryption: subscriberRecord(s.encryption) });
const bankSet = (s: BankKeySet): BankKeySet =>
  Object.freeze({ authentication: bankRecord(s.authentication), encryption: bankRecord(s.encryption) });

const transportSet = (s: TransportKeySet): TransportKeySet =>
  Object.freeze({ authentication: subscriberRecord(s.authentication), encryption: subscriberRecord(s.encryption) });
function externalRecord(r: ExternalSignatureKeyRecord): ExternalSignatureKeyRecord {
  return Object.freeze({ version: "A006", publicKey: r.publicKey, certificate: Uint8Array.from(r.certificate), external: true });
}

function checkSubscriberRecord(role: SubscriberKeyRole, r: SubscriberKeyRecord): void {
  if (r.version !== SUBSCRIBER_VERSIONS[role]) throw new TypeError(`subscriber ${role} key must be ${SUBSCRIBER_VERSIONS[role]}`);
  if (r.privateKey.type !== "private" || r.privateKey.asymmetricKeyType !== "rsa") throw new TypeError(`subscriber ${role} key must be an RSA private key`);
  if (!samePublicKey(r.privateKey, r.publicKey)) throw new TypeError(`subscriber ${role}: public key does not belong to the private key`);
  if (r.certificate && !certificateHolds(r.certificate, r.publicKey)) throw new TypeError(`subscriber ${role}: certificate does not hold the key`);
}

/** A bug, not bank data: the caller passed keys of the wrong shape. */
function checkSubscriberSet(s: SubscriberKeySet): void {
  for (const role of SUBSCRIBER_ROLES) checkSubscriberRecord(role, s[role]);
}

/**
 * Why an external A006 key's public facts are unusable, or `null`: not an RSA public key of
 * 2048–4096 bits, or a certificate that does not hold the key or is not self-signed by it.
 */
export function externalSignatureKeyProblem(publicKey: KeyObject, certificate: Uint8Array): string | null {
  const size = subscriberKeyProblem(publicKey);
  if (size) return size;
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(Buffer.from(certificate));
  } catch {
    return "the certificate is not an X.509 certificate";
  }
  if (!samePublicKey(cert.publicKey, publicKey)) return "the certificate does not hold the public key";
  if (!cert.verify(publicKey)) return "the certificate is not signed by the key it holds";
  return null;
}

/** A bug, not bank data: an external subscriber of the wrong shape (callers check the public facts first). */
function checkExternal(e: ExternalSubscriber): void {
  const sig: Record<string, unknown> = { ...e.signature };
  if (sig.version !== "A006" || sig.external !== true || "privateKey" in sig) {
    throw new TypeError("external signature key must be an A006 public key record");
  }
  const problem = externalSignatureKeyProblem(e.signature.publicKey, e.signature.certificate);
  if (problem) throw new TypeError(`external signature key: ${problem}`);
  for (const role of TRANSPORT_ROLES) checkSubscriberRecord(role, e.transport[role]);
}

/**
 * Installs an external signature key and the keyring's X002 / E002 keys into an empty model
 * (createKeyring, F1). Throws `keys_exist` if the model holds subscriber keys of either kind.
 */
export function setExternalSubscriber(m: KeyringModel, e: ExternalSubscriber): void {
  if (m.subscriber || m.external) throw clientError("keys_exist", "the keyring already holds subscriber keys");
  checkExternal(e);
  m.external = Object.freeze({ signature: externalRecord(e.signature), transport: transportSet(e.transport) });
}

/**
 * Bank keys from HPB (either form) or from a sealed keyring. A wrong version is a bug; a key
 * outside {@link MIN_BITS}–{@link MAX_IMPORT_BITS} bits, or a certificate that does not hold its
 * key, is bad bank data. Every bank key set enters a keyring through here, so the size floor
 * holds whatever path (certificate or `RSAKeyValue`) produced the key.
 */
function checkBankSet(s: BankKeySet): void {
  for (const role of BANK_ROLES) {
    const r = s[role];
    if (r.version !== BANK_VERSIONS[role]) throw new TypeError(`bank ${role} key must be ${BANK_VERSIONS[role]}`);
    if (r.publicKey.type !== "public" || r.publicKey.asymmetricKeyType !== "rsa") throw new TypeError(`bank ${role} key must be an RSA public key`);
    const bits = r.publicKey.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < MIN_BITS || bits > MAX_IMPORT_BITS) {
      throw new VerificationError("order_data_invalid", `bank ${role} key has ${bits} bits; EBICS needs ${MIN_BITS}–${MAX_IMPORT_BITS}`);
    }
    if (r.certificate && !certificateHolds(r.certificate, r.publicKey)) {
      throw new VerificationError("order_data_invalid", `bank ${role} certificate does not hold the ${r.version} public key`);
    }
  }
}

function sameBankSet(a: BankKeySet, b: BankKeySet): boolean {
  return BANK_ROLES.every(
    (role) => a[role].version === b[role].version && samePublicKey(a[role].publicKey, b[role].publicKey) && sameBytes(a[role].certificate, b[role].certificate),
  );
}

/** Typed hash as compared: case, whitespace and colons ignored. */
const normalizeHash = (s: unknown): string => (typeof s === "string" ? s.toLowerCase().replace(/[\s:]/g, "") : "");

function hashInForm(r: BankKeyRecord, form: LetterHashForm): string | null {
  if (form === "certificate") return r.certificate ? Buffer.from(certificateHash(r.certificate)).toString("hex") : null;
  return Buffer.from(publicKeyHash(r.publicKey)).toString("hex");
}

// ---------------------------------------------------------------------------------------------
// Serialisation of the content (inside the seal)
// ---------------------------------------------------------------------------------------------

const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const iso = (d: Date | null): string | null => (d ? d.toISOString() : null);

const privateEntry = (r: SubscriberKeyRecord) => ({ version: r.version, privateKey: b64(pkcs8Der(r.privateKey)), certificate: r.certificate ? b64(r.certificate) : null });

export function serialize(m: KeyringModel): Uint8Array {
  const sub = m.subscriber;
  const ext = m.external;
  const bank = m.bank;
  if (sub && ext) throw new TypeError("keyring holds a private and an external signature key"); // never: setters refuse
  const doc = {
    content: CONTENT,
    version: ext ? CONTENT_VERSION_EXTERNAL : CONTENT_VERSION,
    binding: m.binding ? { hostId: m.binding.hostId, partnerId: m.binding.partnerId, userId: m.binding.userId } : null,
    subscriber: ext
      ? {
          signature: { version: ext.signature.version, publicKey: b64(spkiDer(ext.signature.publicKey)), certificate: b64(ext.signature.certificate), external: true },
          authentication: privateEntry(ext.transport.authentication),
          encryption: privateEntry(ext.transport.encryption),
        }
      : sub
        ? Object.fromEntries(SUBSCRIBER_ROLES.map((role) => [role, privateEntry(sub[role])]))
        : null,
    initialisation: { iniSentAt: iso(m.iniSentAt), hiaSentAt: iso(m.hiaSentAt) },
    bank: bank
      ? {
          status: bank.status,
          fetchedAt: iso(bank.fetchedAt),
          activatedAt: iso(bank.activatedAt),
          ...Object.fromEntries(
            BANK_ROLES.map((role) => [
              role,
              { version: bank.keys[role].version, publicKey: b64(spkiDer(bank.keys[role].publicKey)), certificate: bank.keys[role].certificate ? b64(bank.keys[role].certificate) : null },
            ]),
          ),
        }
      : null,
  };
  return new TextEncoder().encode(JSON.stringify(doc));
}

/** Authenticated but unreadable content: a keyring of a format this version does not know. */
const contentError = (why: string): ClientError => clientError("keyring_format", `keyring content not understood: ${why}`);

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown, what: string): string => {
  if (typeof v !== "string" || v.length === 0) throw contentError(what);
  return v;
};
const bytes = (v: unknown, what: string): Buffer => {
  const s = str(v, what);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw contentError(what);
  return Buffer.from(s, "base64");
};
const optBytes = (v: unknown, what: string): Uint8Array | null => (v === null ? null : new Uint8Array(bytes(v, what)));
const date = (v: unknown, what: string): Date => {
  const d = new Date(str(v, what));
  if (Number.isNaN(d.getTime())) throw contentError(what);
  return d;
};
const optDate = (v: unknown, what: string): Date | null => (v === null ? null : date(v, what));

export function deserialize(plaintext: Uint8Array): KeyringModel {
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } catch {
    throw contentError("not JSON");
  }
  if (!isObj(doc) || doc.content !== CONTENT) throw contentError("content tag");
  if (doc.version !== CONTENT_VERSION && doc.version !== CONTENT_VERSION_EXTERNAL) throw contentError(`content version ${String(doc.version)}`);
  const externalContent = doc.version === CONTENT_VERSION_EXTERNAL;

  const m = emptyModel();
  try {
    if (doc.binding !== null) {
      if (!isObj(doc.binding)) throw contentError("binding");
      m.binding = Object.freeze({
        hostId: str(doc.binding.hostId, "binding.hostId"),
        partnerId: str(doc.binding.partnerId, "binding.partnerId"),
        userId: str(doc.binding.userId, "binding.userId"),
      });
    }
    if (externalContent && doc.subscriber === null) throw contentError("subscriber: version 2 needs the external signature key");
    if (doc.subscriber !== null) {
      const s = doc.subscriber;
      if (!isObj(s)) throw contentError("subscriber");
      const rec = (role: SubscriberKeyRole): SubscriberKeyRecord => {
        const r = s[role];
        if (!isObj(r) || r.version !== SUBSCRIBER_VERSIONS[role]) throw contentError(`subscriber.${role}`);
        if ("external" in r) throw contentError(`subscriber.${role}: unexpected external marker`);
        const privateKey: KeyObject = createPrivateKey({ key: bytes(r.privateKey, `subscriber.${role}.privateKey`), format: "der", type: "pkcs8" });
        return { version: SUBSCRIBER_VERSIONS[role], privateKey, publicKey: createPublicKey(privateKey), certificate: optBytes(r.certificate, `subscriber.${role}.certificate`) };
      };
      if (externalContent) {
        const r = s.signature;
        // Exactly the four fields: no private key, whatever else the document says.
        if (!isObj(r) || r.version !== "A006" || r.external !== true || Object.keys(r).sort().join() !== "certificate,external,publicKey,version") {
          throw contentError("subscriber.signature: not an external A006 key");
        }
        const publicKey = createPublicKey({ key: bytes(r.publicKey, "subscriber.signature.publicKey"), format: "der", type: "spki" });
        const certificate = new Uint8Array(bytes(r.certificate, "subscriber.signature.certificate"));
        const problem = externalSignatureKeyProblem(publicKey, certificate);
        if (problem) throw contentError(`subscriber.signature: ${problem}`);
        const e: ExternalSubscriber = {
          signature: { version: "A006", publicKey, certificate, external: true },
          transport: { authentication: rec("authentication"), encryption: rec("encryption") },
        };
        checkExternal(e);
        m.external = Object.freeze({ signature: externalRecord(e.signature), transport: transportSet(e.transport) });
      } else {
        const set: SubscriberKeySet = { signature: rec("signature"), authentication: rec("authentication"), encryption: rec("encryption") };
        checkSubscriberSet(set);
        m.subscriber = subscriberSet(set);
      }
    }
    const init = doc.initialisation;
    if (!isObj(init)) throw contentError("initialisation");
    m.iniSentAt = optDate(init.iniSentAt, "iniSentAt");
    m.hiaSentAt = optDate(init.hiaSentAt, "hiaSentAt");
    if (doc.bank !== null) {
      const b = doc.bank;
      if (!isObj(b) || (b.status !== "pending" && b.status !== "activated")) throw contentError("bank");
      const rec = (role: "authentication" | "encryption"): BankKeyRecord => {
        const r = b[role];
        if (!isObj(r) || r.version !== BANK_VERSIONS[role]) throw contentError(`bank.${role}`);
        const publicKey = createPublicKey({ key: bytes(r.publicKey, `bank.${role}.publicKey`), format: "der", type: "spki" });
        return { version: BANK_VERSIONS[role], publicKey, certificate: optBytes(r.certificate, `bank.${role}.certificate`) };
      };
      const keys: BankKeySet = { authentication: rec("authentication"), encryption: rec("encryption") };
      checkBankSet(keys);
      const activatedAt = optDate(b.activatedAt, "bank.activatedAt");
      if ((b.status === "activated") !== (activatedAt !== null)) throw contentError("bank.activatedAt");
      m.bank = { keys: bankSet(keys), status: b.status, fetchedAt: date(b.fetchedAt, "bank.fetchedAt"), activatedAt };
    }
  } catch (e) {
    if (e instanceof ClientError) throw e;
    throw contentError(e instanceof Error ? e.message : "invalid");
  }
  return m;
}

// ---------------------------------------------------------------------------------------------
// The keyring object
// ---------------------------------------------------------------------------------------------

/** Dependencies of an open keyring. */
export interface KeyringDeps {
  /** Fresh IV bytes for every seal. */
  readonly randomBytes: (n: number) => Uint8Array;
}

function sameBinding(a: KeyringBinding, b: KeyringBinding): boolean {
  return a.hostId === b.hostId && a.partnerId === b.partnerId && a.userId === b.userId;
}

function checkBinding(b: KeyringBinding): KeyringBinding {
  if (!isObj(b)) throw clientError("invalid_options", "binding must be an object");
  for (const k of ["hostId", "partnerId", "userId"] as const) {
    if (typeof b[k] !== "string" || b[k].length === 0) throw clientError("invalid_options", `binding.${k} must be a non-empty string`);
  }
  return Object.freeze({ hostId: b.hostId, partnerId: b.partnerId, userId: b.userId });
}

/** Makes an open keyring around `model`, sealing under `sealKey`. */
export function makeKeyring(model: KeyringModel, sealKey: SealKey, deps: KeyringDeps): InternalKeyring {
  const m = model;

  const doSeal = (): Promise<Uint8Array> => {
    // Snapshot synchronously: a change after this call does not leak into these bytes.
    const plaintext = serialize(m);
    try {
      return Promise.resolve(sealBytes(plaintext, sealKey, Uint8Array.from(deps.randomBytes(12))));
    } catch (e) {
      return Promise.reject(e instanceof Error ? e : new Error(String(e)));
    } finally {
      plaintext.fill(0);
    }
  };

  const status = (): BankKeysStatus => m.bank?.status ?? "none";

  const internals: KeyringInternals = {
    binding: () => m.binding,
    bind(binding) {
      const b = checkBinding(binding);
      if (m.binding === null) m.binding = b;
      else if (!sameBinding(m.binding, b)) {
        throw clientError(
          "keyring_binding_mismatch",
          `the keyring belongs to host ${m.binding.hostId}, partner ${m.binding.partnerId}, user ${m.binding.userId}`,
        );
      }
    },
    // `null` for an external keyring: a SubscriberKeySet promises a private A006 key (contract).
    subscriberKeys: () => (m.subscriber ? subscriberSet(m.subscriber) : null),
    setSubscriberKeys(keys) {
      if (m.subscriber) throw clientError("keys_exist", "the keyring already holds subscriber keys");
      if (m.external) throw clientError("keys_exist", "the keyring already holds subscriber keys (its signature key is external)");
      checkSubscriberSet(keys);
      m.subscriber = subscriberSet(keys);
    },
    markIniSent(at) {
      m.iniSentAt = new Date(at.getTime());
    },
    markHiaSent(at) {
      m.hiaSentAt = new Date(at.getTime());
    },
    initialisation: () => ({ iniSentAt: m.iniSentAt ? new Date(m.iniSentAt) : null, hiaSentAt: m.hiaSentAt ? new Date(m.hiaSentAt) : null }),
    bankKeysStatus: status,
    activatedBankKeys() {
      const b = m.bank;
      if (b?.status !== "activated") {
        throw clientError(
          "bank_keys_not_activated",
          b ? "the bank keys are pending: compare their hashes with the bank's letter and activate them" : "the bank keys have not been fetched (HPB)",
        );
      }
      // The one place an ActivatedBankKeySet is minted (plan QA-0; test/contracts/bank-keys.test.ts).
      return bankSet(b.keys) as ActivatedBankKeySet;
    },
    pendingBankKeys: () => (m.bank?.status === "pending" ? bankSet(m.bank.keys) : null),
    setPendingBankKeys(keys, fetchedAt) {
      checkBankSet(keys);
      if (m.bank?.status === "activated" && sameBankSet(m.bank.keys, keys)) return;
      m.bank = { keys: bankSet(keys), status: "pending", fetchedAt: new Date(fetchedAt.getTime()), activatedAt: null };
    },
    activateBankKeys(typed: BankKeyHashes, form: LetterHashForm, at: Date) {
      const b = m.bank;
      if (b?.status !== "pending") throw clientError("bank_keys_not_pending", "there are no pending bank keys to activate");
      if (!HASH_FORMS.includes(form)) throw new TypeError(`unknown hash form ${JSON.stringify(form)}`);
      const mismatched = BANK_ROLES.filter((role) => {
        const expected = hashInForm(b.keys[role], form);
        const given = normalizeHash((typed as Partial<BankKeyHashes> | null)?.[role]);
        return expected === null || given.length === 0 || given !== expected;
      });
      if (mismatched.length > 0) {
        const noCert = form === "certificate" && BANK_ROLES.some((role) => b.keys[role].certificate === null);
        throw clientError(
          "bank_key_hash_mismatch",
          `the ${mismatched.join(" and ")} hash does not match the pending bank key${noCert ? " (the bank sent no certificate to hash)" : ""}; nothing changed`,
        );
      }
      m.bank = { ...b, status: "activated", activatedAt: new Date(at.getTime()) };
    },
    keyInfo: (key) => keyInfo(key),
    seal: doSeal,
    signatureKeyKind: (): SignatureKeyKind => (m.external ? "external" : m.subscriber ? "private" : "none"),
    externalSignatureKey: () => (m.external ? externalRecord(m.external.signature) : null),
    transportKeys(): TransportKeySet | null {
      const from = m.external?.transport ?? m.subscriber;
      return from ? transportSet({ authentication: from.authentication, encryption: from.encryption }) : null;
    },
  };

  const info = (r: SubscriberKeyRecord | BankKeyRecord | ExternalSignatureKeyRecord | undefined): KeyInfo | null => (r ? keyInfo(r) : null);

  const keyring = {
    get state(): KeyringState {
      const sub = m.subscriber;
      const ext = m.external;
      const bank = m.bank;
      return Object.freeze({
        formatVersion: SEAL_FORMAT_VERSION,
        binding: m.binding,
        subscriber: Object.freeze({
          signature: info(ext?.signature ?? sub?.signature),
          authentication: info(ext?.transport.authentication ?? sub?.authentication),
          encryption: info(ext?.transport.encryption ?? sub?.encryption),
          iniSentAt: iso(m.iniSentAt),
          hiaSentAt: iso(m.hiaSentAt),
          // Only for an external key, so a version-1 keyring's state is exactly what it was.
          ...(ext ? { signatureExternal: true as const } : {}),
        }),
        bank: Object.freeze({
          status: status(),
          authentication: info(bank?.keys.authentication),
          encryption: info(bank?.keys.encryption),
          fetchedAt: iso(bank?.fetchedAt ?? null),
          activatedAt: iso(bank?.activatedAt ?? null),
        }),
      });
    },
    seal: doSeal,
    toJSON(): KeyringState {
      return this.state;
    },
  };
  return attachKeyringInternals(Object.freeze(keyring), Object.freeze(internals));
}
