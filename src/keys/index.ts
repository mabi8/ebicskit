/**
 * Package C — keys: sealed keyring (AES-256-GCM, scrypt, versioned), PKCS#8 / X.509 import and
 * export, self-signed certificates, pending vs activated bank keys.
 * Contract: {@link CreateKeyStore} in `src/internal/contracts.ts`.
 *
 * VEU (package VA, F1): `createKeyring({ externalSignatureKey })` makes a keyring whose A006 key is
 * external — public key and certificate only — and generates its X002 / E002 keys at once (see
 * `ring.ts` for content version 2). No function here takes, makes or returns a private A006 key
 * for such a keyring.
 *
 * Uses `node:crypto` directly, not the injected `Crypto` (package A), so the key store stands on
 * its own. `rng` supplies salts, IVs and certificate serials; `clock` the start of certificate
 * validity and the times recorded on import.
 */
import { createPublicKey, generateKeyPair, X509Certificate, type KeyObject } from "node:crypto";
import { ClientError } from "../errors.js";
import {
  keyringInternals,
  type BankKeyRecord,
  type BankKeySet,
  type CreateKeyStore,
  type ResolvedGenerateOptions,
  type SubscriberKeyRecord,
  type SubscriberKeySet,
} from "../internal/contracts.js";
import type {
  CertificateSubject,
  CreateKeyringOptions,
  ExternalSignatureKey,
  GenerateKeysOptions,
  ImportedBankKey,
  ImportedKey,
  ImportKeyringOptions,
  Passphrase,
  SubscriberKeyRole,
} from "../types.js";
import { selfSignedCertificate, subjectProblem } from "./certificate.js";
import { deserialize, emptyModel, externalSignatureKeyProblem, makeKeyring, setExternalSubscriber, SUBSCRIBER_VERSIONS } from "./ring.js";
import { bankCertificatePublicKey, importCertificate, importPrivateKey, importPublicKey, samePublicKey } from "./material.js";
import { deriveSealKey, open, passphraseBytes, SALT_BYTES, type SealKey } from "./seal.js";

const MIN_GEN_BITS = 2048;
const MAX_GEN_BITS = 4096;
const MAX_VALIDITY_DAYS = 36_500;
const SERIAL_BYTES = 16;
const IV_BYTES = 12;
const ROLES: readonly SubscriberKeyRole[] = ["signature", "authentication", "encryption"];
const TRANSPORT_ROLES = ["authentication", "encryption"] as const;
/** Defaults of {@link GenerateKeysOptions} as the client resolves them (`src/client.ts`). */
const DEFAULT_BITS = 3072;
const DEFAULT_VALIDITY_DAYS = 1826;
const GENERATE_KEYS = ["bits", "certificates", "subject", "validityDays"];

const invalid = (message: string): ClientError => new ClientError("invalid_options", message, { sent: false });
const importFailed = (message: string): ClientError => new ClientError("key_import_failed", message, { sent: false });

function rsaPair(bits: number): Promise<{ privateKey: KeyObject; publicKey: KeyObject }> {
  return new Promise((resolve, reject) => {
    generateKeyPair("rsa", { modulusLength: bits, publicExponent: 65537 }, (err, publicKey, privateKey) => {
      if (err) reject(err);
      else resolve({ privateKey, publicKey });
    });
  });
}

function checkGenerateOptions(o: ResolvedGenerateOptions): void {
  if (!Number.isInteger(o.bits) || o.bits < MIN_GEN_BITS || o.bits > MAX_GEN_BITS) {
    throw invalid(`bits must be an integer from ${MIN_GEN_BITS} to ${MAX_GEN_BITS}`);
  }
  if (typeof o.certificates !== "boolean") throw invalid("certificates must be a boolean");
  if (!Number.isInteger(o.validityDays) || o.validityDays < 1 || o.validityDays > MAX_VALIDITY_DAYS) {
    throw invalid(`validityDays must be an integer from 1 to ${MAX_VALIDITY_DAYS}`);
  }
  const problem = subjectProblem(o.subject);
  if (problem) throw invalid(problem);
}

function importSubscriberKey(role: SubscriberKeyRole, k: ImportedKey | undefined): SubscriberKeyRecord {
  const what = `subscriber ${role} key`;
  if (typeof k !== "object") throw importFailed(`${what}: missing`);
  const privateKey = importPrivateKey(k.privateKey, what);
  const publicKey = createPublicKey(privateKey); // derived inside node:crypto
  let certificate: Uint8Array | null = null;
  if (k.certificate !== undefined) {
    const cert = importCertificate(k.certificate, `${what} certificate`);
    if (!samePublicKey(cert.publicKey, publicKey)) throw importFailed(`${what}: the certificate does not hold this key`);
    certificate = cert.der;
  }
  return { version: SUBSCRIBER_VERSIONS[role], privateKey, publicKey, certificate };
}

/**
 * The external A006 key's public facts (F1): an SPKI public key and a certificate that holds it and
 * is self-signed by it. Unusable input is `key_import_failed`, as for every key import.
 */
function importExternalSignatureKey(k: Partial<ExternalSignatureKey>): { publicKey: KeyObject; certificate: Uint8Array; commonName: string | null } {
  const what = "external signature key";
  const publicKey = importPublicKey(k.publicKey, what);
  if (k.certificate === undefined) throw importFailed(`${what}: a certificate is required`);
  const cert = importCertificate(k.certificate, `${what} certificate`);
  const problem = externalSignatureKeyProblem(publicKey, cert.der);
  if (problem) throw importFailed(`${what}: ${problem}`);
  return { publicKey, certificate: cert.der, commonName: certificateCommonName(cert.der) };
}

/** The certificate subject's CN, or `null` (node prints the subject one `attr=value` per line). */
function certificateCommonName(der: Uint8Array): string | null {
  const line = new X509Certificate(Buffer.from(der)).subject.split("\n").find((l) => l.startsWith("CN="));
  return line === undefined ? null : line.slice(3);
}

/** `generate` of {@link CreateKeyringOptions}, defaults resolved; `invalid_options` before any work. */
function transportGenerateOptions(given: unknown, commonName: string | null): ResolvedGenerateOptions {
  if (given !== undefined && (typeof given !== "object" || given === null)) throw invalid("generate must be an object");
  const o = given as GenerateKeysOptions | undefined;
  for (const k of Object.keys(o ?? {})) if (!GENERATE_KEYS.includes(k)) throw invalid(`generate.${k}: unknown key`);
  let subject: CertificateSubject | undefined = o?.subject;
  if (subject === undefined) {
    if (commonName === null || subjectProblem({ commonName })) {
      throw invalid("generate.subject: the external certificate's common name cannot be reused; give a subject");
    }
    subject = { commonName };
  }
  const resolved: ResolvedGenerateOptions = {
    bits: o?.bits ?? DEFAULT_BITS,
    certificates: o?.certificates ?? true,
    subject,
    validityDays: o?.validityDays ?? DEFAULT_VALIDITY_DAYS,
  };
  checkGenerateOptions(resolved);
  return resolved;
}

function importBankKey(role: "authentication" | "encryption", k: ImportedBankKey | undefined): BankKeyRecord {
  const what = `bank ${role} key`;
  if (typeof k !== "object") throw importFailed(`${what}: missing`);
  const fromKey = k.publicKey !== undefined ? importPublicKey(k.publicKey, what) : null;
  const fromCert = k.certificate !== undefined ? importCertificate(k.certificate, `${what} certificate`) : null;
  if (fromKey && fromCert && !samePublicKey(fromKey, fromCert.publicKey)) throw importFailed(`${what}: the certificate does not hold the public key`);
  const publicKey = fromKey ?? fromCert?.publicKey;
  if (!publicKey) throw importFailed(`${what}: give a public key or a certificate`);
  return { version: role === "authentication" ? "X002" : "E002", publicKey, certificate: fromCert?.der ?? null };
}

export const createKeyStore: CreateKeyStore = ({ rng, clock }) => {
  const randomBytes = (n: number): Uint8Array => {
    const b: unknown = rng.randomBytes(n);
    if (!(b instanceof Uint8Array) || b.length !== n) throw new TypeError(`rng.randomBytes(${n}) did not return ${n} bytes`);
    return Uint8Array.from(b);
  };
  const deps = { randomBytes: () => randomBytes(IV_BYTES) };

  /** Validates the passphrase before any work, then derives a new key under a fresh salt. */
  const newSealKey = (passphrase: Passphrase): Promise<SealKey> => {
    passphraseBytes(passphrase).fill(0);
    return deriveSealKey(passphrase, randomBytes(SALT_BYTES));
  };

  /** X002 + E002 with (optionally) self-signed certificates: what an external keyring generates. */
  const generateTransportKeys = async (o: ResolvedGenerateOptions) => {
    const pairs = await Promise.all(TRANSPORT_ROLES.map(() => rsaPair(o.bits)));
    const notBefore = clock.now();
    const rec = (i: 0 | 1): SubscriberKeyRecord => {
      const pair = pairs[i];
      if (!pair) throw new Error("key generation returned too few keys");
      const version = SUBSCRIBER_VERSIONS[TRANSPORT_ROLES[i]];
      const certificate = o.certificates
        ? selfSignedCertificate({ version, ...pair, subject: o.subject, notBefore, validityDays: o.validityDays, serial: randomBytes(SERIAL_BYTES) })
        : null;
      return Object.freeze({ version, privateKey: pair.privateKey, publicKey: pair.publicKey, certificate });
    };
    return Object.freeze({ authentication: rec(0), encryption: rec(1) });
  };

  return {
    async createKeyring(options: CreateKeyringOptions) {
      const ext: unknown = (options as Partial<CreateKeyringOptions> | null)?.externalSignatureKey;
      if (ext === undefined) {
        if ((options as Partial<CreateKeyringOptions>).generate !== undefined) {
          throw invalid("generate is only for a keyring with an externalSignatureKey; use keys.generate otherwise");
        }
        return makeKeyring(emptyModel(), await newSealKey(options.passphrase), deps);
      }
      // F1: everything checked before the slow work (key generation, key derivation).
      passphraseBytes(options.passphrase).fill(0);
      if (typeof ext !== "object" || ext === null) throw invalid("externalSignatureKey must be an object with publicKey and certificate");
      const signature = importExternalSignatureKey(ext);
      const generate = transportGenerateOptions((options as { generate?: unknown }).generate, signature.commonName);
      const [transport, sealKey] = await Promise.all([generateTransportKeys(generate), newSealKey(options.passphrase)]);
      const model = emptyModel();
      setExternalSubscriber(model, {
        signature: { version: "A006", publicKey: signature.publicKey, certificate: signature.certificate, external: true },
        transport,
      });
      return makeKeyring(model, sealKey, deps);
    },

    async openKeyring(sealed, options) {
      const { plaintext, key } = await open(sealed, options.passphrase);
      try {
        return makeKeyring(deserialize(plaintext), key, deps);
      } finally {
        plaintext.fill(0);
      }
    },

    async importKeyring(options) {
      // Everything is checked before the (deliberately slow) key derivation.
      passphraseBytes(options.passphrase).fill(0);
      const sub = (options as Partial<ImportKeyringOptions>).subscriber;
      if (typeof sub !== "object") throw importFailed("subscriber keys: missing");
      const subscriber: SubscriberKeySet = {
        signature: importSubscriberKey("signature", sub.signature),
        authentication: importSubscriberKey("authentication", sub.authentication),
        encryption: importSubscriberKey("encryption", sub.encryption),
      };
      const bank: BankKeySet | null =
        options.bank === undefined
          ? null
          : { authentication: importBankKey("authentication", options.bank.authentication), encryption: importBankKey("encryption", options.bank.encryption) };

      const keyring = makeKeyring(emptyModel(), await newSealKey(options.passphrase), deps);
      const i = keyringInternals(keyring);
      if (options.binding !== undefined) i.bind(options.binding);
      i.setSubscriberKeys(subscriber);
      if (options.initialised ?? true) {
        const now = clock.now();
        i.markIniSent(now);
        i.markHiaSent(now);
      }
      // Imported bank keys are pending: used only after activation with the letter's hashes.
      if (bank) i.setPendingBankKeys(bank, clock.now());
      return keyring;
    },

    async generateSubscriberKeys(options) {
      checkGenerateOptions(options);
      const pairs = await Promise.all(ROLES.map(() => rsaPair(options.bits)));
      const notBefore = clock.now();
      const records = ROLES.map((role, i): SubscriberKeyRecord => {
        const pair = pairs[i];
        if (!pair) throw new Error("key generation returned too few keys");
        const version = SUBSCRIBER_VERSIONS[role];
        const certificate = options.certificates
          ? selfSignedCertificate({ version, ...pair, subject: options.subject, notBefore, validityDays: options.validityDays, serial: randomBytes(SERIAL_BYTES) })
          : null;
        return Object.freeze({ version, privateKey: pair.privateKey, publicKey: pair.publicKey, certificate });
      });
      const [signature, authentication, encryption] = records;
      if (!signature || !authentication || !encryption) throw new Error("key generation returned too few keys");
      return Object.freeze({ signature, authentication, encryption });
    },

    publicKeyFromCertificate(certificateDer) {
      return bankCertificatePublicKey(certificateDer);
    },
  };
};
