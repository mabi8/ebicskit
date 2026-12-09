/**
 * Self-signed X.509 v3 certificates for the subscriber's keys (RFC 5280), signed
 * sha256WithRSAEncryption with the key itself.
 *
 * Extensions:
 * - `basicConstraints` cA = FALSE (non-critical);
 * - `keyUsage` (critical), by key version — A006: nonRepudiation, X002: digitalSignature,
 *   E002: keyEncipherment. The mapping follows ebics-client-php `src/Models/X509/X509Generator.php`
 *   (MIT, pinned commit in PROVENANCE.md); the encoding is written here from RFC 5280;
 * - `subjectKeyIdentifier` / `authorityKeyIdentifier`: SHA-1 over the subjectPublicKey bits
 *   (RFC 5280 4.2.1.2, method 1).
 *
 * One encoder, two ways to sign it: {@link certificateTbs} builds the `TBSCertificate`;
 * {@link selfSignedCertificate} signs it here with a private key the library holds (X002 / E002,
 * and A006 of a version-1 keyring), while an external A006 key's signer signs the same bytes
 * outside the library and {@link assembleCertificate} adds the signature (F2,
 * `external-certificate.ts`). {@link readTbs} takes apart a TBS this module wrote, so that F2 can
 * refuse any other by re-encoding and comparing bytes.
 */
import { createHash, createPublicKey, sign, type KeyObject } from "node:crypto";
import type { CertificateSubject, KeyVersion } from "../types.js";
import {
  bitStringBytes,
  boolean,
  directoryString,
  explicit,
  implicitPrimitive,
  namedBits,
  nullValue,
  octetString,
  oid,
  printableString,
  readChildren,
  readWhole,
  readX509Time,
  DER_TAG,
  sequence,
  set,
  smallInteger,
  unsignedInteger,
  x509Time,
} from "./der.js";

const OID = {
  sha256WithRSAEncryption: "1.2.840.113549.1.1.11",
  countryName: "2.5.4.6",
  organizationName: "2.5.4.10",
  commonName: "2.5.4.3",
  subjectKeyIdentifier: "2.5.29.14",
  keyUsage: "2.5.29.15",
  basicConstraints: "2.5.29.19",
  authorityKeyIdentifier: "2.5.29.35",
} as const;

/** KeyUsage bit numbers (RFC 5280 4.2.1.3). */
const KEY_USAGE_BITS: Readonly<Record<KeyVersion, readonly number[]>> = {
  A006: [1], // nonRepudiation (contentCommitment)
  X002: [0], // digitalSignature
  E002: [2], // keyEncipherment
};

const MAX_NAME = 64; // ub-common-name / ub-organization-name (RFC 5280 appendix A)
const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;

/** Why a subject is unusable, or `null`. */
export function subjectProblem(subject: CertificateSubject): string | null {
  const field = (name: string, v: unknown, required: boolean): string | null => {
    if (v === undefined && !required) return null;
    if (typeof v !== "string" || v.length === 0) return `${name} must be a non-empty string`;
    if (!PRINTABLE_ASCII.test(v)) return `${name} must be printable ASCII`;
    if (v.length > MAX_NAME) return `${name} must be at most ${MAX_NAME} characters`;
    return null;
  };
  if (typeof subject !== "object") return "subject must be an object";
  const p = field("subject.commonName", subject.commonName, true) ?? field("subject.organization", subject.organization, false);
  if (p) return p;
  if (subject.country !== undefined && (typeof subject.country !== "string" || !/^[A-Za-z]{2}$/.test(subject.country))) {
    return "subject.country must be two letters";
  }
  return null;
}

function name(subject: CertificateSubject): Uint8Array {
  const rdn = (type: string, value: Uint8Array): Uint8Array => set(sequence(oid(type), value));
  const rdns: Uint8Array[] = [];
  if (subject.country !== undefined) rdns.push(rdn(OID.countryName, printableString(subject.country.toUpperCase())));
  if (subject.organization !== undefined) rdns.push(rdn(OID.organizationName, directoryString(subject.organization)));
  rdns.push(rdn(OID.commonName, directoryString(subject.commonName)));
  return sequence(...rdns);
}

const extension = (id: string, critical: boolean, value: Uint8Array): Uint8Array =>
  critical ? sequence(oid(id), boolean(true), octetString(value)) : sequence(oid(id), octetString(value));

/** Input of {@link certificateTbs}: everything but a private key. */
export interface TbsInput {
  readonly version: KeyVersion;
  readonly publicKey: KeyObject;
  readonly subject: CertificateSubject;
  /** Start of validity; truncated to whole seconds. */
  readonly notBefore: Date;
  readonly validityDays: number;
  /** Serial number bytes (big-endian, 1..20); a copy is made positive and non-zero. The input is not changed. */
  readonly serial: Uint8Array;
}

/** Input of {@link selfSignedCertificate}. */
export interface SelfSignedInput extends TbsInput {
  readonly privateKey: KeyObject;
}

const ALGORITHM = (): Uint8Array => sequence(oid(OID.sha256WithRSAEncryption), nullValue());

/** The `TBSCertificate` DER (RFC 5280 4.1) of a self-signed certificate for `publicKey`. */
export function certificateTbs(input: TbsInput): Uint8Array {
  const problem = subjectProblem(input.subject);
  if (problem) throw new RangeError(problem);
  const start = new Date(Math.floor(input.notBefore.getTime() / 1000) * 1000);
  const end = new Date(start.getTime() + input.validityDays * 86_400_000);

  const serial = Uint8Array.from(input.serial);
  if (serial.length === 0 || serial.length > 20) throw new RangeError("serial must be 1..20 bytes");
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x40; // positive, minimal, non-zero (RFC 5280 4.1.2.2)

  const spki = input.publicKey.export({ type: "spki", format: "der" });
  // The subjectPublicKey BIT STRING content of an RSA key is its PKCS#1 RSAPublicKey DER.
  const rsaPublicKey = input.publicKey.export({ type: "pkcs1", format: "der" });
  const keyId = new Uint8Array(createHash("sha1").update(rsaPublicKey).digest());

  const dn = name(input.subject);
  const extensions = sequence(
    extension(OID.basicConstraints, false, sequence()),
    extension(OID.keyUsage, true, namedBits(KEY_USAGE_BITS[input.version])),
    extension(OID.subjectKeyIdentifier, false, octetString(keyId)),
    extension(OID.authorityKeyIdentifier, false, sequence(implicitPrimitive(0, keyId))),
  );
  return sequence(
    explicit(0, smallInteger(2)), // v3
    unsignedInteger(serial),
    ALGORITHM(),
    dn,
    sequence(x509Time(start), x509Time(end)),
    dn,
    new Uint8Array(spki),
    explicit(3, extensions),
  );
}

/** The certificate DER: `SEQUENCE { tbs, sha256WithRSAEncryption, BIT STRING signature }`. No check here. */
export function assembleCertificate(tbs: Uint8Array, signature: Uint8Array): Uint8Array {
  return sequence(tbs, ALGORITHM(), bitStringBytes(signature));
}

/** Builds and signs the certificate; returns its DER. */
export function selfSignedCertificate(input: SelfSignedInput): Uint8Array {
  const tbs = certificateTbs(input);
  const signature = sign("sha256", tbs, input.privateKey); // RSASSA-PKCS1-v1_5 for an RSA key
  return assembleCertificate(tbs, new Uint8Array(signature));
}

const NAME_OIDS: readonly [keyof CertificateSubject, string][] = [
  ["country", OID.countryName],
  ["organization", OID.organizationName],
  ["commonName", OID.commonName],
];

/**
 * Takes apart a TBS in the shape {@link certificateTbs} writes and returns the input that would
 * make it — **without** the key version (the caller states it) and without checking that the
 * bytes are canonical: the caller re-encodes the result and compares. Throws `RangeError` for
 * anything else (an unreadable structure, a subject attribute this module never writes, a
 * validity that is not whole days, a key that node cannot read).
 */
export function readTbs(tbs: Uint8Array): Omit<TbsInput, "version"> {
  const outer = readWhole(tbs);
  if (outer.tag !== DER_TAG.SEQUENCE) throw new RangeError("tbs: not a SEQUENCE");
  const f = readChildren(outer.content, 8);
  const [, serial, , , validity, subjectName, spki] = f;
  if (f.length !== 8 || !serial || !validity || !subjectName || !spki) throw new RangeError("tbs: not 8 fields");
  if (serial.tag !== DER_TAG.INTEGER || validity.tag !== DER_TAG.SEQUENCE || subjectName.tag !== DER_TAG.SEQUENCE || spki.tag !== DER_TAG.SEQUENCE) {
    throw new RangeError("tbs: unexpected field types");
  }

  const times = readChildren(validity.content, 2);
  if (times.length !== 2 || !times[0] || !times[1]) throw new RangeError("tbs: validity");
  const notBefore = readX509Time(times[0]);
  const ms = readX509Time(times[1]).getTime() - notBefore.getTime();
  const validityDays = ms / 86_400_000;
  if (!Number.isInteger(validityDays) || validityDays < 1) throw new RangeError("tbs: validity is not whole days");

  const subject: { commonName?: string; organization?: string; country?: string } = {};
  for (const rdn of readChildren(subjectName.content, 3)) {
    if (rdn.tag !== DER_TAG.SET) throw new RangeError("tbs: subject");
    const atv = readWhole(rdn.content);
    const [type, value] = atv.tag === DER_TAG.SEQUENCE ? readChildren(atv.content, 2) : [];
    if (!type || !value) throw new RangeError("tbs: subject");
    const entry = NAME_OIDS.find(([, id]) => Buffer.from(oid(id)).equals(Buffer.from(type.raw)));
    if (!entry || subject[entry[0]] !== undefined) throw new RangeError("tbs: subject attribute");
    subject[entry[0]] = new TextDecoder("utf-8", { fatal: true }).decode(value.content);
  }
  if (subject.commonName === undefined) throw new RangeError("tbs: no common name");

  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: Buffer.from(spki.raw), format: "der", type: "spki" });
  } catch {
    throw new RangeError("tbs: subjectPublicKeyInfo unreadable");
  }
  return { publicKey, subject: subject as CertificateSubject, notBefore, validityDays, serial: Uint8Array.from(serial.content) };
}
