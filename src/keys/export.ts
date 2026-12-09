/**
 * PKCS#8 / SPKI / X.509 export of an open keyring: the exact inverse of
 * {@link KeyStore.importKeyring}. `importKeyring({ passphrase, ...exportKeyring(k) })` rebuilds
 * the same subscriber keys, certificates, binding and INI / HIA state.
 *
 * Internal to the library: not exported from the package entry, and not (yet) on the
 * {@link KeyStore} contract — whether and how private keys leave a keyring publicly is a P0
 * contracts decision (`Keyring` promises "no getter" for private keys). The output holds private
 * keys unencrypted; a caller that writes it anywhere is responsible for protecting it.
 *
 * Bank keys export as public key (SPKI) plus certificate where one is held, whether pending or
 * activated. They re-import as **pending**: activation is never carried across, so the letter's
 * hashes must be typed again.
 */
import type { KeyObject } from "node:crypto";
import { ClientError } from "../errors.js";
import { isInternalKeyring, keyringInternals, type BankKeyRecord, type BankKeySet, type SubscriberKeyRecord } from "../internal/contracts.js";
import type { ImportedBankKey, ImportedKey, ImportKeyringOptions, Keyring } from "../types.js";
import { pkcs8Der, spkiDer } from "./material.js";

/** `"pem"` (default): PEM text. `"der"`: DER bytes. */
export type KeyExportFormat = "pem" | "der";

export interface ExportKeyringOptions {
  readonly format?: KeyExportFormat;
}

/** What {@link exportKeyring} returns: {@link ImportKeyringOptions} without the passphrase. */
export type ExportedKeyring = Omit<ImportKeyringOptions, "passphrase">;

// PEM labels, built from parts so this file is not itself mistaken for a key by the provenance check.
const label = (...words: string[]): string => words.join(" ");
const PEM_PKCS8 = label("PRIVATE", "KEY");
const PEM_SPKI = label("PUBLIC", "KEY");
const PEM_CERT = "CERTIFICATE";

/** RFC 7468 PEM: base64 in 64-character lines. */
function pem(lbl: string, der: Uint8Array): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${lbl}-----\n${lines.join("\n")}\n-----END ${lbl}-----\n`;
}

export function exportKeyring(keyring: Keyring, options: ExportKeyringOptions = {}): ExportedKeyring {
  const format: unknown = options.format ?? "pem";
  if (format !== "pem" && format !== "der") {
    throw new ClientError("invalid_options", 'format must be "pem" or "der"', { sent: false });
  }
  if (!isInternalKeyring(keyring)) {
    throw new ClientError("invalid_options", "not a keyring made by this library", { sent: false });
  }
  const i = keyringInternals(keyring);
  if (i.signatureKeyKind?.() === "external") {
    // The format is ImportKeyringOptions, which needs three private keys; this keyring has two.
    throw new ClientError("keys_missing", "the keyring's signature key is external: there is no private signature key to export", { sent: false });
  }
  const sub = i.subscriberKeys();
  if (!sub) throw new ClientError("keys_missing", "the keyring holds no subscriber keys to export", { sent: false });

  const out = (lbl: string, der: Uint8Array): string | Uint8Array => (format === "pem" ? pem(lbl, der) : new Uint8Array(der));
  const privateKey = (k: KeyObject): string | Uint8Array => {
    const der = pkcs8Der(k);
    try {
      return out(PEM_PKCS8, der);
    } finally {
      der.fill(0);
    }
  };
  const subscriberKey = (r: SubscriberKeyRecord): ImportedKey =>
    Object.freeze(r.certificate ? { privateKey: privateKey(r.privateKey), certificate: out(PEM_CERT, r.certificate) } : { privateKey: privateKey(r.privateKey) });
  const bankKey = (r: BankKeyRecord): ImportedBankKey =>
    Object.freeze(
      r.certificate
        ? { publicKey: out(PEM_SPKI, spkiDer(r.publicKey)), certificate: out(PEM_CERT, r.certificate) }
        : { publicKey: out(PEM_SPKI, spkiDer(r.publicKey)) },
    );

  const status = i.bankKeysStatus();
  const bankSet: BankKeySet | null = status === "activated" ? i.activatedBankKeys() : status === "pending" ? i.pendingBankKeys() : null;
  const { iniSentAt, hiaSentAt } = i.initialisation();
  const binding = i.binding();

  return Object.freeze({
    subscriber: Object.freeze({
      signature: subscriberKey(sub.signature),
      authentication: subscriberKey(sub.authentication),
      encryption: subscriberKey(sub.encryption),
    }),
    ...(bankSet ? { bank: Object.freeze({ authentication: bankKey(bankSet.authentication), encryption: bankKey(bankSet.encryption) }) } : {}),
    // importKeyring's `initialised` is one flag for both: only true when both were accepted.
    initialised: iniSentAt !== null && hiaSentAt !== null,
    ...(binding ? { binding: { ...binding } } : {}),
  });
}
