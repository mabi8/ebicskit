/** Letter wording in de / en / fr. Plain strings; the layout lives in `render.ts`. */
import type { LetterLanguage } from "../types.js";

export interface LetterStrings {
  readonly iniTitle: string;
  readonly hiaTitle: string;
  readonly intro: (order: "INI" | "HIA") => string;
  readonly date: string;
  readonly host: string;
  readonly url: string;
  readonly partner: string;
  readonly user: string;
  readonly system: string;
  readonly protocol: string;
  readonly key: Readonly<Record<"signature" | "authentication" | "encryption", string>>;
  readonly version: string;
  readonly length: string;
  readonly bits: string;
  readonly exponent: string;
  readonly modulus: string;
  readonly hashKeyValue: string;
  readonly hashCertificate: string;
  readonly confirm: string;
  readonly place: string;
  readonly signer: string;
  readonly signature: string;
  /** `yyyy-mm-dd` -> the language's date. */
  readonly formatDate: (y: string, m: string, d: string) => string;
}

export const STRINGS: Readonly<Record<LetterLanguage, LetterStrings>> = {
  en: {
    iniTitle: "EBICS initialisation letter: signature key (INI)",
    hiaTitle: "EBICS initialisation letter: authentication and encryption keys (HIA)",
    intro: (o) =>
      `The public keys below were sent to the bank with the order ${o}. Please compare the hash values with the values your bank received and release the subscriber only if they are identical.`,
    date: "Date",
    host: "Host ID",
    url: "EBICS URL",
    partner: "Customer ID",
    user: "User ID",
    system: "System ID",
    protocol: "EBICS version",
    key: { signature: "Electronic signature key", authentication: "Authentication key", encryption: "Encryption key" },
    version: "Key version",
    length: "Key length",
    bits: "bits",
    exponent: "Exponent (hexadecimal)",
    modulus: "Modulus (hexadecimal)",
    hashKeyValue: "Hash of the public key (SHA-256, hexadecimal)",
    hashCertificate: "Hash of the certificate (SHA-256, hexadecimal)",
    confirm: "I confirm that the values above are the values of my public keys.",
    place: "Place, date",
    signer: "Name of the subscriber",
    signature: "Signature",
    formatDate: (y, m, d) => `${y}-${m}-${d}`,
  },
  de: {
    iniTitle: "EBICS-Initialisierungsbrief: Signaturschlüssel (INI)",
    hiaTitle: "EBICS-Initialisierungsbrief: Authentifikations- und Verschlüsselungsschlüssel (HIA)",
    intro: (o) =>
      `Die folgenden öffentlichen Schlüssel wurden mit dem Auftrag ${o} an die Bank übermittelt. Bitte vergleichen Sie die Hashwerte mit den bei der Bank eingegangenen Werten und geben Sie den Teilnehmer nur frei, wenn sie übereinstimmen.`,
    date: "Datum",
    host: "Host-ID",
    url: "EBICS-URL",
    partner: "Kunden-ID",
    user: "Teilnehmer-ID",
    system: "System-ID",
    protocol: "EBICS-Version",
    key: { signature: "Schlüssel der elektronischen Unterschrift", authentication: "Authentifikationsschlüssel", encryption: "Verschlüsselungsschlüssel" },
    version: "Schlüsselversion",
    length: "Schlüssellänge",
    bits: "Bit",
    exponent: "Exponent (hexadezimal)",
    modulus: "Modulus (hexadezimal)",
    hashKeyValue: "Hashwert des öffentlichen Schlüssels (SHA-256, hexadezimal)",
    hashCertificate: "Hashwert des Zertifikats (SHA-256, hexadezimal)",
    confirm: "Ich bestätige, dass die obigen Werte die Werte meiner öffentlichen Schlüssel sind.",
    place: "Ort, Datum",
    signer: "Name des Teilnehmers",
    signature: "Unterschrift",
    formatDate: (y, m, d) => `${d}.${m}.${y}`,
  },
  fr: {
    iniTitle: "Lettre d'initialisation EBICS : clé de signature (INI)",
    hiaTitle: "Lettre d'initialisation EBICS : clés d'authentification et de chiffrement (HIA)",
    intro: (o) =>
      `Les clés publiques ci-dessous ont été transmises à la banque avec l'ordre ${o}. Veuillez comparer les valeurs de hachage avec celles reçues par votre banque et ne débloquer l'abonné que si elles sont identiques.`,
    date: "Date",
    host: "ID de l'hôte",
    url: "URL EBICS",
    partner: "ID client",
    user: "ID utilisateur",
    system: "ID système",
    protocol: "Version EBICS",
    key: { signature: "Clé de signature électronique", authentication: "Clé d'authentification", encryption: "Clé de chiffrement" },
    version: "Version de la clé",
    length: "Longueur de la clé",
    bits: "bits",
    exponent: "Exposant (hexadécimal)",
    modulus: "Module (hexadécimal)",
    hashKeyValue: "Valeur de hachage de la clé publique (SHA-256, hexadécimal)",
    hashCertificate: "Valeur de hachage du certificat (SHA-256, hexadécimal)",
    confirm: "Je confirme que les valeurs ci-dessus sont celles de mes clés publiques.",
    place: "Lieu, date",
    signer: "Nom de l'abonné",
    signature: "Signature",
    formatDate: (y, m, d) => `${d}/${m}/${y}`,
  },
};
