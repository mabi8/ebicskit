/**
 * Character classes and escaping (XML 1.0 Fifth Edition § 2.2–2.3, Namespaces in XML 1.0 § 3,
 * Canonical XML 1.0 § 2.3). Written from the W3C recommendations.
 */
import { XmlSyntaxError } from "../internal/contracts.js";

const NAME_START =
  "A-Z_a-z\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u02FF\\u0370-\\u037D\\u037F-\\u1FFF\\u200C-\\u200D" +
  "\\u2070-\\u218F\\u2C00-\\u2FEF\\u3001-\\uD7FF\\uF900-\\uFDCF\\uFDF0-\\uFFFD\\u{10000}-\\u{EFFFF}";
const NAME_CHAR = `${NAME_START}\\-.0-9\\u00B7\\u0300-\\u036F\\u203F-\\u2040`;

// U+200C / U+200D (ZWNJ, ZWJ) are NameStartChars by the XML grammar, listed as a range on purpose.
/* eslint-disable no-misleading-character-class */
/** An NCName (a Name without colons). */
export const NCNAME = `[${NAME_START}][${NAME_CHAR}]*`;
/** A Name as the XML grammar reads it (colons allowed; namespace rules are checked afterwards). */
export const NAME_STICKY = new RegExp(`[:${NAME_START}][:${NAME_CHAR}]*`, "uy");
const NCNAME_FULL = new RegExp(`^${NCNAME}$`, "u");
/* eslint-enable no-misleading-character-class */

/** Any character outside the XML 1.0 `Char` production (lone surrogates included). */
export const NOT_CHAR = /[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;

export function isNcName(s: string): boolean {
  return NCNAME_FULL.test(s);
}

export function isXmlChar(cp: number): boolean {
  return (
    cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd) || (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

/** Splits a QName; returns null if it is not `NCName` or `NCName:NCName`. */
export function splitQName(qname: string): { prefix: string | null; localName: string } | null {
  const i = qname.indexOf(":");
  if (i < 0) return isNcName(qname) ? { prefix: null, localName: qname } : null;
  const prefix = qname.slice(0, i);
  const localName = qname.slice(i + 1);
  return isNcName(prefix) && isNcName(localName) ? { prefix, localName } : null;
}

/** Text node escaping of C14N 1.0 § 2.3: `&` `<` `>` and CR. */
export function escapeText(s: string): string {
  if (!/[&<>\r]/.test(s)) return s;
  return s.replace(/[&<>\r]/g, (c) => (c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : "&#xD;"));
}

/** Attribute value escaping of C14N 1.0 § 2.3: `&` `<` `"` TAB LF CR. */
export function escapeAttribute(s: string): string {
  if (!/[&<"\t\n\r]/.test(s)) return s;
  return s.replace(/[&<"\t\n\r]/g, (c) =>
    c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === '"' ? "&quot;" : c === "\t" ? "&#x9;" : c === "\n" ? "&#xA;" : "&#xD;",
  );
}

/** Compares two strings by Unicode code point (UTF-16 code-unit order differs above U+E000). */
export function compareCodePoints(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    // A surrogate (D800–DFFF) encodes a code point above FFFF, which sorts after every BMP one.
    const xs = x >= 0xd800 && x <= 0xdfff;
    const ys = y >= 0xd800 && y <= 0xdfff;
    if (xs !== ys) return xs ? 1 : -1;
    return x - y;
  }
  return a.length - b.length;
}

/**
 * Fails if `s` holds a character no XML document can carry. Used on output built by callers,
 * where it is a bug: a plain `Error`, not an `XmlSyntaxError`.
 */
export function assertXmlChars(s: string, what: string): void {
  if (NOT_CHAR.test(s)) throw new Error(`xml: ${what} contains a character XML cannot represent`);
}

/** The relative-URI test of C14N 1.0 § 2.1 / libxml2: a namespace URI needs a scheme. */
export function assertAbsoluteNamespace(uri: string): void {
  if (uri !== "" && !/^[A-Za-z][A-Za-z0-9+.-]*:/.test(uri)) {
    throw new XmlSyntaxError("xml: C14N 1.0 refuses a relative namespace URI");
  }
}
