/**
 * Package B — XML + inclusive C14N 1.0.
 * Contract: {@link CreateXmlCodec} in `src/internal/contracts.ts`.
 *
 * Own code, no dependency: a strict parser that refuses every DTD (so nothing can declare, expand or
 * fetch an entity) and keeps namespace prefixes as written, Canonical XML 1.0 without comments over
 * the parsed or built tree, and a serialiser sharing C14N's escaping. Checked byte for byte against
 * libxml2 (through the oracle in test/oracle) by `src/xml/xml.test.ts`.
 *
 * Errors: malformed or refused input → `XmlSyntaxError` (a reader of bank data turns it into a
 * `VerificationError`); so is a relative namespace URI met by `canonicalize`, which C14N 1.0 cannot
 * process. A tree whose prefixes do not resolve to the namespaces its nodes carry, or that holds a
 * character XML cannot represent, is a bug in whoever built it: a plain `Error`.
 */
import type { CreateXmlCodec, XmlCodec } from "../internal/contracts.js";
import { canonicalizeToString, serializeToString } from "./c14n.js";
import { parseXml } from "./parse.js";
import { attribute, child, children, makeDocument, makeElement, path, text, withChild } from "./tree.js";

const encode = (s: string): Uint8Array => Buffer.from(s, "utf8");

/** Creates the XML codec (parse, serialize, canonicalize, tree helpers). */
export const createXmlCodec: CreateXmlCodec = () => {
  const codec: XmlCodec = {
    parse: parseXml,
    serialize: (node, options) => encode(serializeToString(node, options?.declaration ?? node.type === "document")),
    canonicalize: (document, options) => encode(canonicalizeToString(document, options)),
    document: makeDocument,
    element: makeElement,
    withChild,
    child,
    children,
    path,
    text,
    attribute,
  };
  return Object.freeze(codec);
};
