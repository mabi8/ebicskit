/** Tree builders and readers of the XML codec. Trees are frozen; builders make new ones. */
import {
  NS,
  type XmlAttribute,
  type XmlDocument,
  type XmlElement,
  type XmlElementInit,
  type XmlNamespaceDeclaration,
  type XmlNode,
} from "../internal/contracts.js";
import { assertXmlChars, splitQName } from "./chars.js";

export function makeDocument(root: XmlElement): XmlDocument {
  return Object.freeze({ type: "document", children: Object.freeze([root]), root });
}

export function makeElement(name: string, init: XmlElementInit = {}): XmlElement {
  const q = splitQName(name);
  if (!q) throw new Error(`xml: bad element name ${JSON.stringify(name)}`);
  if (q.prefix === "xmlns") throw new Error("xml: element names cannot use the xmlns prefix");

  const namespaces: XmlNamespaceDeclaration[] = [];
  const declared = new Map<string, string>();
  for (const d of init.namespaces ?? []) {
    const key = d.prefix ?? "";
    if (d.prefix !== null && (splitQName(d.prefix)?.prefix !== null || d.prefix === "xmlns" || d.prefix === "xml")) {
      throw new Error(`xml: bad namespace prefix ${JSON.stringify(d.prefix)}`);
    }
    if (d.prefix !== null && d.uri === "") throw new Error("xml: a prefixed namespace cannot be undeclared");
    if (d.uri === NS.XML || d.uri === NS.XMLNS) throw new Error("xml: reserved namespace URI");
    if (declared.has(key)) throw new Error(`xml: namespace prefix ${JSON.stringify(d.prefix)} declared twice`);
    assertXmlChars(d.uri, "a namespace URI");
    declared.set(key, d.uri);
    namespaces.push(Object.freeze({ prefix: d.prefix, uri: d.uri }));
  }

  let namespaceUri: string | null;
  if (init.namespaceUri !== undefined) {
    namespaceUri = init.namespaceUri === "" ? null : init.namespaceUri;
  } else if (q.prefix === null) {
    const d = declared.get("") ?? "";
    namespaceUri = d === "" ? null : d;
  } else if (q.prefix === "xml") {
    namespaceUri = NS.XML;
  } else {
    const u = declared.get(q.prefix);
    if (u === undefined) throw new Error(`xml: prefix ${q.prefix} needs a namespaceUri or a declaration`);
    namespaceUri = u;
  }

  const attributes: XmlAttribute[] = [];
  const expanded = new Set<string>();
  for (const [an, value] of Object.entries(init.attributes ?? {})) {
    if (an === "xmlns" || an.startsWith("xmlns:")) throw new Error("xml: declare namespaces with init.namespaces, not as attributes");
    const aq = splitQName(an);
    if (!aq) throw new Error(`xml: bad attribute name ${JSON.stringify(an)}`);
    let ns: string | null = null;
    if (aq.prefix === "xml") ns = NS.XML;
    else if (aq.prefix !== null) {
      const u = declared.get(aq.prefix);
      if (u === undefined) throw new Error(`xml: attribute prefix ${aq.prefix} is not declared on this element`);
      ns = u;
    }
    const key = `${ns ?? ""}\u0000${aq.localName}`;
    if (expanded.has(key)) throw new Error(`xml: duplicate attribute ${an}`);
    expanded.add(key);
    attributes.push(Object.freeze({ prefix: aq.prefix, localName: aq.localName, namespaceUri: ns, value }));
  }

  const children: XmlNode[] = [];
  for (const c of init.children ?? []) {
    if (c === null || c === undefined || c === false) continue;
    if (typeof c === "string") {
      if (c !== "") children.push(Object.freeze({ type: "text", value: c }));
    } else {
      children.push(c);
    }
  }

  return Object.freeze({
    type: "element",
    prefix: q.prefix,
    localName: q.localName,
    namespaceUri,
    attributes: Object.freeze(attributes),
    namespaces: Object.freeze(namespaces),
    children: Object.freeze(children),
  });
}

export function withChild(element: XmlElement, child: XmlNode, index?: number): XmlElement {
  const children = [...element.children];
  const at = index ?? children.length;
  if (!Number.isInteger(at) || at < 0 || at > children.length) {
    throw new RangeError(`xml: child index ${at} outside 0..${children.length}`);
  }
  children.splice(at, 0, child);
  return Object.freeze({ ...element, children: Object.freeze(children) });
}

const matches = (n: XmlNode, ns: string | null, local: string): n is XmlElement =>
  n.type === "element" && n.localName === local && n.namespaceUri === ns;

export function child(element: XmlElement, ns: string | null, local: string): XmlElement | null {
  for (const c of element.children) if (matches(c, ns, local)) return c;
  return null;
}

export function children(element: XmlElement, ns: string | null, local: string): XmlElement[] {
  return element.children.filter((c): c is XmlElement => matches(c, ns, local));
}

export function path(element: XmlElement, ns: string | null, locals: readonly string[]): XmlElement | null {
  let cur: XmlElement | null = element;
  for (const l of locals) {
    cur = child(cur, ns, l);
    if (!cur) return null;
  }
  return cur;
}

export function text(element: XmlElement): string {
  const parts: string[] = [];
  const stack: XmlNode[][] = [[...element.children].reverse()];
  // Iterative: built trees have no depth limit.
  for (let top = stack.at(-1); top; top = stack.at(-1)) {
    const n = top.pop();
    if (n === undefined) {
      stack.pop();
      continue;
    }
    if (n.type === "text") parts.push(n.value);
    else if (n.type === "element") stack.push([...n.children].reverse());
  }
  return parts.join("");
}

export function attribute(element: XmlElement, ns: string | null, local: string): string | null {
  for (const a of element.attributes) if (a.localName === local && a.namespaceUri === ns) return a.value;
  return null;
}
