/**
 * The mock bank's own XML: a small namespace-aware parser, a serializer for the documents the bank
 * builds, and inclusive Canonical XML 1.0 (W3C REC-xml-c14n-20010315, without comments) for the
 * two node-sets EBICS signs: `//*[@authenticate='true']` and a single element (`ds:SignedInfo`).
 *
 * Written for the mock bank only and independently of `src/xml`: the bank must not share code
 * with the client it tests, so that one bug cannot make both sides agree. Sources: W3C XML 1.0
 * (5th ed.), Namespaces in XML 1.0, Canonical XML 1.0. It reads what EBICS requests contain and
 * refuses what they never contain (a DTD).
 */

export const XML_NS = "http://www.w3.org/XML/1998/namespace";

export interface Element {
  readonly type: "element";
  /** Qualified name as written. */
  name: string;
  prefix: string;
  local: string;
  /** Resolved namespace URI, `""` for none. */
  ns: string;
  /** Namespace declarations made on this element: prefix (`""` = default) → URI. */
  nsDecls: Map<string, string>;
  /** Ordinary attributes in document order (no `xmlns` ones). */
  attrs: Attr[];
  children: Node[];
  parent: Element | null;
}
export interface Attr {
  name: string;
  prefix: string;
  local: string;
  ns: string;
  value: string;
}
export interface Text {
  readonly type: "text";
  value: string;
}
export interface Comment {
  readonly type: "comment";
  value: string;
}
export interface Pi {
  readonly type: "pi";
  target: string;
  data: string;
}
export type Node = Element | Text | Comment | Pi;

export interface Document {
  /** Top-level nodes (PIs and comments around the root, and the root). */
  readonly children: Node[];
  readonly root: Element;
}

export class XmlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "XmlError";
  }
}

const NAME_START = /[A-Za-z_:À-￿]/;
const NAME_CHAR = /[A-Za-z0-9_:.\-·À-￿]/;

function decodeEntities(s: string): string {
  if (/&(?!(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);)/.test(s)) throw new XmlError("bare &");
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);/g, (m, ref: string) => {
    if (ref.startsWith("#x")) return String.fromCodePoint(parseInt(ref.slice(2), 16));
    if (ref.startsWith("#")) return String.fromCodePoint(parseInt(ref.slice(1), 10));
    switch (ref) {
      case "lt": return "<";
      case "gt": return ">";
      case "amp": return "&";
      case "quot": return '"';
      case "apos": return "'";
      default: throw new XmlError(`unknown entity ${m}`);
    }
  });
}

/** Parses a complete document. Throws {@link XmlError} on anything not well-formed. */
export function parse(input: string | Uint8Array): Document {
  let src = typeof input === "string" ? input : new TextDecoder("utf-8", { fatal: true }).decode(input);
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
  // XML 1.0 § 2.11: line ends are normalised before parsing.
  src = src.replace(/\r\n?/g, "\n");
  let i = 0;
  const top: Node[] = [];
  let root: Element | null = null;
  const stack: Element[] = [];

  const fail = (what: string): never => {
    throw new XmlError(`${what} at offset ${i}`);
  };
  const readName = (): string => {
    const start = i;
    if (!NAME_START.test(src.charAt(i))) fail("name expected");
    i++;
    while (i < src.length && NAME_CHAR.test(src.charAt(i))) i++;
    return src.slice(start, i);
  };
  const skipWs = (): void => {
    while (i < src.length && /[ \t\n]/.test(src.charAt(i))) i++;
  };
  const append = (n: Node): void => {
    const parent = stack[stack.length - 1];
    if (parent) {
      parent.children.push(n);
    } else if (n.type === "text") {
      if (n.value.trim() !== "") fail("text outside the root element");
    } else {
      top.push(n);
    }
  };
  const lookupNs = (el: Element, prefix: string): string | undefined => {
    if (prefix === "xml") return XML_NS;
    for (let e: Element | null = el; e; e = e.parent) {
      const v = e.nsDecls.get(prefix);
      if (v !== undefined) return v;
    }
    return prefix === "" ? "" : undefined;
  };

  while (i < src.length) {
    if (src.startsWith("<?", i)) {
      const end = src.indexOf("?>", i);
      if (end < 0) fail("unterminated PI");
      const body = src.slice(i + 2, end);
      const m = /^([^\s?]+)\s*([\s\S]*)$/.exec(body);
      if (!m) fail("bad PI");
      const target = m?.[1] ?? "";
      if (target.toLowerCase() === "xml") {
        if (i !== 0 || stack.length > 0 || top.length > 0) fail("misplaced XML declaration");
      } else {
        append({ type: "pi", target, data: m?.[2] ?? "" });
      }
      i = end + 2;
    } else if (src.startsWith("<!--", i)) {
      const end = src.indexOf("-->", i + 4);
      if (end < 0) fail("unterminated comment");
      append({ type: "comment", value: src.slice(i + 4, end) });
      i = end + 3;
    } else if (src.startsWith("<![CDATA[", i)) {
      if (stack.length === 0) fail("CDATA outside the root element");
      const end = src.indexOf("]]>", i);
      if (end < 0) fail("unterminated CDATA");
      append({ type: "text", value: src.slice(i + 9, end) });
      i = end + 3;
    } else if (src.startsWith("<!", i)) {
      fail("DTDs and declarations are not accepted");
    } else if (src.startsWith("</", i)) {
      i += 2;
      const name = readName();
      skipWs();
      if (src.charAt(i) !== ">") fail("> expected");
      i++;
      const open = stack.pop();
      if (open?.name !== name) fail(`mismatched end tag </${name}>`);
    } else if (src.charAt(i) === "<") {
      i++;
      const name = readName();
      const raw: [string, string][] = [];
      for (;;) {
        const before = i;
        skipWs();
        const c = src.charAt(i);
        if (c === ">" || c === "/") break;
        if (i === before) fail("whitespace expected before attribute");
        const an = readName();
        skipWs();
        if (src.charAt(i) !== "=") fail("= expected");
        i++;
        skipWs();
        const q = src.charAt(i);
        if (q !== '"' && q !== "'") fail("quote expected");
        const end = src.indexOf(q, i + 1);
        if (end < 0) fail("unterminated attribute value");
        const rawValue = src.slice(i + 1, end);
        if (rawValue.includes("<")) fail("< in attribute value");
        // § 3.3.3: literal whitespace characters become spaces; character references survive.
        raw.push([an, decodeEntities(rawValue.replace(/[\t\n]/g, " "))]);
        i = end + 1;
      }
      const selfClose = src.charAt(i) === "/";
      if (selfClose) {
        i++;
        if (src.charAt(i) !== ">") fail("> expected");
      }
      i++;
      const parent = stack[stack.length - 1] ?? null;
      const el: Element = { type: "element", name, prefix: "", local: name, ns: "", nsDecls: new Map(), attrs: [], children: [], parent };
      const seen = new Set<string>();
      for (const [an, v] of raw) {
        if (seen.has(an)) fail(`duplicate attribute ${an}`);
        seen.add(an);
        if (an === "xmlns") el.nsDecls.set("", v);
        else if (an.startsWith("xmlns:")) el.nsDecls.set(an.slice(6), v);
      }
      const [p, l] = splitName(name);
      el.prefix = p;
      el.local = l;
      const ens = lookupNs(el, p);
      if (ens === undefined) fail(`undeclared prefix ${p}`);
      el.ns = ens ?? "";
      for (const [an, v] of raw) {
        if (an === "xmlns" || an.startsWith("xmlns:")) continue;
        const [ap, al] = splitName(an);
        const ans = ap === "" ? "" : lookupNs(el, ap);
        if (ans === undefined) fail(`undeclared prefix ${ap}`);
        el.attrs.push({ name: an, prefix: ap, local: al, ns: ans ?? "", value: v });
      }
      if (parent === null) {
        if (root) fail("second root element");
        root = el;
        top.push(el);
      } else {
        parent.children.push(el);
      }
      if (!selfClose) stack.push(el);
    } else {
      const next = src.indexOf("<", i);
      const end = next < 0 ? src.length : next;
      const raw = src.slice(i, end);
      if (raw.includes("]]>")) fail("]]> in text");
      append({ type: "text", value: decodeEntities(raw) });
      i = end;
    }
  }
  if (stack.length > 0) fail("unclosed element");
  if (!root) throw new XmlError("no root element");
  return { children: top, root };
}

function splitName(name: string): [string, string] {
  const at = name.indexOf(":");
  return at < 0 ? ["", name] : [name.slice(0, at), name.slice(at + 1)];
}

// ---------------------------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------------------------

export function elements(el: Element): Element[] {
  return el.children.filter((c): c is Element => c.type === "element");
}

/** First child element with this local name (any namespace unless given). */
export function child(el: Element | undefined, local: string, ns?: string): Element | undefined {
  if (!el) return undefined;
  return elements(el).find((c) => c.local === local && (ns === undefined || c.ns === ns));
}

/** Follows a path of local names. */
export function path(el: Element | undefined, ...locals: string[]): Element | undefined {
  let cur = el;
  for (const l of locals) cur = child(cur, l);
  return cur;
}

export function textOf(el: Element | undefined): string | undefined {
  if (!el) return undefined;
  let s = "";
  for (const c of el.children) {
    if (c.type === "text") s += c.value;
    else if (c.type === "element") s += textOf(c) ?? "";
  }
  return s;
}

export function attr(el: Element | undefined, local: string): string | undefined {
  return el?.attrs.find((a) => a.local === local && a.ns === "")?.value;
}

export function descendants(el: Element): Element[] {
  const out: Element[] = [];
  const walk = (e: Element): void => {
    for (const c of elements(e)) {
      out.push(c);
      walk(c);
    }
  };
  walk(el);
  return out;
}

export function remove(el: Element): void {
  const p = el.parent;
  if (!p) throw new Error("cannot remove the root");
  p.children = p.children.filter((c) => c !== el);
}

export function setText(el: Element, value: string): void {
  el.children = [{ type: "text", value }];
}

// ---------------------------------------------------------------------------------------------
// Building and serializing
// ---------------------------------------------------------------------------------------------

/** A builder spec: `[qname, attributes, ...children]`; strings are text. */
export type Spec = readonly [string, Readonly<Record<string, string | undefined>>, ...(Spec | string | null | undefined | false)[]];

/**
 * Builds an element tree from a spec. Namespaces are declared with `xmlns` / `xmlns:p` attributes
 * in the spec, exactly as they will be serialized.
 */
export function build(spec: Spec, parent: Element | null = null): Element {
  const [name, attrs, ...kids] = spec;
  const [p, l] = splitName(name);
  const el: Element = { type: "element", name, prefix: p, local: l, ns: "", nsDecls: new Map(), attrs: [], children: [], parent };
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined) continue;
    if (k === "xmlns") el.nsDecls.set("", v);
    else if (k.startsWith("xmlns:")) el.nsDecls.set(k.slice(6), v);
  }
  const lookup = (prefix: string): string => {
    if (prefix === "xml") return XML_NS;
    for (let e: Element | null = el; e; e = e.parent) {
      const v = e.nsDecls.get(prefix);
      if (v !== undefined) return v;
    }
    if (prefix === "") return "";
    throw new Error(`undeclared prefix ${prefix} in built element ${name}`);
  };
  el.ns = lookup(p);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || k === "xmlns" || k.startsWith("xmlns:")) continue;
    const [ap, al] = splitName(k);
    el.attrs.push({ name: k, prefix: ap, local: al, ns: ap === "" ? "" : lookup(ap), value: v });
  }
  for (const k of kids) {
    if (k === null || k === undefined || k === false) continue;
    if (typeof k === "string") el.children.push({ type: "text", value: k });
    else el.children.push(build(k, el));
  }
  return el;
}

const escText = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#xD;");
const escAttr = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;").replace(/\t/g, "&#x9;").replace(/\n/g, "&#xA;").replace(/\r/g, "&#xD;");

/** Serializes as written (declarations where they were made, empty elements self-closed). */
export function serialize(el: Element, declaration = true): string {
  const out: string[] = declaration ? ['<?xml version="1.0" encoding="UTF-8"?>\n'] : [];
  const write = (e: Element): void => {
    out.push(`<${e.name}`);
    for (const [p, u] of e.nsDecls) out.push(p === "" ? ` xmlns="${escAttr(u)}"` : ` xmlns:${p}="${escAttr(u)}"`);
    for (const a of e.attrs) out.push(` ${a.name}="${escAttr(a.value)}"`);
    if (e.children.length === 0) {
      out.push("/>");
      return;
    }
    out.push(">");
    for (const c of e.children) {
      if (c.type === "element") write(c);
      else if (c.type === "text") out.push(escText(c.value));
      else if (c.type === "comment") out.push(`<!--${c.value}-->`);
      else out.push(`<?${c.target}${c.data ? ` ${c.data}` : ""}?>`);
    }
    out.push(`</${e.name}>`);
  };
  write(el);
  return out.join("");
}

// ---------------------------------------------------------------------------------------------
// Canonical XML 1.0 (inclusive, without comments)
// ---------------------------------------------------------------------------------------------

/** In-scope namespaces of an element, nearest declaration wins; `xml` is never listed. */
function inScope(el: Element | null): Map<string, string> {
  const m = new Map<string, string>();
  const chain: Element[] = [];
  for (let e = el; e; e = e.parent) chain.unshift(e);
  for (const e of chain) for (const [p, u] of e.nsDecls) m.set(p, u);
  return m;
}

function canonicalElement(el: Element, apex: boolean, out: string[]): void {
  const mine = inScope(el);
  const parents = apex ? new Map<string, string>() : inScope(el.parent);
  const decls: [string, string][] = [];
  for (const [p, u] of mine) {
    if (p === "" && u === "") {
      // xmlns="" only to undo a non-empty default of the nearest output ancestor.
      if (!apex && (parents.get("") ?? "") !== "") decls.push(["", ""]);
      continue;
    }
    if (parents.get(p) !== u) decls.push([p, u]);
  }
  decls.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const attrs = [...el.attrs];
  if (apex) {
    // Document subset: xml:* attributes are inherited from ancestors outside the node-set.
    const have = new Set(attrs.filter((a) => a.ns === XML_NS).map((a) => a.local));
    for (let e = el.parent; e; e = e.parent) {
      for (const a of e.attrs) {
        if (a.ns === XML_NS && !have.has(a.local)) {
          have.add(a.local);
          attrs.push(a);
        }
      }
    }
  }
  attrs.sort((a, b) => (a.ns !== b.ns ? (a.ns < b.ns ? -1 : 1) : a.local < b.local ? -1 : a.local > b.local ? 1 : 0));
  out.push(`<${el.name}`);
  for (const [p, u] of decls) out.push(p === "" ? ` xmlns="${escAttr(u)}"` : ` xmlns:${p}="${escAttr(u)}"`);
  for (const a of attrs) out.push(` ${a.name}="${escAttr(a.value)}"`);
  out.push(">");
  for (const c of el.children) {
    if (c.type === "element") canonicalElement(c, false, out);
    else if (c.type === "text") out.push(escText(c.value));
    else if (c.type === "pi") out.push(`<?${c.target}${c.data ? ` ${c.data}` : ""}?>`);
  }
  out.push(`</${el.name}>`);
}

/** C14N of one element and its subtree, in the context of its ancestors. */
export function c14nElement(el: Element): Uint8Array {
  const out: string[] = [];
  canonicalElement(el, true, out);
  return new TextEncoder().encode(out.join(""));
}

/** C14N of the EBICS node-set `//*[@authenticate='true']` (each with its subtree), in document order. */
export function c14nAuthenticated(doc: Document): Uint8Array {
  const out: string[] = [];
  const walk = (e: Element): void => {
    if (attr(e, "authenticate") === "true") {
      canonicalElement(e, true, out);
      return;
    }
    for (const c of elements(e)) walk(c);
  };
  walk(doc.root);
  return new TextEncoder().encode(out.join(""));
}

/** C14N of the whole document (comments removed, PIs around the root kept on their own lines). */
export function c14nDocument(doc: Document): Uint8Array {
  const out: string[] = [];
  const rootAt = doc.children.indexOf(doc.root);
  doc.children.forEach((n, idx) => {
    if (n.type === "element") canonicalElement(n, true, out);
    else if (n.type === "pi") {
      if (idx > rootAt) out.push("\n");
      out.push(`<?${n.target}${n.data ? ` ${n.data}` : ""}?>`);
      if (idx < rootAt) out.push("\n");
    }
  });
  return new TextEncoder().encode(out.join(""));
}
