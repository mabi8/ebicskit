/**
 * A small, strict, non-validating XML 1.0 + Namespaces parser, written for EBICS messages from the
 * W3C recommendations (XML 1.0 Fifth Edition, Namespaces in XML 1.0 Third Edition).
 *
 * Deliberately narrower than XML: no DOCTYPE at all (so no entity declarations, no external
 * entities, no expansion, no attribute defaults), only the five predefined entities and character
 * references, UTF-8 only. Everything else is an {@link XmlSyntaxError}. Single pass, iterative (no
 * recursion, so `maxDepth` cannot overflow the stack), linear in the input: no scan runs past
 * the construct it reads, and the namespace scope is one map updated and unwound per element
 * (never copied), so neither many attributes nor a wide scope multiply the work.
 */
import {
  NS,
  XmlSyntaxError,
  type XmlAttribute,
  type XmlDocument,
  type XmlElement,
  type XmlNamespaceDeclaration,
  type XmlNode,
  type XmlParseOptions,
} from "../internal/contracts.js";
import { NAME_STICKY, NOT_CHAR, isXmlChar, splitQName } from "./chars.js";
import { ScopedMap } from "./scoped-map.js";

const DEFAULT_MAX_BYTES = 128 * 1024 * 1024;
const DEFAULT_MAX_DEPTH = 64;

/** One namespace binding an element made, and what it replaced (`undefined`: was unbound). */
interface Undo {
  readonly prefix: string;
  readonly previous: string | undefined;
}

interface RawAttribute {
  readonly qname: string;
  readonly value: string;
}

interface Frame {
  readonly qname: string;
  readonly prefix: string | null;
  readonly localName: string;
  readonly namespaceUri: string | null;
  readonly attributes: readonly XmlAttribute[];
  readonly namespaces: readonly XmlNamespaceDeclaration[];
  /** Bindings this element made in {@link Parser.scope}, unwound when it closes. */
  readonly undo: readonly Undo[];
  readonly children: XmlNode[];
  text: string;
}

const PREDEFINED: Readonly<Record<string, string>> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

export function parseXml(input: Uint8Array | string, options: XmlParseOptions = {}): XmlDocument {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  let text: string;
  if (typeof input === "string") {
    if (input.length > maxBytes || Buffer.byteLength(input, "utf8") > maxBytes) {
      throw new XmlSyntaxError(`xml: input exceeds ${maxBytes} bytes`);
    }
    text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  } else {
    if (input.byteLength > maxBytes) throw new XmlSyntaxError(`xml: input exceeds ${maxBytes} bytes`);
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(input);
    } catch {
      throw new XmlSyntaxError("xml: input is not valid UTF-8");
    }
  }
  return new Parser(text, maxDepth).document();
}

class Parser {
  private readonly s: string;
  private pos = 0;
  /** In-scope namespaces at the current position: prefix ("" = default) → URI ("" = none). */
  private readonly scope = new ScopedMap<string>([["xml", NS.XML]]);

  constructor(raw: string, private readonly maxDepth: number) {
    const bad = NOT_CHAR.exec(raw);
    if (bad) {
      this.s = raw;
      this.fail("a character not allowed in XML", bad.index);
    }
    // § 2.11 end-of-line handling: CRLF and lone CR become LF before anything else.
    this.s = raw.includes("\r") ? raw.replace(/\r\n?/g, "\n") : raw;
  }

  private fail(what: string, at = this.pos): never {
    let line = 1;
    let lineStart = 0;
    const end = Math.min(at, this.s.length);
    for (let i = this.s.indexOf("\n"); i >= 0 && i < end; i = this.s.indexOf("\n", i + 1)) {
      line++;
      lineStart = i + 1;
    }
    throw new XmlSyntaxError(`xml: ${what} at line ${line}, column ${end - lineStart + 1}`);
  }

  private startsWith(t: string): boolean {
    return this.s.startsWith(t, this.pos);
  }

  private skipSpace(): boolean {
    const start = this.pos;
    for (;;) {
      const c = this.s.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x0a || c === 0x09 || c === 0x0d) this.pos++;
      else break;
    }
    return this.pos > start;
  }

  private expect(t: string, what: string): void {
    if (!this.startsWith(t)) this.fail(`expected ${what}`);
    this.pos += t.length;
  }

  private name(): string {
    NAME_STICKY.lastIndex = this.pos;
    const m = NAME_STICKY.exec(this.s);
    if (!m) this.fail("expected a name");
    this.pos += m[0].length;
    return m[0];
  }

  document(): XmlDocument {
    const children: XmlNode[] = [];
    if (this.startsWith("<?xml") && /[ \t\n?]/.test(this.s.charAt(5))) this.xmlDeclaration();
    let root: XmlElement | null = null;
    for (;;) {
      this.skipSpace();
      if (this.pos >= this.s.length) break;
      if (this.startsWith("<!--")) children.push(this.comment());
      else if (this.startsWith("<?")) children.push(this.pi());
      else if (this.startsWith("<!DOCTYPE")) this.fail("DOCTYPE refused (no DTDs, no entity declarations)");
      else if (this.startsWith("<!")) this.fail("markup declaration refused outside a DOCTYPE");
      else if (this.startsWith("<")) {
        if (root) this.fail("a second root element");
        root = this.element();
        children.push(root);
      } else this.fail(root ? "content after the root element" : "content before the root element");
    }
    if (!root) this.fail("no root element");
    return Object.freeze({ type: "document", children: Object.freeze(children), root });
  }

  private xmlDeclaration(): void {
    this.pos += 5;
    const pseudo = (name: string, required: boolean): string | null => {
      const save = this.pos;
      const spaced = this.skipSpace();
      if (!spaced || !this.startsWith(name)) {
        if (required) this.fail(`expected ${name} in the XML declaration`);
        this.pos = save;
        return null;
      }
      this.pos += name.length;
      this.skipSpace();
      this.expect("=", "=");
      this.skipSpace();
      const q = this.s.charAt(this.pos);
      if (q !== '"' && q !== "'") this.fail("expected a quoted value");
      const end = this.s.indexOf(q, this.pos + 1);
      if (end < 0) this.fail("unterminated value");
      const v = this.s.slice(this.pos + 1, end);
      this.pos = end + 1;
      return v;
    };
    const version = pseudo("version", true);
    if (version !== "1.0") this.fail("only XML 1.0 is accepted");
    const encoding = pseudo("encoding", false);
    if (encoding !== null && !/^utf-?8$/i.test(encoding)) this.fail("only UTF-8 is accepted");
    const standalone = pseudo("standalone", false);
    if (standalone !== null && standalone !== "yes" && standalone !== "no") this.fail("bad standalone value");
    this.skipSpace();
    this.expect("?>", "?> closing the XML declaration");
  }

  private comment(): XmlNode {
    const start = this.pos + 4;
    const end = this.s.indexOf("--", start);
    if (end < 0) this.fail("unterminated comment");
    if (this.s.charAt(end + 2) !== ">") this.fail("-- inside a comment", end);
    this.pos = end + 3;
    return Object.freeze({ type: "comment", value: this.s.slice(start, end) });
  }

  private pi(): XmlNode {
    const at = this.pos;
    this.pos += 2;
    const target = this.name();
    if (target.includes(":")) this.fail("colon in a processing-instruction target", at);
    if (target.toLowerCase() === "xml") this.fail("processing-instruction target xml is reserved", at);
    let data = "";
    if (!this.startsWith("?>")) {
      if (!this.skipSpace()) this.fail("expected whitespace after the processing-instruction target");
      const end = this.s.indexOf("?>", this.pos);
      if (end < 0) this.fail("unterminated processing instruction");
      data = this.s.slice(this.pos, end);
      this.pos = end;
    }
    this.pos += 2;
    return Object.freeze({ type: "pi", target, data });
  }

  /** Reads `&…;` at `this.pos` and returns the character(s) it stands for. */
  private reference(): string {
    const at = this.pos;
    const end = this.s.indexOf(";", at + 1);
    if (end < 0 || end - at > 12) this.fail("malformed reference", at);
    const body = this.s.slice(at + 1, end);
    this.pos = end + 1;
    if (body.startsWith("#")) {
      const m = /^#(?:x([0-9A-Fa-f]{1,6})|([0-9]{1,7}))$/.exec(body);
      if (!m) this.fail("malformed character reference", at);
      const cp = m[1] !== undefined ? parseInt(m[1], 16) : parseInt(m[2] ?? "", 10);
      if (!isXmlChar(cp)) this.fail("character reference to a character not allowed in XML", at);
      return String.fromCodePoint(cp);
    }
    const v = PREDEFINED[body];
    if (v === undefined) this.fail("entity reference refused (only the five predefined entities)", at);
    return v;
  }

  /** Character data up to the next `<`, references resolved. */
  private charData(): string {
    let end = this.s.indexOf("<", this.pos);
    if (end < 0) end = this.s.length;
    const raw = this.s.slice(this.pos, end);
    const cdEnd = raw.indexOf("]]>");
    if (cdEnd >= 0) this.fail("]]> in character data", this.pos + cdEnd);
    const amp = raw.indexOf("&");
    if (amp < 0) {
      this.pos = end;
      return raw;
    }
    let out = raw.slice(0, amp);
    this.pos += amp;
    while (this.pos < end) {
      if (this.s.charCodeAt(this.pos) === 0x26) {
        out += this.reference();
        if (this.pos > end) this.fail("malformed reference");
      } else {
        const next = this.s.indexOf("&", this.pos);
        const stop = next < 0 || next > end ? end : next;
        out += this.s.slice(this.pos, stop);
        this.pos = stop;
      }
    }
    return out;
  }

  /** A quoted attribute value, references resolved, normalised (§ 3.3.3, CDATA type). */
  private attributeValue(): string {
    const q = this.s.charAt(this.pos);
    if (q !== '"' && q !== "'") this.fail("expected a quoted attribute value");
    const end = this.s.indexOf(q, this.pos + 1);
    if (end < 0) this.fail("unterminated attribute value");
    const start = this.pos + 1;
    let out = "";
    this.pos = start;
    while (this.pos < end) {
      const c = this.s.charCodeAt(this.pos);
      if (c === 0x3c) this.fail("< in an attribute value");
      if (c === 0x26) {
        out += this.reference();
        if (this.pos > end) this.fail("malformed reference");
      } else {
        out += c === 0x09 || c === 0x0a ? " " : this.s.charAt(this.pos);
        this.pos++;
      }
    }
    this.pos = end + 1;
    return out;
  }

  private element(): XmlElement {
    const stack: Frame[] = [];
    for (;;) {
      // At a start tag.
      const tagAt = this.pos;
      this.pos++;
      const qname = this.name();
      const raw: RawAttribute[] = [];
      let selfClosing = false;
      for (;;) {
        const spaced = this.skipSpace();
        if (this.startsWith("/>")) {
          this.pos += 2;
          selfClosing = true;
          break;
        }
        if (this.startsWith(">")) {
          this.pos++;
          break;
        }
        if (this.pos >= this.s.length) this.fail("unterminated start tag", tagAt);
        if (!spaced) this.fail("expected whitespace before an attribute");
        const an = this.name();
        this.skipSpace();
        this.expect("=", "= after an attribute name");
        this.skipSpace();
        raw.push({ qname: an, value: this.attributeValue() });
      }
      if (stack.length + 1 > this.maxDepth) this.fail(`element depth exceeds ${this.maxDepth}`, tagAt);
      const frame = this.openFrame(qname, raw, tagAt);
      if (selfClosing) {
        this.unwind(frame);
        const el = closeFrame(frame);
        const parent = stack.at(-1);
        if (!parent) return el;
        flushText(parent);
        parent.children.push(el);
      } else {
        stack.push(frame);
      }

      // Content until the next start tag, or until the root closes.
      for (;;) {
        const top = stack.at(-1);
        if (!top) this.fail("internal: empty element stack");
        if (this.pos >= this.s.length) this.fail(`unclosed element <${top.qname}>`);
        if (this.s.charCodeAt(this.pos) !== 0x3c) {
          top.text += this.charData();
          continue;
        }
        if (this.startsWith("</")) {
          const at = this.pos;
          this.pos += 2;
          const n = this.name();
          this.skipSpace();
          this.expect(">", "> closing an end tag");
          if (n !== top.qname) this.fail(`end tag does not match <${top.qname}>`, at);
          stack.pop();
          this.unwind(top);
          const el = closeFrame(top);
          const parent = stack.at(-1);
          if (!parent) return el;
          flushText(parent);
          parent.children.push(el);
          continue;
        }
        if (this.startsWith("<!--")) {
          flushText(top);
          top.children.push(this.comment());
          continue;
        }
        if (this.startsWith("<![CDATA[")) {
          const end = this.s.indexOf("]]>", this.pos + 9);
          if (end < 0) this.fail("unterminated CDATA section");
          top.text += this.s.slice(this.pos + 9, end);
          this.pos = end + 3;
          continue;
        }
        if (this.startsWith("<?")) {
          flushText(top);
          top.children.push(this.pi());
          continue;
        }
        if (this.startsWith("<!")) this.fail("markup declaration refused inside an element");
        flushText(top);
        break; // a child start tag
      }
    }
  }

  /** Restores the bindings an element made, latest first. */
  private unwind(f: Frame): void {
    for (let i = f.undo.length - 1; i >= 0; i--) {
      const u = f.undo[i];
      if (!u) continue;
      if (u.previous === undefined) this.scope.delete(u.prefix);
      else this.scope.set(u.prefix, u.previous);
    }
  }

  private openFrame(qname: string, raw: readonly RawAttribute[], at: number): Frame {
    const namespaces: XmlNamespaceDeclaration[] = [];
    const plain: RawAttribute[] = [];
    const seen = new Set<string>();
    const undo: Undo[] = [];
    for (const a of raw) {
      if (seen.has(a.qname)) this.fail("duplicate attribute", at);
      seen.add(a.qname);
      if (a.qname === "xmlns" || a.qname.startsWith("xmlns:")) {
        const prefix = a.qname === "xmlns" ? null : a.qname.slice(6);
        const uri = a.value;
        if (prefix !== null && splitQName(prefix)?.prefix !== null) this.fail("bad namespace prefix", at);
        if (prefix === "xmlns") this.fail("the xmlns prefix cannot be declared", at);
        if (prefix === "xml") {
          if (uri !== NS.XML) this.fail("the xml prefix cannot be rebound", at);
          continue; // always in scope; C14N never renders it
        }
        if (uri === NS.XML || uri === NS.XMLNS) this.fail("reserved namespace URI bound to another prefix", at);
        if (prefix !== null && uri === "") this.fail("a prefixed namespace cannot be undeclared in XML 1.0", at);
        // Duplicate attribute names were refused above, so each prefix is bound once per element.
        undo.push({ prefix: prefix ?? "", previous: this.scope.get(prefix ?? "") });
        namespaces.push(Object.freeze({ prefix, uri }));
      } else {
        plain.push(a);
      }
    }
    for (const d of namespaces) this.scope.set(d.prefix ?? "", d.uri);
    const inScope = this.scope;
    const en = splitQName(qname);
    if (!en) this.fail("bad element name", at);
    let namespaceUri: string | null;
    if (en.prefix === null) {
      const d = inScope.get("") ?? "";
      namespaceUri = d === "" ? null : d;
    } else {
      if (en.prefix === "xmlns") this.fail("element names cannot use the xmlns prefix", at);
      const u = inScope.get(en.prefix);
      if (u === undefined) this.fail("unbound element prefix", at);
      namespaceUri = u;
    }
    const attributes: XmlAttribute[] = [];
    const expanded = new Set<string>();
    for (const a of plain) {
      const an = splitQName(a.qname);
      if (!an) this.fail("bad attribute name", at);
      let ns: string | null = null;
      if (an.prefix !== null) {
        const u = inScope.get(an.prefix);
        if (u === undefined) this.fail("unbound attribute prefix", at);
        ns = u;
      }
      const key = `${ns ?? ""}\u0000${an.localName}`;
      if (expanded.has(key)) this.fail("duplicate attribute (same namespace and local name)", at);
      expanded.add(key);
      attributes.push(Object.freeze({ prefix: an.prefix, localName: an.localName, namespaceUri: ns, value: a.value }));
    }
    return {
      qname,
      prefix: en.prefix,
      localName: en.localName,
      namespaceUri,
      attributes: Object.freeze(attributes),
      namespaces: Object.freeze(namespaces),
      undo,
      children: [],
      text: "",
    };
  }
}

function flushText(f: Frame): void {
  if (f.text !== "") {
    f.children.push(Object.freeze({ type: "text", value: f.text }));
    f.text = "";
  }
}

function closeFrame(f: Frame): XmlElement {
  flushText(f);
  return Object.freeze({
    type: "element",
    prefix: f.prefix,
    localName: f.localName,
    namespaceUri: f.namespaceUri,
    attributes: f.attributes,
    namespaces: f.namespaces,
    children: Object.freeze(f.children),
  });
}
