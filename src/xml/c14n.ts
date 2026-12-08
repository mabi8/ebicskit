/**
 * Canonical XML 1.0 (inclusive, without comments) — W3C REC-xml-c14n-20010315 — over the tree of
 * `parse.ts` or of the builders, and the plain serialiser that shares its escaping.
 *
 * The node-sets EBICS uses are whole documents and whole subtrees (`//*[@authenticate='true']`:
 * every selected element with all its descendants), so the general node-set algorithm reduces to:
 *
 * - inside a rendered subtree every node is rendered, so a namespace node is output exactly when
 *   its value differs from the one in scope at the parent (§ 2.3, "superfluous" declarations), and
 *   `xmlns=""` only when the parent's default namespace was not empty;
 * - at the apex of a subtree (parent not rendered) every namespace in scope is output except an
 *   empty default, and the `xml:*` attributes of its ancestors are added unless the apex carries
 *   the same one (§ 2.4, nearest ancestor wins);
 * - a selected element inside an already selected one is rendered once, as part of the outer one.
 */
import {
  NS,
  type C14nOptions,
  type XmlAttribute,
  type XmlDocument,
  type XmlElement,
  type XmlNode,
} from "../internal/contracts.js";
import {
  assertAbsoluteNamespace,
  assertXmlChars,
  compareCodePoints,
  escapeAttribute,
  escapeText,
  isNcName,
} from "./chars.js";

/** prefix ("" = default) → URI ("" = none). */
type Scope = ReadonlyMap<string, string>;
const EMPTY: Scope = new Map();

function qname(prefix: string | null, localName: string): string {
  return prefix === null ? localName : `${prefix}:${localName}`;
}

/** Applies an element's declarations to its parent's scope. */
function extend(parent: Scope, el: XmlElement): Scope {
  if (el.namespaces.length === 0) return parent;
  const s = new Map(parent);
  for (const d of el.namespaces) {
    if (d.prefix === "xml") continue;
    s.set(d.prefix ?? "", d.uri);
  }
  return s;
}

/** The tree must say what it means: every prefix in use resolves to the URI the node carries. */
function assertConsistent(el: XmlElement, scope: Scope): void {
  const want = el.namespaceUri ?? "";
  const have = el.prefix === null ? (scope.get("") ?? "") : el.prefix === "xml" ? NS.XML : scope.get(el.prefix);
  if (have !== want) {
    throw new Error(`xml: namespace of <${qname(el.prefix, el.localName)}> is not declared in scope (a bug in the tree builder)`);
  }
  for (const a of el.attributes) {
    const ok =
      a.prefix === null
        ? a.namespaceUri === null
        : (a.prefix === "xml" ? NS.XML : scope.get(a.prefix)) === a.namespaceUri && a.namespaceUri !== "";
    if (!ok) {
      throw new Error(`xml: namespace of attribute ${qname(a.prefix, a.localName)} is not declared in scope (a bug in the tree builder)`);
    }
  }
}

function piText(target: string, data: string): string {
  if (!isNcName(target) || target.toLowerCase() === "xml") throw new Error("xml: bad processing-instruction target");
  if (data.includes("?>")) throw new Error("xml: processing-instruction data contains ?>");
  return data === "" ? `<?${target}?>` : `<?${target} ${data}?>`;
}

class Canonicalizer {
  readonly out: string[] = [];

  /**
   * Renders `el` with everything below it. `rendered` is the namespace scope the output already
   * established (that of the nearest rendered ancestor, empty at an apex); `scope` is the tree's
   * scope at the parent. `inheritedXml` are ancestors' `xml:*` attributes, set only at an apex.
   */
  element(el: XmlElement, parentScope: Scope, rendered: Scope, inheritedXml: readonly XmlAttribute[] | null): void {
    const scope = extend(parentScope, el);
    assertConsistent(el, scope);

    const nsOut: [string, string][] = [];
    for (const [prefix, uri] of scope) {
      if (prefix === "xml") continue;
      const before = rendered.get(prefix) ?? "";
      if (prefix === "") {
        if (uri !== before) nsOut.push([prefix, uri]);
      } else if (rendered.get(prefix) !== uri) {
        nsOut.push([prefix, uri]);
      }
    }
    nsOut.sort((a, b) => compareCodePoints(a[0], b[0]));

    let attrs: readonly XmlAttribute[] = el.attributes;
    if (inheritedXml && inheritedXml.length > 0) {
      const own = new Set(el.attributes.filter((a) => a.namespaceUri === NS.XML).map((a) => a.localName));
      attrs = [...el.attributes, ...inheritedXml.filter((a) => !own.has(a.localName))];
    }
    const sorted = [...attrs].sort(
      (a, b) => compareCodePoints(a.namespaceUri ?? "", b.namespaceUri ?? "") || compareCodePoints(a.localName, b.localName),
    );

    const name = qname(el.prefix, el.localName);
    let tag = `<${name}`;
    for (const [prefix, uri] of nsOut) {
      assertAbsoluteNamespace(uri);
      tag += prefix === "" ? ` xmlns="${escapeAttribute(uri)}"` : ` xmlns:${prefix}="${escapeAttribute(uri)}"`;
    }
    for (const a of sorted) tag += ` ${qname(a.prefix, a.localName)}="${escapeAttribute(a.value)}"`;
    this.out.push(`${tag}>`);
    this.content(el.children, scope);
    this.out.push(`</${name}>`);
  }

  content(children: readonly XmlNode[], scope: Scope): void {
    for (const c of children) {
      switch (c.type) {
        case "text":
          this.out.push(escapeText(c.value));
          break;
        case "element":
          this.element(c, scope, scope, null);
          break;
        case "pi":
          this.out.push(piText(c.target, c.data));
          break;
        case "comment":
          break;
      }
    }
  }

  /** Walks the document, rendering each outermost element the predicate selects. */
  select(el: XmlElement, ancestors: XmlElement[], scope: Scope, xmlAttrs: ReadonlyMap<string, XmlAttribute>, pick: NonNullable<C14nOptions["subtrees"]>): void {
    if (pick(el, ancestors)) {
      this.element(el, scope, EMPTY, [...xmlAttrs.values()]);
      return;
    }
    const inner = extend(scope, el);
    let innerXml = xmlAttrs;
    const own = el.attributes.filter((a) => a.namespaceUri === NS.XML);
    if (own.length > 0) {
      const m = new Map(xmlAttrs);
      for (const a of own) m.set(a.localName, a);
      innerXml = m;
    }
    ancestors.push(el);
    for (const c of el.children) if (c.type === "element") this.select(c, ancestors, inner, innerXml, pick);
    ancestors.pop();
  }
}

/** Canonical XML 1.0 without comments, as a string (UTF-8 encoding is the caller's last step). */
export function canonicalizeToString(document: XmlDocument, options: C14nOptions = {}): string {
  const c = new Canonicalizer();
  const pick = options.subtrees;
  if (pick) {
    c.select(document.root, [], EMPTY, new Map(), pick);
  } else {
    let afterRoot = false;
    for (const n of document.children) {
      if (n.type === "element") {
        c.element(n, EMPTY, EMPTY, null);
        afterRoot = true;
      } else if (n.type === "pi") {
        // § 2.3: a line feed between a top-level PI and the document element, on the root's side.
        c.out.push(afterRoot ? `\n${piText(n.target, n.data)}` : `${piText(n.target, n.data)}\n`);
      }
    }
  }
  const s = c.out.join("");
  assertXmlChars(s, "canonical form");
  return s;
}

/** Plain serialisation: declarations and attributes in tree order, escaping as C14N, comments kept. */
export function serializeToString(node: XmlDocument | XmlElement, declaration: boolean): string {
  const out: string[] = [];
  if (declaration) out.push('<?xml version="1.0" encoding="UTF-8"?>\n');
  const comment = (v: string): string => {
    if (v.includes("--") || v.endsWith("-")) throw new Error("xml: comment text contains -- or ends with -");
    return `<!--${v}-->`;
  };
  const element = (el: XmlElement, parentScope: Scope): void => {
    const scope = extend(parentScope, el);
    assertConsistent(el, scope);
    const name = qname(el.prefix, el.localName);
    let tag = `<${name}`;
    for (const d of el.namespaces) {
      tag += d.prefix === null ? ` xmlns="${escapeAttribute(d.uri)}"` : ` xmlns:${d.prefix}="${escapeAttribute(d.uri)}"`;
    }
    for (const a of el.attributes) tag += ` ${qname(a.prefix, a.localName)}="${escapeAttribute(a.value)}"`;
    out.push(`${tag}>`);
    for (const c of el.children) {
      if (c.type === "text") out.push(escapeText(c.value));
      else if (c.type === "element") element(c, scope);
      else if (c.type === "pi") out.push(piText(c.target, c.data));
      else out.push(comment(c.value));
    }
    out.push(`</${name}>`);
  };
  if (node.type === "element") {
    element(node, EMPTY);
  } else {
    let afterRoot = false;
    for (const n of node.children) {
      if (n.type === "element") {
        element(n, EMPTY);
        afterRoot = true;
      } else if (n.type === "pi" || n.type === "comment") {
        const t = n.type === "pi" ? piText(n.target, n.data) : comment(n.value);
        out.push(afterRoot ? `\n${t}` : `${t}\n`);
      }
    }
  }
  const s = out.join("");
  assertXmlChars(s, "serialised XML");
  return s;
}
