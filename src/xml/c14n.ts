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
 *
 * Bounded work: the in-scope namespaces and inherited `xml:*` attributes are one mutable map each,
 * updated and unwound per element, and below an apex only an element's own declarations are
 * compared. What an apex re-emits from its ancestors is the one place output can exceed input
 * (every apex repeats the whole scope), so that total is capped at {@link MAX_APEX_INHERITED}
 * characters and an input past it is an {@link XmlSyntaxError}, before it can exhaust memory.
 */
import {
  NS,
  XmlSyntaxError,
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
import { ScopedMap } from "./scoped-map.js";

/** prefix ("" = default) → URI ("" = none). */
type Scope = Pick<ScopedMap<string>, "get">;

/**
 * Cap on the characters all subtree apexes together render from their ancestors (namespace
 * declarations in scope and `xml:*` attributes). An EBICS message has a handful of apexes with a
 * handful of namespaces each, a few KB; 16 Mi characters is far above that and far below what would
 * endanger the process.
 */
export const MAX_APEX_INHERITED = 16 * 1024 * 1024;

function qname(prefix: string | null, localName: string): string {
  return prefix === null ? localName : `${prefix}:${localName}`;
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

/** A map changed in place and unwound in reverse; `undefined` = the key was absent. */
type Undo = [key: string, previous: string | undefined][];
type AttrUndo = [key: string, previous: XmlAttribute | undefined][];

function unwind<V>(m: ScopedMap<V>, undo: [string, V | undefined][]): void {
  for (let i = undo.length - 1; i >= 0; i--) {
    const u = undo[i];
    if (!u) continue;
    if (u[1] === undefined) m.delete(u[0]);
    else m.set(u[0], u[1]);
  }
}

class Canonicalizer {
  readonly out: string[] = [];
  /** The tree's namespace scope at the current element (prefix "" = default). */
  private readonly scope = new ScopedMap<string>();
  /** Ancestors' `xml:*` attributes by local name, nearest wins; maintained only while selecting. */
  private readonly xmlAttrs = new ScopedMap<XmlAttribute>();
  private inherited = 0;

  /** Applies an element's declarations to {@link scope}; returns how to undo them. */
  private declare(el: XmlElement): Undo {
    const undo: Undo = [];
    for (const d of el.namespaces) {
      if (d.prefix === "xml") continue;
      const p = d.prefix ?? "";
      undo.push([p, this.scope.get(p)]);
      this.scope.set(p, d.uri);
    }
    return undo;
  }

  private charge(chars: number): void {
    this.inherited += chars;
    if (this.inherited > MAX_APEX_INHERITED) {
      throw new XmlSyntaxError(
        `xml: canonical form would re-emit more than ${MAX_APEX_INHERITED} characters of inherited namespaces and xml:* attributes across its subtrees`,
      );
    }
  }

  /**
   * Renders `el` with everything below it. At an apex (`apex`: its parent is not rendered) every
   * namespace in scope is output and `inheritedXml` (ancestors' `xml:*`) is added; below one, only
   * the element's own declarations that change what the rendered parent established.
   */
  element(el: XmlElement, apex: boolean, inheritedXml: readonly XmlAttribute[] | null): void {
    const before = new Map<string, string | undefined>();
    for (const d of el.namespaces) {
      if (d.prefix === "xml") continue;
      const p = d.prefix ?? "";
      if (!before.has(p)) before.set(p, this.scope.get(p));
    }
    const undo = this.declare(el);
    assertConsistent(el, this.scope);

    const nsOut: [string, string][] = [];
    if (apex) {
      for (const [prefix, uri] of this.scope) {
        if (prefix === "" && uri === "") continue;
        nsOut.push([prefix, uri]);
      }
    } else {
      // Below an apex the rendered parent's scope is the tree's scope at the parent (`before`).
      for (const [prefix, prev] of before) {
        const uri = this.scope.get(prefix) ?? "";
        if (prefix === "" ? uri !== (prev ?? "") : uri !== prev) nsOut.push([prefix, uri]);
      }
    }
    nsOut.sort((a, b) => compareCodePoints(a[0], b[0]));

    let attrs: readonly XmlAttribute[] = el.attributes;
    let fromAncestors: ReadonlySet<XmlAttribute> | null = null;
    if (inheritedXml && inheritedXml.length > 0) {
      const own = new Set(el.attributes.filter((a) => a.namespaceUri === NS.XML).map((a) => a.localName));
      const added = inheritedXml.filter((a) => !own.has(a.localName));
      fromAncestors = new Set(added);
      attrs = [...el.attributes, ...added];
    }
    const sorted = [...attrs].sort(
      (a, b) => compareCodePoints(a.namespaceUri ?? "", b.namespaceUri ?? "") || compareCodePoints(a.localName, b.localName),
    );

    const name = qname(el.prefix, el.localName);
    let tag = `<${name}`;
    for (const [prefix, uri] of nsOut) {
      assertAbsoluteNamespace(uri);
      const decl = prefix === "" ? ` xmlns="${escapeAttribute(uri)}"` : ` xmlns:${prefix}="${escapeAttribute(uri)}"`;
      if (apex && !before.has(prefix)) this.charge(decl.length);
      tag += decl;
    }
    for (const a of sorted) {
      const attr = ` ${qname(a.prefix, a.localName)}="${escapeAttribute(a.value)}"`;
      if (fromAncestors?.has(a)) this.charge(attr.length);
      tag += attr;
    }
    this.out.push(`${tag}>`);
    this.content(el.children);
    this.out.push(`</${name}>`);
    unwind(this.scope, undo);
  }

  content(children: readonly XmlNode[]): void {
    for (const c of children) {
      switch (c.type) {
        case "text":
          this.out.push(escapeText(c.value));
          break;
        case "element":
          this.element(c, false, null);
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
  select(el: XmlElement, ancestors: XmlElement[], pick: NonNullable<C14nOptions["subtrees"]>): void {
    if (pick(el, ancestors)) {
      this.element(el, true, [...this.xmlAttrs.values()]);
      return;
    }
    const undo = this.declare(el);
    const xmlUndo: AttrUndo = [];
    for (const a of el.attributes) {
      if (a.namespaceUri !== NS.XML) continue;
      xmlUndo.push([a.localName, this.xmlAttrs.get(a.localName)]);
      this.xmlAttrs.set(a.localName, a);
    }
    ancestors.push(el);
    for (const c of el.children) if (c.type === "element") this.select(c, ancestors, pick);
    ancestors.pop();
    unwind(this.xmlAttrs, xmlUndo);
    unwind(this.scope, undo);
  }
}

/** Canonical XML 1.0 without comments, as a string (UTF-8 encoding is the caller's last step). */
export function canonicalizeToString(document: XmlDocument, options: C14nOptions = {}): string {
  const c = new Canonicalizer();
  const pick = options.subtrees;
  if (pick) {
    c.select(document.root, [], pick);
  } else {
    let afterRoot = false;
    for (const n of document.children) {
      if (n.type === "element") {
        c.element(n, true, null);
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
  const scope = new ScopedMap<string>();
  const element = (el: XmlElement): void => {
    const undo: Undo = [];
    for (const d of el.namespaces) {
      if (d.prefix === "xml") continue;
      const p = d.prefix ?? "";
      undo.push([p, scope.get(p)]);
      scope.set(p, d.uri);
    }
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
      else if (c.type === "element") element(c);
      else if (c.type === "pi") out.push(piText(c.target, c.data));
      else out.push(comment(c.value));
    }
    out.push(`</${name}>`);
    unwind(scope, undo);
  };
  if (node.type === "element") {
    element(node);
  } else {
    let afterRoot = false;
    for (const n of node.children) {
      if (n.type === "element") {
        element(n);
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
