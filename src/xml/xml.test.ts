/**
 * Package B acceptance (plan § 12.1 "B xml + c14n"):
 * - byte-equal to the oracle's `c14n` for the committed EBICS fragments (test/vectors/c14n),
 * - the W3C C14N 1.0 examples that apply, plus edge cases, also produced by the oracle
 *   (src/xml/c14n-extra.vectors.json),
 * - the parser refuses DTDs, entity declarations and unknown entities (no XXE, no expansion),
 *   keeps namespace prefixes, and enforces its limits with XmlSyntaxError.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { NS, XmlSyntaxError, type XmlElement } from "../internal/contracts.js";
import { createXmlCodec } from "./index.js";

const xml = createXmlCodec();

/**
 * Reads a committed oracle vector file (format of test/harness/vectors.d.ts). Plain file read, no
 * import from test/: tsconfig.build.json compiles src/** with rootDir src.
 */
interface VectorFileLike<I, O> {
  format: string;
  command: string;
  cases: { name: string; compare: string; input: I; output: O }[];
}
function loadVectors<I, O>(command: string, suite: string): VectorFileLike<I, O> {
  const f = JSON.parse(readFileSync(new URL(`../../test/vectors/${command}/${suite}.json`, import.meta.url), "utf8")) as VectorFileLike<I, O>;
  if (f.format !== "ebicskit-vectors/1" || f.command !== command || f.cases.length === 0) throw new Error(`malformed ${command}/${suite}`);
  return f;
}
const utf8 = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const must = <T>(v: T | null): T => {
  if (v === null) throw new Error("missing");
  return v;
};
const authenticated = (el: XmlElement): boolean => xml.attribute(el, null, "authenticate") === "true";

function c14n(input: string, mode: "document" | "authenticate"): string {
  const doc = xml.parse(input);
  return utf8(mode === "document" ? xml.canonicalize(doc) : xml.canonicalize(doc, { subtrees: authenticated }));
}

describe("C14N: oracle vectors (test/vectors/c14n/ebics-fragments.json)", () => {
  const file = loadVectors<{ xml: string; mode: "document" | "authenticate" }, { canonical: string }>("c14n", "ebics-fragments");
  test("has at least 20 fragments, all byte-equal", () => {
    expect(file.cases.length).toBeGreaterThanOrEqual(20);
    expect(file.cases.every((c) => c.compare === "byte-equal")).toBe(true);
  });
  test.each(file.cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const doc = xml.parse(c.input.xml);
    const out =
      c.input.mode === "document" ? xml.canonicalize(doc) : xml.canonicalize(doc, { subtrees: authenticated });
    expect(Buffer.from(out).toString("base64")).toBe(c.output.canonical);
  });
});

describe("C14N: whole EBICS requests built by the oracle (test/vectors/build-request)", () => {
  interface Out {
    xml: string;
    digestValue?: string;
    signedInfoC14n?: string;
  }
  const files = (["h005", "h004"] as const).map((suite) => [suite, loadVectors<unknown, Out>("build-request", suite)] as const);
  const signed = files.flatMap(([suite, f]) =>
    f.cases.filter((c) => c.output.digestValue !== undefined).map((c) => [`${suite} ${c.name}`, c] as const),
  );
  test("at least 40 signed requests", () => expect(signed.length).toBeGreaterThanOrEqual(40));
  test.each(signed)("%s: DigestValue and canonical SignedInfo", (_name, c) => {
    const doc = xml.parse(c.output.xml);
    const digest = createHash("sha256").update(xml.canonicalize(doc, { subtrees: authenticated })).digest("base64");
    expect(digest).toBe(c.output.digestValue);
    const signedInfo = xml.canonicalize(doc, {
      subtrees: (el) => el.localName === "SignedInfo" && el.namespaceUri === NS.DS,
    });
    expect(Buffer.from(signedInfo).toString("base64")).toBe(c.output.signedInfoC14n);
  });
});

interface ExtraCase {
  name: string;
  mode: "document" | "authenticate";
  xml: string;
  canonical: string;
}
const extra = JSON.parse(readFileSync(new URL("./c14n-extra.vectors.json", import.meta.url), "utf8")) as {
  cases: ExtraCase[];
};

describe("C14N: W3C examples and edge cases (oracle output, src/xml/c14n-extra.vectors.json)", () => {
  test("covers the W3C examples that apply", () => {
    const names = extra.cases.map((c) => c.name);
    for (const n of ["w3c-3.1-pis-comments", "w3c-3.2-whitespace", "w3c-3.3-tags", "w3c-3.4-characters", "w3c-3.6-utf8"]) {
      expect(names).toContain(n);
    }
  });
  test.each(extra.cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    expect(c14n(c.xml, c.mode)).toBe(c.canonical);
  });
  test("same result from bytes and from a string, with and without a UTF-8 BOM", () => {
    const s = '<r xmlns="urn:x" a="Zürich">€</r>';
    const expected = c14n(s, "document");
    expect(utf8(xml.canonicalize(xml.parse(Buffer.from(s, "utf8"))))).toBe(expected);
    expect(utf8(xml.canonicalize(xml.parse(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(s)]))))).toBe(expected);
    expect(utf8(xml.canonicalize(xml.parse(`\uFEFF${s}`)))).toBe(expected);
  });
  test("a relative namespace URI is refused, as libxml2 refuses it", () => {
    const doc = xml.parse('<r xmlns="foo"/>');
    expect(() => xml.canonicalize(doc)).toThrow(XmlSyntaxError);
  });
  test("nested selected elements are rendered once (node-set semantics)", () => {
    expect(c14n('<r><a authenticate="true"><b authenticate="true"/></a></r>', "authenticate")).toBe(
      '<a authenticate="true"><b authenticate="true"></b></a>',
    );
  });
  test("subtrees predicate sees the ancestors", () => {
    const doc = xml.parse('<r><x><a/></x><a/></r>');
    const seen: string[] = [];
    const out = xml.canonicalize(doc, {
      subtrees: (el, anc) => {
        seen.push(`${anc.map((a) => a.localName).join("/")}>${el.localName}`);
        return el.localName === "a" && anc.length === 2;
      },
    });
    expect(utf8(out)).toBe("<a></a>");
    expect(seen).toEqual([">r", "r>x", "r/x>a", "r>a"]);
  });
});

describe("parser: refuses what could expand or reach out", () => {
  const refused: [string, string | Uint8Array][] = [
    ["DOCTYPE", '<!DOCTYPE r><r/>'],
    ["XXE (SYSTEM entity)", '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'],
    ["billion laughs", '<!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><r>&b;</r>'],
    ["parameter entity", '<!DOCTYPE r [<!ENTITY % p SYSTEM "http://example.invalid/x">%p;]><r/>'],
    ["undeclared entity in text", "<r>&nbsp;</r>"],
    ["undeclared entity in attribute", '<r a="&x;"/>'],
    ["entity declaration outside a DOCTYPE", '<!ENTITY x "y"><r/>'],
    ["DOCTYPE after the root", "<r/><!DOCTYPE r>"],
    ["non-UTF-8 encoding declared", '<?xml version="1.0" encoding="ISO-8859-1"?><r/>'],
    ["UTF-16 BOM", new Uint8Array([0xff, 0xfe, 0x3c, 0x00, 0x72, 0x00, 0x2f, 0x00, 0x3e, 0x00])],
    ["invalid UTF-8", new Uint8Array([0x3c, 0x72, 0x3e, 0xc3, 0x28, 0x3c, 0x2f, 0x72, 0x3e])],
    ["lone surrogate in a string", "<r>\uD800</r>"],
    ["control character", "<r>\u0001</r>"],
    ["char ref to NUL", "<r>&#0;</r>"],
    ["char ref to a surrogate", "<r>&#xD800;</r>"],
    ["malformed char ref", "<r>&#xZZ;</r>"],
    ["bare ampersand", "<r>a & b</r>"],
    ["unbound element prefix", "<p:r/>"],
    ["unbound attribute prefix", '<r p:a="1"/>'],
    ["duplicate attribute", '<r a="1" a="2"/>'],
    ["duplicate expanded attribute", '<r xmlns:a="urn:x" xmlns:b="urn:x" a:n="1" b:n="2"/>'],
    ["duplicate namespace declaration", '<r xmlns:a="urn:x" xmlns:a="urn:y"/>'],
    ["empty prefixed namespace", '<r xmlns:p=""/>'],
    ["xmlns prefix declared", '<r xmlns:xmlns="urn:x"/>'],
    ["xml prefix rebound", '<r xmlns:xml="urn:x"/>'],
    ["other prefix bound to the XML namespace", '<r xmlns:p="http://www.w3.org/XML/1998/namespace"/>'],
    ["default namespace bound to the xmlns namespace", '<r xmlns="http://www.w3.org/2000/xmlns/"/>'],
    ["element with xmlns prefix", '<xmlns:r/>'],
    ["mismatched end tag", "<r><a></b></r>"],
    ["unclosed element", "<r><a></r>"],
    ["end of input inside the root", "<r>"],
    ["two roots", "<r/><s/>"],
    ["no root", "<!-- only a comment -->"],
    ["empty input", ""],
    ["text after the root", "<r/>x"],
    ["text before the root", "x<r/>"],
    ["]]> in text", "<r>a]]>b</r>"],
    ["< in attribute value", '<r a="<"/>'],
    ["unquoted attribute", "<r a=1/>"],
    ["missing whitespace between attributes", '<r a="1"b="2"/>'],
    ["-- in a comment", "<r><!-- a -- b --></r>"],
    ["comment ending in -", "<r><!-- a ---></r>"],
    ["PI target xml inside", '<r><?xml version="1.0"?></r>'],
    ["XML declaration not at the start", ' <?xml version="1.0"?><r/>'],
    ["unterminated CDATA", "<r><![CDATA[x</r>"],
    ["unterminated comment", "<r><!-- x</r>"],
    ["bad name start", "<1r/>"],
    ["colon in a local name", "<a:b:c xmlns:a=\"urn:a\"/>"],
    ["XML 1.1 declared", '<?xml version="1.1"?><r/>'],
  ];
  test.each(refused)("%s", (_name, input) => {
    expect(() => xml.parse(input)).toThrow(XmlSyntaxError);
  });

  test("maxDepth: 64 by default, configurable", () => {
    const nest = (n: number): string => "<a>".repeat(n) + "</a>".repeat(n);
    expect(() => xml.parse(nest(64))).not.toThrow();
    expect(() => xml.parse(nest(65))).toThrow(XmlSyntaxError);
    expect(() => xml.parse(nest(10), { maxDepth: 9 })).toThrow(/depth/);
    expect(() => xml.parse(nest(5000), { maxDepth: 5000 })).not.toThrow();
  });

  test("maxBytes counts UTF-8 bytes, for bytes and strings", () => {
    const s = "<r>€€</r>"; // 13 bytes
    expect(() => xml.parse(s, { maxBytes: 13 })).not.toThrow();
    expect(() => xml.parse(s, { maxBytes: 12 })).toThrow(XmlSyntaxError);
    expect(() => xml.parse(Buffer.from(s), { maxBytes: 12 })).toThrow(XmlSyntaxError);
  });

  test("an error names a line and column, never echoes the document", () => {
    try {
      xml.parse('<r>\n  <a secret="TOPSECRET">&bad;</a></r>');
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(XmlSyntaxError);
      expect((e as Error).message).toMatch(/line 2/);
      expect((e as Error).message).not.toContain("TOPSECRET");
    }
  });

  test("allowed: XML declaration (UTF-8, any case), standalone, comments and PIs around the root", () => {
    expect(() => xml.parse('<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<!--c--><?p d?>\n<r/>\n<!--e-->')).not.toThrow();
    expect(() => xml.parse("<?xml version='1.0' encoding='UTF8'?><r/>")).not.toThrow();
  });
});

describe("parser: the tree", () => {
  test("keeps prefixes, resolves namespaces, and records declarations in order", () => {
    const doc = xml.parse(
      `<ebics:ebicsRequest xmlns:ebics="urn:org:ebics:H005" xmlns:ds="${NS.DS}" Version="H005"><ebics:header authenticate="true"/><ds:X ds:a="1"/></ebics:ebicsRequest>`,
    );
    const root = doc.root;
    expect(root).toMatchObject({ type: "element", prefix: "ebics", localName: "ebicsRequest", namespaceUri: "urn:org:ebics:H005" });
    expect(root.namespaces).toEqual([
      { prefix: "ebics", uri: "urn:org:ebics:H005" },
      { prefix: "ds", uri: NS.DS },
    ]);
    expect(root.attributes).toEqual([{ prefix: null, localName: "Version", namespaceUri: null, value: "H005" }]);
    const x = xml.child(root, NS.DS, "X");
    expect(x?.prefix).toBe("ds");
    expect(x?.attributes[0]).toEqual({ prefix: "ds", localName: "a", namespaceUri: NS.DS, value: "1" });
    expect(xml.attribute(must(xml.child(root, "urn:org:ebics:H005", "header")), null, "authenticate")).toBe("true");
    expect(Object.isFrozen(root) && Object.isFrozen(root.children)).toBe(true);
  });

  test("adjacent text and CDATA are one text node; comments and PIs are nodes", () => {
    const doc = xml.parse("<r>a<![CDATA[<b>]]>&amp;c<!--x--><?p q?>d</r>");
    expect(doc.root.children).toEqual([
      { type: "text", value: "a<b>&c" },
      { type: "comment", value: "x" },
      { type: "pi", target: "p", data: "q" },
      { type: "text", value: "d" },
    ]);
  });

  test("document children: comments and PIs around the root, whitespace dropped", () => {
    const doc = xml.parse("<!--a-->\n<r/>\n<?p?>");
    expect(doc.children.map((n) => n.type)).toEqual(["comment", "element", "pi"]);
    expect(doc.root.localName).toBe("r");
  });

  test("xml:* attributes resolve to the XML namespace", () => {
    const doc = xml.parse('<r xml:lang="de"/>');
    expect(xml.attribute(doc.root, NS.XML, "lang")).toBe("de");
  });

  test("a large base64 text node parses in linear time", () => {
    const b64 = Buffer.alloc(24 * 1024 * 1024, 7).toString("base64"); // 32 MiB of text
    const t0 = performance.now();
    const doc = xml.parse(`<r><OrderData>${b64}</OrderData></r>`);
    const out = xml.canonicalize(doc);
    expect(xml.text(doc.root)).toHaveLength(b64.length);
    expect(out.length).toBe(b64.length + 30);
    expect(performance.now() - t0).toBeLessThan(10_000);
  });
});

describe("builders, helpers, serialize", () => {
  const H005 = "urn:org:ebics:H005";
  const build = (): XmlElement =>
    xml.element("ebicsRequest", {
      namespaceUri: H005,
      namespaces: [
        { prefix: null, uri: H005 },
        { prefix: "ds", uri: NS.DS },
      ],
      attributes: { Version: "H005", Revision: "1" },
      children: [
        xml.element("header", {
          namespaceUri: H005,
          attributes: { authenticate: "true" },
          children: [
            xml.element("static", {
              namespaceUri: H005,
              children: [xml.element("HostID", { namespaceUri: H005, children: ["HOSTID01"] }), null, false, undefined],
            }),
          ],
        }),
        xml.element("ds:SignedInfo", { namespaceUri: NS.DS, children: ["a<b & \"c\"\r"] }),
      ],
    });

  test("element / child / children / path / text / attribute", () => {
    const root = build();
    expect(root.prefix).toBeNull();
    expect(xml.path(root, H005, ["header", "static", "HostID"])).not.toBeNull();
    expect(xml.text(must(xml.path(root, H005, ["header", "static", "HostID"])))).toBe("HOSTID01");
    expect(xml.path(root, H005, ["header", "nope"])).toBeNull();
    expect(xml.child(root, NS.DS, "SignedInfo")?.prefix).toBe("ds");
    expect(xml.child(root, null, "header")).toBeNull();
    expect(xml.children(root, H005, "header")).toHaveLength(1);
    expect(xml.attribute(root, null, "Version")).toBe("H005");
    expect(xml.attribute(root, H005, "Version")).toBeNull();
    expect(xml.text(root)).toBe('HOSTID01a<b & "c"\r');
  });

  test("withChild appends or inserts, leaving the original untouched", () => {
    const root = build();
    const extra = xml.element("body", { namespaceUri: H005 });
    const appended = xml.withChild(root, extra);
    expect(appended.children.at(-1)).toBe(extra);
    expect(root.children).toHaveLength(2);
    const inserted = xml.withChild(root, extra, 1);
    expect(inserted.children[1]).toBe(extra);
    expect(() => xml.withChild(root, extra, 5)).toThrow(RangeError);
  });

  test("serialize: declaration for documents, escaping as C14N, round trip through parse", () => {
    const doc = xml.document(build());
    const s = utf8(xml.serialize(doc));
    expect(s.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<ebicsRequest xmlns="urn:org:ebics:H005" xmlns:ds=')).toBe(true);
    expect(s).toContain("<ds:SignedInfo>a&lt;b &amp; \"c\"&#xD;</ds:SignedInfo>");
    expect(utf8(xml.serialize(doc.root)).startsWith("<ebicsRequest")).toBe(true);
    expect(utf8(xml.serialize(doc, { declaration: false })).startsWith("<ebicsRequest")).toBe(true);
    const reparsed = xml.parse(xml.serialize(doc));
    expect(utf8(xml.canonicalize(reparsed))).toBe(utf8(xml.canonicalize(doc)));
  });

  test("canonicalize a built tree equals canonicalize of its parsed serialisation (authenticate subset)", () => {
    const doc = xml.document(build());
    const a = utf8(xml.canonicalize(doc, { subtrees: authenticated }));
    expect(a).toBe(
      `<header xmlns="urn:org:ebics:H005" xmlns:ds="${NS.DS}" authenticate="true"><static><HostID>HOSTID01</HostID></static></header>`,
    );
    expect(utf8(xml.canonicalize(xml.parse(xml.serialize(doc)), { subtrees: authenticated }))).toBe(a);
  });

  test("serialize keeps document order and comments; canonical input round-trips byte for byte", () => {
    const canonical = '<r xmlns="urn:a" xmlns:p="urn:p" a="1" p:b="2"><e>x&lt;</e><?p d?></r>';
    expect(utf8(xml.serialize(xml.parse(canonical).root))).toBe(canonical);
    expect(utf8(xml.serialize(xml.parse("<r><!--c--></r>").root))).toBe("<r><!--c--></r>");
  });

  test("a tree whose namespaces are not declared is a bug, refused loudly", () => {
    const orphan = xml.element("header", { namespaceUri: H005 });
    expect(() => xml.canonicalize(xml.document(orphan))).toThrow(/not declared/);
    expect(() => xml.serialize(orphan)).toThrow(/not declared/);
    const mixed = xml.element("r", {
      namespaceUri: H005,
      namespaces: [{ prefix: null, uri: H005 }],
      children: [xml.element("child")], // no namespace under a default namespace
    });
    expect(() => xml.canonicalize(xml.document(mixed))).toThrow(/not declared/);
  });

  test("element() refuses what cannot be written", () => {
    expect(() => xml.element("1bad")).toThrow();
    expect(() => xml.element("p:x")).toThrow(/prefix/);
    expect(() => xml.element("x", { attributes: { "q:a": "1" } })).toThrow(/prefix/);
    expect(() => xml.element("x", { attributes: { xmlns: "urn:x" } })).toThrow(/namespaces/);
    expect(() => xml.element("x", { namespaces: [{ prefix: "p", uri: "" }] })).toThrow();
    expect(() => xml.canonicalize(xml.document(xml.element("x", { children: ["\u0000"] })))).toThrow();
    expect(() => xml.serialize(xml.element("x", { children: [{ type: "comment", value: "a--b" }] }))).toThrow();
    expect(() => xml.serialize(xml.element("x", { children: [{ type: "pi", target: "p", data: "?>" }] }))).toThrow();
  });

  test("element() resolves a prefix from its own declarations, and xml:* attributes", () => {
    const e = xml.element("ds:X", { namespaces: [{ prefix: "ds", uri: NS.DS }], attributes: { "xml:lang": "de", "ds:a": "1" } });
    expect(e.namespaceUri).toBe(NS.DS);
    expect(xml.attribute(e, NS.XML, "lang")).toBe("de");
    expect(xml.attribute(e, NS.DS, "a")).toBe("1");
    expect(utf8(xml.canonicalize(xml.document(e)))).toBe(`<ds:X xmlns:ds="${NS.DS}" ds:a="1" xml:lang="de"></ds:X>`);
  });
});
