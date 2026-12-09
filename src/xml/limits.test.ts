/**
 * Package B: bounded work on hostile input (QA findings on 166d60e).
 *
 * A bank response is parsed and canonicalised BEFORE its signature is checked, so nothing here may
 * grow faster than the input: no quadratic scan in the parser, no namespace scope copied per
 * element, and no unbounded re-emission of inherited namespaces at the apexes of C14N subtrees.
 * Timing checks compare against a same-size input of linear shape with a wide margin, so they
 * catch a complexity class, not a slow machine. The two sides are measured interleaved, so a busy
 * machine (the full suite runs ~45 files in parallel) slows both alike, and a timing test gets two
 * retries: a quadratic regression fails every attempt, a scheduler stall does not.
 */
import { describe, expect, test } from "vitest";
import { XmlSyntaxError, type XmlElement } from "../internal/contracts.js";
import { createXmlCodec } from "./index.js";

const xml = createXmlCodec();
const authenticated = (el: XmlElement): boolean => xml.attribute(el, null, "authenticate") === "true";

function timed(f: () => unknown): number {
  const t = performance.now();
  f();
  return performance.now() - t;
}

/** Best of three, so one GC pause does not decide a test. */
function best(f: () => unknown): number {
  return Math.min(timed(f), timed(f), timed(f));
}

/** Best of five for each side, measured alternately, so both see the same load. */
function bestPair(a: () => unknown, b: () => unknown): [number, number] {
  let ta = Infinity;
  let tb = Infinity;
  for (let i = 0; i < 5; i++) {
    ta = Math.min(ta, timed(a));
    tb = Math.min(tb, timed(b));
  }
  return [ta, tb];
}

/** Timing tests retry: only a stall on every attempt fails, which a scheduler hiccup does not cause. */
const timing = { retry: 2 } as const;

const nsDecls = (n: number): string => Array.from({ length: n }, (_, i) => ` xmlns:p${i}="urn:x:${i}"`).join("");
const xmlAttrs = (n: number): string => Array.from({ length: n }, (_, i) => ` xml:a${i}="v"`).join("");

describe("C14N: inherited namespaces at subtree apexes are bounded", () => {
  test("many in-scope namespaces x many authenticate subtrees -> XmlSyntaxError, not an OOM", timing, () => {
    // 2,000 declarations x 2,000 apexes: ~0.1 MB in, ~90 MB of canonical output without a cap.
    const input = `<r${nsDecls(2000)}>${'<c authenticate="true"/>'.repeat(2000)}</r>`;
    const doc = xml.parse(input);
    let err: unknown = null;
    const ms = best(() => {
      try {
        xml.canonicalize(doc, { subtrees: authenticated });
      } catch (e) {
        err = e;
      }
    });
    expect(err).toBeInstanceOf(XmlSyntaxError);
    expect(String(err)).toMatch(/canonical/);
    expect(ms).toBeLessThan(3000);
  });

  test("inherited xml:* attributes at many apexes count against the same bound", () => {
    const input = `<r${xmlAttrs(2000)}>${'<c authenticate="true"/>'.repeat(2000)}</r>`;
    const doc = xml.parse(input);
    expect(() => xml.canonicalize(doc, { subtrees: authenticated })).toThrow(XmlSyntaxError);
  });

  test("an ordinary number of apexes with inherited namespaces still canonicalises", () => {
    const input = `<r xmlns="urn:a" xmlns:ds="urn:ds" xml:lang="de">${'<c authenticate="true"><ds:x/></c>'.repeat(200)}</r>`;
    const out = Buffer.from(xml.canonicalize(xml.parse(input), { subtrees: authenticated })).toString("utf8");
    expect(out).toBe('<c xmlns="urn:a" xmlns:ds="urn:ds" authenticate="true" xml:lang="de"><ds:x></ds:x></c>'.repeat(200));
  });
});

describe("work stays linear in the input", () => {
  test("C14N document mode: a big root scope is not re-walked for every element", timing, () => {
    const children = "<c/>".repeat(5000);
    const wide = xml.parse(`<r${nsDecls(20000)}>${children}</r>`);
    const narrow = xml.parse(`<r xmlns:p0="urn:x:0" a="${"x".repeat(20000 * 18)}">${children}</r>`);
    const [tWide, tNarrow] = bestPair(() => xml.canonicalize(wide), () => xml.canonicalize(narrow));
    expect(tWide).toBeLessThan(10 * tNarrow + 150);
  });

  test("C14N subtree mode: xml:* attributes are not copied per element on the way down", timing, () => {
    const children = '<c xml:lang="de"/>'.repeat(5000);
    const wide = xml.parse(`<r${xmlAttrs(20000)}>${children}</r>`);
    const narrow = xml.parse(`<r a="${"x".repeat(20000 * 12)}">${children}</r>`);
    const none = (): boolean => false;
    const [tWide, tNarrow] = bestPair(
      () => xml.canonicalize(wide, { subtrees: none }),
      () => xml.canonicalize(narrow, { subtrees: none }),
    );
    expect(tWide).toBeLessThan(10 * tNarrow + 150);
  });

  test("parser: a start tag with many attributes is linear (no scan past the closing quote)", timing, () => {
    const n = 200_000;
    const oneTag = `<r${Array.from({ length: n }, (_, i) => ` a${i}="v"`).join("")}/>`;
    const manyTags = `<r>${Array.from({ length: n }, (_, i) => `<e a${i}="v"/>`).join("")}</r>`;
    const [tOne, tMany] = bestPair(() => xml.parse(oneTag), () => xml.parse(manyTags));
    expect(tOne).toBeLessThan(5 * tMany + 150);
  });

  test("parser: a big root scope is not copied for every element that declares a namespace", timing, () => {
    const children = Array.from({ length: 5000 }, (_, i) => `<c xmlns:q="urn:q:${i}"/>`).join("");
    const plainChildren = Array.from({ length: 5000 }, (_, i) => `<c q="urn:q:${i}"/>`).join("");
    const [tWide, tNarrow] = bestPair(
      () => xml.parse(`<r${nsDecls(20000)}>${children}</r>`),
      () => xml.parse(`<r${nsDecls(20000)}>${plainChildren}</r>`),
    );
    expect(tWide).toBeLessThan(5 * tNarrow + 150);
  });

  test("binding and releasing a new name under a big scope is O(1), not O(scope) (V8 Map delete)", timing, () => {
    // Each child binds a prefix the root does not have and releases it on close. With Map.delete
    // this was quadratic: 10,000 children under 20,000 root bindings took ~0.6 s in every path.
    const root = `<r${nsDecls(20000)}>`;
    const binding = `${root}${'<c xmlns:q="urn:q"/>'.repeat(10000)}</r>`;
    const plain = `${root}${'<c q="urn:q"/>'.repeat(10000)}</r>`;
    const [pB, pP] = bestPair(() => xml.parse(binding), () => xml.parse(plain));
    expect(pB).toBeLessThan(5 * pP + 150);
    const b = xml.parse(binding);
    const p = xml.parse(plain);
    const none = (): boolean => false;
    for (const run of [
      (d: typeof b) => xml.canonicalize(d),
      (d: typeof b) => xml.canonicalize(d, { subtrees: none }),
      (d: typeof b) => xml.serialize(d),
    ]) {
      const [tB, tP] = bestPair(() => run(b), () => run(p));
      expect(tB).toBeLessThan(5 * tP + 150);
    }
  });

  test("namespaces still resolve and unwind after the scope rewrite", () => {
    const doc = xml.parse('<r xmlns="urn:a" xmlns:p="urn:p"><p:x xmlns:p="urn:q"><p:y/></p:x><p:z/><w xmlns=""><v/></w><u/></r>');
    const r = doc.root;
    const els = r.children.filter((c): c is XmlElement => c.type === "element");
    expect(els.map((e) => e.namespaceUri)).toEqual(["urn:q", "urn:p", null, "urn:a"]);
    const y = els[0]?.children[0] as XmlElement;
    expect(y.namespaceUri).toBe("urn:q");
    const v = els[2]?.children[0] as XmlElement;
    expect(v.namespaceUri).toBeNull();
    expect(() => xml.parse('<r><a xmlns:p="urn:p"/><p:b/></r>')).toThrow(XmlSyntaxError);
  });
});
