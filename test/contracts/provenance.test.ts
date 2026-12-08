/**
 * P0 acceptance: PROVENANCE.md lists every allowed source (plan § 2.5) and NOTICE carries the
 * copyright lines and licence texts it must.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";

const root = new URL("../../", import.meta.url);
const read = (f: string): string => readFileSync(new URL(f, root), "utf8");

describe("PROVENANCE.md", () => {
  const prov = read("PROVENANCE.md");

  test.each([
    ["EBICS 3.0 specification", "https://www.ebics.org/en/technical-information/ebics-specification"],
    ["EBICS 3.0 schemas", "https://www.ebics.org/en/technical-information/ebics-schema"],
    ["EBICS 2.5 specification", "https://www.ebics.org/en/technical-information/archive-ebics/specification"],
    ["EBICS 2.5 schemas", "https://www.ebics.org/en/technical-information/archive-ebics/schema"],
    ["DK Anlage 3 / BTF mapping", "https://www.ebics.de/de/datenformate"],
    ["SIX Swiss guidelines", "https://www.six-group.com/en/products-services/banking-services/payment-standardization/standards/ebics.html"],
    ["PKCS#1 (RFC 8017)", "https://www.rfc-editor.org/rfc/rfc8017"],
    ["W3C C14N 1.0", "https://www.w3.org/TR/2001/REC-xml-c14n-20010315"],
    ["W3C XML-DSig", "https://www.w3.org/TR/xmldsig-core1/"],
    ["ebics-client-php", "https://github.com/ebics-api/ebics-client-php"],
    ["@kage0x3b/ebics-client", "https://github.com/Kage0x3B/node-ebics-client"],
  ])("lists %s", (_name, url) => {
    expect(prov).toContain(url);
  });

  test("pins both reference implementations to full commits", () => {
    expect(prov).toContain("6f6d430c4adb2d93fd485abe36f20767bc8444bd");
    expect(prov).toContain("bd2608142f266f8128c53d1b531af6e5c406ce93");
  });

  test("every listed URL is https", () => {
    const urls = prov.match(/https?:\/\/[^\s|)`·]+/g) ?? [];
    expect(urls.length).toBeGreaterThan(15);
    for (const u of urls) expect(u).toMatch(/^https:\/\//);
  });
});

describe("NOTICE", () => {
  const notice = read("NOTICE");
  test("names B8N Pty Ltd as copyright holder", () => {
    expect(notice).toMatch(/^Copyright \(c\) 2026 B8N Pty Ltd$/m);
  });
  test("carries the ebics-client-php copyright line and the MIT text", () => {
    expect(notice).toContain("Copyright (c) 2019-2020 EBICS API");
    expect(notice).toContain("Permission is hereby granted, free of charge");
  });
  test("credits @kage0x3b/ebics-client for adapted test cases, with its copyright line", () => {
    expect(notice).toContain("@kage0x3b/ebics-client");
    expect(notice).toContain("Copyright (c) 2022 Dimitar Nanov");
    expect(notice).toMatch(/test cases/i);
  });
  test("contains the MIT licence text once per third party", () => {
    expect(notice.match(/THE SOFTWARE IS PROVIDED "AS IS"/g)).toHaveLength(2);
  });
});

describe("package.json", () => {
  const pkg = JSON.parse(read("package.json")) as Record<string, unknown>;
  test("identity and module shape", () => {
    expect(pkg).toMatchObject({
      name: "ebicskit",
      author: "B8N Pty Ltd",
      license: "MIT",
      private: true,
      type: "module",
      engines: { node: ">=22" },
    });
    expect(pkg.exports).toMatchObject({ ".": { types: "./dist/index.d.ts", import: "./dist/index.js" } });
  });
  test("runtime dependencies are exactly the justified ones", () => {
    // pdf-lib (MIT): G renders the INI / HIA letter PDF (plan § 12.2, Int-2). Pure JS, no EBICS
    // knowledge; its README justification is R's (README.md is R's only).
    expect(Object.keys((pkg.dependencies ?? {}) as object).sort()).toEqual(["pdf-lib"]);
  });
});
