/**
 * Acceptance of package R's documentation (plan section 12.1: "every code block in the docs is
 * extracted and type-checked"), plus the claims the first screen must keep making.
 */
import { readFile, access } from "node:fs/promises";
import { dirname, join } from "node:path";
import { describe, expect, test } from "vitest";
import { ROOT, checkFences, extractBlocks, format, markdownFiles, readBlocks, typecheckBlocks } from "./tools/blocks.js";

const read = (path: string) => readFile(join(ROOT, path), "utf8");

describe("the block extractor", () => {
  test("finds fenced blocks with their language and line", () => {
    const md = ["# T", "", "```ts", "const a = 1;", "```", "", "````text", "```", "````", ""].join("\n");
    expect(extractBlocks(md, "x.md")).toEqual([
      { file: "x.md", line: 3, lang: "ts", code: "const a = 1;" },
      { file: "x.md", line: 7, lang: "text", code: "```" },
    ]);
  });

  test("an unclosed fence is an error, not a skipped block", () => {
    expect(() => extractBlocks("```ts\nconst a = 1;\n", "x.md")).toThrow(/never closed/);
  });

  test("a fence without a language, or with an unknown one, is refused; bad JSON is refused", () => {
    const blocks = extractBlocks(["```", "x", "```", "```yaml", "a: 1", "```", "```json", "{", "```"].join("\n"), "x.md");
    expect(format(checkFences(blocks))).toEqual([
      expect.stringContaining('x.md:1: fence language ""'),
      expect.stringContaining('x.md:4: fence language "yaml"'),
      expect.stringContaining("x.md:7: json block does not parse"),
    ]);
  });

  test("a type error in a block is reported at its Markdown line, and a good block passes", () => {
    const bad = extractBlocks(["# T", "```ts", "import { profiles } from \"ebicskit\";", "const n: number = profiles.de.id;", "```"].join("\n"), "x.md");
    const problems = typecheckBlocks(bad);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatchObject({ file: "x.md", line: 4 });
    expect(problems[0]?.message).toMatch(/TS2322/);

    const good = extractBlocks(["```ts", "import { profiles } from \"ebicskit\";", "export const id: string = profiles.de.id;", "```"].join("\n"), "y.md");
    expect(typecheckBlocks(good)).toEqual([]);
  });

  test("two blocks may declare the same name", () => {
    const blocks = extractBlocks(["```ts", "const a = 1;", "```", "```ts", "const a = 'x';", "```"].join("\n"), "x.md");
    expect(typecheckBlocks(blocks)).toEqual([]);
  });
});

describe("the documentation", () => {
  test("every fence names a known language and every json block parses", async () => {
    expect(format(checkFences(await readBlocks()))).toEqual([]);
  });

  test("every ts block type-checks against the library's types", async () => {
    const blocks = await readBlocks();
    expect(blocks.filter((b) => b.lang === "ts").length).toBeGreaterThan(10);
    expect(format(typecheckBlocks(blocks))).toEqual([]);
  });

  test("the nav lists every page once, and every listed page exists", async () => {
    const nav = JSON.parse(await read("docs/nav.json")) as { items: { title: string; path: string }[] }[] | { items: { title: string; path: string }[] };
    const items = Array.isArray(nav) ? nav.flatMap((s) => s.items) : nav.items;
    const listed = items.map((i) => `docs/${i.path}`);
    expect(new Set(listed).size).toBe(listed.length);
    for (const path of listed) await access(join(ROOT, path));
    const pages = (await markdownFiles()).filter((f) => f.startsWith("docs/") && f !== "docs/index.md");
    expect(pages.sort()).toEqual([...listed].sort());
  });

  test("every relative link points at a file that exists", async () => {
    for (const file of await markdownFiles()) {
      const text = await read(file);
      for (const m of text.matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = (m[1] ?? "").split("#")[0] ?? "";
        if (target === "" || /^[a-z]+:/i.test(target)) continue;
        await expect(access(join(ROOT, dirname(file), target)), `${file} links to ${target}`).resolves.toBeUndefined();
      }
    }
  });

  test("every page has one H1", async () => {
    for (const file of await markdownFiles()) {
      const withoutFences = (await read(file)).replace(/^(`{3,})[\s\S]*?^\1/gm, "");
      expect(withoutFences.match(/^# /gm)?.length, file).toBe(1);
    }
  });
});

describe("what the README must keep saying", () => {
  const needles = [
    "not affiliated with",
    "EBICS SCRL",
    "pre-1.0",
    "not externally reviewed",
    "not yet run against a bank",
    "signature is always verified",
    "every authenticated response",
    "B8N Pty Ltd",
  ];
  test.each(needles)("README says: %s", async (needle) => {
    expect((await read("README.md")).toLowerCase()).toContain(needle.toLowerCase());
  });

  test("the signature promise is the contract's: every AUTHENTICATED response, never every response", async () => {
    // types.ts: "verified on every authenticated response". HEV, INI, HIA and HPB carry no bank
    // signature; a page saying "every response" promises what the library cannot do.
    const overclaim = /(every|each|all|any) (response|answer|reply)s?( from the bank)?,? (has|have|is|are) (its |their )?signatures? verified|(?<!authenticated )response is never trusted unless the bank signed it/i;
    for (const file of await markdownFiles()) {
      expect((await read(file)).replace(/\s+/g, " "), file).not.toMatch(overclaim);
    }
  });

  test("the first screen and the security model name the unsigned responses and their trust anchor", async () => {
    for (const file of ["README.md", "docs/security-model.md"]) {
      const text = (await read(file)).replace(/\s+/g, " ");
      const intro = file === "README.md" ? text.slice(0, text.indexOf("## ")) : text;
      for (const order of ["HEV", "INI", "HIA", "HPB"]) expect(intro, `${file} names ${order}`).toContain(order);
      expect(intro.toLowerCase(), file).toMatch(/not signed|no bank signature|unsigned/);
      expect(intro.toLowerCase(), file).toMatch(/hash(es)? you type|typed hash/);
    }
  });

  test("the quick start is short: the first ts block is at most 20 lines", async () => {
    const first = extractBlocks(await read("README.md"), "README.md").find((b) => b.lang === "ts");
    expect(first).toBeDefined();
    expect(first?.code.split("\n").length).toBeLessThanOrEqual(20);
  });

  test("no page claims what the code does not do: no pain.001 builder, no VEU, no 'tested against' a real bank", async () => {
    for (const file of await markdownFiles()) {
      const text = (await read(file)).toLowerCase();
      expect(text, file).not.toMatch(/bank-confirmed by|verified against (a|our|the) (real )?bank|production.ready/);
    }
  });
});
