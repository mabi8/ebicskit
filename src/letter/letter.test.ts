/**
 * Package G acceptance (plan § 12.1, row "G letter"):
 *
 * - the hashes printed on the letter equal the hashes of src/keys for the fixed test keys
 *   (key-value form and certificate form), in the PDF text as well as in `Letter.text`;
 * - the PDF is a PDF, and the text extracted from it contains the hashes, the IDs and the dates;
 * - de / en / fr differ and are complete; a layout snapshot pins the text of each language.
 *
 * Synthetic only: public test keys of test/vectors/keys/index.json, made-up IDs.
 */
import { createPublicKey, X509Certificate } from "node:crypto";
import { inflateSync } from "node:zlib";
import { PDFDocument, PDFArray, PDFRawStream, type PDFObject } from "pdf-lib";
import { describe, expect, test } from "vitest";
import { ClientError } from "../errors.js";
import type { LetterInput, LetterKey } from "../internal/contracts.js";
import { keyInfo } from "../keys/material.js";
import type { LetterHashForm } from "../profiles/schema.js";
import type { LetterLanguage, SubscriberKeyRole } from "../types.js";
import vectorKeys from "../../test/vectors/keys/index.json" with { type: "json" };
import { createLetterRenderer } from "./index.js";

interface VK {
  name: string;
  publicKey: string;
  certificate: string;
  publicKeyHash: string;
  certificateHash: string;
}
const KEYS = vectorKeys.keys as VK[];
const byName = (n: string): VK => {
  const k = KEYS.find((x) => x.name === n);
  if (!k) throw new Error(`no test key ${n}`);
  return k;
};

/** A LetterKey built the way package Q will build it: hashes come from src/keys. */
function letterKey(role: SubscriberKeyRole, name: string): LetterKey {
  const vk = byName(name);
  const publicKey = createPublicKey(vk.publicKey);
  const cert = new X509Certificate(vk.certificate);
  const jwk = publicKey.export({ format: "jwk" });
  const hex = (b64: string): string => Buffer.from(b64, "base64url").toString("hex").toUpperCase();
  const version = role === "signature" ? "A006" : role === "authentication" ? "X002" : "E002";
  const info = keyInfo({ version, publicKey, certificate: new Uint8Array(cert.raw) } as never);
  return {
    role,
    info,
    exponentHex: hex(jwk.e ?? ""),
    modulusHex: hex(jwk.n ?? ""),
    certificatePem: vk.certificate,
  };
}

const KEY_NAMES = { signature: "rsa-3072-a", authentication: "rsa-3072-b", encryption: "rsa-3072-c" } as const;

function input(over: Partial<LetterInput> = {}): LetterInput {
  return {
    lang: "en",
    protocol: "H005",
    hashForm: "certificate",
    host: { url: "https://ebics.example.test/ebics", hostId: "HOSTID01" },
    subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
    keys: {
      signature: letterKey("signature", KEY_NAMES.signature),
      authentication: letterKey("authentication", KEY_NAMES.authentication),
      encryption: letterKey("encryption", KEY_NAMES.encryption),
    },
    date: new Date("2026-03-04T05:06:07.890Z"),
    ...over,
  };
}

/** Text of a PDF written with standard fonts: inflate every stream, collect the hex / literal strings of Tj. */
function pdfText(pdf: Uint8Array): string {
  const buf = Buffer.from(pdf);
  const out: string[] = [];
  let from = 0;
  for (;;) {
    const s = buf.indexOf("stream", from, "latin1");
    if (s < 0) break;
    let start = s + 6;
    if (buf[start] === 0x0d) start++;
    if (buf[start] === 0x0a) start++;
    const e = buf.indexOf("endstream", start, "latin1");
    if (e < 0) break;
    from = e + 9;
    let data: Buffer;
    try {
      data = inflateSync(buf.subarray(start, e));
    } catch {
      continue;
    }
    const content = data.toString("latin1");
    for (const m of content.matchAll(/<([0-9A-Fa-f]*)>\s*Tj/g)) out.push(Buffer.from(m[1] ?? "", "hex").toString("latin1"));
    out.push("\n");
  }
  return out.join("");
}
/** Every Tj of every page, with the y of its text matrix (pdf-lib writes `1 0 0 1 x y Tm` before each Tj). */
async function pdfPages(
  pdf: Uint8Array,
): Promise<{ width: number; height: number; runs: { y: number; t: string }[]; rules: number[] }[]> {
  const doc = await PDFDocument.load(pdf);
  return doc.getPages().map((pg) => {
    const c = pg.node.Contents();
    const parts: PDFObject[] = c instanceof PDFArray ? Array.from({ length: c.size() }, (_, i) => c.get(i)) : c ? [c] : [];
    let content = "";
    for (const ref of parts) {
      const st = doc.context.lookup(ref);
      if (!(st instanceof PDFRawStream)) continue;
      const raw = Buffer.from(st.getContents());
      try {
        content += inflateSync(raw).toString("latin1");
      } catch {
        content += raw.toString("latin1");
      }
    }
    const runs = [...content.matchAll(/1 0 0 1 (-?[\d.]+) (-?[\d.]+) Tm\s*<([0-9A-Fa-f]*)>\s*Tj/g)].map((m) => ({
      y: Number(m[2]),
      t: Buffer.from(m[3] ?? "", "hex").toString("latin1"),
    }));
    // the signature rule: pdf-lib's drawLine writes `x1 y1 m x2 y2 l S`
    const rules = [...content.matchAll(/-?[\d.]+ (-?[\d.]+) m\s+-?[\d.]+ -?[\d.]+ l/g)].map((m) => Number(m[1]));
    const { width, height } = pg.getSize();
    return { width, height, runs, rules };
  });
}

const norm = (s: string): string => s.toLowerCase().replace(/[\s:]/g, "");

const renderer = createLetterRenderer();

describe("hashes equal src/keys", () => {
  test.each([
    ["certificate", "H005"],
    ["public-key", "H005"],
    ["public-key", "H004"],
  ] as [LetterHashForm, "H005" | "H004"][])("%s form, %s", async (hashForm, protocol) => {
    const inp = input({ hashForm, protocol });
    const letter = await renderer.render(inp);
    const pick = (i: LetterKey): string => (hashForm === "certificate" ? (i.info.certificateHash ?? "") : i.info.publicKeyHash);
    expect(letter.hashes).toEqual({
      signature: pick(inp.keys.signature),
      authentication: pick(inp.keys.authentication),
      encryption: pick(inp.keys.encryption),
    });
    // ... and these are the oracle's hashes from the vector file
    const v = (n: string): string => (hashForm === "certificate" ? byName(n).certificateHash : byName(n).publicKeyHash);
    expect(letter.hashes.signature).toBe(v(KEY_NAMES.signature));
    expect(letter.hashes.authentication).toBe(v(KEY_NAMES.authentication));
    expect(letter.hashes.encryption).toBe(v(KEY_NAMES.encryption));
    const flat = norm(letter.text);
    const flatPdf = norm(pdfText(letter.pdf));
    for (const h of Object.values(letter.hashes)) {
      expect(flat).toContain(h);
      expect(flatPdf).toContain(h);
    }
    // the other form's hash is not printed (a person must not compare the wrong one)
    const other = (n: string): string => (hashForm === "certificate" ? byName(n).publicKeyHash : byName(n).certificateHash);
    for (const n of Object.values(KEY_NAMES)) expect(flat).not.toContain(other(n));
  });

  test("key-value form prints exponent and modulus", async () => {
    const inp = input({ hashForm: "public-key" });
    const letter = await renderer.render(inp);
    const flat = letter.text.replace(/\s/g, "");
    expect(flat).toContain(inp.keys.signature.exponentHex);
    expect(flat).toContain(inp.keys.signature.modulusHex);
    expect(norm(pdfText(letter.pdf))).toContain(inp.keys.encryption.modulusHex.toLowerCase());
  });
});

describe("PDF", () => {
  test("is a PDF with an INI page and a HIA page", async () => {
    const { pdf } = await renderer.render(input());
    expect(Buffer.from(pdf.subarray(0, 5)).toString("latin1")).toBe("%PDF-");
    expect(Buffer.from(pdf.subarray(-6)).toString("latin1")).toContain("%%EOF");
    const pages = Buffer.from(pdf).toString("latin1").match(/\/Type\s*\/Page\b(?!s)/g) ?? [];
    expect(pages.length).toBe(2);
  });

  test("is deterministic for the same input", async () => {
    const a = await renderer.render(input());
    const b = await renderer.render(input());
    expect(Buffer.from(a.pdf).equals(Buffer.from(b.pdf))).toBe(true);
  });

  test("text extracted from the PDF carries IDs, host, date, versions", async () => {
    const letter = await renderer.render(input({ subscriber: { partnerId: "PARTNER1", userId: "USER0001", systemId: "SYSTEM01" } }));
    const t = pdfText(letter.pdf);
    for (const s of ["PARTNER1", "USER0001", "SYSTEM01", "HOSTID01", "https://ebics.example.test/ebics", "2026-03-04", "A006", "X002", "E002", "H005"]) {
      expect(t).toContain(s);
    }
  });
});

describe("languages", () => {
  const langs: LetterLanguage[] = ["de", "en", "fr"];
  test("three distinct texts, same hashes", async () => {
    const ls = await Promise.all(langs.map((lang) => renderer.render(input({ lang }))));
    expect(ls.map((l) => l.lang)).toEqual(langs);
    expect(new Set(ls.map((l) => l.text)).size).toBe(3);
    expect(ls[0]?.hashes).toEqual(ls[1]?.hashes);
    expect(ls[1]?.hashes).toEqual(ls[2]?.hashes);
  });

  test("umlauts and accents survive into the PDF (WinAnsi)", async () => {
    const de = pdfText((await renderer.render(input({ lang: "de" }))).pdf);
    expect(de).toMatch(/Unterschrift/);
    expect(de).toMatch(/[äöüß]/);
    const fr = pdfText((await renderer.render(input({ lang: "fr" }))).pdf);
    expect(fr).toMatch(/[éèà]/);
  });

  test.each(langs)("layout snapshot %s", async (lang) => {
    const { text } = await renderer.render(input({ lang, hashForm: "public-key", protocol: "H004" }));
    expect(text).toMatchSnapshot();
  });
});

describe("refusals", () => {
  test("certificate form without a certificate hash is an error, not a blank", async () => {
    const inp = input();
    const bad: LetterInput = {
      ...inp,
      keys: { ...inp.keys, signature: { ...inp.keys.signature, info: { ...inp.keys.signature.info, certificateHash: null }, certificatePem: null } },
    };
    await expect(renderer.render(bad)).rejects.toBeInstanceOf(ClientError);
  });
});

describe("long keys", () => {
  /** Lowest baseline allowed: the 56 pt margin. Text below it would be cut by a printer or fall off the sheet. */
  const BOTTOM = 56;
  const k4096 = (): LetterInput =>
    input({
      hashForm: "public-key",
      protocol: "H004",
      lang: "de",
      keys: {
        signature: letterKey("signature", "rsa-4096-a"),
        authentication: letterKey("authentication", "rsa-4096-b"),
        encryption: letterKey("encryption", "rsa-4096-c"),
      },
    });

  test("a 3072-bit key-value letter fits INI and HIA on one page each, all text on the sheet", async () => {
    const pages = await pdfPages((await renderer.render(input({ hashForm: "public-key", protocol: "H004", lang: "de" }))).pdf);
    expect(pages.length).toBe(2);
    for (const p of pages) for (const r of p.runs) expect(r.y).toBeGreaterThanOrEqual(BOTTOM);
  });

  test("a 4096-bit key-value HIA letter spills onto a continuation page instead of off the sheet", async () => {
    const inp = k4096();
    const pages = await pdfPages((await renderer.render(inp)).pdf);
    // INI page + HIA page + HIA continuation
    expect(pages.length).toBe(3);
    for (const [i, p] of pages.entries()) {
      expect(p.runs.length, `page ${i + 1} is empty`).toBeGreaterThan(0);
      for (const r of p.runs) {
        expect(r.y, `page ${i + 1}: "${r.t}" drawn below the margin`).toBeGreaterThanOrEqual(BOTTOM);
        expect(r.y).toBeLessThanOrEqual(p.height);
      }
    }
  });

  const SIZES = [2048, 3072, 4096] as const;
  const FORMS: LetterHashForm[] = ["public-key", "certificate"];
  const LANGS: LetterLanguage[] = ["de", "en", "fr"];
  const combos = SIZES.flatMap((bits) => FORMS.flatMap((hashForm) => LANGS.map((lang) => [bits, hashForm, lang] as const)));

  test.each(combos)("%i-bit %s %s: every line on the sheet, each signature rule with its caption", async (bits, hashForm, lang) => {
    const inp = input({
      hashForm,
      lang,
      keys: {
        signature: letterKey("signature", `rsa-${bits}-a`),
        authentication: letterKey("authentication", `rsa-${bits}-b`),
        encryption: letterKey("encryption", `rsa-${bits}-c`),
      },
    });
    const s = (await renderer.render(inp)).text.split("\n");
    const caption = s[s.indexOf("______________________________") + 1] ?? "";
    expect(caption).not.toBe("");
    const pages = await pdfPages((await renderer.render(inp)).pdf);
    let captions = 0;
    for (const [i, p] of pages.entries()) {
      for (const r of p.runs) expect(r.y, `page ${i + 1}: "${r.t}" below the margin`).toBeGreaterThanOrEqual(BOTTOM);
      for (const y of p.rules) expect(y, `page ${i + 1}: signature rule below the margin`).toBeGreaterThanOrEqual(BOTTOM);
      const here = p.runs.filter((r) => r.t === caption);
      // a rule without its caption (or a caption without its rule) is a signature field nobody can place
      expect(p.rules.length, `page ${i + 1}: rules vs captions`).toBe(here.length);
      for (const c of here) expect(p.rules.some((y) => y > c.y && y - c.y < 20)).toBe(true);
      captions += here.length;
    }
    expect(captions).toBe(2); // one on the INI letter, one on the HIA letter
  });

  test("a continuation page repeats its letter's title", async () => {
    const pages = await pdfPages((await renderer.render(k4096())).pdf);
    expect(pages.length).toBe(3);
    const firstRun = (i: number): string => pages[i]?.runs[0]?.t ?? "";
    expect(firstRun(2).startsWith(firstRun(1).slice(0, 20))).toBe(true);
  });

  test("a 4096-bit key-value HIA letter keeps every modulus line on the sheet", async () => {
    const inp = k4096();
    const letter = await renderer.render(inp);
    const pages = await pdfPages(letter.pdf);
    const onSheet = pages.flatMap((p) => p.runs.filter((r) => r.y >= BOTTOM && r.y <= p.height).map((r) => r.t.replace(/\s/g, "")));
    for (const role of ["authentication", "encryption"] as const) {
      const hex = inp.keys[role].modulusHex;
      // the on-sheet runs, concatenated in page order, contain the whole modulus
      expect(onSheet.join("")).toContain(hex);
    }
    const t = pdfText(letter.pdf).replace(/\s/g, "");
    expect(t).toContain(inp.keys.authentication.modulusHex);
    expect(t).toContain(inp.keys.encryption.modulusHex);
  });
});
