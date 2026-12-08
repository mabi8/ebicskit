/**
 * Package G — the INI / HIA letter. Contract: {@link CreateLetterRenderer} in
 * `src/internal/contracts.ts`.
 *
 * The renderer does no crypto: every hash it prints is `LetterKey.info.publicKeyHash` or
 * `.certificateHash`, as src/keys computed it (the caller fills `LetterInput` from the keyring).
 * Page 1 is the INI letter (signature key), page 2 the HIA letter (authentication and encryption
 * keys); both carry the subscriber's IDs, a hash block and a signature line.
 */
import { PDFDocument, StandardFonts, rgb, type PDFFont } from "pdf-lib";
import { ClientError } from "../errors.js";
import type { CreateLetterRenderer, LetterInput, LetterKey } from "../internal/contracts.js";
import type { SubscriberKeyHashes, SubscriberKeyRole } from "../types.js";
import { STRINGS, type LetterStrings } from "./strings.js";

type Line =
  | { readonly k: "title"; readonly t: string }
  | { readonly k: "heading"; readonly t: string }
  | { readonly k: "para"; readonly t: string }
  | { readonly k: "kv"; readonly label: string; readonly value: string }
  | { readonly k: "mono"; readonly t: string }
  | { readonly k: "label"; readonly t: string }
  | { readonly k: "gap" }
  | { readonly k: "sign"; readonly t: string };

interface Page {
  readonly lines: Line[];
}

const ROLES_INI: readonly SubscriberKeyRole[] = ["signature"];
const ROLES_HIA: readonly SubscriberKeyRole[] = ["authentication", "encryption"];

/** `AB CD EF ...`, upper case, `perLine` pairs a line. */
function hexLines(hex: string, perLine: number): string[] {
  const pairs = (hex.length % 2 ? `0${hex}` : hex).toUpperCase().match(/../g) ?? [];
  const out: string[] = [];
  for (let i = 0; i < pairs.length; i += perLine) out.push(pairs.slice(i, i + perLine).join(" "));
  return out;
}

function printedHash(key: LetterKey, form: LetterInput["hashForm"]): string {
  const h = form === "certificate" ? key.info.certificateHash : key.info.publicKeyHash;
  if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) {
    throw new ClientError(
      "invalid_options",
      form === "certificate"
        ? `the ${key.role} key has no certificate hash; the profile's letter prints the certificate hash`
        : `the ${key.role} key has no public-key hash`,
      { sent: false },
    );
  }
  return h;
}

function datePrinted(d: Date, s: LetterStrings): string {
  const iso = d.toISOString();
  return s.formatDate(iso.slice(0, 4), iso.slice(5, 7), iso.slice(8, 10));
}

function buildPages(input: LetterInput, s: LetterStrings): { pages: Page[]; hashes: SubscriberKeyHashes } {
  const hashes = {
    signature: printedHash(input.keys.signature, input.hashForm),
    authentication: printedHash(input.keys.authentication, input.hashForm),
    encryption: printedHash(input.keys.encryption, input.hashForm),
  };
  const date = datePrinted(input.date, s);
  const page = (order: "INI" | "HIA", roles: readonly SubscriberKeyRole[]): Page => {
    const l: Line[] = [];
    l.push({ k: "title", t: order === "INI" ? s.iniTitle : s.hiaTitle }, { k: "gap" });
    l.push({ k: "para", t: s.intro(order) }, { k: "gap" });
    l.push({ k: "kv", label: s.date, value: date });
    l.push({ k: "kv", label: s.host, value: input.host.hostId });
    l.push({ k: "kv", label: s.url, value: input.host.url });
    l.push({ k: "kv", label: s.partner, value: input.subscriber.partnerId });
    l.push({ k: "kv", label: s.user, value: input.subscriber.userId });
    if (input.subscriber.systemId !== undefined) l.push({ k: "kv", label: s.system, value: input.subscriber.systemId });
    l.push({ k: "kv", label: s.protocol, value: input.protocol });
    for (const role of roles) {
      const key = input.keys[role];
      l.push({ k: "gap" }, { k: "heading", t: `${s.key[role]} (${key.info.version})` });
      l.push({ k: "kv", label: s.version, value: key.info.version });
      l.push({ k: "kv", label: s.length, value: `${key.info.bits} ${s.bits}` });
      if (input.hashForm === "public-key") {
        l.push({ k: "label", t: s.exponent });
        for (const t of hexLines(key.exponentHex, 32)) l.push({ k: "mono", t });
        l.push({ k: "label", t: s.modulus });
        for (const t of hexLines(key.modulusHex, 32)) l.push({ k: "mono", t });
      }
      l.push({ k: "label", t: input.hashForm === "certificate" ? s.hashCertificate : s.hashKeyValue });
      for (const t of hexLines(hashes[role], 16)) l.push({ k: "mono", t });
    }
    l.push({ k: "gap" }, { k: "para", t: s.confirm }, { k: "gap" }, { k: "gap" });
    l.push({ k: "sign", t: `${s.place}  /  ${s.signer}  /  ${s.signature}` });
    return { lines: l };
  };
  return { pages: [page("INI", ROLES_INI), page("HIA", ROLES_HIA)], hashes };
}

/** The plain-text rendering of the pages (what `Letter.text` carries). */
function toText(pages: readonly Page[]): string {
  const out: string[] = [];
  pages.forEach((p, i) => {
    if (i > 0) out.push("", "----------------------------------------", "");
    for (const ln of p.lines) {
      switch (ln.k) {
        case "title":
          out.push(ln.t, "=".repeat(Math.min(ln.t.length, 78)));
          break;
        case "heading":
          out.push(ln.t, "-".repeat(Math.min(ln.t.length, 78)));
          break;
        case "para":
          out.push(ln.t);
          break;
        case "kv":
          out.push(`${ln.label}: ${ln.value}`);
          break;
        case "label":
          out.push(`${ln.t}:`);
          break;
        case "mono":
          out.push(`  ${ln.t}`);
          break;
        case "gap":
          out.push("");
          break;
        case "sign":
          out.push("______________________________", ln.t);
          break;
      }
    }
  });
  return `${out.join("\n")}\n`;
}

/** Drops what WinAnsi (the standard fonts' encoding) cannot show, so drawing never throws. */
function safe(font: PDFFont, t: string): string {
  const set = new Set(font.getCharacterSet());
  let r = "";
  for (const ch of t) r += set.has(ch.codePointAt(0) ?? 0) ? ch : "?";
  return r;
}

function wrap(font: PDFFont, size: number, text: string, width: number): string[] {
  const words = text.split(" ");
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    const next = cur === "" ? w : `${cur} ${w}`;
    if (font.widthOfTextAtSize(next, size) <= width || cur === "") cur = next;
    else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur !== "") lines.push(cur);
  return lines;
}

async function toPdf(pages: readonly Page[], input: LetterInput, s: LetterStrings): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.setTitle(s.iniTitle);
  doc.setProducer("ebicskit");
  doc.setCreator("ebicskit");
  doc.setCreationDate(input.date);
  doc.setModificationDate(input.date);
  const regular = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const mono = await doc.embedFont(StandardFonts.Courier);
  const W = 595.28;
  const H = 841.89;
  const M = 56;
  const labelW = 130;
  for (const p of pages) {
    let page = doc.addPage([W, H]);
    let y = H - M;
    const title = p.lines.find((l) => l.k === "title");
    /** A fresh sheet for the same letter: its title again, so a loose continuation page is still identifiable. */
    const continuation = (): void => {
      page = doc.addPage([W, H]);
      y = H - M;
      if (title?.k === "title") {
        for (const t of wrap(bold, 11, title.t, W - 2 * M)) {
          page.drawText(safe(bold, t), { x: M, y, size: 11, font: bold, color: rgb(0, 0, 0) });
          y -= 15;
        }
        y -= 9;
      }
    };
    /** Breaks to a continuation page unless `h` points still fit above the bottom margin. */
    const room = (h: number): void => {
      if (y - h < M) continuation();
    };
    const draw = (t: string, x: number, font: PDFFont, size: number): void => {
      // very long keys: continue on a fresh page rather than draw off the sheet
      room(0);
      page.drawText(safe(font, t), { x, y, size, font, color: rgb(0, 0, 0) });
    };
    for (const ln of p.lines) {
      switch (ln.k) {
        case "title":
          for (const t of wrap(bold, 14, ln.t, W - 2 * M)) {
            draw(t, M, bold, 14);
            y -= 18;
          }
          break;
        case "heading":
          draw(ln.t, M, bold, 11);
          y -= 15;
          break;
        case "para":
          for (const t of wrap(regular, 10, ln.t, W - 2 * M)) {
            draw(t, M, regular, 10);
            y -= 13;
          }
          break;
        case "kv": {
          draw(`${ln.label}:`, M, regular, 10);
          const vs = wrap(regular, 10, ln.value, W - 2 * M - labelW);
          for (const t of vs) {
            draw(t, M + labelW, bold, 10);
            y -= 13;
          }
          break;
        }
        case "label":
          draw(`${ln.t}:`, M, regular, 9);
          y -= 12;
          break;
        case "mono":
          draw(ln.t, M + 12, mono, 8);
          y -= 10;
          break;
        case "gap":
          y -= 9;
          break;
        case "sign":
          // the rule and its caption are one signature field: never split across sheets
          room(9);
          page.drawLine({ start: { x: M, y: y + 4 }, end: { x: W - M, y: y + 4 }, thickness: 0.5, color: rgb(0, 0, 0) });
          y -= 9;
          draw(ln.t, M, regular, 8);
          y -= 12;
          break;
      }
    }
  }
  return doc.save({ useObjectStreams: false });
}

/** Creates the letter renderer (PDF + text, de / en / fr). */
export const createLetterRenderer: CreateLetterRenderer = () => ({
  async render(input) {
    const s = STRINGS[input.lang] as LetterStrings | undefined;
    if (!s) throw new ClientError("invalid_options", `unknown letter language ${JSON.stringify(input.lang)}`, { sent: false });
    const { pages, hashes } = buildPages(input, s);
    const pdf = await toPdf(pages, input, s);
    return { pdf, text: toText(pages), hashes, lang: input.lang };
  },
});
