/**
 * Fix-2 (QA-2 finding "seam K x bank segmentation (download)"): EBICS segments the base64 TEXT of
 * the order data, and a bank may cut that text at any character count. A segment on its own is
 * therefore not base64 in general; only the concatenation of every segment's text is. The reader
 * (K / P) hands each segment's text over undecoded (`TransactionResponse.segmentBase64`), and the
 * transaction runner (O) joins them with `joinOrderDataSegments` and decodes once.
 */
import { describe, expect, test } from "vitest";
import { VerificationError } from "../../src/errors.js";
import { joinOrderDataSegments } from "../../src/internal/contracts.js";

const CTX = { phase: "transfer" as const, order: "BTD STM///mt940", transactionId: "AB".repeat(16) };

/** Cuts `text` into pieces of `size` characters (the last one shorter). */
const cut = (text: string, size: number): string[] => {
  const out: string[] = [];
  for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size));
  return out;
};

function rejects(fn: () => unknown): VerificationError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(VerificationError);
    const v = e as VerificationError;
    expect(v.code).toBe("invalid_base64");
    expect(v.sent).toBe(true);
    expect([v.phase, v.order, v.transactionId]).toEqual([CTX.phase, CTX.order, CTX.transactionId]);
    return v;
  }
  throw new Error("did not throw");
}

describe("joinOrderDataSegments", () => {
  const data = Buffer.from(Array.from({ length: 2000 }, (_v, i) => (i * 37 + 11) & 0xff));
  const text = data.toString("base64");

  test.each([1, 2, 3, 5, 997, 999, 1000, 1001, 1002, 1003, text.length])("segments of %i characters join to the order data", (size) => {
    const parts = cut(text, size);
    expect(Buffer.from(joinOrderDataSegments(parts, CTX))).toEqual(data);
  });

  test("an unaligned segment is not base64 on its own (why the reader must not decode it)", () => {
    const parts = cut(text, 1001);
    expect(parts.length).toBeGreaterThan(1);
    expect((parts[0] ?? "").length % 4).not.toBe(0);
    // Node's decoder is lenient: it silently drops the dangling characters, so decoding per
    // segment does not even fail — it loses bits.
    const perSegment = Buffer.concat(parts.map((p) => Buffer.from(p, "base64")));
    expect(perSegment.equals(data)).toBe(false);
  });

  test("XML whitespace inside a segment's text is ignored", () => {
    const parts = cut(text, 1001).map((p) => p.replace(/(.{76})/g, "$1\r\n "));
    expect(Buffer.from(joinOrderDataSegments(parts, CTX))).toEqual(data);
  });

  test("an empty order data (one empty segment) is zero bytes", () => {
    expect(joinOrderDataSegments([""], CTX).length).toBe(0);
  });

  test("no segments at all is refused", () => {
    rejects(() => joinOrderDataSegments([], CTX));
  });

  test("a truncated segment surfaces once the texts are joined", () => {
    const parts = cut(text, 1001);
    const middle = parts[1] ?? "";
    // Three characters off: the total length is no longer a length base64 text can have.
    rejects(() => joinOrderDataSegments([parts[0] ?? "", middle.slice(0, -3), ...parts.slice(2)], CTX));
    // The last segment cut: same.
    rejects(() => joinOrderDataSegments([...parts.slice(0, -1), (parts.at(-1) ?? "").slice(0, -1)], CTX));
  });

  test("padding anywhere but at the very end, foreign characters and non-canonical endings are refused", () => {
    rejects(() => joinOrderDataSegments(["QQ==", "QQ=="], CTX));
    rejects(() => joinOrderDataSegments(["QUFB", "QQ*="], CTX));
    rejects(() => joinOrderDataSegments(["QUFB", "QR=="], CTX)); // non-zero trailing bits
    rejects(() => joinOrderDataSegments(["A==="], CTX));
    rejects(() => joinOrderDataSegments(["QUJD-_"], CTX)); // base64url is not base64
  });
});
