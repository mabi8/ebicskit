/**
 * Package VC acceptance (veu-plan § 6, row "VC order data"): the VEU order-data reader.
 *
 * - HVZ / HVU / HVD / HVT order data written in the shape of the XSDs is **XSD-valid** (checked here
 *   against `test/fixtures/xsd/H005`, xmllint-wasm) and parses to the documented values;
 * - the `HVSRequestOrderData` builder writes an XSD-valid document and takes only a 32-byte digest;
 * - the hostile set is **refused whole** (`VerificationError` `order_data_invalid`, `sent: true`):
 *   oversized, deeply nested, 10,000 orders, wrong namespace / root, a digest that is not 32 bytes,
 *   counts outside their schema types, missing or duplicated required elements, unknown elements in
 *   the EBICS namespace — and one bad order among good ones fails the whole answer.
 *
 * Synthetic only: made-up partner / user IDs, digit-only account numbers (not IBAN-shaped).
 */
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { validateXML } from "xmllint-wasm";
import { VerificationError } from "../errors.js";
import { NS, VEU_LIMITS, type VeuOrderDataReader } from "../internal/contracts.js";
import { realXml } from "../internal/wire.js";
import type { VeuOrderRef, VeuPage } from "../veu/types.js";
import { createVeuOrderDataReader } from "./veu.js";

const reader: VeuOrderDataReader = createVeuOrderDataReader({ xml: realXml() });
const enc = (s: string): Uint8Array => Buffer.from(s, "utf8");
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
const digest = (fill: number, length = 32): Uint8Array => new Uint8Array(length).fill(fill);

// ---------------------------------------------------------------------------------------------
// XSD validation (test-side)
// ---------------------------------------------------------------------------------------------

const XSD_DIR = new URL("../../test/fixtures/xsd/H005/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));

async function xsdErrors(doc: Uint8Array | string): Promise<string[]> {
  const main = xsdFiles.find((f) => f.fileName === "ebics_H005.xsd");
  if (!main) throw new Error("no ebics_H005.xsd");
  const contents = typeof doc === "string" ? doc : Buffer.from(doc).toString("utf8");
  const r = await validateXML({ xml: [{ fileName: "order-data.xml", contents }], schema: [main], preload: xsdFiles.filter((f) => f !== main) });
  return r.valid ? [] : r.errors.map((e) => e.message);
}

// ---------------------------------------------------------------------------------------------
// Synthetic order data, in the shape of the XSDs
// ---------------------------------------------------------------------------------------------

const DECL = '<?xml version="1.0" encoding="UTF-8"?>';
const ROOT_NS = `xmlns="${NS.H005}"`;

const SERVICE = '<Service><ServiceName>SCT</ServiceName><Scope>DE</Scope><Container containerType="ZIP"/><MsgName version="09" format="XML">pain.001</MsgName></Service>';
const SERVICE_MIN = "<Service><ServiceName>BTX</ServiceName><MsgName>pdf</MsgName></Service>";

const signer = (user: string, level = "A", name: string | null = "Test Signer"): string =>
  `<SignerInfo><PartnerID>PARTNER1</PartnerID><UserID>${user}</UserID>${name === null ? "" : `<Name>${name}</Name>`}` +
  `<Timestamp>2026-01-02T10:00:00.000Z</Timestamp><Permission AuthorisationLevel="${level}"/></SignerInfo>`;

const ORIGINATOR = "<OriginatorInfo><PartnerID>PARTNER9</PartnerID><UserID>USER03</UserID><Name>Test Originator</Name><Timestamp>2026-01-01T08:30:00Z</Timestamp></OriginatorInfo>";

interface HvzOrderParts {
  service?: string;
  orderId?: string;
  dataDigest?: string;
  head?: string;
  payment?: string;
  signing?: string;
  signers?: string;
  originator?: string;
  additional?: string;
  extra?: string;
}

function hvzOrder(p: HvzOrderParts = {}): string {
  return (
    "<OrderDetails>" +
    (p.service ?? SERVICE) +
    `<OrderID>${p.orderId ?? "A001"}</OrderID>` +
    (p.dataDigest ?? `<DataDigest SignatureVersion="A006">${b64(digest(0xab))}</DataDigest>`) +
    (p.head ?? "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>2048</OrderDataSize><OrderDetailsAvailable>false</OrderDetailsAvailable>") +
    (p.payment ?? '<TotalOrders>3</TotalOrders><TotalAmount isCredit="false">1234.50</TotalAmount><Currency>EUR</Currency>') +
    (p.signing ?? '<SigningInfo readyToBeSigned="true" NumSigRequired="2" NumSigDone="1"/>') +
    (p.signers ?? signer("USER02")) +
    (p.originator ?? ORIGINATOR) +
    (p.additional ?? "<AdditionalOrderInfo>batch seven</AdditionalOrderInfo>") +
    (p.extra ?? "") +
    "</OrderDetails>"
  );
}

const hvz = (...orders: string[]): string => `${DECL}<HVZResponseOrderData ${ROOT_NS}>${orders.join("")}</HVZResponseOrderData>`;

function hvuOrder(p: Omit<HvzOrderParts, "dataDigest" | "payment"> = {}): string {
  return (
    "<OrderDetails>" +
    (p.service ?? SERVICE) +
    `<OrderID>${p.orderId ?? "B002"}</OrderID>` +
    (p.head ?? "<OrderDataSize>512</OrderDataSize>") +
    (p.signing ?? '<SigningInfo readyToBeSigned="false" NumSigRequired="1" NumSigDone="0"/>') +
    (p.signers ?? "") +
    (p.originator ?? ORIGINATOR) +
    (p.additional ?? "") +
    (p.extra ?? "") +
    "</OrderDetails>"
  );
}

const hvu = (...orders: string[]): string => `${DECL}<HVUResponseOrderData ${ROOT_NS}>${orders.join("")}</HVUResponseOrderData>`;

interface HvdParts {
  dataDigest?: string;
  display?: string;
  head?: string;
  bankSignature?: string;
  signers?: string;
  extra?: string;
}

function hvd(p: HvdParts = {}): string {
  return (
    `${DECL}<HVDResponseOrderData ${ROOT_NS}>` +
    (p.dataDigest ?? `<DataDigest SignatureVersion="A006">${b64(digest(0xcd))}</DataDigest>`) +
    `<DisplayFile>${p.display ?? b64(enc("Display file\nline two\n"))}</DisplayFile>` +
    (p.head ?? "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>4096</OrderDataSize><OrderDetailsAvailable>true</OrderDetailsAvailable>") +
    (p.bankSignature ?? "") +
    (p.signers ?? signer("USER02", "E") + signer("USER04", "B", null)) +
    (p.extra ?? "") +
    "</HVDResponseOrderData>"
  );
}

const ACCOUNT_ORIG =
  '<AccountInfo><AccountNumber Role="Originator">1234567</AccountNumber><AccountNumber Role="Originator" international="true">ZZ00TEST0001</AccountNumber>' +
  '<BankCode Role="Originator">10020030</BankCode><AccountHolder Role="Originator">Test Holder One</AccountHolder></AccountInfo>';
const ACCOUNT_RECIP =
  '<AccountInfo><NationalAccountNumber Role="Recipient" format="other">987654</NationalAccountNumber>' +
  '<BankCode Role="Recipient" international="true">TESTZZ00XXX</BankCode></AccountInfo>';

function orderInfo(p: { msg?: string; accounts?: string; date?: string; amount?: string; descriptions?: string; extra?: string } = {}): string {
  return (
    "<OrderInfo>" +
    (p.msg ?? '<MsgName version="09">pain.001</MsgName>') +
    (p.accounts ?? ACCOUNT_ORIG + ACCOUNT_RECIP) +
    (p.date ?? "<ExecutionDate>2026-02-03</ExecutionDate>") +
    (p.amount ?? '<Amount isCredit="false" Currency="EUR">100.25</Amount>') +
    (p.descriptions ?? '<Description Type="Purpose">invoice 42</Description><Description Type="Comment">test</Description>') +
    (p.extra ?? "") +
    "</OrderInfo>"
  );
}

const hvt = (num: string, ...infos: string[]): string =>
  `${DECL}<HVTResponseOrderData ${ROOT_NS}><NumOrderInfos>${num}</NumOrderInfos>${infos.join("")}</HVTResponseOrderData>`;

const REF: VeuOrderRef = Object.freeze({
  orderId: "A001",
  partnerId: "PARTNER9",
  service: Object.freeze({ kind: "btf" as const, service: "SCT", scope: "DE", msgName: "pain.001", msgVersion: "09" }),
});
const PAGE: VeuPage = { offset: 0, limit: 100 };

function invalid(fn: () => unknown, label?: string): VerificationError {
  let e: unknown;
  try {
    fn();
  } catch (err) {
    e = err;
  }
  expect(e, label).toBeInstanceOf(VerificationError);
  const v = e as VerificationError;
  expect(v.code, label).toBe("order_data_invalid");
  expect(v.sent, label).toBe(true);
  return v;
}

// ---------------------------------------------------------------------------------------------
// The fixtures are XSD-valid
// ---------------------------------------------------------------------------------------------

describe("the synthetic fixtures are XSD-valid", () => {
  test.each([
    ["HVZ", hvz(hvzOrder(), hvzOrder({ orderId: "A002", payment: "", signers: "", additional: "", service: SERVICE_MIN }))],
    ["HVU", hvu(hvuOrder(), hvuOrder({ orderId: "B003", signers: signer("USER02") + signer("USER05", "E") }))],
    ["HVD", hvd()],
    ["HVT", hvt("7", orderInfo(), orderInfo({ msg: "", date: "", descriptions: "", amount: "<Amount>1</Amount>" }))],
  ])("%s", async (_label, doc) => {
    expect(await xsdErrors(doc)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// HVZ / HVU
// ---------------------------------------------------------------------------------------------

describe("parseOverview: HVZ", () => {
  test("every field of an order, as the bank wrote it", () => {
    const [o, ...rest] = reader.parseOverview("HVZ", enc(hvz(hvzOrder())));
    expect(rest).toEqual([]);
    expect(o).toBeDefined();
    if (!o) return;
    expect(o.source).toBe("HVZ");
    expect(o.orderId).toBe("A001");
    expect(o.partnerId).toBe("PARTNER9");
    expect(o.service).toEqual({ kind: "btf", service: "SCT", scope: "DE", container: "ZIP", msgName: "pain.001", msgVersion: "09", msgFormat: "XML" });
    expect(o.dataDigest).toEqual(digest(0xab));
    expect(o.signatureVersion).toBe("A006");
    expect(o.dataSize).toBe(2048);
    expect(o.dataAvailable).toBe(true);
    expect(o.detailsAvailable).toBe(false);
    expect(o.signing).toEqual({ ready: true, required: 2, done: 1 });
    expect(o.signers).toEqual([
      { partnerId: "PARTNER1", userId: "USER02", name: "Test Signer", timestamp: "2026-01-02T10:00:00.000Z", authorisationLevel: "A" },
    ]);
    expect(o.originator).toEqual({ partnerId: "PARTNER9", userId: "USER03", name: "Test Originator", timestamp: "2026-01-01T08:30:00Z" });
    expect(o.additionalInfo).toBe("batch seven");
    expect(o.totalOrders).toBe(3);
    expect(o.totalAmount).toEqual({ value: "1234.50", isCredit: false });
    expect(o.currency).toBe("EUR");
  });

  test("optional parts absent: null, never a default", () => {
    const [o] = reader.parseOverview("HVZ", enc(hvz(hvzOrder({ payment: "", signers: "", additional: "", service: SERVICE_MIN, originator: ORIGINATOR.replace("<Name>Test Originator</Name>", "") }))));
    expect(o?.service).toEqual({ kind: "btf", service: "BTX", msgName: "pdf" });
    expect(o?.totalOrders).toBeNull();
    expect(o?.totalAmount).toBeNull();
    expect(o?.currency).toBeNull();
    expect(o?.additionalInfo).toBeNull();
    expect(o?.signers).toEqual([]);
    expect(o?.originator.name).toBeNull();
  });

  test("TotalAmount without isCredit is null (not stated), not false", () => {
    const [o] = reader.parseOverview("HVZ", enc(hvz(hvzOrder({ payment: "<TotalAmount>0.0001</TotalAmount>" }))));
    expect(o?.totalAmount).toEqual({ value: "0.0001", isCredit: null });
    expect(o?.totalOrders).toBeNull();
  });

  test("several orders keep the bank's order; elements of other namespaces are ignored", () => {
    const ext = '<x:Ext xmlns:x="urn:example:ext"><x:Deep><x:Deeper>ignored</x:Deeper></x:Deep></x:Ext>';
    const doc = hvz(hvzOrder({ orderId: "C003" }), hvzOrder({ orderId: "A001", extra: ext }), hvzOrder({ orderId: "B002" }));
    expect(reader.parseOverview("HVZ", enc(doc)).map((o) => o.orderId)).toEqual(["C003", "A001", "B002"]);
  });

  test("XSD boolean and whitespace forms: 1 / 0, padded tokens, base64 with line breaks", () => {
    const d = b64(digest(0x11));
    const wrapped = `\n  ${d.slice(0, 20)}\n  ${d.slice(20)}\n`;
    const doc = hvz(
      hvzOrder({
        orderId: " A001 ",
        dataDigest: `<DataDigest SignatureVersion="A006">${wrapped}</DataDigest>`,
        head: "<OrderDataAvailable> 1 </OrderDataAvailable><OrderDataSize> 10 </OrderDataSize><OrderDetailsAvailable>0</OrderDetailsAvailable>",
        signing: '<SigningInfo readyToBeSigned="0" NumSigRequired="1" NumSigDone="0"/>',
      }),
    );
    const [o] = reader.parseOverview("HVZ", enc(doc));
    expect(o?.orderId).toBe("A001");
    expect(o?.dataDigest).toEqual(digest(0x11));
    expect(o?.dataAvailable).toBe(true);
    expect(o?.detailsAvailable).toBe(false);
    expect(o?.dataSize).toBe(10);
    expect(o?.signing).toEqual({ ready: false, required: 1, done: 0 });
  });

  test("a digest of another signature version is reported as is (only A006 is length-checked)", () => {
    const [o] = reader.parseOverview("HVZ", enc(hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A005">${b64(digest(0x22, 20))}</DataDigest>` }))));
    expect(o?.signatureVersion).toBe("A005");
    expect(o?.dataDigest).toEqual(digest(0x22, 20));
  });

  test("the result is frozen; the digest is a copy, not a view into the input", () => {
    const orders = reader.parseOverview("HVZ", enc(hvz(hvzOrder())));
    expect(Object.isFrozen(orders)).toBe(true);
    const o = orders[0];
    expect(Object.isFrozen(o)).toBe(true);
    expect(Object.isFrozen(o?.service)).toBe(true);
    expect(Object.isFrozen(o?.signers)).toBe(true);
    expect(Object.isFrozen(o?.signers[0])).toBe(true);
    expect(Object.isFrozen(o?.signing)).toBe(true);
    expect(o?.dataDigest).toBeInstanceOf(Uint8Array);
    expect(o?.dataDigest?.byteLength).toBe(32);
    expect(o?.dataDigest?.buffer.byteLength).toBe(32);
  });

  test("exactly maxOrders orders parse", () => {
    const one = hvzOrder();
    const doc = hvz(...Array.from({ length: VEU_LIMITS.maxOrders }, () => one));
    expect(reader.parseOverview("HVZ", enc(doc))).toHaveLength(VEU_LIMITS.maxOrders);
  });

  test("exactly maxSigners signers parse", () => {
    const signers = Array.from({ length: VEU_LIMITS.maxSigners }, (_, i) => signer(`U${i}`)).join("");
    const [o] = reader.parseOverview("HVZ", enc(hvz(hvzOrder({ signers }))));
    expect(o?.signers).toHaveLength(VEU_LIMITS.maxSigners);
  });
});

describe("parseOverview: HVU", () => {
  test("no digest, no availability flags, no totals: null", () => {
    const [o] = reader.parseOverview("HVU", enc(hvu(hvuOrder({ signers: signer("USER02", "E"), additional: "<AdditionalOrderInfo>x</AdditionalOrderInfo>" }))));
    expect(o).toEqual({
      source: "HVU",
      orderId: "B002",
      partnerId: "PARTNER9",
      service: { kind: "btf", service: "SCT", scope: "DE", container: "ZIP", msgName: "pain.001", msgVersion: "09", msgFormat: "XML" },
      dataDigest: null,
      signatureVersion: null,
      dataSize: 512,
      dataAvailable: null,
      detailsAvailable: null,
      signing: { ready: false, required: 1, done: 0 },
      signers: [{ partnerId: "PARTNER1", userId: "USER02", name: "Test Signer", timestamp: "2026-01-02T10:00:00.000Z", authorisationLevel: "E" }],
      originator: { partnerId: "PARTNER9", userId: "USER03", name: "Test Originator", timestamp: "2026-01-01T08:30:00Z" },
      additionalInfo: "x",
      totalOrders: null,
      totalAmount: null,
      currency: null,
    });
  });

  test("OriginatorInfo may carry further EBICS elements (##targetNamespace)", async () => {
    // A strict ##targetNamespace wildcard needs a global element: any one will do for the schema.
    const ext = `<HVSRequestOrderData><CancelledDataDigest SignatureVersion="A006">${b64(digest(3))}</CancelledDataDigest></HVSRequestOrderData>`;
    const originator = ORIGINATOR.replace("</OriginatorInfo>", `${ext}</OriginatorInfo>`);
    const doc = hvu(hvuOrder({ originator }));
    expect(await xsdErrors(doc)).toEqual([]);
    expect(reader.parseOverview("HVU", enc(doc))[0]?.originator.userId).toBe("USER03");
  });
});

describe("parseOverview: refused whole", () => {
  const cases: [string, "HVZ" | "HVU", string | Uint8Array][] = [
    ["not XML", "HVZ", "this is not xml"],
    ["empty", "HVZ", ""],
    ["binary", "HVZ", new Uint8Array([0x1f, 0x8b, 0, 0, 1, 2, 3])],
    ["DOCTYPE / entity", "HVZ", `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><HVZResponseOrderData ${ROOT_NS}>${hvzOrder()}</HVZResponseOrderData>`],
    ["wrong namespace", "HVZ", hvz(hvzOrder()).replace(NS.H005, "urn:org:ebics:H004")],
    ["no namespace", "HVZ", hvz(hvzOrder()).replace(` ${ROOT_NS}`, "")],
    ["HVU answer read as HVZ", "HVZ", hvu(hvuOrder())],
    ["HVZ answer read as HVU", "HVU", hvz(hvzOrder())],
    ["an HVD answer", "HVZ", hvd()],
    ["no OrderDetails (the schema requires one)", "HVZ", hvz()],
    ["an unknown EBICS element at the root", "HVZ", hvz(hvzOrder(), "<Surprise/>")],
    ["an unknown EBICS element in an order", "HVZ", hvz(hvzOrder({ extra: "<Surprise>1</Surprise>" }))],
    ["an un-namespaced element in an order", "HVZ", hvz(hvzOrder({ extra: '<Surprise xmlns="">1</Surprise>' }))],
    ["a DataDigest in an HVU order", "HVU", hvu(hvuOrder({ extra: `<DataDigest SignatureVersion="A006">${b64(digest(1))}</DataDigest>` }))],
    ["missing OrderID", "HVZ", hvz(hvzOrder().replace("<OrderID>A001</OrderID>", ""))],
    ["two OrderIDs", "HVZ", hvz(hvzOrder().replace("<OrderID>A001</OrderID>", "<OrderID>A001</OrderID><OrderID>A002</OrderID>"))],
    ["OrderID with element content", "HVZ", hvz(hvzOrder({ orderId: '<x:v xmlns:x="urn:example:ext">A001</x:v>' }))],
    ["OrderID lower case", "HVZ", hvz(hvzOrder({ orderId: "a001" }))],
    ["OrderID too long", "HVZ", hvz(hvzOrder({ orderId: "A0012" }))],
    ["OrderID starting with a digit", "HVZ", hvz(hvzOrder({ orderId: "1A01" }))],
    ["missing Service", "HVZ", hvz(hvzOrder({ service: "" }))],
    ["Service without MsgName", "HVZ", hvz(hvzOrder({ service: "<Service><ServiceName>SCT</ServiceName></Service>" }))],
    ["ServiceName of two characters", "HVZ", hvz(hvzOrder({ service: "<Service><ServiceName>SC</ServiceName><MsgName>pdf</MsgName></Service>" }))],
    ["MsgName with upper case", "HVZ", hvz(hvzOrder({ service: "<Service><ServiceName>SCT</ServiceName><MsgName>PAIN</MsgName></Service>" }))],
    ["bad containerType", "HVZ", hvz(hvzOrder({ service: '<Service><ServiceName>SCT</ServiceName><Container containerType="TAR"/><MsgName>pdf</MsgName></Service>' }))],
    ["missing DataDigest in HVZ", "HVZ", hvz(hvzOrder({ dataDigest: "" }))],
    ["A006 digest of 31 bytes", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1, 31))}</DataDigest>` }))],
    ["A006 digest of 33 bytes", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1, 33))}</DataDigest>` }))],
    ["A006 digest of 64 bytes", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1, 64))}</DataDigest>` }))],
    ["empty digest", "HVZ", hvz(hvzOrder({ dataDigest: '<DataDigest SignatureVersion="A006"></DataDigest>' }))],
    ["digest not base64", "HVZ", hvz(hvzOrder({ dataDigest: '<DataDigest SignatureVersion="A006">not*base64!not*base64!not*base64!not*base64!==</DataDigest>' }))],
    ["digest with bad padding", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1)).replace("=", "")}</DataDigest>` }))],
    ["digest without SignatureVersion", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest>${b64(digest(1))}</DataDigest>` }))],
    ["SignatureVersion not A\\d{3}", "HVZ", hvz(hvzOrder({ dataDigest: `<DataDigest SignatureVersion="X006">${b64(digest(1))}</DataDigest>` }))],
    ["OrderDataSize 0 (positiveInteger)", "HVZ", hvz(hvzOrder({ head: "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>0</OrderDataSize><OrderDetailsAvailable>true</OrderDetailsAvailable>" }))],
    ["OrderDataSize negative", "HVU", hvu(hvuOrder({ head: "<OrderDataSize>-5</OrderDataSize>" }))],
    ["OrderDataSize in exponent form", "HVU", hvu(hvuOrder({ head: "<OrderDataSize>1e3</OrderDataSize>" }))],
    ["OrderDataSize beyond a safe integer", "HVU", hvu(hvuOrder({ head: "<OrderDataSize>99999999999999999999</OrderDataSize>" }))],
    ["OrderDataAvailable not a boolean", "HVZ", hvz(hvzOrder({ head: "<OrderDataAvailable>yes</OrderDataAvailable><OrderDataSize>1</OrderDataSize><OrderDetailsAvailable>true</OrderDetailsAvailable>" }))],
    ["missing OrderDetailsAvailable", "HVZ", hvz(hvzOrder({ head: "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>1</OrderDataSize>" }))],
    ["missing SigningInfo", "HVZ", hvz(hvzOrder({ signing: "" }))],
    ["NumSigRequired 0", "HVZ", hvz(hvzOrder({ signing: '<SigningInfo readyToBeSigned="true" NumSigRequired="0" NumSigDone="0"/>' }))],
    ["NumSigDone negative", "HVZ", hvz(hvzOrder({ signing: '<SigningInfo readyToBeSigned="true" NumSigRequired="2" NumSigDone="-1"/>' }))],
    ["NumSigDone missing", "HVZ", hvz(hvzOrder({ signing: '<SigningInfo readyToBeSigned="true" NumSigRequired="2"/>' }))],
    ["readyToBeSigned not a boolean", "HVZ", hvz(hvzOrder({ signing: '<SigningInfo readyToBeSigned="maybe" NumSigRequired="2" NumSigDone="1"/>' }))],
    ["AuthorisationLevel X", "HVZ", hvz(hvzOrder({ signers: signer("USER02", "X") }))],
    ["signer without Permission", "HVZ", hvz(hvzOrder({ signers: signer("USER02").replace('<Permission AuthorisationLevel="A"/>', "") }))],
    ["signer with a bad UserID", "HVZ", hvz(hvzOrder({ signers: signer("USER 02") }))],
    ["signer with a bad Timestamp", "HVZ", hvz(hvzOrder({ signers: signer("USER02").replace("2026-01-02T10:00:00.000Z", "yesterday") }))],
    ["missing OriginatorInfo", "HVZ", hvz(hvzOrder({ originator: "" }))],
    ["originator without PartnerID", "HVZ", hvz(hvzOrder({ originator: ORIGINATOR.replace("<PartnerID>PARTNER9</PartnerID>", "") }))],
    ["AdditionalOrderInfo of 256 characters", "HVZ", hvz(hvzOrder({ additional: `<AdditionalOrderInfo>${"x".repeat(256)}</AdditionalOrderInfo>` }))],
    ["TotalOrders negative", "HVZ", hvz(hvzOrder({ payment: "<TotalOrders>-1</TotalOrders>" }))],
    ["TotalAmount with five decimals", "HVZ", hvz(hvzOrder({ payment: "<TotalAmount>1.23456</TotalAmount>" }))],
    ["TotalAmount not a number", "HVZ", hvz(hvzOrder({ payment: "<TotalAmount>lots</TotalAmount>" }))],
    ["TotalAmount isCredit not a boolean", "HVZ", hvz(hvzOrder({ payment: '<TotalAmount isCredit="no">1</TotalAmount>' }))],
    ["Currency lower case", "HVZ", hvz(hvzOrder({ payment: "<Currency>eur</Currency>" }))],
  ];

  test.each(cases)("%s", (label, order, doc) => {
    invalid(() => reader.parseOverview(order, typeof doc === "string" ? enc(doc) : doc), label);
  });

  test("one bad order among good ones fails the whole answer", () => {
    const good = hvzOrder();
    const doc = hvz(good, good, hvzOrder({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1, 31))}</DataDigest>` }), good);
    invalid(() => reader.parseOverview("HVZ", enc(doc)));
  });

  test("more than maxOrders orders is refused, not cut", () => {
    const one = hvzOrder();
    invalid(() => reader.parseOverview("HVZ", enc(hvz(...Array.from({ length: VEU_LIMITS.maxOrders + 1 }, () => one)))));
  });

  test("10,000 orders", () => {
    const one = hvuOrder();
    invalid(() => reader.parseOverview("HVU", enc(hvu(...Array.from({ length: 10_000 }, () => one)))));
  });

  test("more than maxSigners signers on one order", () => {
    const signers = Array.from({ length: VEU_LIMITS.maxSigners + 1 }, (_, i) => signer(`U${i}`)).join("");
    invalid(() => reader.parseOverview("HVZ", enc(hvz(hvzOrder({ signers })))));
  });

  test("deeply nested (inside an extension element the reader would otherwise ignore)", () => {
    const depth = 5000;
    const deep = `<x:d xmlns:x="urn:example:ext">${"<x:d>".repeat(depth)}${"</x:d>".repeat(depth)}</x:d>`;
    invalid(() => reader.parseOverview("HVZ", enc(hvz(hvzOrder({ extra: deep })))));
  });

  test("order data over maxOrderDataBytes is refused before parsing", () => {
    const big = new Uint8Array(VEU_LIMITS.maxOrderDataBytes + 1).fill(0x20);
    invalid(() => reader.parseOverview("HVZ", big));
  });

  test("the error names the order type and never echoes the data", () => {
    const e = invalid(() => reader.parseOverview("HVZ", enc(hvz(hvzOrder({ orderId: "secretvalue" })))));
    expect(e.message).toMatch(/^HVZ order data: /);
    expect(e.message).not.toContain("secretvalue");
  });
});

// ---------------------------------------------------------------------------------------------
// HVD
// ---------------------------------------------------------------------------------------------

describe("parseStatus: HVD", () => {
  test("every field", () => {
    const s = reader.parseStatus(REF, enc(hvd()));
    expect(s.order).toEqual(REF);
    expect(s.dataDigest).toEqual(digest(0xcd));
    expect(s.signatureVersion).toBe("A006");
    expect(Buffer.from(s.displayFile).toString("utf8")).toBe("Display file\nline two\n");
    expect(s.dataAvailable).toBe(true);
    expect(s.dataSize).toBe(4096);
    expect(s.detailsAvailable).toBe(true);
    expect(s.signers).toEqual([
      { partnerId: "PARTNER1", userId: "USER02", name: "Test Signer", timestamp: "2026-01-02T10:00:00.000Z", authorisationLevel: "E" },
      { partnerId: "PARTNER1", userId: "USER04", name: null, timestamp: "2026-01-02T10:00:00.000Z", authorisationLevel: "B" },
    ]);
    expect(Object.isFrozen(s)).toBe(true);
    expect(Object.isFrozen(s.order)).toBe(true);
  });

  test("the order reference is a copy of the caller's", () => {
    const ref = { orderId: "A001", partnerId: "PARTNER9", service: { kind: "btf" as const, service: "SCT", msgName: "pain.001" } };
    const s = reader.parseStatus(ref, enc(hvd()));
    ref.orderId = "Z999";
    expect(s.order.orderId).toBe("A001");
  });

  test("an empty display file and no signers", () => {
    const s = reader.parseStatus(REF, enc(hvd({ display: "", signers: "" })));
    expect(s.displayFile).toEqual(new Uint8Array(0));
    expect(s.signers).toEqual([]);
  });

  test("a display file of exactly maxDisplayFileBytes", () => {
    const s = reader.parseStatus(REF, enc(hvd({ display: b64(new Uint8Array(VEU_LIMITS.maxDisplayFileBytes).fill(0x41)) })));
    expect(s.displayFile.byteLength).toBe(VEU_LIMITS.maxDisplayFileBytes);
  });

  const cases: [string, string][] = [
    ["wrong root", hvz(hvzOrder())],
    ["wrong namespace", hvd().replace(NS.H005, "urn:example:other")],
    ["missing DataDigest", hvd({ dataDigest: "" })],
    ["A006 digest of 20 bytes", hvd({ dataDigest: `<DataDigest SignatureVersion="A006">${b64(digest(1, 20))}</DataDigest>` })],
    ["display file not base64", hvd({ display: "%%%%" })],
    ["display file over maxDisplayFileBytes", hvd({ display: b64(new Uint8Array(VEU_LIMITS.maxDisplayFileBytes + 1)) })],
    ["missing DisplayFile", hvd().replace(/<DisplayFile>[^<]*<\/DisplayFile>/, "")],
    ["BankSignature (maxOccurs 0)", hvd({ bankSignature: "<BankSignature/>" })],
    ["OrderDataSize 0", hvd({ head: "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>0</OrderDataSize><OrderDetailsAvailable>true</OrderDetailsAvailable>" })],
    ["OrderDetailsAvailable missing", hvd({ head: "<OrderDataAvailable>true</OrderDataAvailable><OrderDataSize>1</OrderDataSize>" })],
    ["unknown EBICS element", hvd({ extra: "<OrderID>A001</OrderID>" })],
    ["too many signers", hvd({ signers: Array.from({ length: VEU_LIMITS.maxSigners + 1 }, (_, i) => signer(`U${i}`)).join("") })],
  ];
  test.each(cases)("refused: %s", (label, doc) => {
    invalid(() => reader.parseStatus(REF, enc(doc)), label);
  });
});

// ---------------------------------------------------------------------------------------------
// HVT
// ---------------------------------------------------------------------------------------------

describe("parseDetails: HVT", () => {
  test("every field of an order info", () => {
    const d = reader.parseDetails(REF, PAGE, enc(hvt("7", orderInfo())));
    expect(d.order).toEqual(REF);
    expect(d.total).toBe(7);
    expect(d.page).toEqual(PAGE);
    expect(d.items).toEqual([
      {
        msgName: "pain.001",
        accounts: [
          { role: "Originator", accountNumber: "ZZ00TEST0001", bankCode: "10020030", holder: "Test Holder One" },
          { role: "Recipient", accountNumber: "987654", bankCode: "TESTZZ00XXX", holder: null },
        ],
        executionDate: "2026-02-03",
        amount: { value: "100.25", isCredit: false, currency: "EUR" },
        descriptions: [
          { type: "Purpose", text: "invoice 42" },
          { type: "Comment", text: "test" },
        ],
      },
    ]);
    expect(Object.isFrozen(d)).toBe(true);
    expect(Object.isFrozen(d.items[0]?.accounts)).toBe(true);
  });

  test("optional parts absent: null / empty, and no currency default", () => {
    const d = reader.parseDetails(REF, PAGE, enc(hvt("1", orderInfo({ msg: "", date: "", descriptions: "", amount: "<Amount>1</Amount>" }))));
    expect(d.items[0]).toMatchObject({ msgName: null, executionDate: null, amount: { value: "1", isCredit: null, currency: null }, descriptions: [] });
  });

  test("an execution date with a time zone is reported as its date", () => {
    const d = reader.parseDetails(REF, PAGE, enc(hvt("1", orderInfo({ date: "<ExecutionDate>2026-02-03+01:00</ExecutionDate>" }))));
    expect(d.items[0]?.executionDate).toBe("2026-02-03");
  });

  test("three accounts (the schema's maximum)", async () => {
    const third = '<AccountInfo><AccountNumber Role="Charges">5555</AccountNumber></AccountInfo>';
    const doc = hvt("1", orderInfo({ accounts: ACCOUNT_ORIG + ACCOUNT_RECIP + third }));
    expect(await xsdErrors(doc)).toEqual([]);
    expect(reader.parseDetails(REF, PAGE, enc(doc)).items[0]?.accounts[2]).toEqual({ role: "Charges", accountNumber: "5555", bankCode: null, holder: null });
  });

  test("limit 0 means unlimited: more items than any limit are fine up to maxOrderInfos", () => {
    const one = orderInfo();
    const d = reader.parseDetails(REF, { offset: 0, limit: 0 }, enc(hvt("300", ...Array.from({ length: 300 }, () => one))));
    expect(d.items).toHaveLength(300);
  });

  const one = orderInfo();
  const cases: [string, VeuPage, string][] = [
    ["wrong root", PAGE, hvd()],
    ["no OrderInfo (the schema requires one)", PAGE, hvt("0")],
    ["missing NumOrderInfos", PAGE, hvt("1", one).replace("<NumOrderInfos>1</NumOrderInfos>", "")],
    ["NumOrderInfos of 11 digits", PAGE, hvt("12345678901", one)],
    ["NumOrderInfos negative", PAGE, hvt("-1", one)],
    ["more items than NumOrderInfos", PAGE, hvt("1", one, one)],
    ["more items than the page's limit", { offset: 0, limit: 2 }, hvt("5", one, one, one)],
    ["more than maxOrderInfos", { offset: 0, limit: 0 }, hvt("5000", ...Array.from({ length: VEU_LIMITS.maxOrderInfos + 1 }, () => one))],
    ["one AccountInfo", PAGE, hvt("1", orderInfo({ accounts: ACCOUNT_ORIG }))],
    ["four AccountInfos", PAGE, hvt("1", orderInfo({ accounts: ACCOUNT_ORIG + ACCOUNT_RECIP + ACCOUNT_ORIG + ACCOUNT_RECIP }))],
    ["AccountInfo without an account number", PAGE, hvt("1", orderInfo({ accounts: ACCOUNT_ORIG + '<AccountInfo><BankCode Role="Recipient">10020030</BankCode></AccountInfo>' }))],
    ["account number without Role", PAGE, hvt("1", orderInfo({ accounts: ACCOUNT_ORIG + "<AccountInfo><AccountNumber>1234</AccountNumber></AccountInfo>" }))],
    ["account Role outside the enumeration", PAGE, hvt("1", orderInfo({ accounts: ACCOUNT_ORIG + '<AccountInfo><AccountNumber Role="Thief">1234</AccountNumber></AccountInfo>' }))],
    ["missing Amount", PAGE, hvt("1", orderInfo({ amount: "" }))],
    ["Amount not a decimal", PAGE, hvt("1", orderInfo({ amount: "<Amount>1,00</Amount>" }))],
    ["Amount Currency lower case", PAGE, hvt("1", orderInfo({ amount: '<Amount Currency="eur">1</Amount>' }))],
    ["ExecutionDate not a date", PAGE, hvt("1", orderInfo({ date: "<ExecutionDate>03.02.2026</ExecutionDate>" }))],
    ["five Descriptions", PAGE, hvt("1", orderInfo({ descriptions: '<Description Type="Purpose">a</Description>'.repeat(5) }))],
    ["Description Type outside the enumeration", PAGE, hvt("1", orderInfo({ descriptions: '<Description Type="Secret">a</Description>' }))],
    ["Description without Type", PAGE, hvt("1", orderInfo({ descriptions: "<Description>a</Description>" }))],
    ["unknown EBICS element in an OrderInfo", PAGE, hvt("1", orderInfo({ extra: "<OrderID>A001</OrderID>" }))],
  ];
  test.each(cases)("refused: %s", (label, page, doc) => {
    invalid(() => reader.parseDetails(REF, page, enc(doc)), label);
  });
});

// ---------------------------------------------------------------------------------------------
// HVS order data (P2)
// ---------------------------------------------------------------------------------------------

describe("hvsRequestOrderData", () => {
  test("an XSD-valid HVSRequestOrderData carrying the digest as A006", async () => {
    const d = digest(0x5a);
    const bytes = reader.hvsRequestOrderData(d);
    expect(await xsdErrors(bytes)).toEqual([]);
    const doc = realXml().parse(bytes);
    expect(doc.root.namespaceUri).toBe(NS.H005);
    expect(doc.root.localName).toBe("HVSRequestOrderData");
    const c = realXml().child(doc.root, NS.H005, "CancelledDataDigest");
    expect(c).not.toBeNull();
    if (!c) return;
    expect(realXml().attribute(c, null, "SignatureVersion")).toBe("A006");
    expect(realXml().text(c)).toBe(b64(d));
  });

  test("deterministic", () => {
    expect(reader.hvsRequestOrderData(digest(1))).toEqual(reader.hvsRequestOrderData(digest(1)));
  });

  test.each([0, 1, 31, 33, 64])("a digest of %i bytes is refused (ClientError invalid_options, sent: false)", (n) => {
    let e: unknown;
    try {
      reader.hvsRequestOrderData(digest(1, n));
    } catch (err) {
      e = err;
    }
    expect(e).toMatchObject({ kind: "client", code: "invalid_options", sent: false });
  });

  test("not a Uint8Array is refused", () => {
    expect(() => reader.hvsRequestOrderData("x".repeat(32) as unknown as Uint8Array)).toThrow();
  });
});
