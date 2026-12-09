/**
 * Package E acceptance: the mock bank's behaviour and every scripted fault of the contract
 * (`MockFault`), plus the QA-0 additions (`bank-key-unknown`, a response signed by a pending
 * key) — each checked on the bytes the bank sends.
 *
 * Checklist (credited, MIT): `@kage0x3b/ebics-client` at bd26081, test/unit/downloadTransaction.test.ts
 * and test/unit/exchangeValidation.test.ts — segmented H005 / H004 downloads with receipt 0 / 1,
 * 090005 on initialisation, a transfer answer for another transaction, a missing header
 * ReturnCode, an HTML page with HTTP 200, a non-200 status. The cases are re-stated here as
 * mock-bank behaviour; nothing is copied, and the requests are built by `./test-client.ts`.
 */
import { constants, createPublicKey, sign as nodeSign, type KeyObject } from "node:crypto";
import { describe, expect, test } from "vitest";
import { TransportError } from "../../src/errors.js";
import type { MockBankScenario, MockFault, MockFaultTrigger } from "../harness/mock-bank.js";
import { certificateHash, esHashBytes, publicKeyHash, rsaDecryptKey, sha256 } from "./crypto.js";
import { createMockBank, type MockBankScenarioExt, type MockFaultExt } from "./index.js";
import { seededBytes } from "./keys.js";
import {
  decrypt,
  downloadInit,
  hpb,
  post,
  read,
  receipt,
  transfer,
  upload,
  vectorBankKeys,
  vectorParty,
  type Bank,
  type Order,
  type Party,
} from "./test-client.js";
import { child, parse, path, textOf } from "./xml.js";

const me: Party = await vectorParty();
const vb = await vectorBankKeys();
const BANK: Bank = { auth: vb.auth, enc: vb.enc, authCert: vb.authCert, encCert: vb.encCert };
const STM: Order = { btf: { service: "STM", msgName: "mt940" } };

const ready = {
  partnerId: "PARTNER1",
  userId: "USER0001",
  state: "ready" as const,
  keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
};

function scenario(extra: Partial<MockBankScenarioExt> = {}, faults: { when: MockFaultTrigger; fault: MockFaultExt }[] = []): MockBankScenarioExt {
  return {
    format: "ebicskit-mock-bank/1",
    name: "unit",
    description: "mock bank unit scenario",
    protocols: ["H005", "H004"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [ready],
    downloads: [
      { order: { btf: { service: "STM", msgName: "mt940" } }, files: [{ payload: { random: { bytes: 2000, seed: 7 } } }], segmentSize: 1000 },
      { order: { orderType: "STA" }, files: [{ payload: { text: "STA file one" } }, { payload: { text: "STA file two" } }] },
    ],
    uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }, { order: { orderType: "CCT" }, businessCode: "000000" }],
    faults,
    ...extra,
  };
}

async function bankWith(faults: { when: MockFaultTrigger; fault: MockFaultExt }[] = [], extra: Partial<MockBankScenarioExt> = {}) {
  return createMockBank(scenario(extra, faults));
}

type B = Awaited<ReturnType<typeof bankWith>>;
const send = async (bank: B, xml: string) => read(await bank.transport.post(post(xml)), vb.auth);

/** Runs a full STM download; returns every response. */
async function download(bank: B, auth: KeyObject = vb.auth) {
  const init = read(await bank.transport.post(post(downloadInit("H005", me, BANK, STM))), auth);
  const out = [init];
  const tx = init.txId ?? "";
  const n = init.numSegments ?? 1;
  for (let i = 2; i <= n; i++) out.push(read(await bank.transport.post(post(transfer("H005", me, tx, i, i === n))), auth));
  return out;
}

describe("normal operation", () => {
  test("a segmented download decrypts to the payload; receipt confirms", async () => {
    const bank = await bankWith();
    const r = await download(bank);
    expect(r.map((x) => x.segment)).toEqual([{ n: 1, last: false }, { n: 2, last: false }, { n: 3, last: true }]);
    expect(r.every((x) => x.signature.signatureOk && x.signature.digestOk)).toBe(true);
    const data = decrypt(me, r[0]?.encryptedKey ?? "", r.map((x) => x.orderData ?? "").join(""));
    expect(data.equals(seededBytes(7, 2000))).toBe(true);
    // segmentSize 1000 is a multiple of 4, so here each segment happens to be base64 on its own.
    for (const x of r) expect((x.orderData ?? "").length % 4).toBe(0);
    const rc = await send(bank, receipt("H005", me, r[0]?.txId ?? "", true));
    expect(rc.technical).toBe("011000");
    // A finished transaction is unknown afterwards.
    expect((await send(bank, transfer("H005", me, r[0]?.txId ?? "", 2, false))).technical).toBe("091101");
  });

  test("an unaligned segmentSize is used as is: segments are cuts of the base64 text (Fix-2)", async () => {
    for (const size of [1001, 1002, 1003, 999]) {
      const stm = { order: { btf: { service: "STM", msgName: "mt940" } }, files: [{ payload: { random: { bytes: 2000, seed: 7 } } }], segmentSize: size };
      const bank = await bankWith([], { downloads: [stm] });
      const r = await download(bank);
      const texts = r.map((x) => x.orderData ?? "");
      const whole = texts.join("");
      // Every segment but the last is exactly `size` characters; none is padded but the last.
      expect(texts.slice(0, -1).every((t) => t.length === size)).toBe(true);
      expect(texts.slice(0, -1).some((t) => t.includes("="))).toBe(false);
      expect(r.at(-1)?.segment).toEqual({ n: texts.length, last: true });
      // Only the joined text is the order data.
      expect(decrypt(me, r[0]?.encryptedKey ?? "", whole).equals(seededBytes(7, 2000))).toBe(true);
      expect((texts[0] ?? "").length % 4).not.toBe(0);
    }
  });

  test("negative receipt redelivers by default; `drop` drops; files come one per transaction", async () => {
    const bank = await bankWith();
    const sta = async () => send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }));
    const a = await sta();
    expect(decrypt(me, a.encryptedKey ?? "", a.orderData ?? "").toString()).toBe("STA file one");
    expect((await send(bank, receipt("H004", me, a.txId ?? "", false))).technical).toBe("011001");
    const b = await sta();
    expect(decrypt(me, b.encryptedKey ?? "", b.orderData ?? "").toString()).toBe("STA file one");
    await send(bank, receipt("H004", me, b.txId ?? "", true));
    const c = await sta();
    expect(decrypt(me, c.encryptedKey ?? "", c.orderData ?? "").toString()).toBe("STA file two");
    // Abandoned (no receipt): stays.
    const d = await sta();
    expect(decrypt(me, d.encryptedKey ?? "", d.orderData ?? "").toString()).toBe("STA file two");
    await send(bank, receipt("H004", me, d.txId ?? "", true));
    expect((await sta()).business).toBe("090005");

    const dropBank = await bankWith([], {
      downloads: [{ order: { orderType: "STA" }, files: [{ payload: { text: "x" } }], onNegativeReceipt: "drop" }],
    });
    const e = await send(dropBank, downloadInit("H004", me, BANK, { orderType: "STA" }));
    await send(dropBank, receipt("H004", me, e.txId ?? "", false));
    expect((await send(dropBank, downloadInit("H004", me, BANK, { orderType: "STA" }))).business).toBe("090005");
  });

  test("a date range redelivers confirmed files only with rangeRedelivers", async () => {
    const bank = await bankWith([], {
      downloads: [{ order: { orderType: "STA" }, files: [{ payload: { text: "only" } }], rangeRedelivers: true }],
    });
    const a = await send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }));
    await send(bank, receipt("H004", me, a.txId ?? "", true));
    expect((await send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }))).business).toBe("090005");
    const ranged = await send(bank, downloadInit("H004", me, BANK, { orderType: "STA", range: { from: "2026-01-01", to: "2026-01-31" } }));
    expect(decrypt(me, ranged.encryptedKey ?? "", ranged.orderData ?? "").toString()).toBe("only");
  });

  test("a ZIP file is built deterministically from named members", async () => {
    const files = [{ zip: [{ name: "a.xml", payload: { text: "<a/>" } }, { name: "b.xml", payload: { text: "<b/>" } }] }];
    const one = await bankWith([], { downloads: [{ order: { orderType: "STA" }, files }] });
    const two = await bankWith([], { downloads: [{ order: { orderType: "STA" }, files }] });
    const get = async (b: B) => {
      const r = await send(b, downloadInit("H004", me, BANK, { orderType: "STA" }));
      return decrypt(me, r.encryptedKey ?? "", r.orderData ?? "");
    };
    const z1 = await get(one);
    expect(z1.readUInt32LE(0)).toBe(0x04034b50);
    expect(z1.includes(Buffer.from("a.xml"))).toBe(true);
    expect(z1.equals(await get(two))).toBe(true);
  });

  test("uploads: three segments, A006 verified, order ID and business code", async () => {
    const bank = await bankWith([], { uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, businessCode: "091116", orderId: "Z007" }] });
    const data = seededBytes(3, 5000);
    const u = upload("H005", me, BANK, { btf: { service: "SCT", msgName: "pain.001" } }, data, 3);
    const i = await send(bank, u.init);
    expect([i.technical, i.business]).toEqual(["000000", "000000"]);
    expect(textOf(path(i.root, "header", "mutable", "OrderID"))).toBe("Z007");
    const tx = i.txId ?? "";
    const s1 = await send(bank, transfer("H005", me, tx, 1, false, u.segments[0]));
    const s2 = await send(bank, transfer("H005", me, tx, 2, false, u.segments[1]));
    const s3 = await send(bank, transfer("H005", me, tx, 3, true, u.segments[2]));
    expect([s1.business, s2.business, s3.business]).toEqual(["000000", "000000", "091116"]);
    const ex = bank.log.find((e) => e.upload);
    expect(Buffer.from(ex?.upload?.data ?? []).equals(data)).toBe(true);
    expect(ex?.upload?.signatureValid).toBe(true);
    expect(ex?.upload?.signatureClass).toBe("T");
  });

  // EBICS 3.0 §14: "The characters restricted to the operating system (CR, LF and Ctrl-Z) are not
  // included in the calculation of hash values of the A005/A006 ES."
  test("uploads: a multi-line document verifies over the hash without CR/LF/Ctrl-Z, and only over that", async () => {
    const order = { btf: { service: "SCT", msgName: "pain.001" } };
    const bank = await bankWith([], { uploads: [{ order }] });
    const data = Buffer.from('<?xml version="1.0" encoding="UTF-8"?>\r\n<Document>\n  <CstmrCdtTrfInitn/>\r\n</Document>\n\x1a');
    const stripped = Buffer.from('<?xml version="1.0" encoding="UTF-8"?><Document>  <CstmrCdtTrfInitn/></Document>');
    expect(esHashBytes(data).equals(stripped)).toBe(true);
    const run = async (signature?: Uint8Array) => {
      const u = upload("H005", me, BANK, order, data, 1, signature ? { signature } : {});
      expect(u.init).toContain(`>${sha256(stripped).toString("base64")}</DataDigest>`);
      const i = await send(bank, u.init);
      const t = await send(bank, transfer("H005", me, i.txId ?? "", 1, true, u.segments[0]));
      return { business: t.business, up: bank.log.filter((e) => e.upload).at(-1)?.upload };
    };
    const ok = await run();
    expect(ok.business).toBe("000000");
    expect(Buffer.from(ok.up?.data ?? []).equals(data)).toBe(true);
    expect(ok.up?.signatureValid).toBe(true);
    expect(ok.up?.dataDigestValid).toBe(true);
    // Signed over SHA-256 of the raw bytes, CR/LF included: not the ES hash, refused.
    const pss = { key: me.signature, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
    const raw = await run(nodeSign("sha256", sha256(data), pss));
    expect(raw.business).toBe("091301");
    expect(raw.up?.signatureValid).toBe(false);
  });

  test("uploads: a signature by another key is refused (091301) and recorded as invalid; H004 works too", async () => {
    const bank = await bankWith();
    const data = Buffer.from("<Document/>");
    const u = upload("H004", me, BANK, { orderType: "CCT" }, data, 1, { signWith: me.authentication });
    const i = await send(bank, u.init);
    const t = await send(bank, transfer("H004", me, i.txId ?? "", 1, true, u.segments[0]));
    expect([t.technical, t.business]).toEqual(["000000", "091301"]);
    expect(bank.log.find((e) => e.upload)?.upload?.signatureValid).toBe(false);
    expect(bank.log.find((e) => e.upload)?.order).toBe("CCT");
  });

  test("an upload segment out of order is refused", async () => {
    const bank = await bankWith();
    const u = upload("H005", me, BANK, { btf: { service: "SCT", msgName: "pain.001" } }, Buffer.from("x"), 2);
    const i = await send(bank, u.init);
    expect((await send(bank, transfer("H005", me, i.txId ?? "", 2, true, u.segments[1]))).technical).toBe("091104");
  });

  test("permissions, locked subscribers, unknown orders, unknown users", async () => {
    const bank = await bankWith([], {
      subscribers: [
        { ...ready, permissions: [{ order: { orderType: "STA" }, level: "E" }] },
        { ...ready, userId: "USER0002", state: "locked" },
      ],
    });
    expect((await send(bank, downloadInit("H005", me, BANK, STM))).business).toBe("090003");
    expect((await send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }))).business).toBe("000000");
    expect((await send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }, "USER0002"))).technical).toBe("091002");
    expect((await send(bank, downloadInit("H004", me, BANK, { orderType: "STA" }, "NOBODY"))).technical).toBe("091003");
    // Not in the scenario at all (default permissions = the scenario's orders).
    const open = await bankWith();
    expect((await send(open, downloadInit("H004", me, BANK, { orderType: "C53" }))).business).toBe("090003");
  });

  test("admin orders: HTD / HKD / HAA / HPD are generated; HAC without data is 090005", async () => {
    const bank = await bankWith([], { subscribers: [{ ...ready, permissions: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, level: "T" }, { order: { btf: { service: "STM", msgName: "mt940" } }, level: "T" }, ...(["HTD", "HKD", "HAA", "HPD", "HAC"] as const).map((a) => ({ order: { admin: a }, level: "T" as const }))] }] });
    for (const [type, rootName] of [["HTD", "HTDResponseOrderData"], ["HKD", "HKDResponseOrderData"], ["HAA", "HAAResponseOrderData"], ["HPD", "HPDResponseOrderData"]] as const) {
      const r = await send(bank, downloadInit("H005", me, BANK, { admin: type }));
      expect(r.business).toBe("000000");
      const doc = parse(decrypt(me, r.encryptedKey ?? "", r.orderData ?? ""));
      expect(doc.root.local).toBe(rootName);
      await send(bank, receipt("H005", me, r.txId ?? "", true));
    }
    const htd = await send(bank, downloadInit("H005", me, BANK, { admin: "HTD" }));
    const doc = parse(decrypt(me, htd.encryptedKey ?? "", htd.orderData ?? ""));
    const perm = path(doc.root, "UserInfo", "Permission");
    expect(perm?.attrs.find((a) => a.local === "AuthorisationLevel")?.value).toBe("T");
    expect(textOf(child(perm, "AdminOrderType"))).toBe("BTU");
    // An explicit permission list is the whole list: HTD is refused when it is not on it.
    const strict = await bankWith([], { subscribers: [{ ...ready, permissions: [{ order: { orderType: "STA" }, level: "T" }] }] });
    expect((await send(strict, downloadInit("H005", me, BANK, { admin: "HTD" }))).business).toBe("090003");
    expect((await send(bank, downloadInit("H005", me, BANK, { admin: "HAC" }))).business).toBe("090005");
    const h4 = await send(bank, downloadInit("H004", me, BANK, { orderType: "HTD" }));
    expect(parse(decrypt(me, h4.encryptedKey ?? "", h4.orderData ?? "")).root.local).toBe("HTDResponseOrderData");
  });

  test("a bad client signature is 061001 and logged; a wrong host is 091011; HEV lists the protocols", async () => {
    const bank = await bankWith();
    const tampered = downloadInit("H005", me, BANK, STM).replace("<Timestamp>2026", "<Timestamp>2027");
    expect((await send(bank, tampered)).technical).toBe("061001");
    expect(bank.log[0]?.clientSignatureValid).toBe(false);
    expect((await send(bank, downloadInit("H005", me, BANK, STM).replace(/HOSTID01/g, "OTHERHOST"))).technical).toBe("091011");
    const hev = parse((await bank.transport.post(post('<?xml version="1.0"?><ebicsHEVRequest xmlns="http://www.ebics.org/H000"><HostID>HOSTID01</HostID></ebicsHEVRequest>'))).body);
    expect(textOf(path(hev.root, "SystemReturnCode", "ReturnCode"))).toBe("000000");
    expect(hev.root.children.filter((c) => c.type === "element" && c.local === "VersionNumber").map((c) => (c.type === "element" ? textOf(c) : ""))).toEqual(["03.00", "02.50"]);
    expect((await send(bank, transfer("H005", me, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 2, false))).technical).toBe("091101");
  });

  test("an HPB with a bad client signature is 061001", async () => {
    const bank = await bankWith();
    expect((await send(bank, hpb("H005", me).replace("<Nonce>00", "<Nonce>01"))).technical).toBe("061001");
    const ok = await send(bank, hpb("H005", me));
    expect(ok.technical).toBe("000000");
    expect(ok.encryptionDigest).toBe(certificateHash(me.encryptionCertDer).toString("base64"));
  });

  test("scenarios are validated", async () => {
    await expect(createMockBank({ ...scenario(), format: "nope" as "ebicskit-mock-bank/1" })).rejects.toThrow(/format/);
    await expect(createMockBank({ ...scenario(), subscribers: [{ partnerId: "P", userId: "U", state: "ready" }] })).rejects.toThrow(/no keys/);
    await expect(createMockBank({ ...scenario(), downloads: [{ order: { orderType: "STA" }, files: [] }] })).rejects.toThrow(/at least one file/);
    const sta = { order: { orderType: "STA" }, files: [{ payload: { text: "x" } }] };
    for (const segmentSize of [0, 1.5, 1024 * 1024 + 1]) {
      await expect(createMockBank({ ...scenario(), downloads: [{ ...sta, segmentSize }] })).rejects.toThrow(/segmentSize/);
    }
    await expect(createMockBank({ ...scenario(), downloads: [{ ...sta, segmentSize: 1 }] })).resolves.toBeDefined();
    // A plain contract scenario is accepted as is.
    const plain: MockBankScenario = { ...scenario(), faults: [] } as MockBankScenario;
    await expect(createMockBank(plain)).resolves.toBeDefined();
  });

  test("listen() serves the same bank over HTTP on localhost", async () => {
    const bank = await bankWith([{ when: { request: 2 }, fault: { kind: "refuse-connection" } }]);
    const url = await bank.listen();
    try {
      expect(url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/ebics$/);
      const res = await fetch(url, { method: "POST", body: downloadInit("H005", me, BANK, STM), headers: { "content-type": "text/xml" } });
      expect(res.status).toBe(200);
      const r = read({ status: 200, headers: {}, body: new Uint8Array(await res.arrayBuffer()) }, vb.auth);
      expect(r.signature.signatureOk).toBe(true);
      await expect(fetch(url, { method: "POST", body: "x" })).rejects.toThrow();
    } finally {
      await bank.close();
    }
  });
});

describe("faults of the contract", () => {
  const on = (fault: MockFault | MockFaultExt, when: MockFaultTrigger = { phase: "initialisation" }) => [{ when, fault }];

  test("bad-signature: digest still right, signature does not verify", async () => {
    const [init] = await download(await bankWith(on({ kind: "bad-signature" })));
    expect(init?.signature).toEqual({ present: true, digestOk: true, signatureOk: false });
  });

  test("wrong-digest: SignedInfo is validly signed, but its DigestValue does not match", async () => {
    const [init] = await download(await bankWith(on({ kind: "wrong-digest" })));
    expect(init?.signature).toEqual({ present: true, digestOk: false, signatureOk: true });
  });

  test("no-signature", async () => {
    const [init] = await download(await bankWith(on({ kind: "no-signature" })));
    expect(init?.signature.present).toBe(false);
  });

  test("missing-return-code: header ReturnCode gone, the rest signed", async () => {
    const [init] = await download(await bankWith(on({ kind: "missing-return-code" })));
    expect(init?.technical).toBeUndefined();
    expect(init?.signature.signatureOk).toBe(true);
  });

  test("html-page: HTTP 200 with an HTML body", async () => {
    const bank = await bankWith(on({ kind: "html-page" }));
    const res = await bank.transport.post(post(downloadInit("H005", me, BANK, STM)));
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toMatch(/text\/html/);
    expect(Buffer.from(res.body).toString()).toMatch(/^<!DOCTYPE html>/);
    expect(() => parse(res.body)).toThrow();
    expect(bank.log[0]?.fault).toBe("html-page");
  });

  test("http-status", async () => {
    const bank = await bankWith(on({ kind: "http-status", status: 503 }));
    const res = await bank.transport.post(post(downloadInit("H005", me, BANK, STM)));
    expect(res.status).toBe(503);
  });

  test("segment-count-mismatch: NumSegments says 5, three are sent", async () => {
    const r = await download(await bankWith(on({ kind: "segment-count-mismatch", numSegments: 5 })));
    expect(r[0]?.numSegments).toBe(5);
    expect(r[0]?.signature.signatureOk).toBe(true);
    // Segment 4 does not exist.
    expect(r[3]?.technical).toBe("091104");
  });

  test("segment-count-absent", async () => {
    const [init] = await download(await bankWith(on({ kind: "segment-count-absent" })));
    expect(init?.numSegments).toBeUndefined();
    expect(path(init?.root, "header", "static", "TransactionID")).toBeDefined();
  });

  test("replayed-segment: segment 3 is answered with segment 2's response, byte for byte", async () => {
    const bank = await bankWith(on({ kind: "replayed-segment" }, { segment: 3 }));
    const init = await send(bank, downloadInit("H005", me, BANK, STM));
    const s2 = await bank.transport.post(post(transfer("H005", me, init.txId ?? "", 2, false)));
    const s3 = await bank.transport.post(post(transfer("H005", me, init.txId ?? "", 3, true)));
    expect(Buffer.from(s3.body).equals(Buffer.from(s2.body))).toBe(true);
    expect(read(s3, vb.auth).segment).toEqual({ n: 2, last: false });
  });

  test("truncated-base64: OrderData cut to a length no base64 text has", async () => {
    const [init] = await download(await bankWith(on({ kind: "truncated-base64" })));
    expect((init?.orderData ?? "").length % 4).toBe(1);
    expect(init?.signature.signatureOk).toBe(true);
  });

  test("wrong-transaction-id", async () => {
    const bank = await bankWith(on({ kind: "wrong-transaction-id" }, { phase: "transfer" }));
    const r = await download(bank);
    expect(r[1]?.txId).not.toBe(r[0]?.txId);
    expect(r[1]?.txId).toMatch(/^[0-9A-F]{32}$/);
    expect(r[1]?.signature.signatureOk).toBe(true);
  });

  test("bad-key-padding: the transaction key's PKCS#1 block is refused", async () => {
    const [init] = await download(await bankWith(on({ kind: "bad-key-padding" })));
    expect(() => rsaDecryptKey(me.encryption, Buffer.from(init?.encryptedKey ?? "", "base64"))).toThrow(/block type/);
  });

  test("return-code in the header and in the body; an error code carries no data", async () => {
    const h = await download(await bankWith(on({ kind: "return-code", location: "header", code: "061099", text: "boom" })));
    expect(h[0]?.technical).toBe("061099");
    expect(textOf(path(h[0]?.root, "header", "mutable", "ReportText"))).toBe("boom");
    expect(h[0]?.orderData).toBeUndefined();
    const b = await download(await bankWith(on({ kind: "return-code", location: "body", code: "090005" })));
    expect([b[0]?.technical, b[0]?.business]).toEqual(["000000", "090005"]);
    const warn = await download(await bankWith(on({ kind: "return-code", location: "header", code: "031001" })));
    expect(warn[0]?.technical).toBe("031001");
    expect(warn[0]?.orderData).toBeDefined();
  });

  test("refuse-connection: sent:false and nothing was processed", async () => {
    const bank = await bankWith(on({ kind: "refuse-connection" }, { order: { btf: { service: "SCT" } } }));
    const u = upload("H005", me, BANK, { btf: { service: "SCT", msgName: "pain.001" } }, Buffer.from("x"), 1);
    const err = await bank.transport.post(post(u.init)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TransportError);
    expect((err as TransportError).sent).toBe(false);
    expect((err as TransportError).code).toBe("connect_failed");
    expect(bank.log[0]?.transactionId).toBeUndefined();
    // The retry goes through (fires once by default).
    expect((await send(bank, u.init)).technical).toBe("000000");
  });

  test("drop-after-request: sent:true and the request WAS processed", async () => {
    const bank = await bankWith(on({ kind: "drop-after-request" }, { order: { btf: { service: "SCT" } }, phase: "transfer" }));
    const u = upload("H005", me, BANK, { btf: { service: "SCT", msgName: "pain.001" } }, Buffer.from("payment"), 1);
    const i = await send(bank, u.init);
    const err = await bank.transport.post(post(transfer("H005", me, i.txId ?? "", 1, true, u.segments[0]))).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TransportError);
    expect((err as TransportError).sent).toBe(true);
    expect(Buffer.from(bank.log[1]?.upload?.data ?? []).toString()).toBe("payment");
  });

  test("delay: advances an injected clock that can advance, else waits", async () => {
    let now = 0;
    const clock = { now: () => new Date(now), advance: (ms: number) => (now += ms) };
    const bank = await createMockBank(scenario({}, on({ kind: "delay", ms: 90_000 })), { clock });
    await download(bank);
    expect(now).toBe(90_000);
    const real = await bankWith(on({ kind: "delay", ms: 30 }));
    const t = Date.now();
    await download(real);
    expect(Date.now() - t).toBeGreaterThanOrEqual(25);
  });

  test("triggers: request number, occurrence n, every", async () => {
    const second = await bankWith([{ when: { phase: "transfer", occurrence: 2 }, fault: { kind: "bad-signature" } }]);
    const r = await download(second);
    expect(r.map((x) => x.signature.signatureOk)).toEqual([true, true, false]);
    const every = await bankWith([{ when: { phase: "transfer", occurrence: "every" }, fault: { kind: "no-signature" } }]);
    expect((await download(every)).map((x) => x.signature.present)).toEqual([true, false, false]);
    const nth = await bankWith([{ when: { request: 2 }, fault: { kind: "no-signature" } }]);
    expect((await download(nth)).map((x) => x.signature.present)).toEqual([true, false, true]);
    expect(nth.log.map((e) => e.fault)).toEqual([undefined, "no-signature", undefined]);
  });

  test("key-management faults: HPB truncated; INI dropped after it was processed", async () => {
    const bank = await bankWith([{ when: { order: "HPB" }, fault: { kind: "truncated-base64" } }]);
    expect(((await send(bank, hpb("H005", me))).orderData ?? "").length % 4).toBe(1);

    const { loadVectors } = await import("../oracle/vectors.js");
    const ini = (await loadVectors("build-request", "h005")).cases.find((c) => c.name === "h005-ini-2048")?.output.xml ?? "";
    const fresh = await bankWith([{ when: { order: "INI" }, fault: { kind: "drop-after-request" } }], {
      subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
    });
    const err = await fresh.transport.post(post(ini)).catch((e: unknown) => e);
    expect((err as TransportError).sent).toBe(true);
    // Processed: a second INI is refused because the bank already holds the signature key.
    expect((await send(fresh, ini)).technical).toBe("091002");
  });
});

describe("QA-0 additions", () => {
  test("bank-key-unknown: EncryptionPubKeyDigest names a key the subscriber does not hold; data still decrypts", async () => {
    const bank = await bankWith([{ when: { phase: "initialisation" }, fault: { kind: "bank-key-unknown" } }]);
    const r = await download(bank);
    const mine = [certificateHash(me.encryptionCertDer), publicKeyHash(createPublicKey(me.encryption))].map((b) => b.toString("base64"));
    expect(mine).not.toContain(r[0]?.encryptionDigest);
    expect(r[0]?.signature.signatureOk).toBe(true);
    expect(decrypt(me, r[0]?.encryptedKey ?? "", r.map((x) => x.orderData ?? "").join("")).equals(seededBytes(7, 2000))).toBe(true);
    expect(bank.log[0]?.fault).toBe("bank-key-unknown");
    // HPB too.
    const hb = await bankWith([{ when: { order: "HPB" }, fault: { kind: "bank-key-unknown" } }]);
    expect(mine).not.toContain((await send(hb, hpb("H005", me))).encryptionDigest);
  });

  test("signed-by-pending-key: signed with the bank's next key, which HPB delivers only after rotation", async () => {
    const bank = await bankWith([{ when: { phase: "initialisation" }, fault: { kind: "signed-by-pending-key" } }], {
      bankKeys: {
        authentication: { vectorKey: "rsa-2048-d" },
        encryption: { vectorKey: "rsa-2048-e" },
        next: { authentication: { vectorKey: "rsa-3072-d" }, encryption: { vectorKey: "rsa-3072-e" } },
      },
    });
    const next = await vectorBankKeys(3072);
    const init = read(await bank.transport.post(post(downloadInit("H005", me, BANK, STM))), vb.auth);
    expect(init.signature).toEqual({ present: true, digestOk: true, signatureOk: false });
    expect(read(await bank.transport.post(post(downloadInit("H005", me, BANK, STM))), next.auth).signature.signatureOk).toBe(false);
    const again = read(await bank.transport.post(post(transfer("H005", me, init.txId ?? "", 2, false))), vb.auth);
    expect(again.signature.signatureOk).toBe(true);
    // The pending key is exactly what HPB delivers once the bank has rotated.
    const signedByNext = read(await bank.transport.post(post(downloadInit("H005", me, BANK, STM))), vb.auth);
    expect(signedByNext.signature.signatureOk).toBe(true); // fired once
    await bank.rotateBankKeys();
    expect(bank.bankKeys.authentication.publicKeyHash).toBe(publicKeyHash(next.auth).toString("hex"));
    const h = await send(bank, hpb("H005", me));
    const hpbDoc = parse(decrypt(me, h.encryptedKey ?? "", h.orderData ?? ""));
    const cert = textOf(path(hpbDoc.root, "AuthenticationPubKeyInfo", "X509Data", "X509Certificate")) ?? "";
    expect(certificateHash(Buffer.from(cert, "base64")).equals(certificateHash(next.authCert))).toBe(true);
  });

  test("after rotation: old BankPubKeyDigests are 091008; responses are signed with the new key", async () => {
    const bank = await bankWith();
    await bank.rotateBankKeys();
    const r = await bank.transport.post(post(downloadInit("H005", me, BANK, STM)));
    const pemKey = createPublicKey(bank.bankKeys.authentication.publicKeyPem);
    const x = read(r, pemKey);
    expect(x.technical).toBe("091008");
    expect(x.signature.signatureOk).toBe(true);
    expect(read(r, vb.auth).signature.signatureOk).toBe(false);
  });
});
