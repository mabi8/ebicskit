/**
 * Package L acceptance (plan § 12.1, row "L key-management orders"), key-management half:
 *
 * - INI / HIA order data **byte-equal** to the oracle (test/vectors/build-request, the order data
 *   inside each request's `OrderData`, inflated) for H005 (certificates) and H004 (`RSAKeyValue`)
 *   at 2048 / 3072 / 4096 bits;
 * - the mock bank (its own XML and crypto) accepts that order data: after INI + HIA it verifies an
 *   HPB request signed with the X002 key it read from our HIA, and encrypts for the E002 key;
 * - HPB bank keys parsed in certificate form and in `RSAKeyValue` form (H005 and H004), from the
 *   mock bank and from hand-written order data; every malformed input is `order_data_invalid`;
 * - the HEV request and response, against the mock bank, with its faults.
 *
 * Synthetic only: the public test keys of test/vectors/keys and made-up IDs.
 */
import { createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from "node:crypto";
import { deflateSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { ClientError, TechnicalError, VerificationError } from "../errors.js";
import { NS, type KeyOrderDataInput, type SubscriberKeyRecord } from "../internal/contracts.js";
import { realCrypto, realKeyStore, realXml } from "../internal/wire.js";
import type { KeyManagementForm } from "../profiles/schema.js";
import type { KeyVersion, ProtocolVersion } from "../types.js";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../../test/oracle/vectors.js";
import { createMockBank } from "../../test/mock-bank/index.js";
import { decrypt, hpb, post, read, vectorParty } from "../../test/mock-bank/test-client.js";
import { createKeyManagementOrders } from "./keymgmt.js";

const crypto = realCrypto();
const xml = realXml();
const km = createKeyManagementOrders({ crypto, xml, keys: realKeyStore() });
const index = await loadKeyIndex();

const spki = (k: KeyObject): Buffer => k.export({ format: "der", type: "spki" });
const certDer = (name: string): Uint8Array => {
  const k = index.keys.find((x) => x.name === name);
  if (!k) throw new Error(`no key ${name}`);
  return new Uint8Array(new X509Certificate(k.certificate).raw);
};

/** Test keys are derived from their seeds (slow at 4096 bits): once per name. */
const pems = new Map<string, Promise<string>>();
async function record(name: string, version: KeyVersion, withCertificate = true): Promise<SubscriberKeyRecord> {
  let pem = pems.get(name);
  if (pem === undefined) pems.set(name, (pem = loadKeyPem(name)));
  const privateKey = createPrivateKey(await pem);
  return { version, privateKey, publicKey: createPublicKey(privateKey), certificate: withCertificate ? certDer(name) : null };
}

async function keysOf(bits: number, withCertificate = true) {
  return {
    signature: await record(`rsa-${bits}-a`, "A006", withCertificate),
    authentication: await record(`rsa-${bits}-b`, "X002", withCertificate),
    encryption: await record(`rsa-${bits}-c`, "E002", withCertificate),
  };
}

const input = (protocol: ProtocolVersion, form: KeyManagementForm, timestamp = new Date("2026-03-04T05:06:07.089Z")): KeyOrderDataInput => ({
  protocol,
  form,
  partnerId: "PARTNER1",
  userId: "USER0001",
  timestamp,
});

/** The order data inside an oracle request (`OrderData`, base64 of zlib). */
function orderDataOf(requestXml: string): Buffer {
  const doc = xml.parse(requestXml);
  const ns = doc.root.namespaceUri;
  const od = xml.path(doc.root, ns, ["body", "DataTransfer", "OrderData"]);
  if (!od) throw new Error("no OrderData");
  return Buffer.from(crypto.inflate(Buffer.from(xml.text(od), "base64"), 1 << 20));
}

async function catchErr(fn: () => unknown): Promise<unknown> {
  try {
    await fn();
  } catch (e) {
    return e;
  }
  throw new Error("expected a throw");
}

async function expectInvalid(fn: () => unknown, code = "order_data_invalid"): Promise<void> {
  const e = await catchErr(fn);
  expect(e).toBeInstanceOf(VerificationError);
  expect((e as VerificationError).code).toBe(code);
  expect((e as VerificationError).sent).toBe(true);
}

// ---------------------------------------------------------------------------------------------
// INI / HIA: byte-equal to the oracle
// ---------------------------------------------------------------------------------------------

describe("INI / HIA order data, byte-equal to the oracle", async () => {
  const files = { H005: await loadVectors("build-request", "h005"), H004: await loadVectors("build-request", "h004") };
  const cases = (["H005", "H004"] as const).flatMap((protocol) =>
    files[protocol].cases
      .filter((c) => c.input.order === "INI" || c.input.order === "HIA")
      .map((c) => ({ protocol, c })),
  );

  test("the vector files hold INI and HIA at three key sizes for both protocols", () => {
    expect(cases.length).toBe(12);
  });

  test.each(cases.map(({ protocol, c }) => [c.name, protocol, c] as const))("%s", async (_name, protocol, c) => {
    const bits = Number(/rsa-(\d+)-a/.exec(String(c.input.keys.signature?.privateKey))?.[1]);
    const keys = await keysOf(bits);
    // H004 vectors are the RSAKeyValue form (no certificate given to the oracle), H005 the certificate form.
    const form: KeyManagementForm = protocol === "H005" ? "x509-self-signed" : "rsa-key-value";
    const inp: KeyOrderDataInput = { ...input(protocol, form, new Date(c.input.timestamp)), partnerId: c.input.subscriber.partnerId, userId: c.input.subscriber.userId };
    const mine = c.input.order === "INI" ? km.iniOrderData(inp, keys.signature) : km.hiaOrderData(inp, keys);
    const theirs = orderDataOf(c.output.xml);
    expect(Buffer.from(mine).toString("utf8")).toBe(theirs.toString("utf8"));
    expect(Buffer.from(mine).equals(theirs)).toBe(true);
  }, 60_000);

  test("x509-ca is the same structure as x509-self-signed (the certificate is the caller's)", async () => {
    const keys = await keysOf(2048);
    expect(Buffer.from(km.iniOrderData(input("H005", "x509-ca"), keys.signature))).toEqual(
      Buffer.from(km.iniOrderData(input("H005", "x509-self-signed"), keys.signature)),
    );
  });
});

describe("INI / HIA order data, shape", () => {
  test("H004 form x509: X509Data before PubKeyValue, S001 / H004 namespaces", async () => {
    const keys = await keysOf(2048);
    const ini = xml.parse(km.iniOrderData(input("H004", "x509"), keys.signature)).root;
    expect([ini.namespaceUri, ini.localName]).toEqual([NS.S001, "SignaturePubKeyOrderData"]);
    const info = xml.child(ini, NS.S001, "SignaturePubKeyInfo");
    if (!info) throw new Error("no SignaturePubKeyInfo");
    const names = info.children.flatMap((n) => (n.type === "element" ? [`${n.namespaceUri === NS.DS ? "ds:" : ""}${n.localName}`] : []));
    expect(names).toEqual(["ds:X509Data", "PubKeyValue", "SignatureVersion"]);
    const certB64 = xml.text(xml.path(info, NS.DS, ["X509Data", "X509Certificate"]) ?? info);
    expect(Buffer.from(certB64, "base64").equals(Buffer.from(keys.signature.certificate ?? []))).toBe(true);
    // The issuer serial is the certificate's, the serial in decimal.
    const serial = xml.text(xml.path(info, NS.DS, ["X509Data", "X509IssuerSerial", "X509SerialNumber"]) ?? info);
    expect(BigInt(serial)).toBe(BigInt(`0x${new X509Certificate(Buffer.from(keys.signature.certificate ?? [])).serialNumber}`));

    const hia = xml.parse(km.hiaOrderData(input("H004", "x509"), keys)).root;
    expect([hia.namespaceUri, hia.localName]).toEqual([NS.H004, "HIARequestOrderData"]);
    for (const [info, ver, value] of [
      ["AuthenticationPubKeyInfo", "AuthenticationVersion", "X002"],
      ["EncryptionPubKeyInfo", "EncryptionVersion", "E002"],
    ] as const) {
      const el = xml.child(hia, NS.H004, info);
      if (!el) throw new Error(`no ${info}`);
      expect(xml.child(el, NS.DS, "X509Data")).not.toBeNull();
      expect(xml.path(el, NS.H004, ["PubKeyValue", "TimeStamp"])).not.toBeNull();
      expect(xml.text(xml.child(el, NS.H004, ver) ?? el)).toBe(value);
    }
  });

  test("the RSAKeyValue is the key's modulus and exponent; TimeStamp is UTC to the second", async () => {
    const keys = await keysOf(3072, false);
    const t = new Date("2026-12-31T23:59:59.999Z");
    const hia = xml.parse(km.hiaOrderData(input("H004", "rsa-key-value", t), keys)).root;
    const pkv = xml.path(hia, NS.H004, ["EncryptionPubKeyInfo", "PubKeyValue"]);
    if (!pkv) throw new Error("no PubKeyValue");
    const kv = xml.child(pkv, NS.DS, "RSAKeyValue");
    if (!kv) throw new Error("no RSAKeyValue");
    const m = Buffer.from(xml.text(xml.child(kv, NS.DS, "Modulus") ?? kv), "base64");
    const e = Buffer.from(xml.text(xml.child(kv, NS.DS, "Exponent") ?? kv), "base64");
    const rebuilt = crypto.publicKeyFromComponents({ modulus: m, exponent: e });
    expect(spki(rebuilt).equals(spki(keys.encryption.publicKey))).toBe(true);
    expect(m[0]).not.toBe(0);
    expect(xml.text(xml.child(pkv, NS.H004, "TimeStamp") ?? pkv)).toBe("2026-12-31T23:59:59Z");
  });

  test("partner and user IDs are escaped, not injected", async () => {
    const keys = await keysOf(2048, false);
    const out = Buffer.from(km.iniOrderData({ ...input("H004", "rsa-key-value"), partnerId: "P<&>\"1", userId: "U'2" }, keys.signature)).toString("utf8");
    expect(out).toContain("<PartnerID>P&lt;&amp;&gt;\"1</PartnerID>");
    const root = xml.parse(out).root;
    expect(xml.text(xml.child(root, NS.S001, "PartnerID") ?? root)).toBe("P<&>\"1");
    expect(xml.text(xml.child(root, NS.S001, "UserID") ?? root)).toBe("U'2");
  });

  test("a certificate form without a certificate is keys_missing, nothing sent", async () => {
    const keys = await keysOf(2048, false);
    for (const [protocol, form] of [["H005", "x509-self-signed"], ["H005", "x509-ca"], ["H004", "x509"]] as const) {
      for (const fn of [() => km.iniOrderData(input(protocol, form), keys.signature), () => km.hiaOrderData(input(protocol, form), keys)]) {
        const e = await catchErr(fn);
        expect(e).toBeInstanceOf(ClientError);
        expect((e as ClientError).code).toBe("keys_missing");
        expect((e as ClientError).sent).toBe(false);
      }
    }
  });

  test("a form the protocol does not have is invalid_profile, nothing sent", async () => {
    const keys = await keysOf(2048);
    for (const [protocol, form] of [["H005", "rsa-key-value"], ["H005", "x509"], ["H004", "x509-self-signed"], ["H004", "x509-ca"]] as const) {
      const e = await catchErr(() => km.iniOrderData(input(protocol, form), keys.signature));
      expect(e).toBeInstanceOf(ClientError);
      expect((e as ClientError).code).toBe("invalid_profile");
      expect((e as ClientError).sent).toBe(false);
    }
  });

  test("a key of the wrong version in a slot is a bug, not order data", async () => {
    const keys = await keysOf(2048);
    expect(() => km.iniOrderData(input("H005", "x509-self-signed"), keys.authentication)).toThrow(/A006/);
    expect(() => km.hiaOrderData(input("H005", "x509-self-signed"), { authentication: keys.encryption, encryption: keys.authentication })).toThrow(/X002/);
  });
});

// ---------------------------------------------------------------------------------------------
// INI / HIA accepted by the mock bank; HPB parsed from it
// ---------------------------------------------------------------------------------------------

function unsecured(protocol: ProtocolVersion, order: "INI" | "HIA", orderData: Uint8Array): string {
  const od =
    protocol === "H005"
      ? `<OrderDetails><AdminOrderType>${order}</AdminOrderType></OrderDetails>`
      : `<OrderDetails><OrderType>${order}</OrderType><OrderAttribute>DZNNN</OrderAttribute></OrderDetails>`;
  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n<ebicsUnsecuredRequest xmlns="urn:org:ebics:${protocol}" Version="${protocol}" Revision="1">` +
    `<header authenticate="true"><static><HostID>HOSTID01</HostID><PartnerID>PARTNER1</PartnerID><UserID>USER0001</UserID>${od}` +
    `<SecurityMedium>0000</SecurityMedium></static><mutable/></header>` +
    `<body><DataTransfer><OrderData>${deflateSync(orderData).toString("base64")}</OrderData></DataTransfer></body></ebicsUnsecuredRequest>`
  );
}

async function newSubscriberBank(protocol: ProtocolVersion, form?: "certificate" | "key-value") {
  return createMockBank({
    format: "ebicskit-mock-bank/1",
    name: "l-keymgmt",
    description: "package L: INI / HIA / HPB against the mock bank",
    protocols: [protocol],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" }, ...(form && { form }) },
    subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
    faults: [],
  });
}

describe("against the mock bank", () => {
  const flows = [
    ["H005", "x509-self-signed", undefined, true],
    ["H004", "rsa-key-value", undefined, false],
    ["H004", "x509", "certificate", true],
    ["H005", "x509-self-signed", "key-value", false],
  ] as const;

  test.each(flows)("%s %s, bank form %s: INI + HIA accepted, HPB keys parsed", async (protocol, form, bankForm, certs) => {
    const bank = await newSubscriberBank(protocol, bankForm);
    const keys = await keysOf(2048, form !== "rsa-key-value");
    for (const [order, data] of [
      ["INI", km.iniOrderData(input(protocol, form), keys.signature)],
      ["HIA", km.hiaOrderData(input(protocol, form), keys)],
    ] as const) {
      const r = read(await bank.transport.post(post(unsecured(protocol, order, data))));
      expect(r.technical).toBe("000000");
    }
    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("initialised");
    bank.release("PARTNER1", "USER0001");

    // HPB signed with the X002 key the bank read from our HIA; encrypted for the E002 key it read.
    const party = await vectorParty(2048);
    const res = read(await bank.transport.post(post(hpb(protocol, party))));
    expect(res.technical).toBe("000000");
    const data = decrypt(party, res.encryptedKey ?? "", res.orderData ?? "");
    const parsed = km.parseHpbOrderData(protocol, data);

    expect(spki(parsed.authentication.publicKey).equals(spki(createPublicKey(bank.bankKeys.authentication.publicKeyPem)))).toBe(true);
    expect(spki(parsed.encryption.publicKey).equals(spki(createPublicKey(bank.bankKeys.encryption.publicKeyPem)))).toBe(true);
    expect(parsed.authentication.version).toBe("X002");
    expect(parsed.encryption.version).toBe("E002");
    if (certs) {
      const pem = bank.bankKeys.authentication.certificatePem;
      if (!pem) throw new Error("bank has no certificate");
      expect(Buffer.from(parsed.authentication.certificate ?? []).equals(new X509Certificate(pem).raw)).toBe(true);
      expect(parsed.encryption.certificate).not.toBeNull();
    } else {
      expect(parsed.authentication.certificate).toBeNull();
      expect(parsed.encryption.certificate).toBeNull();
    }
  });
});

// ---------------------------------------------------------------------------------------------
// HPB, hand-written order data
// ---------------------------------------------------------------------------------------------

describe("HPB order data", () => {
  const pub = (name: string): KeyObject => createPublicKey(index.keys.find((k) => k.name === name)?.publicKey ?? "");
  const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
  const kv = (k: KeyObject): string => {
    const c = crypto.publicComponents(k);
    return `<PubKeyValue><ds:RSAKeyValue><ds:Modulus>${b64(c.modulus)}</ds:Modulus><ds:Exponent>${b64(c.exponent)}</ds:Exponent></ds:RSAKeyValue></PubKeyValue>`;
  };
  const cert = (name: string): string => `<ds:X509Data><ds:X509Certificate>${b64(certDer(name))}</ds:X509Certificate></ds:X509Data>`;
  const doc = (
    protocol: ProtocolVersion,
    auth: string,
    enc: string,
    opts: { authVersion?: string; encVersion?: string; root?: string; ns?: string } = {},
  ): Uint8Array =>
    Buffer.from(
      `<?xml version="1.0" encoding="UTF-8"?>\n<${opts.root ?? "HPBResponseOrderData"} xmlns="${opts.ns ?? `urn:org:ebics:${protocol}`}" xmlns:ds="${NS.DS}">` +
        `<AuthenticationPubKeyInfo>${auth}<AuthenticationVersion>${opts.authVersion ?? "X002"}</AuthenticationVersion></AuthenticationPubKeyInfo>` +
        `<EncryptionPubKeyInfo>${enc}<EncryptionVersion>${opts.encVersion ?? "E002"}</EncryptionVersion></EncryptionPubKeyInfo>` +
        `<HostID>HOSTID01</HostID></${opts.root ?? "HPBResponseOrderData"}>`,
      "utf8",
    );

  test("certificate form, RSAKeyValue form, and both (H004), at 2048 / 3072 / 4096 bits", () => {
    for (const bits of [2048, 3072, 4096]) {
      const d = `rsa-${bits}-d`;
      const e = `rsa-${bits}-e`;
      for (const [protocol, a, en, withCert] of [
        ["H005", cert(d), cert(e), true],
        ["H005", kv(pub(d)), kv(pub(e)), false],
        ["H004", kv(pub(d)), kv(pub(e)), false],
        ["H004", cert(d) + kv(pub(d)), cert(e) + kv(pub(e)), true],
        ["H004", cert(d), cert(e), true],
      ] as const) {
        const r = km.parseHpbOrderData(protocol, doc(protocol, a, en));
        expect(spki(r.authentication.publicKey).equals(spki(pub(d)))).toBe(true);
        expect(spki(r.encryption.publicKey).equals(spki(pub(e)))).toBe(true);
        expect(r.authentication.certificate === null).toBe(!withCert);
        if (withCert) expect(Buffer.from(r.encryption.certificate ?? []).equals(Buffer.from(certDer(e)))).toBe(true);
      }
    }
  });

  test("whitespace inside base64 (line-wrapped certificates) is accepted", () => {
    const wrapped = b64(certDer("rsa-2048-d")).replace(/.{64}/g, "$&\n  ");
    const r = km.parseHpbOrderData("H005", doc("H005", `<ds:X509Data><ds:X509Certificate>\n  ${wrapped}\n</ds:X509Certificate></ds:X509Data>`, cert("rsa-2048-e")));
    expect(spki(r.authentication.publicKey).equals(spki(pub("rsa-2048-d")))).toBe(true);
  });

  test("every malformed or untrusted shape is order_data_invalid, at the check it names", async () => {
    const d = pub("rsa-2048-d");
    const e = pub("rsa-2048-e");
    // Each case names the protocol it is parsed as and the message of the check it must reach. A
    // case that fails earlier (e.g. H004 data parsed as H005 stops at the root namespace) would
    // otherwise pass while never exercising the check it is named after.
    const bad: [string, ProtocolVersion, Uint8Array, RegExp][] = [
      ["not XML", "H005", Buffer.from("<html><body>oops", "utf8"), /not well-formed XML/],
      ["empty", "H005", new Uint8Array(0), /not well-formed XML/],
      ["DOCTYPE", "H005", Buffer.from(`<!DOCTYPE x [<!ENTITY a "b">]><HPBResponseOrderData xmlns="urn:org:ebics:H005"/>`, "utf8"), /not well-formed XML/],
      ["wrong root", "H005", doc("H005", cert("rsa-2048-d"), cert("rsa-2048-e"), { root: "HTDResponseOrderData" }), /root element is not/],
      ["wrong namespace", "H005", doc("H005", cert("rsa-2048-d"), cert("rsa-2048-e"), { ns: NS.H004 }), /root element is not/],
      ["H004 data read as H005", "H005", doc("H004", kv(d), kv(e)), /root element is not \{urn:org:ebics:H005\}/],
      ["no key at all", "H005", doc("H005", "", cert("rsa-2048-e")), /AuthenticationPubKeyInfo: neither a certificate nor a key value/],
      ["authentication version X001", "H005", doc("H005", cert("rsa-2048-d"), cert("rsa-2048-e"), { authVersion: "X001" }), /AuthenticationVersion must be X002/],
      ["encryption version E001", "H004", doc("H004", kv(d), kv(e), { encVersion: "E001" }), /EncryptionVersion must be E002/],
      ["bad base64 in certificate", "H005", doc("H005", "<ds:X509Data><ds:X509Certificate>MII*not-base64</ds:X509Certificate></ds:X509Data>", cert("rsa-2048-e")), /X509Certificate is not base64/],
      ["garbage certificate", "H005", doc("H005", "<ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data>", cert("rsa-2048-e")), /not a usable RSA certificate/],
      ["bad base64 in modulus", "H004", doc("H004", "<PubKeyValue><ds:RSAKeyValue><ds:Modulus>@@</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></PubKeyValue>", kv(e)), /ds:Modulus is missing or not base64/],
      ["missing exponent", "H004", doc("H004", "<PubKeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus></ds:RSAKeyValue></PubKeyValue>", kv(e)), /ds:Exponent is missing or not base64/],
      ["empty modulus", "H004", doc("H004", "<PubKeyValue><ds:RSAKeyValue><ds:Modulus></ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></PubKeyValue>", kv(e)), /AuthenticationPubKeyInfo: ds:Modulus is missing or not base64/],
      ["certificate and key value disagree", "H004", doc("H004", cert("rsa-2048-d") + kv(e), kv(e)), /AuthenticationPubKeyInfo: the certificate and the key value are different keys/],
      ["two certificates", "H005", doc("H005", cert("rsa-2048-d") + cert("rsa-2048-e"), cert("rsa-2048-e")), /more than one X509Data/],
      ["two key infos", "H005", doc("H005", cert("rsa-2048-d"), cert("rsa-2048-e") + "</EncryptionPubKeyInfo><EncryptionPubKeyInfo>" + cert("rsa-2048-e")), /expected exactly one EncryptionPubKeyInfo, found 2/],
    ];
    for (const [name, protocol, data, message] of bad) {
      const err = await catchErr(() => km.parseHpbOrderData(protocol, data));
      expect(err, name).toBeInstanceOf(VerificationError);
      expect((err as VerificationError).code, name).toBe("order_data_invalid");
      expect((err as VerificationError).sent, name).toBe(true);
      expect((err as VerificationError).message, name).toMatch(message);
    }
  });

  test("the certificate / key-value agreement check is reached and is the only thing failing", () => {
    // Same document with the key value matching the certificate parses; with it disagreeing it is
    // refused. Pins `sameKey` directly, independent of the malformed-shape table.
    const ok = km.parseHpbOrderData("H004", doc("H004", cert("rsa-2048-d") + kv(pub("rsa-2048-d")), kv(pub("rsa-2048-e"))));
    expect(spki(ok.authentication.publicKey).equals(spki(pub("rsa-2048-d")))).toBe(true);
    expect(Buffer.from(ok.authentication.certificate ?? []).equals(Buffer.from(certDer("rsa-2048-d")))).toBe(true);
    expect(() => km.parseHpbOrderData("H004", doc("H004", cert("rsa-2048-d"), cert("rsa-2048-e") + kv(pub("rsa-2048-d"))))).toThrow(
      /EncryptionPubKeyInfo: the certificate and the key value are different keys/,
    );
  });
});

// ---------------------------------------------------------------------------------------------
// HEV
// ---------------------------------------------------------------------------------------------

describe("HEV", async () => {
  const vectors = await loadVectors("build-request", "h005");
  const hevCase = vectors.cases.find((c) => c.input.order === "HEV");

  test("the request is the oracle's, without PHP's schemaLocation", () => {
    if (!hevCase) throw new Error("no HEV vector");
    const mine = xml.parse(km.hevRequest("HOSTID01")).root;
    const theirs = xml.parse(hevCase.output.xml).root;
    expect([mine.namespaceUri, mine.localName]).toEqual([theirs.namespaceUri, theirs.localName]);
    expect(mine.namespaceUri).toBe(NS.H000);
    expect(xml.text(xml.child(mine, NS.H000, "HostID") ?? mine)).toBe(xml.text(xml.child(theirs, NS.H000, "HostID") ?? theirs));
    expect(mine.children.length).toBe(1);
    expect(Buffer.from(km.hevRequest("H<&>")).toString("utf8")).toContain("<HostID>H&lt;&amp;&gt;</HostID>");
  });

  test("the mock bank's answer reads as its versions", async () => {
    const bank = await createMockBank({
      format: "ebicskit-mock-bank/1",
      name: "l-hev",
      description: "package L: HEV",
      protocols: ["H005", "H004"],
      hostId: "HOSTID01",
      bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
      subscribers: [],
      faults: [
        { when: { order: "HEV", occurrence: 2 }, fault: { kind: "missing-return-code" } },
        { when: { order: "HEV", occurrence: 3 }, fault: { kind: "return-code", location: "header", code: "091011" } },
        { when: { order: "HEV", occurrence: 4 }, fault: { kind: "html-page" } },
      ],
    });
    const ask = async (host = "HOSTID01") => (await bank.transport.post(post(Buffer.from(km.hevRequest(host)).toString("utf8")))).body;
    expect(km.parseHevResponse(await ask())).toEqual([
      { protocol: "H005", version: "03.00" },
      { protocol: "H004", version: "02.50" },
    ]);
    await expectInvalid(async () => km.parseHevResponse(await ask()));
    const e = await catchErr(async () => km.parseHevResponse(await ask()));
    expect(e).toBeInstanceOf(TechnicalError);
    expect((e as TechnicalError).returnCode).toBe("091011");
    expect((e as TechnicalError).sent).toBe(true);
    await expectInvalid(async () => km.parseHevResponse(await ask()), "not_ebics_response");
  });

  test("not an HEV answer is not_ebics_response; a broken one order_data_invalid", async () => {
    const hev = (body: string) => Buffer.from(`<ebicsHEVResponse xmlns="${NS.H000}">${body}</ebicsHEVResponse>`, "utf8");
    const ok = `<SystemReturnCode><ReturnCode>000000</ReturnCode><ReportText>[EBICS_OK] OK</ReportText></SystemReturnCode>`;
    await expectInvalid(() => km.parseHevResponse(Buffer.from("<html><body>Bad gateway</body></html>")), "not_ebics_response");
    await expectInvalid(() => km.parseHevResponse(Buffer.from("not xml at all")), "not_ebics_response");
    await expectInvalid(() => km.parseHevResponse(Buffer.from(`<ebicsHEVResponse xmlns="${NS.H005}">${ok}</ebicsHEVResponse>`)), "not_ebics_response");
    await expectInvalid(() => km.parseHevResponse(hev(`${ok}<VersionNumber>03.00</VersionNumber>`)));
    await expectInvalid(() => km.parseHevResponse(hev(`${ok}<VersionNumber ProtocolVersion="H005"></VersionNumber>`)));
    await expectInvalid(() => km.parseHevResponse(hev(`<SystemReturnCode><ReturnCode>abc</ReturnCode></SystemReturnCode>`)));
    expect(km.parseHevResponse(hev(ok))).toEqual([]);
    expect(km.parseHevResponse(hev(`${ok}<VersionNumber ProtocolVersion=" H003 "> 02.40 </VersionNumber>`))).toEqual([{ protocol: "H003", version: "02.40" }]);
  });
});
