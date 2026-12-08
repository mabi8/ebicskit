/**
 * Package E acceptance: the mock bank, driven by the oracle CLI's `build-request` output (the
 * committed golden vectors of ebics-client-php), through INI → HIA → (letter) → HPB and one
 * three-segment download with a positive receipt — in H005 and H004 — plus an upload.
 *
 * The vectors fix the transaction ID `0123…CDEF`; the bank draws its transaction IDs from the
 * injected rng, so a constant rng gives that ID.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { describe, expect, test } from "vitest";
import type { OracleProtocol } from "../harness/oracle.js";
import type { MockBankScenario, MockOrderMatch } from "../harness/mock-bank.js";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../oracle/vectors.js";
import { certificateHash, pemToDer, publicKeyHash } from "./crypto.js";
import { createMockBank } from "./index.js";
import { seededBytes } from "./keys.js";
import { decrypt, post, read, type Party } from "./test-client.js";
import { child, parse, path, textOf } from "./xml.js";

const TX = "0123456789ABCDEF0123456789ABCDEF";
const fixedRng = { randomBytes: (n: number) => Buffer.from(TX.repeat(4), "hex").subarray(0, n) };

async function vectors(protocol: OracleProtocol) {
  const file = await loadVectors("build-request", protocol.toLowerCase());
  return (name: string): string => {
    const c = file.cases.find((x) => x.name === name);
    if (!c) throw new Error(`no vector ${name}`);
    return c.output.xml;
  };
}

async function party(): Promise<Party & { encCert: Buffer }> {
  const k = async (l: string) => createPrivateKey(await loadKeyPem(`rsa-2048-${l}`));
  const idx = await loadKeyIndex();
  const encCert = pemToDer(idx.keys.find((x) => x.name === "rsa-2048-c")?.certificate ?? "");
  return { signature: await k("a"), authentication: await k("b"), encryption: await k("c"), encryptionCertDer: encCert, encCert };
}

const scenario = (protocol: "H005" | "H004", order: MockOrderMatch): MockBankScenario => ({
  format: "ebicskit-mock-bank/1",
  name: `oracle-flow-${protocol}`,
  description: "INI, HIA, letter, HPB and a three-segment download, driven by oracle vectors",
  protocols: [protocol],
  hostId: "HOSTID01",
  bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
  subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
  downloads: [{ order, files: [{ payload: { random: { bytes: 2000, seed: 1 } } }], segmentSize: 1000 }],
});

describe.each([
  ["H005", { btf: { service: "STM", msgName: "mt940" } }, "h005-btd-minimal-2048"],
  ["H004", { orderType: "STA" }, "h004-btd-sta-2048"],
] as const)("%s: oracle requests through key setup and a download", (protocol, order, btdVector) => {
  test("INI, HIA, HPB refused before the letter, HPB, BTD in 3 segments, receipt", async () => {
    const v = await vectors(protocol);
    const p = protocol.toLowerCase();
    const bank = await createMockBank(scenario(protocol, order), { rng: fixedRng });
    const me = await party();
    const bankAuth = createPublicKey(await loadKeyPem("rsa-2048-d"));
    const send = async (name: string) => bank.transport.post(post(v(name)));

    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("new");
    expect(read(await send(`${p}-ini-2048`)).technical).toBe("000000");
    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("new");
    expect(read(await send(`${p}-hia-2048`)).technical).toBe("000000");
    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("initialised");

    // HPB before the bank checked the letter.
    expect(read(await send(`${p}-hpb-2048`)).technical).toBe("091002");
    bank.release("PARTNER1", "USER0001");
    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("ready");

    // HPB: the bank's keys, encrypted for the subscriber's E002 key.
    const h = read(await send(`${p}-hpb-2048`));
    expect(h.technical).toBe("000000");
    expect(h.root.local).toBe("ebicsKeyManagementResponse");
    const expectedDigest = protocol === "H005" ? certificateHash(me.encCert) : publicKeyHash(createPublicKey(me.encryption));
    expect(h.encryptionDigest).toBe(expectedDigest.toString("base64"));
    const hpbData = parse(decrypt(me, h.encryptedKey ?? "", h.orderData ?? ""));
    expect(hpbData.root.local).toBe("HPBResponseOrderData");
    expect(textOf(child(hpbData.root, "HostID"))).toBe("HOSTID01");
    const idx = await loadKeyIndex();
    const authInfo = child(hpbData.root, "AuthenticationPubKeyInfo");
    if (protocol === "H005") {
      const cert = textOf(path(authInfo, "X509Data", "X509Certificate")) ?? "";
      expect(certificateHash(Buffer.from(cert, "base64")).toString("hex")).toBe(idx.keys.find((k) => k.name === "rsa-2048-d")?.certificateHash);
      expect(bank.bankKeys.authentication.certificateHash).toBe(idx.keys.find((k) => k.name === "rsa-2048-d")?.certificateHash);
    } else {
      expect(path(authInfo, "PubKeyValue", "RSAKeyValue", "Modulus")).toBeDefined();
      expect(path(authInfo, "X509Data")).toBeUndefined();
      expect(bank.bankKeys.authentication.certificatePem).toBeNull();
    }
    expect(bank.bankKeys.authentication.publicKeyHash).toBe(idx.keys.find((k) => k.name === "rsa-2048-d")?.publicKeyHash);
    expect(bank.bankKeys.encryption.publicKeyHash).toBe(idx.keys.find((k) => k.name === "rsa-2048-e")?.publicKeyHash);

    // BTD: signed by the bank's X002 key; three segments of base64 text.
    const init = read(await send(btdVector), bankAuth);
    expect(init.signature).toEqual({ present: true, digestOk: true, signatureOk: true });
    expect(init.technical).toBe("000000");
    expect(init.business).toBe("000000");
    expect(init.txId).toBe(TX);
    expect(init.numSegments).toBe(3);
    expect(init.segment).toEqual({ n: 1, last: false });
    const s2 = read(await send(`${p}-transfer-download-2048`), bankAuth);
    expect(s2.signature.signatureOk).toBe(true);
    expect(s2.segment).toEqual({ n: 2, last: false });
    const s3 = read(await send(`${p}-transfer-download-last-2048`), bankAuth);
    expect(s3.segment).toEqual({ n: 3, last: true });
    const all = `${init.orderData ?? ""}${s2.orderData ?? ""}${s3.orderData ?? ""}`;
    expect(decrypt(me, init.encryptedKey ?? "", all).equals(seededBytes(1, 2000))).toBe(true);

    const r = read(await send(`${p}-receipt-positive-2048`), bankAuth);
    expect(r.signature.signatureOk).toBe(true);
    expect(r.technical).toBe("011000");

    // The file was confirmed: nothing left.
    const again = read(await send(btdVector), bankAuth);
    expect(again.business).toBe("090005");

    expect(bank.log.map((e) => [e.order, e.phase, e.segment, e.technicalCode, e.businessCode])).toEqual([
      ["INI", "key-management", undefined, "000000", "000000"],
      ["HIA", "key-management", undefined, "000000", "000000"],
      ["HPB", "key-management", undefined, "091002", "000000"],
      ["HPB", "key-management", undefined, "000000", "000000"],
      [protocol === "H005" ? "BTD STM///mt940" : "STA", "initialisation", 1, "000000", "000000"],
      [protocol === "H005" ? "BTD STM///mt940" : "STA", "transfer", 2, "000000", "000000"],
      [protocol === "H005" ? "BTD STM///mt940" : "STA", "transfer", 3, "000000", "000000"],
      [protocol === "H005" ? "BTD STM///mt940" : "STA", "receipt", undefined, "011000", "000000"],
      [protocol === "H005" ? "BTD STM///mt940" : "STA", "initialisation", 1, "000000", "090005"],
    ]);
    expect(bank.log.filter((e) => e.phase !== "key-management" || e.order === "HPB").every((e) => e.clientSignatureValid === true)).toBe(true);
    expect(bank.log[7]?.receiptPositive).toBe(true);
    expect(bank.log[4]?.transactionId).toBe(TX);
  });
});

describe("oracle upload requests", () => {
  test.each([
    ["H005", "h005-btu-sct-2048", "h005-transfer-upload-2048", { btf: { service: "SCT", msgName: "pain.001" } }],
    ["H004", "h004-btu-cct-ozhnn-2048", "h004-transfer-upload-2048", { orderType: "CCT" }],
  ] as const)("%s: BTU init + transfer are decrypted; the A006 check is honest", async (protocol, btu, tr, order) => {
    const v = await vectors(protocol);
    const file = await loadVectors("build-request", protocol.toLowerCase());
    const bank = await createMockBank(
      {
        format: "ebicskit-mock-bank/1",
        name: "oracle-upload",
        description: "an upload built by the oracle",
        protocols: [protocol],
        hostId: "HOSTID01",
        bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
        subscribers: [
          {
            partnerId: "PARTNER1",
            userId: "USER0001",
            state: "ready",
            keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
          },
        ],
        uploads: [{ order, orderId: "B042" }],
      },
      { rng: fixedRng },
    );
    const bankAuth = createPublicKey(await loadKeyPem("rsa-2048-d"));
    const i = read(await bank.transport.post(post(v(btu))), bankAuth);
    expect(i.signature.signatureOk).toBe(true);
    expect([i.technical, i.txId]).toEqual(["000000", TX]);
    expect(textOf(path(i.root, "header", "mutable", "OrderID"))).toBe("B042");
    const t = read(await bank.transport.post(post(v(tr))), bankAuth);
    expect([t.technical, t.business]).toEqual(["000000", "000000"]);
    const up = bank.log[1]?.upload;
    const trData = file.cases.find((c) => c.name === tr)?.input.params?.data ?? "";
    expect(Buffer.from(up?.data ?? []).toString("base64")).toBe(trData);
    // The oracle's BTU signed its own (different) data, so this transfer's data does not verify.
    expect(up?.signatureValid).toBe(false);
    expect(up?.signatureClass).toBe("T");
    // The same signature over the BTU vector's own data does verify: crypto.test.ts.
  });
});
