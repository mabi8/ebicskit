/**
 * The mock bank's VEU scenario API (`test/harness/mock-bank-veu.d.ts`, F7) exists and keeps the
 * queue it is given — the smallest check that VD implemented the contract. The full flows (list →
 * prepare → sign with WebCrypto → submit → accepted, and every fault) are VD's and integration's
 * tests; this one only pins the surface. Pending until VD lands (see `veu-helpers.ts`).
 */
import { createHash } from "node:crypto";
import { describe, expect } from "vitest";
import { createMockBank } from "../mock-bank/index.js";
import type { CreateMockBankWithVeu, MockBankVeuScenario } from "../harness/mock-bank-veu.js";
import { pending } from "./veu-helpers.js";

const scenario: MockBankVeuScenario = {
  format: "ebicskit-mock-bank/1",
  name: "veu-contract",
  description: "one order waiting for two signatures; one external signer",
  protocols: ["H005"],
  hostId: "HOSTID01",
  bankKeys: { authentication: { generate: { bits: 2048 } }, encryption: { generate: { bits: 2048 } } },
  subscribers: [
    { partnerId: "PARTNER1", userId: "USER0001", state: "new" },
    { partnerId: "PARTNER1", userId: "USER0002", state: "new" },
  ],
  veu: {
    signers: [{ partnerId: "PARTNER1", userId: "USER0001", level: "E", key: "ini" }],
    orders: [
      {
        orderId: "A001",
        order: { btf: { service: "SCT", msgName: "pain.001" } },
        originator: { partnerId: "PARTNER1", userId: "USER0002" },
        data: { text: "<synthetic/>" },
        required: 2,
      },
    ],
  },
};

describe("mock bank: VEU scenario API", { timeout: 120_000 }, () => {
  pending("VD", "a VEU scenario starts a bank with a queue holding the seeded order and its digest", async () => {
    const bank = await (createMockBank as unknown as CreateMockBankWithVeu)(scenario);
    expect(bank.veu).toBeDefined();
    const queue = bank.veu.queue();
    expect(queue).toHaveLength(1);
    const entry = bank.veu.order("A001");
    expect(entry?.dataDigestHex).toBe(createHash("sha256").update("<synthetic/>").digest("hex"));
    expect([entry?.required, entry?.signatures.length, entry?.released, entry?.cancelled]).toEqual([2, 0, false, false]);
    expect(typeof bank.veu.wireReading.source).toBe("string");
    expect(bank.veu.wireReading.source.length).toBeGreaterThan(0);
  });
});
