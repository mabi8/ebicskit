/**
 * A mock bank for the VEU example: one subscriber (the signer, who has not been initialised yet) and one
 * order waiting in the VEU queue that needs one signature.
 *
 * The mock bank verifies every HVE signature with its own cryptography against the digest it stored when
 * the order entered the queue and the A006 key the signer registered with INI. Its reading of the HVE wire
 * form is its own and unverified (docs/veu.md); it shows that the library and the mock agree, not that a
 * bank agrees with either.
 */
import { createMockBank } from "@ebicskit/mock-bank";
import type { MockBankExt, MockBankScenarioExt } from "@ebicskit/mock-bank";
import { profiles } from "ebicskit";
import type { BankKeyHashes } from "ebicskit";

export const VEU_IDS = { hostId: "HOSTID01", partnerId: "PARTNER1", originator: "USER0001", signer: "USER0002", orderId: "A001" } as const;

const SERVICE = { service: "SCT", msgName: "pain.001" } as const;
const KEYS = { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } } as const;

export function veuScenario(): MockBankScenarioExt {
  return {
    format: "ebicskit-mock-bank/1",
    name: "examples-veu",
    description: "One signer who is not set up yet, one order waiting for one signature.",
    protocols: ["H005"],
    hostId: VEU_IDS.hostId,
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [
      // The person who sent the order. Transport-signed only (level T): the bank holds the order.
      { partnerId: VEU_IDS.partnerId, userId: VEU_IDS.originator, state: "ready", keys: KEYS, permissions: [{ order: { btf: SERVICE }, level: "T" }] },
      // The signer: no keys yet. INI will register the external key, and the bank checks HVE against it.
      { partnerId: VEU_IDS.partnerId, userId: VEU_IDS.signer, state: "new" },
    ],
    uploads: [{ order: { btf: SERVICE } }],
    veu: {
      signers: [{ partnerId: VEU_IDS.partnerId, userId: VEU_IDS.signer, level: "E", key: "ini" }],
      orders: [
        {
          orderId: VEU_IDS.orderId,
          order: { btf: SERVICE },
          originator: { partnerId: VEU_IDS.partnerId, userId: VEU_IDS.originator },
          data: { fixture: "payloads/pain001-single.xml" },
          required: 1,
          totals: { orders: 1, amount: "100.00", isCredit: false, currency: "EUR" },
        },
      ],
    },
  };
}

export interface VeuMockSetup {
  readonly bank: MockBankExt;
  /** What the bank's own letter would tell you: the hashes to type when you activate its keys. */
  bankLetterHashes(): BankKeyHashes;
  /** The bank has checked the signed letter. */
  release(): void;
}

export async function startVeuMockBank(): Promise<VeuMockSetup> {
  const bank = await createMockBank(veuScenario());
  const form = profiles.de.letter.hash.H005;
  const pick = (k: MockBankExt["bankKeys"]["authentication"]) => (form === "certificate" ? (k.certificateHash ?? k.publicKeyHash) : k.publicKeyHash);
  return {
    bank,
    bankLetterHashes: () => ({ authentication: pick(bank.bankKeys.authentication), encryption: pick(bank.bankKeys.encryption) }),
    release: () => bank.release(VEU_IDS.partnerId, VEU_IDS.signer),
  };
}
