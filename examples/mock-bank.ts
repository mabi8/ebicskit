/**
 * A mock bank set up for the examples: one subscriber who has not been initialised yet, the
 * end-of-day statement to download (two files in one ZIP) and one payment upload.
 *
 * The bank lives in this process and answers through a transport you hand to `createClient`;
 * nothing touches a network. It is the same bank the library's own tests use.
 */
import { createMockBank } from "@ebicskit/mock-bank";
import type { MockBankExt, MockBankScenarioExt } from "@ebicskit/mock-bank";
import { profiles } from "ebicskit";
import type { BankKeyHashes, ProtocolVersion } from "ebicskit";
import { memoryKeyringStore, type ConnectOptions } from "./lib.js";

export type ShippedProfile = "de" | "ch";

/** The order each role is at the mock bank, per profile and protocol. */
const ORDERS = {
  de: {
    H005: { statement: { btf: { service: "EOP", msgName: "camt.053" } }, payment: { btf: { service: "SCT", msgName: "pain.001" } } },
    H004: { statement: { orderType: "C53" }, payment: { orderType: "CTV" } },
  },
  ch: {
    H005: { statement: { btf: { service: "EOP", msgName: "camt.053" } }, payment: { btf: { service: "SCT", msgName: "pain.001" } } },
    H004: { statement: { orderType: "Z53" }, payment: { orderType: "XET" } },
  },
} as const;

/** The role the examples download and the role they upload, per profile. */
export const EXAMPLE_ROLES = {
  de: { statement: "statement.camt053", payment: "payment.sepa-vop" },
  ch: { statement: "statement.camt053", payment: "payment.sepa" },
} as const;

export const MOCK_IDS = { hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" } as const;

export function mockScenario(profile: ShippedProfile, protocol: ProtocolVersion): MockBankScenarioExt {
  const orders = ORDERS[profile][protocol];
  return {
    format: "ebicskit-mock-bank/1",
    name: `examples-${profile}-${protocol}`,
    description: "One new subscriber, a ZIP of two camt.053 files, one payment upload.",
    protocols: [protocol],
    hostId: MOCK_IDS.hostId,
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [{ partnerId: MOCK_IDS.partnerId, userId: MOCK_IDS.userId, state: "new" }],
    downloads: [
      {
        order: orders.statement,
        files: [
          {
            zip: [
              { name: "camt053-a.xml", payload: { fixture: "payloads/camt053-small.xml" } },
              { name: "camt053-b.xml", payload: { fixture: "payloads/camt053-umlauts.xml" } },
            ],
          },
        ],
      },
    ],
    uploads: [{ order: orders.payment }],
  };
}

/** A running mock bank plus the connection options that reach it. */
export interface MockSetup {
  bank: MockBankExt;
  options: ConnectOptions;
  /** What the bank's own letter would tell you: the hashes to type when you activate its keys. */
  bankLetterHashes(): BankKeyHashes;
  /** The bank has checked the signed letter. */
  release(): void;
}

export async function startMockBank(profile: ShippedProfile, protocol: ProtocolVersion): Promise<MockSetup> {
  const bank = await createMockBank(mockScenario(profile, protocol));
  const shipped = profiles[profile];
  return {
    bank,
    options: {
      host: { url: bank.url, hostId: MOCK_IDS.hostId },
      subscriber: { partnerId: MOCK_IDS.partnerId, userId: MOCK_IDS.userId },
      protocol,
      profile: shipped,
      store: memoryKeyringStore(),
      passphrase: "example passphrase, not a secret",
      transport: bank.transport,
    },
    bankLetterHashes() {
      const form = shipped.letter.hash[protocol];
      const pick = (k: MockBankExt["bankKeys"]["authentication"]) => (form === "certificate" ? (k.certificateHash ?? k.publicKeyHash) : k.publicKeyHash);
      return { authentication: pick(bank.bankKeys.authentication), encryption: pick(bank.bankKeys.encryption) };
    },
    release: () => bank.release(MOCK_IDS.partnerId, MOCK_IDS.userId),
  };
}
