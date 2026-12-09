/**
 * The mock bank's VEU scenario API — contract between package VD (`test/mock-bank/**`) and the
 * VEU tests of VF, VQ, VR's example and integration (veu-plan F7). Extends `./mock-bank.d.ts`
 * without changing it: a scenario without `veu` behaves exactly as before.
 *
 * The mock bank is the **only judge of HVE offline**, so the rules of `./mock-bank.d.ts` hold with
 * extra force: it verifies every HVE signature with its **own** crypto (`node:crypto` directly,
 * never `src/crypto`), against the digest it stored when the order entered its queue and the
 * signer's public key as the bank registered it (INI, or the scenario). It never accepts a
 * signature because the client said so.
 *
 * **Its reading of HVE on the wire is its own, and unverified** (PROVENANCE.md, "VEU facts"):
 * which `NumSegments`, whether a transfer phase follows, which digest the initialisation's
 * `DataDigest` carries. VD states its reading in `test/mock-bank/veu.ts`'s header, takes it from
 * the specification section if one is cited by then, and exposes it as {@link MockVeuWireReading}
 * so a test can say which reading it ran against.
 *
 * Return codes the mock answers with are the ones `src/errors.ts` names (sourced in PROVENANCE.md):
 * 091301 signature failed, 091306 duplicate signature, 091114 order ID unknown, 091007 not
 * authorised for the VEU order, 090003 order type not permitted, 090005 no data (empty overview).
 */

import type { TransactionPhase } from "../../src/types.js";
import type {
  MockBank,
  MockBankOptions,
  MockBankScenario,
  MockExchange,
  MockFault,
  MockFaultTrigger,
  MockKeySource,
  MockOrderMatch,
  MockPayload,
} from "./mock-bank.js";

/** The VEU order types, as `AdminOrderType` carries them. */
export type MockVeuOrderType = "HVU" | "HVZ" | "HVD" | "HVT" | "HVE" | "HVS";

/**
 * Where a VEU signer's PUBLIC key comes from. The private half of an external signer's key never
 * enters the scenario: tests make it with `crypto.subtle` and hand over SPKI.
 * - any {@link MockKeySource} (the bank holds the key as for any subscriber);
 * - `{ publicKeyPem }` — an SPKI PEM a test made outside (e.g. exported from WebCrypto);
 * - `"ini"` — whatever key the subscriber's INI registered (the normal external-signer flow).
 */
export type MockVeuSignerKey = MockKeySource | { readonly publicKeyPem: string } | "ini";

/** A subscriber's VEU rights at the mock bank. */
export interface MockVeuSigner {
  readonly partnerId: string;
  readonly userId: string;
  /** The level the bank gives this user for signing (`E`, `A`, `B`); `T` cannot sign (091007). */
  readonly level: "E" | "A" | "B" | "T";
  /** The A006 key the bank checks this signer's HVE against. Default `"ini"`. */
  readonly key?: MockVeuSignerKey;
  /** VEU orders the user may send; anything else answers 090003. Default all six. */
  readonly orders?: readonly MockVeuOrderType[];
}

/** An order already waiting in the queue when the bank starts. */
export interface MockVeuSeedOrder {
  /** `OrderID` the bank reports, `[A-Z][A-Z0-9]{3}`. Default: the bank's counter. */
  readonly orderId?: string;
  /** The BTF it was submitted as (`Service`). */
  readonly order: Extract<MockOrderMatch, { readonly btf: unknown }>;
  /** Originator. */
  readonly originator: { readonly partnerId: string; readonly userId: string; readonly name?: string };
  /** The order data; the bank stores SHA-256 of these bytes as the order's `DataDigest`. */
  readonly data: MockPayload;
  /** `NumSigRequired`. Default 1. */
  readonly required?: number;
  /** Signatures already on it (counted in `NumSigDone`, listed as `SignerInfo`). */
  readonly signedBy?: readonly { readonly partnerId: string; readonly userId: string; readonly level: "E" | "A" | "B" }[];
  /** HVZ payment totals to report (decimal text). Absent: not reported. */
  readonly totals?: { readonly orders?: number; readonly amount?: string; readonly isCredit?: boolean; readonly currency?: string };
  /** HVD `DisplayFile` text. Default: a short synthetic ticket. */
  readonly displayFile?: string;
}

/** The VEU part of a scenario. */
export interface MockVeuScenario {
  /** Who may list / sign, and with which key. A subscriber not listed answers 091007 to every VEU order. */
  readonly signers: readonly MockVeuSigner[];
  /**
   * Uploads (BTU) that enter the queue instead of being "executed": by default every upload from a
   * subscriber whose permission level for that order is `T` (transport-signed), with
   * `NumSigRequired` = `required`. `false`: uploads behave as in `./mock-bank.d.ts`.
   */
  readonly holdUploads?: false | { readonly required: number };
  /** Orders already waiting. */
  readonly orders?: readonly MockVeuSeedOrder[];
}

/** A VEU fault: the bank answers as if, regardless of the actual state. Most cases arise from state on their own (see the header). */
export type MockVeuFault =
  /** HVE answers 091306 although this signer has not signed. */
  | { readonly kind: "veu-duplicate-signature" }
  /** HVE answers 091301 although the signature verifies. */
  | { readonly kind: "veu-signature-failed" }
  /** The order is answered as unknown (091114). */
  | { readonly kind: "veu-order-unknown" }
  /** The order is reported `readyToBeSigned="false"` in HVZ / HVU (already signed by this user). */
  | { readonly kind: "veu-not-ready" }
  /** The signer is answered 091007 (not authorised for this order). */
  | { readonly kind: "veu-not-authorised" }
  /** HVZ reports a `DataDigest` that is not the stored one (a bank or transport fault): the signature then fails at HVE. */
  | { readonly kind: "veu-wrong-digest" }
  /** HVZ reports a `DataDigest` of the given length in bytes (hostile-input case). */
  | { readonly kind: "veu-digest-length"; readonly bytes: number };

/** When a VEU fault fires: a {@link MockFaultTrigger} plus the VEU order type and order ID. */
export interface MockVeuFaultTrigger extends Omit<MockFaultTrigger, "order"> {
  readonly veu?: MockVeuOrderType;
  readonly orderId?: string;
}

/** A scenario with VEU. */
export interface MockBankVeuScenario extends MockBankScenario {
  /** VEU is H005 only: a scenario with `veu` must list `"H005"` in `protocols`. */
  readonly veu?: MockVeuScenario;
  /** VEU faults, and the ordinary {@link MockFault}s on VEU exchanges. */
  readonly veuFaults?: readonly { readonly when: MockVeuFaultTrigger; readonly fault: MockVeuFault | MockFault }[];
}

/** One signature the bank holds on an order. */
export interface MockVeuSignature {
  readonly partnerId: string;
  readonly userId: string;
  readonly level: "E" | "A" | "B";
  /** Whether the mock's own A006 verification accepted it (only accepted ones are held). */
  readonly valid: true;
  /** The request counter of the HVE that delivered it. */
  readonly request: number;
}

/** An order in the bank's VEU queue. Read-only snapshot. */
export interface MockVeuQueueEntry {
  readonly orderId: string;
  readonly service: string;
  /** SHA-256 of the order data as stored, lower-case hex. */
  readonly dataDigestHex: string;
  readonly originator: { readonly partnerId: string; readonly userId: string };
  readonly required: number;
  readonly signatures: readonly MockVeuSignature[];
  /** `true` once `signatures.length >= required`: the bank would execute it now. Never "executed" further. */
  readonly released: boolean;
  /** Cancelled by HVS (P2). */
  readonly cancelled: boolean;
}

/** How the mock reads an HVE on the wire. VD fills it from its own reading; tests may assert on it. */
export interface MockVeuWireReading {
  /** `NumSegments` the mock expects in an HVE initialisation. */
  readonly numSegments: number;
  /** Whether it expects a transfer phase after the initialisation. */
  readonly transferPhase: boolean;
  /** What it expects the initialisation's `DataDigest` to carry. */
  readonly dataDigest: "order-digest" | "digest-of-empty-order-data";
  /** Where the reading comes from: a cited spec section, or `"unverified: mock bank's own reading"`. */
  readonly source: string;
}

/** The VEU entry of the exchange log. */
export interface MockVeuExchange {
  readonly order: MockVeuOrderType;
  readonly orderId?: string;
  /** For HVE: whether the mock's own verification accepted the signature. */
  readonly signatureValid?: boolean;
  /** For HVE: who signed. */
  readonly signer?: { readonly partnerId: string; readonly userId: string };
  /** The business return code sent. */
  readonly businessCode: string;
}

/** A log entry with the VEU part. */
export interface MockExchangeVeu extends MockExchange {
  readonly veu?: MockVeuExchange;
}

/** The VEU side of a running mock bank. */
export interface MockBankVeuApi {
  /** The queue, in order-ID order. */
  queue(): readonly MockVeuQueueEntry[];
  /** One entry, or `null`. */
  order(orderId: string): MockVeuQueueEntry | null;
  /** Adds an order to the queue as if a transport-signed upload had arrived; returns its order ID. */
  enqueue(order: MockVeuSeedOrder): string;
  /** The mock's reading of HVE on the wire. */
  readonly wireReading: MockVeuWireReading;
}

/** A running mock bank with VEU. */
export interface MockBankWithVeu extends MockBank {
  readonly scenario: MockBankVeuScenario;
  readonly log: readonly MockExchangeVeu[];
  readonly veu: MockBankVeuApi;
}

/** The factory, as `test/mock-bank/index.ts` exports it once VD lands (`createMockBank` accepts both scenario kinds). */
export type CreateMockBankWithVeu = (scenario: MockBankVeuScenario, options?: MockBankOptions) => Promise<MockBankWithVeu>;

/** Phases a VEU fault trigger may name (the core ones). */
export type MockVeuPhase = Exclude<TransactionPhase, "local">;
