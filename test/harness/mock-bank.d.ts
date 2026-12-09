/**
 * The mock bank — contract between package E (`test/mock-bank/**`) and the tests of K, O, P, Q
 * and R's examples.
 *
 * The mock bank is an **in-process EBICS server** behind a {@link Transport}: the client posts to
 * it like to a bank; nothing listens on a socket unless {@link MockBank.listen} is called. It holds
 * its own bank keys and does the bank side of the crypto with **its own code** on `node:crypto`,
 * never importing `src/crypto` — so a shared bug cannot make both sides agree.
 *
 * A test describes the bank with a {@link MockBankScenario}: plain JSON-able data, committed
 * under `test/mock-bank/scenarios/<name>.json` when shared, or written inline in a test.
 */

import type { Clock, OrderSpec, ProtocolVersion, Rng, Transport, TransactionPhase } from "../../src/types.js";

/** Version tag of the scenario format. */
export type ScenarioFormat = "ebicskit-mock-bank/1";

/**
 * Where key material comes from.
 * - `{ fixture }` — a path relative to `test/fixtures/` (PKCS#8 PEM), committed with its generator.
 * - `{ vectorKey }` — a {@link KeyRef} name of `test/vectors/keys/`.
 * - `{ generate }` — generated when the bank starts (slow for big keys; fine for one-off tests).
 */
export type MockKeySource =
  | { readonly fixture: string }
  | { readonly vectorKey: string }
  | { readonly generate: { readonly bits: 2048 | 3072 | 4096 } };

/**
 * Where a download's payload comes from.
 * - `{ fixture }` — a file under `test/fixtures/`.
 * - `{ text }` — UTF-8 text inline.
 * - `{ base64 }` — bytes inline.
 * - `{ random }` — deterministic pseudo-random bytes of a size, from a seed (for big / many segments).
 */
export type MockPayload =
  | { readonly fixture: string }
  | { readonly text: string }
  | { readonly base64: string }
  | { readonly random: { readonly bytes: number; readonly seed: number } };

/** Matches an order. Absent fields match anything. */
export type MockOrderMatch =
  | { readonly btf: Partial<Omit<Extract<OrderSpec, { kind: "btf" }>, "kind">> }
  | { readonly orderType: string }
  | { readonly admin: "HAA" | "HTD" | "HKD" | "HPD" | "HAC" };

/**
 * Subscriber state at the mock bank (as EBICS defines the states, simplified):
 * - `new` — known, no keys: accepts INI / HIA.
 * - `initialised` — INI + HIA received, waiting for the letter: HPB answers 091002 until released.
 * - `ready` — released: everything allowed by `permissions`.
 * - `locked` — every request answers 091002.
 */
export type MockSubscriberState = "new" | "initialised" | "ready" | "locked";

/** One subscriber the mock bank knows. */
export interface MockSubscriber {
  readonly partnerId: string;
  readonly userId: string;
  readonly systemId?: string;
  readonly state: MockSubscriberState;
  /** For `ready` / `locked`: the subscriber's public keys as the bank holds them. */
  readonly keys?: {
    readonly signature: MockKeySource;
    readonly authentication: MockKeySource;
    readonly encryption: MockKeySource;
  };
  /**
   * Orders this subscriber may use; anything else answers 090003. Default: every order in the
   * scenario. The authorisation level is reported in HTD; uploads are accepted at level `T`
   * as transport-signed orders and never "executed".
   */
  readonly permissions?: readonly { readonly order: MockOrderMatch; readonly level: "T" | "E" | "A" | "B" }[];
}

/** Data the bank offers for download. */
export interface MockDownload {
  readonly order: MockOrderMatch;
  /**
   * Files in delivery order; one transaction each. A file is either one payload as is, or a ZIP
   * the bank builds from named members (deterministic: fixed timestamps, stored order).
   */
  readonly files: readonly (
    | { readonly payload: MockPayload }
    | { readonly zip: readonly { readonly name: string; readonly payload: MockPayload }[] }
  )[];
  /**
   * Segment size in characters of base64 text, 1 to 1 MiB. Default 1 MiB (the EBICS maximum);
   * small values force many segments. Used as is: a value that is not a multiple of 4 cuts the
   * text where no segment is base64 on its own, as a bank may (see `joinOrderDataSegments`).
   */
  readonly segmentSize?: number;
  /** What a negative receipt does: the file stays and is delivered again (default), or is dropped. */
  readonly onNegativeReceipt?: "redeliver" | "drop";
  /** Whether a date-range request redelivers files already confirmed. Default `false`. */
  readonly rangeRedelivers?: boolean;
}

/** How the bank answers uploads of an order. */
export interface MockUpload {
  readonly order: MockOrderMatch;
  /**
   * Business return code of the last response. Default `000000`. An upload whose user signature
   * does not verify answers `091301` (EBICS_SIGNATURE_VERIFICATION_FAILED) instead, whatever is set here.
   */
  readonly businessCode?: string;
  /** The order ID the bank assigns. Default: a counter, `A001`, `A002`, … */
  readonly orderId?: string;
}

/**
 * A scripted fault. Applied to the response of the matching request (or instead of it).
 *
 * The list is the plan's fault list plus the transport cases the `sent` line needs.
 */
export type MockFault =
  /** `AuthSignature/SignatureValue` altered. */
  | { readonly kind: "bad-signature" }
  /** A `DigestValue` that does not match. */
  | { readonly kind: "wrong-digest" }
  /** `AuthSignature` removed. */
  | { readonly kind: "no-signature" }
  /** Header `ReturnCode` removed. */
  | { readonly kind: "missing-return-code" }
  /** An HTML error page with HTTP 200. */
  | { readonly kind: "html-page" }
  /** Any HTTP status, with an empty or HTML body. */
  | { readonly kind: "http-status"; readonly status: number }
  /** `NumSegments` differs from what is actually sent. */
  | { readonly kind: "segment-count-mismatch"; readonly numSegments: number }
  /** `NumSegments` omitted (the `segment-count-absent` quirk). */
  | { readonly kind: "segment-count-absent" }
  /** The previous segment is sent again instead of the requested one. */
  | { readonly kind: "replayed-segment" }
  /** The base64 order data cut short. */
  | { readonly kind: "truncated-base64" }
  /** A response for a different transaction ID. */
  | { readonly kind: "wrong-transaction-id" }
  /** The transaction key encrypted with broken padding. */
  | { readonly kind: "bad-key-padding" }
  /** A specific return code in header or body. */
  | { readonly kind: "return-code"; readonly location: "header" | "body"; readonly code: string; readonly text?: string }
  /** The transport fails before the request is read: the client must report `sent: false`. */
  | { readonly kind: "refuse-connection" }
  /** The request is read (and processed), then the connection drops: `sent: true`. */
  | { readonly kind: "drop-after-request" }
  /** The response is delayed by `ms` (with a fake clock, advanced; see {@link MockBankOptions}). */
  | { readonly kind: "delay"; readonly ms: number };

/** When a fault fires. All given fields must match. */
export interface MockFaultTrigger {
  /** The n-th request to the bank (1-based), counting every request. */
  readonly request?: number;
  readonly order?: MockOrderMatch | "HEV" | "INI" | "HIA" | "HPB";
  readonly phase?: Exclude<TransactionPhase, "local">;
  /** Transfer segment number. */
  readonly segment?: number;
  /** The n-th time this trigger matches (1-based). Default 1: fire once. `"every"`: every time. */
  readonly occurrence?: number | "every";
}

/** A complete mock-bank setup. */
export interface MockBankScenario {
  readonly format: ScenarioFormat;
  readonly name: string;
  readonly description: string;
  /** Protocols the bank speaks (HEV answers these). */
  readonly protocols: readonly ProtocolVersion[];
  readonly hostId: string;
  /** The bank's keys. */
  readonly bankKeys: {
    readonly authentication: MockKeySource;
    readonly encryption: MockKeySource;
    /** Deliver the keys in HPB as certificates (H005 default) or as `RSAKeyValue` (H004 default). */
    readonly form?: "certificate" | "key-value";
  };
  readonly subscribers: readonly MockSubscriber[];
  readonly downloads?: readonly MockDownload[];
  readonly uploads?: readonly MockUpload[];
  readonly faults?: readonly { readonly when: MockFaultTrigger; readonly fault: MockFault }[];
}

/** One exchange as the mock bank recorded it. No key material. */
export interface MockExchange {
  /** 1-based request counter. */
  readonly request: number;
  readonly order: string;
  readonly phase: Exclude<TransactionPhase, "local">;
  readonly segment?: number;
  readonly transactionId?: string;
  /** Whether the client's `AuthSignature` verified (always checked when present). */
  readonly clientSignatureValid?: boolean;
  /** For receipts. */
  readonly receiptPositive?: boolean;
  /**
   * For completed uploads: the decrypted order data and whether its A006 transport signature
   * verified (as RSASSA-PSS over SHA-256 of the order data without CR, LF and Ctrl-Z, EBICS 3.0
   * §14). When it did not, the last response carried business code `091301`. `dataDigestValid`:
   * whether H005 `DataDigest` equals that same hash; `null` when the request carried none (H004).
   */
  readonly upload?: { readonly data: Uint8Array; readonly signatureValid: boolean; readonly dataDigestValid: boolean | null; readonly signatureClass: string };
  /** Header and body return codes sent. */
  readonly technicalCode?: string;
  readonly businessCode?: string;
  /** The fault applied, if any. */
  readonly fault?: MockFault["kind"];
}

/** Options of {@link CreateMockBank}. */
export interface MockBankOptions {
  readonly rng?: Rng;
  readonly clock?: Clock;
  /** Base URL the bank claims to live at. Default `https://mock-bank.invalid/ebics`. */
  readonly url?: string;
}

/** A running mock bank. */
export interface MockBank {
  readonly scenario: MockBankScenario;
  /** Post to this to talk to the bank. Honours the `sent` contract for `refuse-connection` / `drop-after-request`. */
  readonly transport: Transport;
  readonly url: string;
  readonly hostId: string;
  /** The bank's public keys and the hashes a bank letter would print (both forms, lower-case hex). */
  readonly bankKeys: {
    readonly authentication: { readonly publicKeyPem: string; readonly certificatePem: string | null; readonly publicKeyHash: string; readonly certificateHash: string | null };
    readonly encryption: { readonly publicKeyPem: string; readonly certificatePem: string | null; readonly publicKeyHash: string; readonly certificateHash: string | null };
  };
  /** Everything that happened, in order. */
  readonly log: readonly MockExchange[];
  /** Moves a subscriber from `initialised` to `ready` (the bank checked the letter). */
  release(partnerId: string, userId: string): void;
  /** The current state of a subscriber. */
  subscriberState(partnerId: string, userId: string): MockSubscriberState;
  /** Optional: serve over real HTTP on localhost (for examples run with `npx`). Resolves with the URL. */
  listen(port?: number): Promise<string>;
  /** Stops `listen`, if started. */
  close(): Promise<void>;
}

/** The mock bank factory (implemented by E in `test/mock-bank/index.ts`). */
export type CreateMockBank = (scenario: MockBankScenario, options?: MockBankOptions) => Promise<MockBank>;
