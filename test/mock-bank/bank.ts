/**
 * Package E — the mock EBICS bank (contract: `test/harness/mock-bank.d.ts`).
 *
 * An in-process EBICS server for H005 (EBICS 3.0) and H004 (EBICS 2.5): HEV, INI, HIA, HPB,
 * downloads (BTD / order types / admin orders) and uploads (BTU / order types) with segmentation
 * and receipts, the bank side of X002 / E002 / A006, and scripted faults.
 *
 * Its crypto and XML are its own (`./crypto.ts`, `./xml.ts`), never `src/crypto` / `src/xml`.
 * Message shapes follow the EBICS XML schemas H000 / H004 / H005 (vendored under
 * `test/fixtures/xsd/`); behaviour follows the EBICS specification. Nothing here is taken from a
 * real bank.
 *
 * Randomness: `options.rng` supplies, in this order, the HPB transaction key; for a download the
 * transaction ID, then the transaction key; for an upload the transaction ID. PKCS#1 v1.5
 * encryption padding always comes from `node:crypto`.
 */
import { randomBytes as nodeRandomBytes, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import { deflateSync, inflateSync } from "node:zlib";
import { TransportError } from "../../src/errors.js";
import { NS, ALGORITHMS, orderLabel } from "../../src/internal/contracts.js";
import type { BtfSpec, Clock, OrderSpec, ProtocolVersion, Rng, Transport, TransportRequest, TransportResponse } from "../../src/types.js";
import type {
  MockBankVeuScenario,
  MockBankWithVeu,
  MockExchangeVeu,
  MockVeuOrderType,
} from "../harness/mock-bank-veu.js";
import type {
  MockBankOptions,
  MockBankScenario,
  MockDownload,
  MockExchange,
  MockFault,
  MockFaultTrigger,
  MockKeySource,
  MockOrderMatch,
  MockSubscriber,
  MockSubscriberState,
  MockUpload,
} from "../harness/mock-bank.js";
import {
  aesDecrypt,
  aesEncrypt,
  certificateHash,
  certificatePublicKey,
  derToPem,
  publicKeyFromComponents,
  publicKeyHash,
  rsaComponents,
  rsaDecryptKey,
  rsaEncryptKey,
  esDigest,
  esHashBytes,
  sha256,
  signX002,
  verifyA006,
  verifyX002,
} from "./crypto.js";
import { resolveKey, resolvePayload, type BankKey } from "./keys.js";
import { buildZip } from "./zip.js";
import { isVeuType, readService, validateVeu, VEU_CODES, VeuDesk, type DeskAnswer, type FiredVeuFault, type VeuRef } from "./veu.js";
import {
  attr,
  build,
  c14nAuthenticated,
  c14nElement,
  child,
  descendants,
  parse,
  path,
  remove,
  serialize,
  setText,
  textOf,
  type Document,
  type Element,
  type Spec,
} from "./xml.js";

// ---------------------------------------------------------------------------------------------
// Extensions beyond the contract (reported for the contract: see the package report)
// ---------------------------------------------------------------------------------------------

/**
 * Faults the QA-0 review added after the contract was fixed. They are accepted in addition to
 * {@link MockFault} until the contract carries them.
 *
 * - `bank-key-unknown` — the response's `EncryptionPubKeyDigest` names a key the subscriber does
 *   not hold (the client must answer `bank_key_unknown`). The order data is still encrypted for
 *   the subscriber's real key, so only the digest is wrong.
 * - `signed-by-pending-key` — the response is signed with the bank's *next* X002 key
 *   ({@link MockBankScenarioExt} `bankKeys.next`): a key a client can hold only as pending (from an
 *   HPB after {@link MockBankExt.rotateBankKeys}), never activated.
 */
export type MockFaultExtra = { readonly kind: "bank-key-unknown" } | { readonly kind: "signed-by-pending-key" };

export type MockFaultExt = MockFault | MockFaultExtra;

/** A scenario that may use {@link MockFaultExtra} and a second (next) set of bank keys. */
export interface MockBankScenarioExt extends Omit<MockBankScenario, "faults" | "bankKeys"> {
  readonly bankKeys: MockBankScenario["bankKeys"] & {
    /**
     * The bank's next keys: what HPB delivers after {@link MockBankExt.rotateBankKeys}, and what
     * `signed-by-pending-key` signs with. Default when needed: generated 2048-bit keys.
     */
    readonly next?: { readonly authentication: MockKeySource; readonly encryption: MockKeySource };
  };
  readonly faults?: readonly { readonly when: MockFaultTrigger; readonly fault: MockFaultExt }[];
  /** VEU (package VD, `test/harness/mock-bank-veu.d.ts`). */
  readonly veu?: MockBankVeuScenario["veu"];
  readonly veuFaults?: MockBankVeuScenario["veuFaults"];
}

/** The running bank, with the extension methods. */
export interface MockBankExt extends Omit<MockBankWithVeu, "scenario"> {
  readonly scenario: MockBankScenario & Pick<MockBankVeuScenario, "veu" | "veuFaults">;
  /**
   * The bank changes its keys to `bankKeys.next`: HPB answers the new keys, responses are signed
   * with the new X002 key, and requests whose `BankPubKeyDigests` name the old keys are answered
   * `091008 EBICS_BANK_PUBKEY_UPDATE_REQUIRED`.
   */
  rotateBankKeys(): Promise<void>;
}

// ---------------------------------------------------------------------------------------------
// Return codes used here (EBICS specification, annex 1)
// ---------------------------------------------------------------------------------------------

const CODES: Readonly<Record<string, string>> = {
  "000000": "EBICS_OK",
  "011000": "EBICS_DOWNLOAD_POSTPROCESS_DONE",
  "011001": "EBICS_DOWNLOAD_POSTPROCESS_SKIPPED",
  "061001": "EBICS_AUTHENTICATION_FAILED",
  "061002": "EBICS_INVALID_REQUEST",
  "090003": "EBICS_AUTHORISATION_ORDER_TYPE_FAILED",
  "090004": "EBICS_INVALID_ORDER_DATA_FORMAT",
  "090005": "EBICS_NO_DOWNLOAD_DATA_AVAILABLE",
  "091002": "EBICS_INVALID_USER_OR_USER_STATE",
  "091003": "EBICS_USER_UNKNOWN",
  "091005": "EBICS_INVALID_ORDER_TYPE",
  "091008": "EBICS_BANK_PUBKEY_UPDATE_REQUIRED",
  "091010": "EBICS_INVALID_XML",
  "091011": "EBICS_INVALID_HOST_ID",
  "091101": "EBICS_TX_UNKNOWN_TXID",
  "091104": "EBICS_TX_SEGMENT_NUMBER_EXCEEDED",
  "091112": "EBICS_INVALID_ORDER_PARAMS",
  "091201": "EBICS_KEYMGMT_UNSUPPORTED_VERSION_SIGNATURE",
};
const reportText = (code: string, text?: string): string => `[${CODES[code] ?? VEU_CODES[code] ?? "EBICS_UNKNOWN"}] ${text ?? (code === "000000" ? "OK" : "")}`.trim();
const isOkCode = (code: string): boolean => /^(00|01|03)/.test(code);

// ---------------------------------------------------------------------------------------------
// Internal model
// ---------------------------------------------------------------------------------------------

type Phase = MockExchange["phase"];
/** A log entry while it is being written. */
type Entry = { -readonly [K in keyof MockExchangeVeu]: MockExchangeVeu[K] };
type KeyMgmtName = "HEV" | "INI" | "HIA" | "HPB";

/** What a request is about, for matching. */
type OrderInfo =
  | { readonly kind: "keymgmt"; readonly name: KeyMgmtName }
  | { readonly kind: "btf"; readonly spec: BtfSpec }
  | { readonly kind: "orderType"; readonly orderType: string }
  | { readonly kind: "admin"; readonly type: "HAA" | "HTD" | "HKD" | "HPD" | "HAC" }
  /** A VEU order (H005, only when the scenario has `veu`). `params` is its `…OrderParams`. */
  | { readonly kind: "veu"; readonly type: MockVeuOrderType; readonly params: Element | undefined; readonly orderId?: string };

interface ClientKey {
  readonly publicKey: KeyObject;
  readonly certificateDer: Buffer | null;
  readonly version: string;
}

interface Sub {
  readonly def: MockSubscriber;
  state: MockSubscriberState;
  signature?: ClientKey;
  authentication?: ClientKey;
  encryption?: ClientKey;
  /** Per download entry: indices of files not yet confirmed. */
  pending: Map<MockDownload, number[]>;
}

interface Tx {
  readonly id: string;
  readonly protocol: ProtocolVersion;
  readonly sub: Sub;
  readonly info: OrderInfo;
  readonly label: string;
  readonly direction: "download" | "upload";
  /** Download: the base64 segments and where the file came from. */
  segments?: string[];
  source?: { readonly download: MockDownload; readonly file: number } | null;
  /** Serialized responses by segment number, for `replayed-segment`. */
  responses: Map<number, Uint8Array>;
  /** Upload. */
  transactionKey?: Buffer;
  userSignature?: Document | null;
  /** H005: the `DataDigest` text sent at initialisation, whitespace removed; `null` when absent. */
  dataDigest?: string | null;
  numSegments?: number;
  received: string[];
  orderId?: string;
  upload?: MockUpload;
  done: boolean;
}

const ADMIN = new Set(["HAA", "HTD", "HKD", "HPD", "HAC"]);
const ALGO_SHA256 = ALGORITHMS.sha256;

function infoToSpec(info: OrderInfo): OrderSpec | KeyMgmtName {
  switch (info.kind) {
    case "keymgmt": return info.name;
    case "btf": return info.spec;
    case "orderType": return { kind: "orderType", orderType: info.orderType };
    case "admin": return { kind: "admin", type: info.type };
    case "veu": return { kind: "orderType", orderType: info.type };
  }
}

function matchesOrder(m: MockOrderMatch, info: OrderInfo): boolean {
  if ("admin" in m) return info.kind === "admin" && info.type === m.admin;
  if ("orderType" in m) {
    return (
      (info.kind === "orderType" && info.orderType === m.orderType) ||
      (info.kind === "admin" && info.type === m.orderType) ||
      (info.kind === "veu" && info.type === m.orderType)
    );
  }
  if (info.kind !== "btf") return false;
  const s = info.spec as unknown as Record<string, unknown>;
  return Object.entries(m.btf).every(([k, v]) => v === undefined || s[k] === v);
}

/** Whether two order matches name the same order (field by field, absent = absent). */
function sameOrder(a: MockOrderMatch, b: MockOrderMatch): boolean {
  if ("admin" in a || "admin" in b) return "admin" in a && "admin" in b && a.admin === b.admin;
  if ("orderType" in a || "orderType" in b) return "orderType" in a && "orderType" in b && a.orderType === b.orderType;
  const x = a.btf as Record<string, unknown>;
  const y = b.btf as Record<string, unknown>;
  const keys = new Set([...Object.keys(x), ...Object.keys(y)]);
  return [...keys].every((k) => x[k] === y[k]);
}

// ---------------------------------------------------------------------------------------------
// Fault bookkeeping
// ---------------------------------------------------------------------------------------------

interface ReqCtx {
  readonly request: number;
  info: OrderInfo | null;
  phase: Phase;
  segment?: number;
  /** VEU faults that fired for this request. */
  veuFaults?: FiredVeuFault[];
}

class Faults {
  private readonly counts: number[];
  constructor(private readonly list: readonly { readonly when: MockFaultTrigger; readonly fault: MockFaultExt }[]) {
    this.counts = list.map(() => 0);
  }
  /** The faults that fire for this request (each trigger counts its matches). */
  fire(ctx: ReqCtx): MockFaultExt[] {
    const out: MockFaultExt[] = [];
    this.list.forEach((f, i) => {
      const w = f.when;
      if (w.request !== undefined && w.request !== ctx.request) return;
      if (w.phase !== undefined && w.phase !== ctx.phase) return;
      if (w.segment !== undefined && w.segment !== ctx.segment) return;
      if (w.order !== undefined) {
        if (!ctx.info) return;
        if (typeof w.order === "string") {
          if (ctx.info.kind !== "keymgmt" || ctx.info.name !== w.order) return;
        } else if (!matchesOrder(w.order, ctx.info)) return;
      }
      const n = (this.counts[i] ?? 0) + 1;
      this.counts[i] = n;
      const occ = w.occurrence ?? 1;
      if (occ === "every" || occ === n) out.push(f.fault);
    });
    return out;
  }
}

const has = <K extends MockFaultExt["kind"]>(fs: readonly MockFaultExt[], kind: K): Extract<MockFaultExt, { kind: K }> | undefined =>
  fs.find((f): f is Extract<MockFaultExt, { kind: K }> => f.kind === kind);

// ---------------------------------------------------------------------------------------------
// Scenario validation
// ---------------------------------------------------------------------------------------------

function validate(s: MockBankScenarioExt): void {
  const fail = (m: string): never => {
    throw new Error(`invalid mock-bank scenario "${s.name}": ${m}`);
  };
  if ((s.format as string) !== "ebicskit-mock-bank/1") fail(`format must be "ebicskit-mock-bank/1"`);
  if (s.veu) validateVeu(s.name, s.protocols, s.subscribers, s.veu);
  else if ((s.veuFaults ?? []).length > 0) fail("veuFaults need a veu scenario");
  if (s.protocols.length === 0 || s.protocols.some((p) => p !== "H005" && p !== "H004")) fail("protocols must be H005 and/or H004");
  if (!/^[A-Z0-9]{1,35}$/i.test(s.hostId)) fail("hostId");
  const ids = new Set<string>();
  for (const sub of s.subscribers) {
    const k = `${sub.partnerId}/${sub.userId}`;
    if (ids.has(k)) fail(`duplicate subscriber ${k}`);
    ids.add(k);
    if ((sub.state === "ready" || sub.state === "locked") && !sub.keys) fail(`subscriber ${k} is ${sub.state} but has no keys`);
  }
  for (const d of s.downloads ?? []) {
    if (d.files.length === 0) fail("a download needs at least one file");
    if (d.segmentSize !== undefined && (!Number.isInteger(d.segmentSize) || d.segmentSize < 1 || d.segmentSize > 1024 * 1024)) {
      fail("segmentSize must be an integer between 1 and 1 MiB");
    }
  }
  for (const u of s.uploads ?? []) {
    if (u.businessCode !== undefined && !/^\d{6}$/.test(u.businessCode)) fail("businessCode must be six digits");
    if (u.orderId !== undefined && !/^[A-Z][A-Z0-9]{3}$/.test(u.orderId)) fail("orderId must match [A-Z][A-Z0-9]{3}");
  }
}

// ---------------------------------------------------------------------------------------------
// The bank
// ---------------------------------------------------------------------------------------------

interface Outcome {
  readonly status: number;
  readonly body: Uint8Array;
  readonly contentType: string;
}

class Bank {
  readonly log: MockExchangeVeu[] = [];
  /** The VEU desk, when the scenario has `veu`. */
  readonly veu: VeuDesk | null;
  private counter = 0;
  private orderCounter = 0;
  private readonly subs = new Map<string, Sub>();
  private readonly txs = new Map<string, Tx>();
  private readonly faults: Faults;
  private next: { authentication: BankKey; encryption: BankKey } | null = null;

  constructor(
    readonly scenario: MockBankScenarioExt,
    private keys: { authentication: BankKey; encryption: BankKey },
    private readonly rng: Rng,
    private readonly clock: Clock | undefined,
  ) {
    this.faults = new Faults(scenario.faults ?? []);
    this.veu = scenario.veu
      ? new VeuDesk(
          scenario.veu,
          scenario.veuFaults ?? [],
          {
            nextOrderId: () => `A${String(++this.orderCounter).padStart(3, "0")}`,
            registeredSignatureKey: (partnerId, userId) => this.subs.get(`${partnerId}/${userId}`)?.signature?.publicKey,
          },
          clock,
        )
      : null;
  }

  get bankKeys(): { authentication: BankKey; encryption: BankKey } {
    return this.keys;
  }

  get form(): "certificate" | "key-value" | undefined {
    return this.scenario.bankKeys.form;
  }

  async init(): Promise<void> {
    for (const def of this.scenario.subscribers) {
      const sub: Sub = { def, state: def.state, pending: new Map() };
      if (def.keys) {
        const [s, a, e] = await Promise.all([
          resolveKey(def.keys.signature, `${def.userId} A006`),
          resolveKey(def.keys.authentication, `${def.userId} X002`),
          resolveKey(def.keys.encryption, `${def.userId} E002`),
        ]);
        sub.signature = { publicKey: s.publicKey, certificateDer: s.certificateDer, version: "A006" };
        sub.authentication = { publicKey: a.publicKey, certificateDer: a.certificateDer, version: "X002" };
        sub.encryption = { publicKey: e.publicKey, certificateDer: e.certificateDer, version: "E002" };
      }
      this.subs.set(`${def.partnerId}/${def.userId}`, sub);
    }
    await this.veu?.init();
  }

  async nextKeys(): Promise<{ authentication: BankKey; encryption: BankKey }> {
    if (!this.next) {
      const n = this.scenario.bankKeys.next ?? { authentication: { generate: { bits: 2048 } }, encryption: { generate: { bits: 2048 } } };
      const [a, e] = await Promise.all([resolveKey(n.authentication, "MOCK BANK X002 NEXT"), resolveKey(n.encryption, "MOCK BANK E002 NEXT")]);
      this.next = { authentication: a, encryption: e };
    }
    return this.next;
  }

  async rotate(): Promise<void> {
    const n = await this.nextKeys();
    this.keys = n;
    this.next = null;
  }

  sub(partnerId: string, userId: string): Sub {
    const s = this.subs.get(`${partnerId}/${userId}`);
    if (!s) throw new Error(`unknown subscriber ${partnerId}/${userId}`);
    return s;
  }

  private draw(n: number): Buffer {
    const b = Buffer.from(this.rng.randomBytes(n));
    if (b.length !== n) throw new Error(`rng returned ${b.length} bytes, ${n} asked`);
    return b;
  }

  // -------------------------------------------------------------------------------------------
  // Entry point
  // -------------------------------------------------------------------------------------------

  /**
   * Handles one request. `onReadFault` is how the transport learns about connection faults:
   * `refuse` before anything is read, `drop` after the request was processed.
   */
  async handle(body: Uint8Array): Promise<{ outcome: Outcome | null; connection: "refuse" | "drop" | null; delayMs: number }> {
    const ctx: ReqCtx = { request: ++this.counter, info: null, phase: "key-management" };
    let doc: Document | null;
    try {
      doc = parse(body);
    } catch {
      doc = null;
    }
    if (doc) this.classify(doc, ctx);
    const fired = this.faults.fire(ctx);
    if (this.veu) {
      const veuType = ctx.info?.kind === "veu" ? ctx.info.type : undefined;
      const orderId = ctx.info?.kind === "veu" ? ctx.info.orderId : undefined;
      const v = this.veu.fire({
        request: ctx.request,
        phase: ctx.phase,
        ...(ctx.segment !== undefined ? { segment: ctx.segment } : {}),
        ...(veuType ? { veu: veuType } : {}),
        ...(orderId !== undefined ? { orderId } : {}),
      });
      fired.push(...v.core);
      ctx.veuFaults = v.veu;
    }
    const entry: Entry = {
      request: ctx.request,
      order: ctx.info ? orderLabel(infoToSpec(ctx.info), this.direction(ctx.info)) : "unknown",
      phase: ctx.phase,
    };
    if (ctx.segment !== undefined) entry.segment = ctx.segment;
    if (fired[0]) entry.fault = fired[0].kind as MockFault["kind"];
    if (ctx.info?.kind === "veu") entry.veu = { order: ctx.info.type, ...(ctx.info.orderId ? { orderId: ctx.info.orderId } : {}), businessCode: "" };
    this.log.push(entry);

    if (has(fired, "refuse-connection")) return { outcome: null, connection: "refuse", delayMs: 0 };
    const http = has(fired, "http-status");
    if (http) {
      const html = http.status >= 400 ? `<html><body><h1>${http.status}</h1></body></html>` : "";
      return { outcome: { status: http.status, body: Buffer.from(html), contentType: "text/html" }, connection: null, delayMs: 0 };
    }
    if (has(fired, "html-page")) {
      const html = "<!DOCTYPE html><html><head><title>Maintenance</title></head><body><p>The service is temporarily unavailable.</p></body></html>";
      return { outcome: { status: 200, body: Buffer.from(html), contentType: "text/html; charset=UTF-8" }, connection: null, delayMs: 0 };
    }

    const xml = await (doc ? this.dispatch(doc, ctx, fired, entry) : this.invalidXml(entry));
    if (entry.veu) entry.veu = { ...entry.veu, businessCode: entry.businessCode ?? "" };
    const out: Outcome = { status: 200, body: Buffer.from(xml, "utf8"), contentType: "text/xml; charset=UTF-8" };
    const delay = has(fired, "delay");
    return { outcome: out, connection: has(fired, "drop-after-request") ? "drop" : null, delayMs: delay?.ms ?? 0 };
  }

  async advanceOrWait(ms: number): Promise<void> {
    if (ms <= 0) return;
    const c = this.clock as (Clock & { advance?: (ms: number) => void }) | undefined;
    if (c && typeof c.advance === "function") {
      c.advance(ms);
      return;
    }
    await new Promise((r) => setTimeout(r, ms));
  }

  private direction(info: OrderInfo): "download" | "upload" | undefined {
    if (info.kind === "btf") return this.btfDirection.get(info.spec) ?? "download";
    return undefined;
  }
  private readonly btfDirection = new WeakMap<BtfSpec, "download" | "upload">();

  private protocolOf(root: Element): ProtocolVersion | null {
    if (root.ns === NS.H005) return "H005";
    if (root.ns === NS.H004) return "H004";
    return null;
  }

  /** Fills in order / phase / segment for fault matching and the log, without side effects. */
  private classify(doc: Document, ctx: ReqCtx): void {
    const root = doc.root;
    if (root.local === "ebicsHEVRequest") {
      ctx.info = { kind: "keymgmt", name: "HEV" };
      return;
    }
    if (root.local === "ebicsUnsecuredRequest" || root.local === "ebicsNoPubKeyDigestsRequest") {
      const od = path(root, "header", "static", "OrderDetails");
      const t = textOf(child(od, "AdminOrderType")) ?? textOf(child(od, "OrderType")) ?? "";
      if (t === "INI" || t === "HIA" || t === "HPB") ctx.info = { kind: "keymgmt", name: t };
      return;
    }
    if (root.local !== "ebicsRequest") return;
    const phase = textOf(path(root, "header", "mutable", "TransactionPhase"))?.trim();
    if (phase === "Transfer" || phase === "Receipt") {
      ctx.phase = phase === "Transfer" ? "transfer" : "receipt";
      const id = textOf(path(root, "header", "static", "TransactionID"))?.trim().toUpperCase() ?? "";
      const tx = this.txs.get(id);
      if (tx) ctx.info = tx.info;
      const seg = textOf(path(root, "header", "mutable", "SegmentNumber"));
      if (ctx.phase === "transfer" && seg !== undefined) ctx.segment = Number(seg.trim());
      return;
    }
    ctx.phase = "initialisation";
    const info = this.readOrder(root, this.protocolOf(root));
    if (info) {
      ctx.info = info;
      ctx.segment = 1;
    }
  }

  private readOrder(root: Element, protocol: ProtocolVersion | null): OrderInfo | null {
    const od = path(root, "header", "static", "OrderDetails");
    if (!od) return null;
    if (protocol === "H005") {
      const t = textOf(child(od, "AdminOrderType"))?.trim() ?? "";
      if (t === "BTD" || t === "BTU") {
        const params = child(od, t === "BTD" ? "BTDOrderParams" : "BTUOrderParams");
        const svc = child(params, "Service");
        const msg = child(svc, "MsgName");
        const spec: { -readonly [K in keyof BtfSpec]: BtfSpec[K] } = {
          kind: "btf",
          service: textOf(child(svc, "ServiceName"))?.trim() ?? "",
          msgName: textOf(msg)?.trim() ?? "",
        };
        const scope = textOf(child(svc, "Scope"))?.trim();
        if (scope) spec.scope = scope;
        const option = textOf(child(svc, "ServiceOption"))?.trim();
        if (option) spec.option = option;
        const v = attr(msg, "version");
        if (v) spec.msgVersion = v;
        const va = attr(msg, "variant");
        if (va) spec.msgVariant = va;
        const f = attr(msg, "format");
        if (f) spec.msgFormat = f;
        const c = attr(child(svc, "Container"), "containerType");
        if (c === "ZIP" || c === "XML" || c === "SVC") spec.container = c;
        if (t === "BTU") {
          const flag = child(params, "SignatureFlag");
          spec.signatureFlag = flag ? (attr(flag, "requestEDS") === "true" ? "request-eds" : "present") : "absent";
        }
        this.btfDirection.set(spec, t === "BTD" ? "download" : "upload");
        return { kind: "btf", spec };
      }
      if (ADMIN.has(t)) return { kind: "admin", type: t as "HAA" };
      if (this.veu && isVeuType(t)) {
        const params = child(od, `${t}OrderParams`);
        const orderId = textOf(child(params, "OrderID"))?.trim();
        return { kind: "veu", type: t, params, ...(orderId ? { orderId } : {}) };
      }
      return t ? { kind: "orderType", orderType: t } : null;
    }
    const t = textOf(child(od, "OrderType"))?.trim() ?? "";
    if (ADMIN.has(t)) return { kind: "admin", type: t as "HAA" };
    return t ? { kind: "orderType", orderType: t } : null;
  }

  // -------------------------------------------------------------------------------------------
  // Dispatch
  // -------------------------------------------------------------------------------------------

  private async dispatch(doc: Document, ctx: ReqCtx, faults: MockFaultExt[], entry: Entry): Promise<string> {
    const root = doc.root;
    if (root.local === "ebicsHEVRequest" && root.ns === NS.H000) return this.hev(root, entry, faults);
    const protocol = this.protocolOf(root);
    if (!protocol || !this.scenario.protocols.includes(protocol)) {
      return this.keyMgmtResponse(protocol ?? this.scenario.protocols[0] ?? "H005", "061002", entry, faults, "protocol version not supported");
    }
    const hostId = textOf(path(root, "header", "static", "HostID"))?.trim();
    if (hostId !== this.scenario.hostId) {
      if (root.local === "ebicsRequest") return this.txError(protocol, "091011", "000000", entry, faults, null);
      return this.keyMgmtResponse(protocol, "091011", entry, faults);
    }
    switch (root.local) {
      case "ebicsUnsecuredRequest":
        return this.iniHia(protocol, root, entry, faults);
      case "ebicsNoPubKeyDigestsRequest":
        return this.hpb(protocol, doc, entry, faults);
      case "ebicsRequest":
        return this.transaction(protocol, doc, ctx, entry, faults);
      default:
        return this.keyMgmtResponse(protocol, "061002", entry, faults);
    }
  }

  private invalidXml(entry: Entry): Promise<string> {
    return this.keyMgmtResponse(this.scenario.protocols[0] ?? "H005", "091010", entry, []);
  }

  // -------------------------------------------------------------------------------------------
  // HEV
  // -------------------------------------------------------------------------------------------

  private hev(root: Element, entry: { technicalCode?: string }, faults: MockFaultExt[]): Promise<string> {
    const hostOk = textOf(child(root, "HostID"))?.trim() === this.scenario.hostId;
    const code = hostOk ? "000000" : "091011";
    const versions: Spec[] = hostOk
      ? this.scenario.protocols.map((p): Spec => ["VersionNumber", { ProtocolVersion: p }, p === "H005" ? "03.00" : "02.50"])
      : [];
    const el = build([
      "ebicsHEVResponse",
      { xmlns: NS.H000 },
      ["SystemReturnCode", {}, ["ReturnCode", {}, code], ["ReportText", {}, reportText(code)]],
      ...versions,
    ]);
    const rc = path(el, "SystemReturnCode", "ReturnCode");
    const rcFault = has(faults, "return-code");
    if (rcFault && rc) {
      setText(rc, rcFault.code);
      const rt = path(el, "SystemReturnCode", "ReportText");
      if (rt) setText(rt, rcFault.text ?? reportText(rcFault.code));
    }
    if (has(faults, "missing-return-code") && rc) remove(rc);
    entry.technicalCode = textOf(path(el, "SystemReturnCode", "ReturnCode")) ?? "";
    return Promise.resolve(serialize(el));
  }

  // -------------------------------------------------------------------------------------------
  // Key management: INI, HIA, HPB
  // -------------------------------------------------------------------------------------------

  private readKeyInfo(info: Element | undefined, versionName: string): ClientKey | null {
    if (!info) return null;
    const version = textOf(child(info, versionName))?.trim() ?? "";
    const certB64 = textOf(path(info, "X509Data", "X509Certificate"));
    if (certB64) {
      const der = Buffer.from(certB64.replace(/\s+/g, ""), "base64");
      return { publicKey: certificatePublicKey(der), certificateDer: der, version };
    }
    const kv = path(info, "PubKeyValue", "RSAKeyValue");
    const mod = textOf(child(kv, "Modulus"));
    const exp = textOf(child(kv, "Exponent"));
    if (!mod || !exp) return null;
    return {
      publicKey: publicKeyFromComponents(Buffer.from(mod.replace(/\s+/g, ""), "base64"), Buffer.from(exp.replace(/\s+/g, ""), "base64")),
      certificateDer: null,
      version,
    };
  }

  private async iniHia(protocol: ProtocolVersion, root: Element, entry: { technicalCode?: string; order: string }, faults: MockFaultExt[]): Promise<string> {
    const st = path(root, "header", "static");
    const partnerId = textOf(child(st, "PartnerID"))?.trim() ?? "";
    const userId = textOf(child(st, "UserID"))?.trim() ?? "";
    const od = child(st, "OrderDetails");
    const type = textOf(child(od, "AdminOrderType")) ?? textOf(child(od, "OrderType")) ?? "";
    const sub = this.subs.get(`${partnerId}/${userId}`);
    if (!sub) return this.keyMgmtResponse(protocol, "091003", entry, faults);
    if (sub.state !== "new") return this.keyMgmtResponse(protocol, "091002", entry, faults);
    // A key already received is not replaced by a second INI / HIA.
    if ((type === "INI" && sub.signature) || (type === "HIA" && sub.authentication)) return this.keyMgmtResponse(protocol, "091002", entry, faults);
    let orderData: Document;
    try {
      const b64 = textOf(path(root, "body", "DataTransfer", "OrderData")) ?? "";
      orderData = parse(inflateSync(Buffer.from(b64.replace(/\s+/g, ""), "base64")));
    } catch {
      return this.keyMgmtResponse(protocol, "090004", entry, faults);
    }
    const od2 = orderData.root;
    try {
      if (type === "INI") {
        if (od2.local !== "SignaturePubKeyOrderData") return await this.keyMgmtResponse(protocol, "090004", entry, faults);
        const k = this.readKeyInfo(child(od2, "SignaturePubKeyInfo"), "SignatureVersion");
        if (!k) return await this.keyMgmtResponse(protocol, "090004", entry, faults);
        if (k.version !== "A006" && k.version !== "A005") return await this.keyMgmtResponse(protocol, "091201", entry, faults);
        sub.signature = k;
      } else if (type === "HIA") {
        if (od2.local !== "HIARequestOrderData") return await this.keyMgmtResponse(protocol, "090004", entry, faults);
        const a = this.readKeyInfo(child(od2, "AuthenticationPubKeyInfo"), "AuthenticationVersion");
        const e = this.readKeyInfo(child(od2, "EncryptionPubKeyInfo"), "EncryptionVersion");
        if (!a || !e) return await this.keyMgmtResponse(protocol, "090004", entry, faults);
        sub.authentication = a;
        sub.encryption = e;
      } else {
        return await this.keyMgmtResponse(protocol, "091005", entry, faults);
      }
    } catch {
      return this.keyMgmtResponse(protocol, "090004", entry, faults);
    }
    if (sub.signature && sub.authentication && sub.encryption) sub.state = "initialised";
    return this.keyMgmtResponse(protocol, "000000", entry, faults);
  }

  private async hpb(protocol: ProtocolVersion, doc: Document, entry: Entry, faults: MockFaultExt[]): Promise<string> {
    const st = path(doc.root, "header", "static");
    const sub = this.subs.get(`${textOf(child(st, "PartnerID"))?.trim() ?? ""}/${textOf(child(st, "UserID"))?.trim() ?? ""}`);
    if (!sub) return this.keyMgmtResponse(protocol, "091003", entry, faults);
    if (sub.authentication) {
      entry.clientSignatureValid = this.verifyClient(doc, sub.authentication.publicKey);
      if (!entry.clientSignatureValid) return this.keyMgmtResponse(protocol, "061001", entry, faults);
    }
    if (sub.state !== "ready" || !sub.encryption) return this.keyMgmtResponse(protocol, "091002", entry, faults);
    const tk = this.draw(16);
    const ns = protocol === "H005" ? NS.H005 : NS.H004;
    const certificateForm = (this.form ?? (protocol === "H005" ? "certificate" : "key-value")) === "certificate";
    const keyInfo = (name: string, versionEl: string, version: string, key: BankKey): Spec => {
      const { modulus, exponent } = rsaComponents(key.publicKey);
      const x509: Spec = ["ds:X509Data", {}, ["ds:X509Certificate", {}, key.certificateDer.toString("base64")]];
      const kv: Spec = [
        "PubKeyValue",
        {},
        ["ds:RSAKeyValue", {}, ["ds:Modulus", {}, modulus.toString("base64")], ["ds:Exponent", {}, exponent.toString("base64")]],
      ];
      // H005 carries certificates only; H004 always carries PubKeyValue, certificates optionally before it.
      const parts: (Spec | null)[] = protocol === "H005" ? (certificateForm ? [x509] : [kv]) : certificateForm ? [x509, kv] : [kv];
      return [name, {}, ...parts, [versionEl, {}, version]];
    };
    const orderXml = build([
      "HPBResponseOrderData",
      { xmlns: ns, "xmlns:ds": NS.DS },
      keyInfo("AuthenticationPubKeyInfo", "AuthenticationVersion", "X002", this.keys.authentication),
      keyInfo("EncryptionPubKeyInfo", "EncryptionVersion", "E002", this.keys.encryption),
      ["HostID", {}, this.scenario.hostId],
    ]);
    const plain = Buffer.from(serialize(orderXml), "utf8");
    const dt = this.encryptFor(sub, protocol, tk, plain, faults);
    return this.keyMgmtResponse(protocol, "000000", entry, faults, undefined, dt);
  }

  /** `DataTransfer` content for order data encrypted for a subscriber. */
  private encryptFor(sub: Sub, protocol: ProtocolVersion, tk: Buffer, plain: Uint8Array, faults: MockFaultExt[]): { digest: string; key: string; data: string } {
    const enc = sub.encryption;
    if (!enc) throw new Error("subscriber has no encryption key");
    const digest = has(faults, "bank-key-unknown")
      ? sha256(Buffer.from("ebicskit-mock-bank: a key this subscriber does not hold"))
      : protocol === "H005" && enc.certificateDer
        ? certificateHash(enc.certificateDer)
        : publicKeyHash(enc.publicKey);
    const key = rsaEncryptKey(enc.publicKey, tk, has(faults, "bad-key-padding") !== undefined);
    const data = aesEncrypt(tk, deflateSync(plain));
    return { digest: digest.toString("base64"), key: key.toString("base64"), data: data.toString("base64") };
  }

  private keyMgmtResponse(
    protocol: ProtocolVersion,
    code: string,
    entry: { technicalCode?: string; businessCode?: string },
    faults: MockFaultExt[],
    text?: string,
    dt?: { digest: string; key: string; data: string },
  ): Promise<string> {
    const ns = protocol === "H005" ? NS.H005 : NS.H004;
    const el = build([
      "ebicsKeyManagementResponse",
      { xmlns: ns, "xmlns:ds": NS.DS, Version: protocol, Revision: "1" },
      [
        "header",
        { authenticate: "true" },
        ["static", {}],
        ["mutable", {}, ["ReturnCode", {}, code], ["ReportText", {}, reportText(code, text)]],
      ],
      [
        "body",
        {},
        dt
          ? [
              "DataTransfer",
              {},
              [
                "DataEncryptionInfo",
                { authenticate: "true" },
                ["EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGO_SHA256 }, dt.digest],
                ["TransactionKey", {}, dt.key],
              ],
              ["OrderData", {}, dt.data],
            ]
          : null,
        ["ReturnCode", { authenticate: "true" }, "000000"],
      ],
    ]);
    this.applyTreeFaults(el, faults, null);
    entry.technicalCode = textOf(path(el, "header", "mutable", "ReturnCode")) ?? "";
    entry.businessCode = textOf(path(el, "body", "ReturnCode")) ?? "";
    return Promise.resolve(serialize(el));
  }

  // -------------------------------------------------------------------------------------------
  // Transactions
  // -------------------------------------------------------------------------------------------

  private verifyClient(doc: Document, key: KeyObject): boolean {
    const sig = child(doc.root, "AuthSignature");
    const si = child(sig, "SignedInfo", NS.DS);
    const sv = textOf(child(sig, "SignatureValue", NS.DS));
    const dv = textOf(path(si, "Reference", "DigestValue"));
    if (!si || !sv || !dv) return false;
    const digestOk = sha256(c14nAuthenticated(doc)).equals(Buffer.from(dv.replace(/\s+/g, ""), "base64"));
    return digestOk && verifyX002(key, c14nElement(si), Buffer.from(sv.replace(/\s+/g, ""), "base64"));
  }

  private bankDigestsOk(protocol: ProtocolVersion, root: Element): boolean {
    const bpk = path(root, "header", "static", "BankPubKeyDigests");
    if (!bpk) return false;
    const ok = (el: Element | undefined, key: BankKey): boolean => {
      const v = textOf(el)?.replace(/\s+/g, "");
      if (!v) return false;
      const got = Buffer.from(v, "base64");
      return got.equals(publicKeyHash(key.publicKey)) || (protocol === "H005" && got.equals(certificateHash(key.certificateDer)));
    };
    return ok(child(bpk, "Authentication"), this.keys.authentication) && ok(child(bpk, "Encryption"), this.keys.encryption);
  }

  private permission(sub: Sub, info: OrderInfo): { allowed: boolean; level: "T" | "E" | "A" | "B" } {
    const perms = sub.def.permissions;
    if (!perms) {
      if (info.kind === "admin") return { allowed: true, level: "T" };
      const inScenario =
        (this.scenario.downloads ?? []).some((d) => matchesOrder(d.order, info)) ||
        (this.scenario.uploads ?? []).some((u) => matchesOrder(u.order, info));
      return { allowed: inScenario, level: "T" };
    }
    const p = perms.find((x) => matchesOrder(x.order, info));
    return p ? { allowed: true, level: p.level } : { allowed: false, level: "T" };
  }

  private async transaction(
    protocol: ProtocolVersion,
    doc: Document,
    ctx: ReqCtx,
    entry: Entry,
    faults: MockFaultExt[],
  ): Promise<string> {
    const root = doc.root;
    if (ctx.phase === "transfer" || ctx.phase === "receipt") {
      const id = textOf(path(root, "header", "static", "TransactionID"))?.trim().toUpperCase() ?? "";
      entry.transactionId = id;
      const tx = this.txs.get(id);
      if (tx?.protocol !== protocol) return this.txError(protocol, "091101", "000000", entry, faults, null);
      if (!tx.sub.authentication) return this.txError(protocol, "091002", "000000", entry, faults, tx);
      entry.clientSignatureValid = this.verifyClient(doc, tx.sub.authentication.publicKey);
      if (!entry.clientSignatureValid) return this.txError(protocol, "061001", "000000", entry, faults, tx);
      if (tx.done) return this.txError(protocol, "091101", "000000", entry, faults, null);
      if (ctx.phase === "receipt") return this.receipt(protocol, root, tx, entry, faults);
      return tx.direction === "download" ? this.downloadTransfer(protocol, ctx, tx, entry, faults) : this.uploadTransfer(protocol, root, ctx, tx, entry, faults);
    }

    const st = path(root, "header", "static");
    const sub = this.subs.get(`${textOf(child(st, "PartnerID"))?.trim() ?? ""}/${textOf(child(st, "UserID"))?.trim() ?? ""}`);
    if (!sub) return this.txError(protocol, "091003", "000000", entry, faults, null);
    if (sub.authentication) {
      entry.clientSignatureValid = this.verifyClient(doc, sub.authentication.publicKey);
      if (!entry.clientSignatureValid) return this.txError(protocol, "061001", "000000", entry, faults, null);
    }
    if (sub.state !== "ready") return this.txError(protocol, "091002", "000000", entry, faults, null);
    if (!this.bankDigestsOk(protocol, root)) return this.txError(protocol, "091008", "000000", entry, faults, null);
    const info = ctx.info;
    if (!info || info.kind === "keymgmt") return this.txError(protocol, "091005", "000000", entry, faults, null);
    if (info.kind === "veu") return this.veuInit(protocol, root, info, sub, ctx, entry, faults);
    const perm = this.permission(sub, info);
    if (!perm.allowed) return this.txError(protocol, "000000", "090003", entry, faults, null);

    const isUpload =
      (info.kind === "btf" && this.btfDirection.get(info.spec) === "upload") ||
      (info.kind === "orderType" && child(path(root, "body", "DataTransfer"), "SignatureData") !== undefined);
    if (isUpload) return this.uploadInit(protocol, root, info, sub, perm.level, entry, faults);
    return this.downloadInit(protocol, root, info, sub, entry, faults);
  }

  // --- downloads ---------------------------------------------------------------------------

  private async adminData(protocol: ProtocolVersion, type: string, sub: Sub): Promise<Buffer | null> {
    const ns = protocol === "H005" ? NS.H005 : NS.H004;
    const service = (m: MockOrderMatch): Spec | null => {
      if (!("btf" in m) || !m.btf.service || !m.btf.msgName) return null;
      const b = m.btf;
      const msgAttrs: Record<string, string | undefined> = { version: b.msgVersion, variant: b.msgVariant, format: b.msgFormat };
      return [
        "Service",
        {},
        ["ServiceName", {}, b.service],
        b.scope ? ["Scope", {}, b.scope] : null,
        b.option ? ["ServiceOption", {}, b.option] : null,
        b.container ? ["Container", { containerType: b.container }] : null,
        ["MsgName", msgAttrs, b.msgName],
      ];
    };
    const orders: { m: MockOrderMatch; dir: "Download" | "Upload" }[] = [
      ...(this.scenario.downloads ?? []).map((d) => ({ m: d.order, dir: "Download" as const })),
      ...(this.scenario.uploads ?? []).map((u) => ({ m: u.order, dir: "Upload" as const })),
    ];
    const orderInfo = (o: { m: MockOrderMatch; dir: "Download" | "Upload" }): Spec | null => {
      if (protocol === "H005") {
        const s = service(o.m);
        if (!s) return null;
        return ["OrderInfo", {}, ["AdminOrderType", {}, o.dir === "Download" ? "BTD" : "BTU"], s, ["Description", {}, `${o.dir} (mock bank)`]];
      }
      if (!("orderType" in o.m)) return null;
      return ["OrderInfo", {}, ["OrderType", {}, o.m.orderType], ["TransferType", {}, o.dir], ["Description", {}, `${o.dir} (mock bank)`]];
    };
    const userInfo = (s: Sub): Spec => {
      const perms = (s.def.permissions ?? orders.map((o) => ({ order: o.m, level: "T" as const }))).map((p): Spec | null => {
        if (protocol === "H005") {
          if ("admin" in p.order) return ["Permission", { AuthorisationLevel: p.level }, ["AdminOrderType", {}, p.order.admin]];
          const sv = service(p.order);
          if (!sv) return null;
          const isUp = (this.scenario.uploads ?? []).some((u) => sameOrder(u.order, p.order));
          return ["Permission", { AuthorisationLevel: p.level }, ["AdminOrderType", {}, isUp ? "BTU" : "BTD"], sv];
        }
        const t = "admin" in p.order ? p.order.admin : "orderType" in p.order ? p.order.orderType : null;
        return t ? ["Permission", { AuthorisationLevel: p.level }, ["OrderTypes", {}, t]] : null;
      });
      const state = s.state === "ready" ? "1" : s.state === "locked" ? "4" : "2";
      const veuPerms = protocol === "H005" && this.veu ? this.veu.htdPermissions(s.def.partnerId, s.def.userId) : [];
      return ["UserInfo", {}, ["UserID", { Status: state }, s.def.userId], ["Name", {}, `Mock subscriber ${s.def.userId}`], ...perms, ...veuPerms];
    };
    const partnerInfo: Spec = [
      "PartnerInfo",
      {},
      ["AddressInfo", {}, ["Name", {}, "Mock customer"]],
      ["BankInfo", {}, ["HostID", {}, this.scenario.hostId]],
      ...orders.map(orderInfo),
    ];
    let el: Element;
    switch (type) {
      case "HTD":
        el = build(["HTDResponseOrderData", { xmlns: ns }, partnerInfo, userInfo(sub)]);
        break;
      case "HKD":
        el = build([
          "HKDResponseOrderData",
          { xmlns: ns },
          partnerInfo,
          ...[...this.subs.values()].filter((s) => s.def.partnerId === sub.def.partnerId).map(userInfo),
        ]);
        break;
      case "HAA": {
        const waiting = (this.scenario.downloads ?? []).filter((d) => (sub.pending.get(d) ?? d.files.map((_f, i) => i)).length > 0);
        el =
          protocol === "H005"
            ? build(["HAAResponseOrderData", { xmlns: ns }, ...waiting.map((d) => service(d.order))])
            : build([
                "HAAResponseOrderData",
                { xmlns: ns },
                ["OrderTypes", {}, waiting.flatMap((d) => ("orderType" in d.order ? [d.order.orderType] : [])).join(" ")],
              ]);
        break;
      }
      case "HPD":
        el = build([
          "HPDResponseOrderData",
          { xmlns: ns },
          ["AccessParams", {}, ["URL", {}, "https://mock-bank.invalid/ebics"], ["Institute", {}, "Mock Bank"], ["HostID", {}, this.scenario.hostId]],
          [
            "ProtocolParams",
            {},
            [
              "Version",
              {},
              ["Protocol", {}, this.scenario.protocols.join(" ")],
              ["Authentication", {}, "X002"],
              ["Encryption", {}, "E002"],
              ["Signature", {}, "A006"],
            ],
          ],
        ]);
        break;
      default:
        return null;
    }
    return Buffer.from(serialize(el), "utf8");
  }

  private async downloadInit(
    protocol: ProtocolVersion,
    root: Element,
    info: OrderInfo,
    sub: Sub,
    entry: Entry,
    faults: MockFaultExt[],
    preset?: Buffer,
  ): Promise<string> {
    const download = preset ? undefined : (this.scenario.downloads ?? []).find((d) => matchesOrder(d.order, info));
    let data: Buffer | null = preset ?? null;
    let source: Tx["source"] = null;
    if (preset) {
      // VEU order data, built by the desk.
    } else if (download) {
      const pending = sub.pending.get(download) ?? download.files.map((_f, i) => i);
      sub.pending.set(download, pending);
      const hasRange = descendants(path(root, "header", "static", "OrderDetails") ?? root).some((e) => e.local === "DateRange");
      const candidates = hasRange && download.rangeRedelivers === true ? download.files.map((_f, i) => i) : pending;
      const fileIndex = candidates[0];
      if (fileIndex !== undefined) {
        const file = download.files[fileIndex];
        if (file) {
          data =
            "payload" in file
              ? await resolvePayload(file.payload)
              : buildZip(await Promise.all(file.zip.map(async (m) => ({ name: m.name, data: await resolvePayload(m.payload) }))));
          source = { download, file: fileIndex };
        }
      }
    } else if (info.kind === "admin") {
      data = await this.adminData(protocol, info.type, sub);
    }
    if (!data) return this.txError(protocol, "000000", "090005", entry, faults, null);

    const id = this.draw(16).toString("hex").toUpperCase();
    const tk = this.draw(16);
    const dt = this.encryptFor(sub, protocol, tk, data, faults);
    // Used as is: EBICS segments the base64 text, and a bank may cut it at any character count
    // (Fix-2: rounding to a multiple of 4 hid a reader that decoded each segment on its own).
    const size = download?.segmentSize ?? 1024 * 1024;
    const segments: string[] = [];
    for (let i = 0; i < dt.data.length; i += size) segments.push(dt.data.slice(i, i + size));
    if (segments.length === 0) segments.push("");
    const tx: Tx = {
      id,
      protocol,
      sub,
      info,
      label: entry.order,
      direction: "download",
      segments,
      source,
      responses: new Map(),
      received: [],
      done: false,
    };
    this.txs.set(id, tx);
    entry.transactionId = id;
    const el = this.responseTree(protocol, {
      id,
      numSegments: segments.length,
      phase: "Initialisation",
      segment: { n: 1, last: segments.length === 1 },
      code: "000000",
      business: "000000",
      dataTransfer: { digest: dt.digest, key: dt.key, data: segments[0] ?? "" },
    });
    return this.finish(protocol, el, entry, faults, tx, 1);
  }

  private downloadTransfer(protocol: ProtocolVersion, ctx: ReqCtx, tx: Tx, entry: Entry, faults: MockFaultExt[]): Promise<string> {
    const segs = tx.segments ?? [];
    const n = ctx.segment ?? 0;
    if (!Number.isInteger(n) || n < 2 || n > segs.length) return this.txError(protocol, "091104", "000000", entry, faults, tx);
    const el = this.responseTree(protocol, {
      id: tx.id,
      phase: "Transfer",
      segment: { n, last: n === segs.length },
      code: "000000",
      business: "000000",
      dataTransfer: { data: segs[n - 1] ?? "" },
    });
    return this.finish(protocol, el, entry, faults, tx, n);
  }

  private receipt(protocol: ProtocolVersion, root: Element, tx: Tx, entry: Entry, faults: MockFaultExt[]): Promise<string> {
    if (tx.direction !== "download") return this.txError(protocol, "091101", "000000", entry, faults, tx);
    const code = textOf(path(root, "body", "TransferReceipt", "ReceiptCode"))?.trim();
    const positive = code === "0";
    entry.receiptPositive = positive;
    const src = tx.source;
    if (src) {
      const pending = tx.sub.pending.get(src.download) ?? [];
      if (positive || src.download.onNegativeReceipt === "drop") {
        tx.sub.pending.set(src.download, pending.filter((i) => i !== src.file));
      }
    }
    tx.done = true;
    const el = this.responseTree(protocol, {
      id: tx.id,
      phase: "Receipt",
      code: positive ? "011000" : "011001",
      business: "000000",
    });
    return this.finish(protocol, el, entry, faults, tx, null);
  }

  // --- VEU (package VD; the desk is ./veu.ts) ------------------------------------------------

  /** Reads an `HVRequestStructure` (orders XSD l. 201–230), or `null` when it is incomplete. */
  private readRef(params: Element | undefined): VeuRef | null {
    const partnerId = textOf(child(params, "PartnerID"))?.trim() ?? "";
    const orderId = textOf(child(params, "OrderID"))?.trim() ?? "";
    const service = readService(child(params, "Service"));
    if (!partnerId || !/^[A-Z][A-Z0-9]{3}$/.test(orderId) || !service?.service || !service.msgName) return null;
    return { partnerId, service, orderId };
  }

  private veuInit(
    protocol: ProtocolVersion,
    root: Element,
    info: Extract<OrderInfo, { kind: "veu" }>,
    sub: Sub,
    ctx: ReqCtx,
    entry: Entry,
    faults: MockFaultExt[],
  ): Promise<string> {
    const desk = this.veu;
    if (!desk || protocol !== "H005") return this.txError(protocol, "091005", "000000", entry, faults, null);
    const vf = ctx.veuFaults ?? [];
    const requester = { partnerId: sub.def.partnerId, userId: sub.def.userId };
    const deny = desk.authorise(requester.partnerId, requester.userId, info.type, vf);
    if (deny) return this.txError(protocol, "000000", deny, entry, faults, null);
    const answer = (a: DeskAnswer): Promise<string> =>
      "code" in a ? this.txError(protocol, "000000", a.code, entry, faults, null) : this.downloadInit(protocol, root, info, sub, entry, faults, a.data);
    switch (info.type) {
      case "HVZ":
      case "HVU": {
        if (!info.params) return this.txError(protocol, "000000", "091112", entry, faults, null);
        const filters = info.params.children
          .filter((n): n is Element => n.type === "element" && n.local === "ServiceFilter")
          .map((e) => readService(e) ?? { service: "", msgName: "" });
        return answer(desk.overview(info.type, requester, filters, vf));
      }
      case "HVD":
      case "HVT": {
        const ref = this.readRef(info.params);
        if (!ref) return this.txError(protocol, "000000", "091112", entry, faults, null);
        return answer(info.type === "HVD" ? desk.status(ref, vf) : desk.details(ref, child(info.params, "OrderFlags"), vf));
      }
      case "HVE":
        return this.hve(protocol, root, info, sub, ctx, entry, faults);
      case "HVS":
        // P2: what an HVS signature covers is [spec] unresolved (PROVENANCE.md VEU facts row 12).
        return this.txError(protocol, "000000", "090003", entry, faults, null);
    }
  }

  /** HVE as the mock reads it (see the header of ./veu.ts): NumSegments 0, no transfer phase. */
  private hve(
    protocol: ProtocolVersion,
    root: Element,
    info: Extract<OrderInfo, { kind: "veu" }>,
    sub: Sub,
    ctx: ReqCtx,
    entry: Entry,
    faults: MockFaultExt[],
  ): Promise<string> {
    const desk = this.veu;
    if (!desk) return this.txError(protocol, "091005", "000000", entry, faults, null);
    const ref = this.readRef(info.params);
    if (!ref) return this.txError(protocol, "000000", "091112", entry, faults, null);
    const numSegments = textOf(path(root, "header", "static", "NumSegments"))?.trim();
    const dt = path(root, "body", "DataTransfer");
    const tkB64 = textOf(path(dt, "DataEncryptionInfo", "TransactionKey"))?.replace(/\s+/g, "");
    const sigB64 = textOf(child(dt, "SignatureData"))?.replace(/\s+/g, "");
    const digestEl = child(dt, "DataDigest");
    if (numSegments !== String(desk.api.wireReading.numSegments) || !tkB64 || !sigB64 || !digestEl || child(dt, "OrderData")) {
      return this.txError(protocol, "000000", "091113", entry, faults, null);
    }
    let transactionKey: Buffer;
    try {
      transactionKey = rsaDecryptKey(this.keys.encryption.privateKey, Buffer.from(tkB64, "base64"));
    } catch {
      return this.txError(protocol, "000000", "090004", entry, faults, null);
    }
    let userSignature: Element | null;
    try {
      userSignature = parse(inflateSync(aesDecrypt(transactionKey, Buffer.from(sigB64, "base64")))).root;
    } catch {
      userSignature = null;
    }
    const result = desk.sign({
      request: ctx.request,
      requester: { partnerId: sub.def.partnerId, userId: sub.def.userId },
      ref,
      userSignature,
      dataDigest: { version: attr(digestEl, "SignatureVersion"), value: Buffer.from((textOf(digestEl) ?? "").replace(/\s+/g, ""), "base64") },
      faults: ctx.veuFaults ?? [],
    });
    entry.veu = {
      order: "HVE",
      orderId: ref.orderId,
      signer: { partnerId: sub.def.partnerId, userId: sub.def.userId },
      ...(result.signatureValid !== undefined ? { signatureValid: result.signatureValid } : {}),
      businessCode: result.code,
    };
    const id = this.draw(16).toString("hex").toUpperCase();
    // No transfer phase follows: the transaction is finished with this answer.
    const tx: Tx = { id, protocol, sub, info, label: entry.order, direction: "upload", received: [], responses: new Map(), done: true };
    this.txs.set(id, tx);
    entry.transactionId = id;
    const el = this.responseTree(protocol, { id, phase: "Initialisation", orderId: ref.orderId, code: "000000", business: result.code });
    return this.finish(protocol, el, entry, faults, tx, 1);
  }

  // --- uploads -----------------------------------------------------------------------------

  private uploadInit(
    protocol: ProtocolVersion,
    root: Element,
    info: OrderInfo,
    sub: Sub,
    level: "T" | "E" | "A" | "B",
    entry: Entry,
    faults: MockFaultExt[],
  ): Promise<string> {
    const dt = path(root, "body", "DataTransfer");
    const numSegments = Number(textOf(path(root, "header", "static", "NumSegments"))?.trim());
    const tkB64 = textOf(path(dt, "DataEncryptionInfo", "TransactionKey"));
    const sigB64 = textOf(child(dt, "SignatureData"));
    if (!Number.isInteger(numSegments) || numSegments < 1 || !tkB64 || !sigB64) {
      return this.txError(protocol, "000000", "091112", entry, faults, null);
    }
    let transactionKey: Buffer;
    let userSignature: Document | null;
    try {
      transactionKey = rsaDecryptKey(this.keys.encryption.privateKey, Buffer.from(tkB64.replace(/\s+/g, ""), "base64"));
    } catch {
      return this.txError(protocol, "000000", "090004", entry, faults, null);
    }
    try {
      userSignature = parse(inflateSync(aesDecrypt(transactionKey, Buffer.from(sigB64.replace(/\s+/g, ""), "base64"))));
    } catch {
      userSignature = null;
    }
    const upload = (this.scenario.uploads ?? []).find((u) => matchesOrder(u.order, info));
    const id = this.draw(16).toString("hex").toUpperCase();
    const orderId = upload?.orderId ?? `A${String(++this.orderCounter).padStart(3, "0")}`;
    const tx: Tx = {
      id,
      protocol,
      sub,
      info,
      label: entry.order,
      direction: "upload",
      transactionKey,
      userSignature,
      dataDigest: textOf(child(dt, "DataDigest"))?.replace(/\s+/g, "") ?? null,
      numSegments,
      received: [],
      orderId,
      responses: new Map(),
      done: false,
      ...(upload ? { upload } : {}),
    };
    this.uploadLevels.set(tx, level);
    this.txs.set(id, tx);
    entry.transactionId = id;
    const el = this.responseTree(protocol, { id, phase: "Initialisation", orderId, code: "000000", business: "000000" });
    return this.finish(protocol, el, entry, faults, tx, 1);
  }
  private readonly uploadLevels = new WeakMap<Tx, string>();

  private uploadTransfer(
    protocol: ProtocolVersion,
    root: Element,
    ctx: ReqCtx,
    tx: Tx,
    entry: Entry,
    faults: MockFaultExt[],
  ): Promise<string> {
    const n = ctx.segment ?? 0;
    const total = tx.numSegments ?? 0;
    if (!Number.isInteger(n) || n !== tx.received.length + 1 || n > total) return this.txError(protocol, "091104", "000000", entry, faults, tx);
    tx.received.push((textOf(path(root, "body", "DataTransfer", "OrderData")) ?? "").replace(/\s+/g, ""));
    const lastFlag = attr(path(root, "header", "mutable", "SegmentNumber"), "lastSegment") === "true";
    const last = n === total || lastFlag;
    let business = "000000";
    if (last) {
      tx.done = true;
      let data: Buffer | null;
      try {
        data = inflateSync(aesDecrypt(tx.transactionKey ?? Buffer.alloc(16), Buffer.from(tx.received.join(""), "base64")));
      } catch {
        data = null;
      }
      if (!data) {
        business = "090004";
      } else {
        const osd = tx.userSignature ? child(tx.userSignature.root, "OrderSignatureData") : undefined;
        const version = textOf(child(osd, "SignatureVersion"))?.trim() ?? "";
        const sv = textOf(child(osd, "SignatureValue"))?.replace(/\s+/g, "") ?? "";
        const key = tx.sub.signature?.publicKey;
        let valid = false;
        if (key && sv) {
          const sig = Buffer.from(sv, "base64");
          // EBICS 3.0 §14: CR, LF and Ctrl-Z are not included in the hash of an A005/A006 ES.
          valid = version === "A005" ? verifyX002(key, esHashBytes(data), sig) : version === "A006" ? verifyA006(key, data, sig) : false;
        }
        // DataDigest is "the hash value of the order data that has been signed": the same ES hash.
        const dataDigestValid = tx.dataDigest == null ? null : tx.dataDigest === esDigest(data).toString("base64");
        entry.upload = { data: new Uint8Array(data), signatureValid: valid, dataDigestValid, signatureClass: this.uploadLevels.get(tx) ?? "T" };
        // A bank does not accept an order whose user signature does not verify (EBICS_SIGNATURE_VERIFICATION_FAILED).
        business = valid ? (tx.upload?.businessCode ?? "000000") : "091301";
        // VEU: a transport-signed upload that verified enters the queue instead of being executed.
        if (valid && this.veu && tx.protocol === "H005" && tx.info.kind === "btf" && tx.orderId) {
          const { kind: _kind, signatureFlag: _flag, ...service } = tx.info.spec;
          const held = this.veu.holdUpload({
            orderId: tx.orderId,
            service,
            data,
            partnerId: tx.sub.def.partnerId,
            userId: tx.sub.def.userId,
            level: this.uploadLevels.get(tx) ?? "T",
          });
          if (held !== null) business = held;
        }
      }
    }
    const el = this.responseTree(protocol, {
      id: tx.id,
      phase: "Transfer",
      segment: { n, last },
      ...(tx.orderId ? { orderId: tx.orderId } : {}),
      code: "000000",
      business,
    });
    return this.finish(protocol, el, entry, faults, tx, n);
  }

  // --- response construction -----------------------------------------------------------------

  private responseTree(
    protocol: ProtocolVersion,
    r: {
      id?: string;
      numSegments?: number;
      phase: "Initialisation" | "Transfer" | "Receipt";
      segment?: { n: number; last: boolean };
      orderId?: string;
      code: string;
      text?: string;
      business: string;
      dataTransfer?: { digest?: string; key?: string; data: string };
    },
  ): Element {
    const ns = protocol === "H005" ? NS.H005 : NS.H004;
    const d = r.dataTransfer;
    return build([
      "ebicsResponse",
      { xmlns: ns, "xmlns:ds": NS.DS, Version: protocol, Revision: "1" },
      [
        "header",
        { authenticate: "true" },
        ["static", {}, r.id ? ["TransactionID", {}, r.id] : null, r.numSegments !== undefined ? ["NumSegments", {}, String(r.numSegments)] : null],
        [
          "mutable",
          {},
          ["TransactionPhase", {}, r.phase],
          r.segment ? ["SegmentNumber", { lastSegment: String(r.segment.last) }, String(r.segment.n)] : null,
          r.orderId ? ["OrderID", {}, r.orderId] : null,
          ["ReturnCode", {}, r.code],
          ["ReportText", {}, reportText(r.code, r.text)],
        ],
      ],
      [
        "body",
        {},
        d
          ? [
              "DataTransfer",
              {},
              d.digest !== undefined && d.key !== undefined
                ? [
                    "DataEncryptionInfo",
                    { authenticate: "true" },
                    ["EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGO_SHA256 }, d.digest],
                    ["TransactionKey", {}, d.key],
                  ]
                : null,
              ["OrderData", {}, d.data],
            ]
          : null,
        ["ReturnCode", { authenticate: "true" }, r.business],
      ],
    ]);
  }

  private txError(
    protocol: ProtocolVersion,
    technical: string,
    business: string,
    entry: Entry,
    faults: MockFaultExt[],
    tx: Tx | null,
  ): Promise<string> {
    const phase = entry.phase === "transfer" ? "Transfer" : entry.phase === "receipt" ? "Receipt" : "Initialisation";
    const el = this.responseTree(protocol, { ...(tx ? { id: tx.id } : {}), phase, code: technical, business });
    return this.finish(protocol, el, entry, faults, null, null);
  }

  /** Tree-level faults that apply to any response. */
  private applyTreeFaults(el: Element, faults: MockFaultExt[], tx: Tx | null): void {
    const mutable = path(el, "header", "mutable");
    const rc = has(faults, "return-code");
    if (rc) {
      if (rc.location === "header") {
        const h = child(mutable, "ReturnCode");
        if (h) setText(h, rc.code);
        const t = child(mutable, "ReportText");
        if (t) setText(t, rc.text ?? reportText(rc.code));
      } else {
        const b = path(el, "body", "ReturnCode");
        if (b) setText(b, rc.code);
        if (rc.text !== undefined) {
          const t = child(mutable, "ReportText");
          if (t) setText(t, rc.text);
        }
      }
      if (!isOkCode(rc.code)) {
        const dt = path(el, "body", "DataTransfer");
        if (dt) remove(dt);
        if (tx) tx.done = true;
      }
    }
    const staticEl = path(el, "header", "static");
    const num = child(staticEl, "NumSegments");
    const mismatch = has(faults, "segment-count-mismatch");
    if (mismatch && num) setText(num, String(mismatch.numSegments));
    if (has(faults, "segment-count-absent") && num) remove(num);
    const tid = child(staticEl, "TransactionID");
    if (has(faults, "wrong-transaction-id") && tid) {
      const cur = textOf(tid) ?? "";
      const other = sha256(Buffer.from(`other:${cur}`)).subarray(0, 16).toString("hex").toUpperCase();
      setText(tid, other);
    }
    const od = path(el, "body", "DataTransfer", "OrderData");
    if (has(faults, "truncated-base64") && od) {
      const t = textOf(od) ?? "";
      // Three characters off a multiple of four leaves a length no base64 text can have.
      setText(od, t.length >= 4 ? t.slice(0, t.length - 3) : "A");
    }
    if (has(faults, "missing-return-code")) {
      const h = child(mutable, "ReturnCode");
      if (h) remove(h);
    }
  }

  /** Applies faults, signs, serializes, and remembers the response of a segment. */
  private finish(
    _protocol: ProtocolVersion,
    el: Element,
    entry: Entry,
    faults: MockFaultExt[],
    tx: Tx | null,
    segment: number | null,
  ): Promise<string> {
    if (has(faults, "replayed-segment") && tx && segment !== null) {
      const previous = tx.responses.get(segment - 1);
      if (previous) {
        entry.technicalCode = "000000";
        return Promise.resolve(Buffer.from(previous).toString("utf8"));
      }
    }
    this.applyTreeFaults(el, faults, tx);
    entry.technicalCode = textOf(path(el, "header", "mutable", "ReturnCode")) ?? "";
    entry.businessCode = textOf(path(el, "body", "ReturnCode")) ?? "";
    return this.sign(el, faults).then((xml) => {
      if (tx && segment !== null) tx.responses.set(segment, Buffer.from(xml, "utf8"));
      return xml;
    });
  }

  /** Inserts `AuthSignature` (X002 over the authenticated node-set) and serializes. */
  private async sign(el: Element, faults: MockFaultExt[]): Promise<string> {
    if (has(faults, "no-signature")) return serialize(el);
    const key = has(faults, "signed-by-pending-key") ? (await this.nextKeys()).authentication : this.keys.authentication;
    const sig = build(
      [
        "AuthSignature",
        {},
        [
          "ds:SignedInfo",
          {},
          ["ds:CanonicalizationMethod", { Algorithm: ALGORITHMS.c14n }],
          ["ds:SignatureMethod", { Algorithm: ALGORITHMS.rsaSha256 }],
          [
            "ds:Reference",
            { URI: ALGORITHMS.authenticateRef },
            ["ds:Transforms", {}, ["ds:Transform", { Algorithm: ALGORITHMS.c14n }]],
            ["ds:DigestMethod", { Algorithm: ALGO_SHA256 }],
            ["ds:DigestValue", {}, ""],
          ],
        ],
        ["ds:SignatureValue", {}, ""],
      ],
      el,
    );
    // AuthSignature goes right after the header.
    const header = child(el, "header");
    const at = header ? el.children.indexOf(header) + 1 : 0;
    el.children.splice(at, 0, sig);
    const doc: Document = { children: [el], root: el };
    const signedInfo = child(sig, "SignedInfo", NS.DS);
    const digestEl = path(signedInfo, "Reference", "DigestValue");
    const valueEl = child(sig, "SignatureValue", NS.DS);
    if (!signedInfo || !digestEl || !valueEl) throw new Error("AuthSignature template broken");
    let digest = sha256(c14nAuthenticated(doc));
    if (has(faults, "wrong-digest")) {
      digest = Buffer.from(digest);
      digest[0] = (digest[0] ?? 0) ^ 0x01;
    }
    setText(digestEl, digest.toString("base64"));
    const signature = signX002(key.privateKey, c14nElement(signedInfo));
    if (has(faults, "bad-signature")) signature[signature.length - 1] = (signature[signature.length - 1] ?? 0) ^ 0x01;
    setText(valueEl, signature.toString("base64"));
    return serialize(el);
  }
}


// ---------------------------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------------------------

const DEFAULT_URL = "https://mock-bank.invalid/ebics";

/** Starts a mock bank for a scenario (contract: `CreateMockBank`; accepts the extensions). */
export async function createMockBankImpl(scenario: MockBankScenarioExt, options: MockBankOptions = {}): Promise<MockBankExt> {
  // Overload-free: a scenario with `veu` gives a bank whose `veu` member is live.
  validate(scenario);
  const form = scenario.bankKeys.form;
  const [a, e] = await Promise.all([
    resolveKey(scenario.bankKeys.authentication, "MOCK BANK X002"),
    resolveKey(scenario.bankKeys.encryption, "MOCK BANK E002"),
  ]);
  const rng: Rng = options.rng ?? { randomBytes: (n) => nodeRandomBytes(n) };
  const bank = new Bank(scenario, { authentication: a, encryption: e }, rng, options.clock);
  await bank.init();
  const url = options.url ?? DEFAULT_URL;
  let server: Server | null = null;

  const transport: Transport = {
    async post(request: TransportRequest): Promise<TransportResponse> {
      if (request.signal?.aborted) throw new TransportError("aborted", "aborted before the request was sent", false);
      const r = await bank.handle(request.body);
      if (r.connection === "refuse") throw new TransportError("connect_failed", "mock bank: connection refused", false);
      await bank.advanceOrWait(r.delayMs);
      if (r.connection === "drop") throw new TransportError("connection_reset", "mock bank: connection dropped after the request", true);
      if (!r.outcome) throw new TransportError("transport_failed", "mock bank: no outcome", true);
      return { status: r.outcome.status, headers: { "content-type": r.outcome.contentType }, body: r.outcome.body };
    },
  };

  const keyView = (k: BankKey) => {
    // A certificate exists for the bank's letter whenever HPB can deliver one: form "certificate",
    // or no form given and the bank speaks H005 (whose default is certificates).
    const certificates = form === "certificate" || (form === undefined && scenario.protocols.includes("H005"));
    const cert = certificates ? derToPem(k.certificateDer, "CERTIFICATE") : null;
    return {
      publicKeyPem: k.publicKey.export({ format: "pem", type: "spki" }).toString(),
      certificatePem: cert,
      publicKeyHash: publicKeyHash(k.publicKey).toString("hex"),
      certificateHash: cert === null ? null : certificateHash(k.certificateDer).toString("hex"),
    };
  };

  const self: MockBankExt = {
    scenario: scenario as MockBankExt["scenario"],
    transport,
    url,
    hostId: scenario.hostId,
    get bankKeys() {
      return { authentication: keyView(bank.bankKeys.authentication), encryption: keyView(bank.bankKeys.encryption) };
    },
    log: bank.log,
    release(partnerId: string, userId: string): void {
      const s = bank.sub(partnerId, userId);
      if (s.state !== "initialised") throw new Error(`subscriber ${partnerId}/${userId} is ${s.state}, not initialised`);
      s.state = "ready";
    },
    subscriberState(partnerId: string, userId: string): MockSubscriberState {
      return bank.sub(partnerId, userId).state;
    },
    rotateBankKeys(): Promise<void> {
      return bank.rotate();
    },
    get veu() {
      if (!bank.veu) throw new Error("mock bank: this scenario has no veu part");
      return bank.veu.api;
    },
    listen(port = 0): Promise<string> {
      if (server) return Promise.reject(new Error("already listening"));
      const srv = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          void (async () => {
            try {
              if (req.method !== "POST") {
                res.writeHead(405).end();
                return;
              }
              const r = await bank.handle(Buffer.concat(chunks));
              if (r.connection === "refuse") {
                req.socket.destroy();
                return;
              }
              await bank.advanceOrWait(r.delayMs);
              if (r.connection === "drop" || !r.outcome) {
                req.socket.destroy();
                return;
              }
              res.writeHead(r.outcome.status, { "content-type": r.outcome.contentType, "content-length": r.outcome.body.length });
              res.end(Buffer.from(r.outcome.body));
            } catch {
              req.socket.destroy();
            }
          })();
        });
      });
      server = srv;
      return new Promise((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(port, "127.0.0.1", () => {
          const addr = srv.address();
          resolve(typeof addr === "object" && addr ? `http://127.0.0.1:${addr.port}/ebics` : url);
        });
      });
    },
    close(): Promise<void> {
      const srv = server;
      server = null;
      if (!srv) return Promise.resolve();
      return new Promise((resolve, reject) => srv.close((err) => (err ? reject(err) : resolve())));
    },
  };
  // Not enumerable: printing a bank without VEU must not hit the throwing getter.
  Object.defineProperty(self, "veu", { enumerable: false });
  return self;
}
