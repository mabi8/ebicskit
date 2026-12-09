/**
 * Package VD — the mock bank's VEU desk (veu-plan F7; contract: `test/harness/mock-bank-veu.d.ts`).
 *
 * The bank side of distributed signatures, written from the EBICS 3.0 schemas
 * (`test/fixtures/xsd/H005/ebics_orders_H005.xsd`, line numbers of the vendored copy) and NOT from
 * the library: nothing here imports `src/**` beyond types and `src/internal/contracts.ts` constants,
 * and every signature check uses `node:crypto` directly. It is the only offline judge of HVE, so a
 * shared bug must not make both sides agree.
 *
 * What it does:
 * - holds a queue of orders waiting for signatures (seeded by the scenario, or a transport-signed
 *   upload held instead of "executed"); the order's `DataDigest` is SHA-256 of the order data as
 *   stored, taken when the order enters the queue;
 * - answers HVU (`HVUResponseOrderData`, l. 1167–1231 — no `DataDigest`, PROVENANCE row 5a),
 *   HVZ (`HVZResponseOrderData`, l. 1309–1399), HVD (`HVDResponseOrderData`, l. 886–936), HVT with
 *   `completeOrderData="true"` (the original order data, l. 1102–1163);
 * - verifies an HVE signature with its own A006 (RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32 over
 *   the stored 32-byte digest) against the key the bank registered for the signer, and only then
 *   counts it.
 *
 * ## The mock's reading of HVE on the wire — UNVERIFIED
 *
 * No specification section was available (PROVENANCE.md "VEU facts", rows 10–11 are [spec]
 * unresolved). The mock reads an HVE as follows, and says so in {@link WIRE_READING}:
 *
 * - an `ebicsRequest` initialisation with `AdminOrderType` `HVE` and `HVEOrderParams`
 *   (`HVRequestStructure`: `PartnerID` of the order's submitter, `Service`, `OrderID`);
 * - `NumSegments` = **0** and **no transfer phase**: the initialisation response is final (a
 *   transfer request for its transaction answers 091101). Indicative only: `NumSegmentsType` is
 *   `nonNegativeInteger` (types XSD l. 997–1004), the signature-only SPR of ebics-client-php sends
 *   0 and skips the transfer phase (PROVENANCE row 10 (c)), and 091113 was cited for an EBICS 2.x
 *   signature-only upload whose `NumSegments` was not 0 (row 10 (d));
 * - `DataEncryptionInfo/TransactionKey` and `SignatureData`: an S002 `UserSignatureData` with one
 *   `OrderSignatureData` (A006, `PartnerID` / `UserID` of the signer), compressed and encrypted like
 *   an upload's (orders XSD l. 340–347);
 * - `DataDigest SignatureVersion="A006"` = **the order's digest** as HVZ / HVD report it (row 11,
 *   indicative). A different digest answers 091301: the signature cannot be over the stored order.
 *
 * Any other shape (non-zero `NumSegments`, missing `SignatureData`, `TransactionKey` or
 * `DataDigest`) answers **091113 `EBICS_INVALID_REQUEST_CONTENT`**; missing / malformed
 * `HVEOrderParams` answers **091112 `EBICS_INVALID_ORDER_PARAMS`**.
 *
 * ## Return codes (names: PROVENANCE row 13, `src/errors.ts` `RETURN_CODES`)
 *
 * All VEU outcomes are sent in the body `ReturnCode` (the header one stays 000000), the same
 * placement as the mock's 090003 / 090005. Which field a bank uses is [bank].
 *
 * | Case | Code |
 * |---|---|
 * | requester not a VEU signer, or level `T` sending HVE, or fault `veu-not-authorised` | 091007 |
 * | VEU order not in the signer's `orders` | 090003 |
 * | order unknown, already released or cancelled; fault `veu-order-unknown` | 091114 |
 * | the signer already signed; fault `veu-duplicate-signature` | 091306 |
 * | signature does not verify, wrong signer / version / digest; fault `veu-signature-failed` | 091301 |
 * | HVZ / HVU with nothing to list | 090005 |
 * | HVT `completeOrderData="false"` (the mock never offers details: `OrderDetailsAvailable` false) | 090006 |
 * | HVS (P2; what its signature covers is [spec] unresolved, PROVENANCE row 12) | 090003 |
 * | a held upload whose order ID is already in the queue | 091115 |
 *
 * `veu-not-ready` only changes what HVZ / HVU report (`readyToBeSigned="false"`); it has no effect
 * on HVE, because no source says what a bank answers there.
 */
import { createPublicKey, constants, verify, createHash, type KeyObject } from "node:crypto";
import { NS } from "../../src/internal/contracts.js";
import type { BtfSpec, Clock } from "../../src/types.js";
import type { MockFault } from "../harness/mock-bank.js";
import type {
  MockBankVeuApi,
  MockVeuFault,
  MockVeuFaultTrigger,
  MockVeuOrderType,
  MockVeuQueueEntry,
  MockVeuScenario,
  MockVeuSeedOrder,
  MockVeuSignature,
  MockVeuSigner,
  MockVeuWireReading,
} from "../harness/mock-bank-veu.js";
import { resolveKey, resolvePayload } from "./keys.js";
import { attr, build, child, elements, serialize, textOf, type Element, type Spec } from "./xml.js";

export const VEU_TYPES: readonly MockVeuOrderType[] = ["HVU", "HVZ", "HVD", "HVT", "HVE", "HVS"];
export const isVeuType = (t: string): t is MockVeuOrderType => (VEU_TYPES as readonly string[]).includes(t);

/** The mock's reading of HVE on the wire (see the file header). */
export const WIRE_READING: MockVeuWireReading = Object.freeze({
  numSegments: 0,
  transferPhase: false,
  dataDigest: "order-digest",
  source:
    "unverified: mock bank's own reading (no EBICS 3.0 specification section cited; PROVENANCE.md VEU facts rows 10-11; indicative: types XSD NumSegmentsType l. 997, orders XSD l. 340-347)",
});

/** VEU codes the desk answers with (names as in `src/errors.ts`). */
export const VEU_CODES: Readonly<Record<string, string>> = {
  "090006": "EBICS_UNSUPPORTED_REQUEST_FOR_ORDER_INSTANCE",
  "091007": "EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED",
  "091112": "EBICS_INVALID_ORDER_PARAMS",
  "091113": "EBICS_INVALID_REQUEST_CONTENT",
  "091114": "EBICS_ORDERID_UNKNOWN",
  "091115": "EBICS_ORDERID_ALREADY_EXISTS",
  "091301": "EBICS_SIGNATURE_VERIFICATION_FAILED",
  "091306": "EBICS_DUPLICATE_SIGNATURE",
};

// ---------------------------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------------------------

/** A VEU order's BTF as the queue stores it (`RestrictedServiceType`, l. 2012). */
export type VeuService = Omit<BtfSpec, "kind" | "signatureFlag">;

interface Signature {
  readonly partnerId: string;
  readonly userId: string;
  readonly level: "E" | "A" | "B";
  readonly request: number;
  readonly at: Date;
}

interface QueuedOrder {
  readonly orderId: string;
  readonly service: VeuService;
  readonly data: Buffer;
  readonly digest: Buffer;
  readonly originator: { readonly partnerId: string; readonly userId: string; readonly name?: string };
  readonly enqueuedAt: Date;
  readonly required: number;
  readonly signatures: Signature[];
  readonly totals?: MockVeuSeedOrder["totals"];
  readonly displayFile?: string;
  cancelled: boolean;
}

/** The parsed `HVRequestStructure` of an HVD / HVT / HVE / HVS request. */
export interface VeuRef {
  readonly partnerId: string;
  readonly service: VeuService;
  readonly orderId: string;
}

/** A VEU fault that fired, with the order it is scoped to (for HVZ / HVU listings). */
export interface FiredVeuFault {
  readonly fault: MockVeuFault;
  readonly orderId?: string;
}

/** What the desk needs to know about the request for fault matching. */
export interface VeuFaultContext {
  readonly request: number;
  readonly phase: "key-management" | "initialisation" | "transfer" | "receipt";
  readonly segment?: number;
  readonly veu?: MockVeuOrderType;
  readonly orderId?: string;
}

/** An answer of the desk: either order data to deliver, or a business code. */
export type DeskAnswer = { readonly data: Buffer } | { readonly code: string; readonly text?: string };

const VEU_FAULT_KINDS = new Set<string>([
  "veu-duplicate-signature",
  "veu-signature-failed",
  "veu-order-unknown",
  "veu-not-ready",
  "veu-not-authorised",
  "veu-wrong-digest",
  "veu-digest-length",
]);
const isVeuFault = (f: MockVeuFault | MockFault): f is MockVeuFault => VEU_FAULT_KINDS.has(f.kind);

// ---------------------------------------------------------------------------------------------
// Service helpers
// ---------------------------------------------------------------------------------------------

/** Reads a `Service` element (`ServiceType` / `RestrictedServiceType`). Absent fields stay absent. */
export function readService(el: Element | undefined): VeuService | null {
  if (!el) return null;
  const msg = child(el, "MsgName");
  const out: { -readonly [K in keyof VeuService]: VeuService[K] } = {
    service: textOf(child(el, "ServiceName"))?.trim() ?? "",
    msgName: textOf(msg)?.trim() ?? "",
  };
  const scope = textOf(child(el, "Scope"))?.trim();
  if (scope) out.scope = scope;
  const option = textOf(child(el, "ServiceOption"))?.trim();
  if (option) out.option = option;
  const c = attr(child(el, "Container"), "containerType");
  if (c === "ZIP" || c === "XML" || c === "SVC") out.container = c;
  const v = attr(msg, "version");
  if (v) out.msgVersion = v;
  const va = attr(msg, "variant");
  if (va) out.msgVariant = va;
  const f = attr(msg, "format");
  if (f) out.msgFormat = f;
  return out;
}

const SERVICE_FIELDS = ["service", "scope", "option", "container", "msgName", "msgVersion", "msgVariant", "msgFormat"] as const;

/** Whether two services are the same, field by field (absent = absent). */
function sameService(a: VeuService, b: VeuService): boolean {
  return SERVICE_FIELDS.every((k) => (a[k] ?? "") === (b[k] ?? ""));
}

/** Whether `s` passes a `ServiceFilter` (every given field must equal; empty fields match anything). */
function passesFilter(s: VeuService, f: VeuService): boolean {
  return SERVICE_FIELDS.every((k) => {
    const want = f[k];
    return want === undefined || want === "" || (s[k] ?? "") === want;
  });
}

/** `RestrictedServiceType` in schema order: ServiceName, Scope?, ServiceOption?, Container?, MsgName. */
function serviceSpec(s: VeuService): Spec {
  return [
    "Service",
    {},
    ["ServiceName", {}, s.service],
    s.scope ? ["Scope", {}, s.scope] : null,
    s.option ? ["ServiceOption", {}, s.option] : null,
    s.container ? ["Container", { containerType: s.container }] : null,
    ["MsgName", { version: s.msgVersion, variant: s.msgVariant, format: s.msgFormat }, s.msgName],
  ];
}

const timestamp = (d: Date): string => d.toISOString();

/** A006 verification, written for the bank: RSASSA-PSS (SHA-256, MGF1-SHA-256, salt 32) over the 32-byte digest. */
export function verifyA006OverDigest(publicKey: KeyObject, digest: Uint8Array, signature: Uint8Array): boolean {
  if (digest.length !== 32) return false;
  // RFC 8017 § 8.1.2 step 1: a signature is exactly k octets. OpenSSL left-pads a short one, so the
  // length is checked here: the mock bank is a strict bank, and a client must send k bytes.
  const bits = publicKey.asymmetricKeyDetails?.modulusLength;
  if (bits === undefined || signature.length !== Math.ceil(bits / 8)) return false;
  try {
    return verify("sha256", digest, { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature);
  } catch {
    return false;
  }
}

const sha256 = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();

// ---------------------------------------------------------------------------------------------
// The desk
// ---------------------------------------------------------------------------------------------

/** Validates the VEU part of a scenario (throws like the core `validate`). */
export function validateVeu(name: string, protocols: readonly string[], subscribers: readonly { partnerId: string; userId: string }[], veu: MockVeuScenario): void {
  const fail = (m: string): never => {
    throw new Error(`invalid mock-bank scenario "${name}": ${m}`);
  };
  if (!protocols.includes("H005")) fail("a scenario with veu must list H005 in protocols");
  const known = new Set(subscribers.map((s) => `${s.partnerId}/${s.userId}`));
  const seen = new Set<string>();
  for (const s of veu.signers) {
    const k = `${s.partnerId}/${s.userId}`;
    if (!known.has(k)) fail(`veu signer ${k} is not a subscriber`);
    if (seen.has(k)) fail(`duplicate veu signer ${k}`);
    seen.add(k);
    if (!["E", "A", "B", "T"].includes(s.level)) fail(`veu signer ${k}: level must be E, A, B or T`);
    for (const o of s.orders ?? []) if (!isVeuType(o)) fail(`veu signer ${k}: unknown order ${String(o)}`);
  }
  if (veu.holdUploads !== undefined && veu.holdUploads !== false) {
    const r = veu.holdUploads.required;
    if (!Number.isInteger(r) || r < 1) fail("holdUploads.required must be a positive integer");
  }
  const ids = new Set<string>();
  for (const o of veu.orders ?? []) {
    if (o.orderId !== undefined) {
      if (!/^[A-Z][A-Z0-9]{3}$/.test(o.orderId)) fail("veu orderId must match [A-Z][A-Z0-9]{3}");
      if (ids.has(o.orderId)) fail(`duplicate veu orderId ${o.orderId}`);
      ids.add(o.orderId);
    }
    if (o.required !== undefined && (!Number.isInteger(o.required) || o.required < 1)) fail("veu required must be a positive integer");
    if (!o.order.btf.service || !o.order.btf.msgName) fail("a veu order needs btf.service and btf.msgName");
    if (o.totals?.currency !== undefined && !/^[A-Z]{3}$/.test(o.totals.currency)) fail("veu totals.currency must be three capital letters");
    if (o.totals?.amount !== undefined && !/^-?\d{1,20}(\.\d{1,4})?$/.test(o.totals.amount)) fail("veu totals.amount must be a decimal with up to 4 fraction digits");
  }
}

interface ResolvedSigner {
  readonly def: MockVeuSigner;
  /** `null`: the key the subscriber registered with INI (looked up at HVE time). */
  readonly key: KeyObject | null;
}

/** Everything the desk asks of the bank it sits in. */
export interface DeskHost {
  /** The next order ID of the bank's counter (shared with uploads). */
  nextOrderId(): string;
  /** The A006 public key the bank holds for a subscriber (from INI or the scenario), if any. */
  registeredSignatureKey(partnerId: string, userId: string): KeyObject | undefined;
}

export class VeuDesk {
  private readonly queue = new Map<string, QueuedOrder>();
  private readonly signers = new Map<string, ResolvedSigner>();
  private readonly faultCounts: number[];

  constructor(
    readonly scenario: MockVeuScenario,
    private readonly faultList: readonly { readonly when: MockVeuFaultTrigger; readonly fault: MockVeuFault | MockFault }[],
    private readonly host: DeskHost,
    private readonly clock: Clock | undefined,
  ) {
    this.faultCounts = faultList.map(() => 0);
  }

  private now(): Date {
    return this.clock?.now() ?? new Date();
  }

  async init(): Promise<void> {
    for (const s of this.scenario.signers) {
      const k = s.key ?? "ini";
      let key: KeyObject | null;
      if (k === "ini") key = null;
      else if ("publicKeyPem" in k) key = createPublicKey(k.publicKeyPem);
      else key = (await resolveKey(k, `${s.userId} A006 VEU`)).publicKey;
      this.signers.set(`${s.partnerId}/${s.userId}`, { def: s, key });
    }
    for (const o of this.scenario.orders ?? []) await this.enqueueSeed(o);
  }

  // --- the queue -----------------------------------------------------------------------------

  private freshOrderId(): string {
    for (let i = 0; i < 100_000; i++) {
      const id = this.host.nextOrderId();
      if (!this.queue.has(id)) return id;
    }
    throw new Error("mock bank: order IDs exhausted");
  }

  async enqueueSeed(o: MockVeuSeedOrder): Promise<string> {
    return this.enqueueBytes(o, await resolvePayload(o.data));
  }

  private enqueueBytes(o: MockVeuSeedOrder, data: Buffer): string {
    if (data.length === 0) throw new Error("mock bank: a VEU order needs non-empty order data (OrderDataSize is a positiveInteger)");
    const orderId = o.orderId ?? this.freshOrderId();
    if (!/^[A-Z][A-Z0-9]{3}$/.test(orderId)) throw new Error(`mock bank: order ID ${orderId} does not match [A-Z][A-Z0-9]{3}`);
    if (this.queue.has(orderId)) throw new Error(`mock bank: order ${orderId} is already in the queue`);
    const { kind: _k, signatureFlag: _s, ...service } = { kind: "btf", ...o.order.btf } as BtfSpec;
    if (!service.service || !service.msgName) throw new Error("mock bank: a VEU order needs btf.service and btf.msgName");
    const at = this.now();
    const order: QueuedOrder = {
      orderId,
      service,
      data,
      digest: sha256(data),
      originator: { ...o.originator },
      enqueuedAt: at,
      required: o.required ?? 1,
      signatures: (o.signedBy ?? []).map((s) => ({ ...s, request: 0, at })),
      cancelled: false,
      ...(o.totals ? { totals: o.totals } : {}),
      ...(o.displayFile !== undefined ? { displayFile: o.displayFile } : {}),
    };
    this.queue.set(orderId, order);
    return orderId;
  }

  /**
   * A transport-signed upload whose signature verified: held in the queue instead of executed,
   * when the scenario holds uploads and the uploader's level for the order is `T`. Returns the
   * business code for the upload's last response, or `null` when the upload is not held.
   */
  holdUpload(p: { orderId: string; service: VeuService; data: Buffer; partnerId: string; userId: string; level: string }): string | null {
    const hold = this.scenario.holdUploads;
    if (hold === false || p.level !== "T") return null;
    if (this.queue.has(p.orderId)) return "091115";
    this.enqueueBytes(
      {
        orderId: p.orderId,
        order: { btf: p.service },
        originator: { partnerId: p.partnerId, userId: p.userId },
        data: { base64: "" },
        required: hold?.required ?? 1,
      },
      p.data,
    );
    return null;
  }

  private released(o: QueuedOrder): boolean {
    return o.signatures.length >= o.required;
  }

  private gone(o: QueuedOrder | undefined): boolean {
    return !o || o.cancelled || this.released(o);
  }

  private snapshot(o: QueuedOrder): MockVeuQueueEntry {
    return {
      orderId: o.orderId,
      service: o.service.service + (o.service.scope ? `/${o.service.scope}` : "") + (o.service.option ? `/${o.service.option}` : "") + `/${o.service.msgName}`,
      dataDigestHex: o.digest.toString("hex"),
      originator: { partnerId: o.originator.partnerId, userId: o.originator.userId },
      required: o.required,
      signatures: o.signatures.map((s): MockVeuSignature => ({ partnerId: s.partnerId, userId: s.userId, level: s.level, valid: true, request: s.request })),
      released: this.released(o),
      cancelled: o.cancelled,
    };
  }

  get api(): MockBankVeuApi {
    return {
      queue: () => [...this.queue.values()].sort((a, b) => (a.orderId < b.orderId ? -1 : a.orderId > b.orderId ? 1 : 0)).map((o) => this.snapshot(o)),
      order: (id: string) => {
        const o = this.queue.get(id);
        return o ? this.snapshot(o) : null;
      },
      enqueue: (o: MockVeuSeedOrder): string => {
        // Synchronous by contract: only inline payloads can be resolved without I/O.
        if ("fixture" in o.data) throw new Error("mock bank: veu.enqueue takes text, base64 or random data; use scenario.veu.orders for fixtures");
        let data: Buffer;
        if ("text" in o.data) data = Buffer.from(o.data.text, "utf8");
        else if ("base64" in o.data) data = Buffer.from(o.data.base64, "base64");
        else {
          const r = o.data.random;
          const out = Buffer.alloc(r.bytes);
          let off = 0;
          for (let i = 0; off < r.bytes; i++) off += createHash("sha256").update(`ebicskit-mock-bank/${r.seed}/${i}`).digest().copy(out, off);
          data = out;
        }
        return this.enqueueBytes(o, data);
      },
      wireReading: WIRE_READING,
    };
  }

  // --- faults --------------------------------------------------------------------------------

  /**
   * The VEU faults and the ordinary faults of `veuFaults` that fire for this request (VEU exchanges
   * only). A VEU fault kind fires on initialisations only; its trigger's `orderId` scopes it to one order (for a
   * listing, the order's entry).
   */
  fire(ctx: VeuFaultContext): { veu: FiredVeuFault[]; core: MockFault[] } {
    const veu: FiredVeuFault[] = [];
    const core: MockFault[] = [];
    this.faultList.forEach((f, i) => {
      const w = f.when;
      // Every entry of `veuFaults` fires on VEU exchanges only; a VEU fault kind on initialisations only.
      if (ctx.veu === undefined) return;
      if (isVeuFault(f.fault) && ctx.phase !== "initialisation") return;
      if (w.request !== undefined && w.request !== ctx.request) return;
      if (w.phase !== undefined && w.phase !== ctx.phase) return;
      if (w.segment !== undefined && w.segment !== ctx.segment) return;
      if (w.veu !== undefined && w.veu !== ctx.veu) return;
      if (w.orderId !== undefined && ctx.orderId !== undefined && w.orderId !== ctx.orderId) return;
      if (w.orderId !== undefined && ctx.orderId === undefined && !(ctx.veu === "HVZ" || ctx.veu === "HVU")) return;
      const n = (this.faultCounts[i] ?? 0) + 1;
      this.faultCounts[i] = n;
      const occ = w.occurrence ?? 1;
      if (occ !== "every" && occ !== n) return;
      if (isVeuFault(f.fault)) veu.push(w.orderId !== undefined ? { fault: f.fault, orderId: w.orderId } : { fault: f.fault });
      else core.push(f.fault);
    });
    return { veu, core };
  }

  // --- authorisation -------------------------------------------------------------------------

  /** 091007 / 090003, or `null` when the subscriber may send this VEU order. */
  authorise(partnerId: string, userId: string, type: MockVeuOrderType, faults: readonly FiredVeuFault[]): string | null {
    const s = this.signers.get(`${partnerId}/${userId}`);
    if (!s) return "091007";
    if (!(s.def.orders ?? VEU_TYPES).includes(type)) return "090003";
    // A fault scoped to one order hides that order from a listing (see `overview`); on an order
    // request it was matched against the request's order ID already.
    const listing = type === "HVZ" || type === "HVU";
    if (faults.some((f) => f.fault.kind === "veu-not-authorised" && (f.orderId === undefined || !listing))) return "091007";
    if ((type === "HVE" || type === "HVS") && s.def.level === "T") return "091007";
    return null;
  }

  /** The HTD `Permission` entries of a VEU signer (`UserPermissionType`, l. 1574), or none. */
  htdPermissions(partnerId: string, userId: string): Spec[] {
    const s = this.signers.get(`${partnerId}/${userId}`);
    if (!s) return [];
    return (s.def.orders ?? VEU_TYPES).map((t): Spec => ["Permission", { AuthorisationLevel: s.def.level }, ["AdminOrderType", {}, t]]);
  }

  private level(partnerId: string, userId: string): "E" | "A" | "B" | "T" | null {
    return this.signers.get(`${partnerId}/${userId}`)?.def.level ?? null;
  }

  // --- HVU / HVZ -----------------------------------------------------------------------------

  /** `HVUResponseOrderData` / `HVZResponseOrderData`, or 090005 when nothing is listed. */
  overview(type: "HVU" | "HVZ", requester: { partnerId: string; userId: string }, filters: readonly VeuService[], faults: readonly FiredVeuFault[]): DeskAnswer {
    const scoped = (kind: MockVeuFault["kind"], orderId: string) => faults.find((f) => f.fault.kind === kind && (f.orderId === undefined || f.orderId === orderId));
    const myLevel = this.level(requester.partnerId, requester.userId);
    const orders = [...this.queue.values()]
      .filter((o) => !this.gone(o))
      .filter((o) => filters.length === 0 || filters.some((f) => passesFilter(o.service, f)))
      .filter((o) => !scoped("veu-order-unknown", o.orderId))
      .filter((o) => !faults.some((f) => f.fault.kind === "veu-not-authorised" && f.orderId === o.orderId))
      .sort((a, b) => (a.orderId < b.orderId ? -1 : 1));
    if (orders.length === 0) return { code: "090005" };
    const details = orders.map((o): Spec => {
      const signedByMe = o.signatures.some((s) => s.partnerId === requester.partnerId && s.userId === requester.userId);
      const ready = myLevel !== null && myLevel !== "T" && !signedByMe && !scoped("veu-not-ready", o.orderId);
      const signing: Spec = ["SigningInfo", { readyToBeSigned: String(ready), NumSigRequired: String(o.required), NumSigDone: String(o.signatures.length) }];
      const signers = o.signatures.map((s): Spec => [
        "SignerInfo",
        {},
        ["PartnerID", {}, s.partnerId],
        ["UserID", {}, s.userId],
        ["Timestamp", {}, timestamp(s.at)],
        ["Permission", { AuthorisationLevel: s.level }],
      ]);
      const originator: Spec = [
        "OriginatorInfo",
        {},
        ["PartnerID", {}, o.originator.partnerId],
        ["UserID", {}, o.originator.userId],
        o.originator.name ? ["Name", {}, o.originator.name] : null,
        ["Timestamp", {}, timestamp(o.enqueuedAt)],
      ];
      if (type === "HVU") {
        return ["OrderDetails", {}, serviceSpec(o.service), ["OrderID", {}, o.orderId], ["OrderDataSize", {}, String(o.data.length)], signing, ...signers, originator];
      }
      return [
        "OrderDetails",
        {},
        serviceSpec(o.service),
        ["OrderID", {}, o.orderId],
        ["DataDigest", { SignatureVersion: "A006" }, this.reportedDigest(o, faults).toString("base64")],
        ["OrderDataAvailable", {}, "true"],
        ["OrderDataSize", {}, String(o.data.length)],
        ["OrderDetailsAvailable", {}, "false"],
        o.totals?.orders !== undefined ? ["TotalOrders", {}, String(o.totals.orders)] : null,
        o.totals?.amount !== undefined
          ? ["TotalAmount", { isCredit: o.totals.isCredit === undefined ? undefined : String(o.totals.isCredit) }, o.totals.amount]
          : null,
        o.totals?.currency !== undefined ? ["Currency", {}, o.totals.currency] : null,
        signing,
        ...signers,
        originator,
      ];
    });
    const root = type === "HVU" ? "HVUResponseOrderData" : "HVZResponseOrderData";
    return { data: Buffer.from(serialize(build([root, { xmlns: NS.H005 }, ...details])), "utf8") };
  }

  /** The digest HVZ / HVD report: the stored one, unless a fault says otherwise. */
  private reportedDigest(o: QueuedOrder, faults: readonly FiredVeuFault[]): Buffer {
    const applies = (f: FiredVeuFault) => f.orderId === undefined || f.orderId === o.orderId;
    const len = faults.find((f) => f.fault.kind === "veu-digest-length" && applies(f));
    if (len?.fault.kind === "veu-digest-length") {
      const out = Buffer.alloc(Math.max(0, len.fault.bytes));
      for (let i = 0; i < out.length; i++) out[i] = o.digest[i % 32] ?? 0;
      return out;
    }
    if (faults.some((f) => f.fault.kind === "veu-wrong-digest" && applies(f))) {
      return sha256(Buffer.concat([Buffer.from("ebicskit-mock-bank: not the stored order/"), o.digest]));
    }
    return o.digest;
  }

  // --- HVD / HVT -----------------------------------------------------------------------------

  /** Finds the order an `HVRequestStructure` names, or the 091114 answer. */
  private locate(ref: VeuRef, faults: readonly FiredVeuFault[]): QueuedOrder | { code: string } {
    const o = this.queue.get(ref.orderId);
    if (faults.some((f) => f.fault.kind === "veu-order-unknown")) return { code: "091114" };
    if (!o || this.gone(o) || o.originator.partnerId !== ref.partnerId || !sameService(o.service, ref.service)) return { code: "091114" };
    return o;
  }

  /** `HVDResponseOrderData` (l. 886–936). */
  status(ref: VeuRef, faults: readonly FiredVeuFault[]): DeskAnswer {
    const o = this.locate(ref, faults);
    if ("code" in o) return o;
    const display = o.displayFile ?? `Mock bank display file\norder ${o.orderId}, ${o.service.service}/${o.service.msgName}, ${o.data.length} bytes\n`;
    const el = build([
      "HVDResponseOrderData",
      { xmlns: NS.H005 },
      ["DataDigest", { SignatureVersion: "A006" }, this.reportedDigest(o, faults).toString("base64")],
      ["DisplayFile", {}, Buffer.from(display, "utf8").toString("base64")],
      ["OrderDataAvailable", {}, "true"],
      ["OrderDataSize", {}, String(o.data.length)],
      ["OrderDetailsAvailable", {}, "false"],
      ...o.signatures.map((s): Spec => [
        "SignerInfo",
        {},
        ["PartnerID", {}, s.partnerId],
        ["UserID", {}, s.userId],
        ["Timestamp", {}, timestamp(s.at)],
        ["Permission", { AuthorisationLevel: s.level }],
      ]),
    ]);
    return { data: Buffer.from(serialize(el), "utf8") };
  }

  /** HVT: the original order data for `completeOrderData="true"`; 090006 otherwise (details never offered). */
  details(ref: VeuRef, flags: Element | undefined, faults: readonly FiredVeuFault[]): DeskAnswer {
    const complete = attr(flags, "completeOrderData");
    const limit = attr(flags, "fetchLimit");
    const offset = attr(flags, "fetchOffset");
    if (!flags || (complete !== "true" && complete !== "false") || !/^\d{1,10}$/.test(limit ?? "") || !/^\d{1,10}$/.test(offset ?? "")) return { code: "091112" };
    const o = this.locate(ref, faults);
    if ("code" in o) return o;
    if (complete === "false") return { code: "090006", text: "the mock bank offers no HVT order details (OrderDetailsAvailable=false)" };
    return { data: Buffer.from(o.data) };
  }

  // --- HVE -----------------------------------------------------------------------------------

  /**
   * Adds a signature. `userSignature` is the decrypted, decompressed `SignatureData` (or `null` when
   * it could not be read); `dataDigest` the initialisation's `DataDigest`. The signature is checked
   * with the desk's own A006 against the STORED digest and the signer's registered key; nothing the
   * client says about it is trusted.
   */
  sign(p: {
    request: number;
    requester: { partnerId: string; userId: string };
    ref: VeuRef;
    userSignature: Element | null;
    dataDigest: { version: string | undefined; value: Buffer } | null;
    faults: readonly FiredVeuFault[];
  }): { code: string; signatureValid?: boolean } {
    const found = this.locate(p.ref, p.faults);
    if ("code" in found) return found;
    const o = found;
    const signer = this.signers.get(`${p.requester.partnerId}/${p.requester.userId}`);
    if (!signer || signer.def.level === "T") return { code: "091007" };
    const level = signer.def.level;
    if (p.faults.some((f) => f.fault.kind === "veu-duplicate-signature")) return { code: "091306" };
    if (o.signatures.some((s) => s.partnerId === p.requester.partnerId && s.userId === p.requester.userId)) return { code: "091306" };

    // Read the signature: S002 UserSignatureData / OrderSignatureData, A006, by the requester.
    let valid = false;
    const root = p.userSignature;
    const osd = root?.local === "UserSignatureData" && root.ns === NS.S002 ? elements(root).filter((e) => e.local === "OrderSignatureData" && e.ns === NS.S002) : [];
    const one = osd.length === 1 ? osd[0] : undefined;
    const version = textOf(child(one, "SignatureVersion"))?.trim();
    const value = textOf(child(one, "SignatureValue"))?.replace(/\s+/g, "") ?? "";
    const sigPartner = textOf(child(one, "PartnerID"))?.trim();
    const sigUser = textOf(child(one, "UserID"))?.trim();
    const key = signer.key ?? this.host.registeredSignatureKey(p.requester.partnerId, p.requester.userId) ?? null;
    const digestOk = p.dataDigest !== null && p.dataDigest.version === "A006" && p.dataDigest.value.equals(o.digest);
    if (one && version === "A006" && value && sigPartner === p.requester.partnerId && sigUser === p.requester.userId && key && digestOk) {
      valid = verifyA006OverDigest(key, o.digest, Buffer.from(value, "base64"));
    }
    if (!valid) return { code: "091301", signatureValid: false };
    if (p.faults.some((f) => f.fault.kind === "veu-signature-failed")) return { code: "091301", signatureValid: true };
    o.signatures.push({ partnerId: p.requester.partnerId, userId: p.requester.userId, level, request: p.request, at: this.now() });
    return { code: "000000", signatureValid: true };
  }
}
