/**
 * Package VQ — the VEU client facade (`ebicskit/veu`): `list`, `prepareSignature`,
 * `submitSignature`, `status`, `details`, `originalFile`. Contract: {@link CreateVeuClientFactory}
 * in `src/internal/contracts.ts`; public types in `./types.ts`.
 *
 * ## The rule (veu-plan § 1)
 *
 * **The library never signs a release. It forwards a signature made somewhere else.** This file
 * holds the two runtime halves of that rule that belong to the facade:
 *
 * - `createVeuClient` refuses every keyring whose A006 key is not external
 *   (`veu_needs_external_signer`, `sent: false`): a keyring with its own private A006 key, an
 *   empty keyring, and a keyring package that cannot say which kind it holds.
 * - `submitSignature` verifies the caller's signature under the keyring's external A006 **public**
 *   key before anything else that could touch the network (`invalid_signature`, `sent: false`),
 *   and sends exactly the bytes it verified (a copy taken before verification).
 *
 * The facade's dependencies ({@link VeuClientDeps}) carry no `signA006` and no user-signature
 * builder, and nothing here reads the keyring's pre-VEU key accessor: the A006 key is reached only
 * through `externalSignatureKey()` (public facts), X002 / E002 only through `transportKeys()`.
 * `test/contracts/veu-rule.test.ts` scans this directory for any of it.
 *
 * ## Where the rest lives
 *
 * Request building (VB), order-data parsing (VC) and the transactions with their `sent` line (VF)
 * are behind the dependencies. The runner is created **lazily**, on the first call that talks to
 * the bank: the refusals and the pure `prepareSignature` never need it.
 *
 * Option validation repeats the core client's (`src/client.ts`) rule for rule — same messages,
 * same order (profile first, then every other issue at once), plus "H005 only". It is repeated
 * rather than imported because both modules' export lists are pinned
 * (`test/contracts/stubs.test.ts`) and VQ owns no third module; `src/veu/client.test.ts` runs the
 * same table of bad options through both clients so the two cannot drift.
 *
 * ## What is not verified
 *
 * Whether the bank reads an HVE exactly as the VEU runner sends it (the wire form, what
 * `DataDigest` holds) is **[spec] / [bank] unverified** (PROVENANCE.md "VEU facts"). This facade
 * decides only what is signed — the digest HVZ / HVD reported, as given — and that a signature
 * that does not verify never leaves the process.
 */
import { a006SignatureBytes } from "../crypto/rsa.js";
import { ClientError, EbicsError, FunctionalError, TransportError, type ClientErrorCode } from "../errors.js";
import {
  A006_PARAMETERS,
  DEFAULT_UNPACK_LIMITS,
  VEU_DIGEST_BYTES,
  isInternalKeyring,
  keyringInternals,
  veuOrderLabel,
  withSent,
  type CreateVeuClientFactory,
  type ExternalSignatureKeyRecord,
  type KeyringInternals,
  type ResolvedUnpackLimits,
  type VeuClientDeps,
  type VeuDownloadInitParams,
  type VeuTransactionRunner,
} from "../internal/contracts.js";
import { validateProfile, type Profile } from "../profiles/schema.js";
import type { ClientEvent, ContainerType, KeyringBinding, ProductInfo, Transport } from "../types.js";
import type {
  PrepareSignatureInput,
  SignatureRequest,
  SubmitSignatureOptions,
  VeuClient,
  VeuClientOptions,
  VeuDetails,
  VeuListOptions,
  VeuOrder,
  VeuOrderRef,
  VeuPage,
  VeuService,
  VeuServiceFilter,
  VeuSignResult,
  VeuStatus,
} from "./types.js";

// ---------------------------------------------------------------------------------------------
// Refusals and small helpers
// ---------------------------------------------------------------------------------------------

const refuse = (code: ClientErrorCode, message: string, issues?: readonly string[]): ClientError =>
  new ClientError(code, message, { sent: false, ...(issues !== undefined && { issues }) });

const invalid = (issues: readonly string[]): ClientError => refuse("invalid_options", `invalid options: ${issues.join("; ")}`, issues);

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
const isFn = (v: unknown): v is (...args: never[]) => unknown => typeof v === "function";
const posInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
const nonNegInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

function deepFreeze<T>(v: T): T {
  if (isObj(v) && !Object.isFrozen(v) && !ArrayBuffer.isView(v)) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------------------------------------
// Option validation — the core client's rules (src/client.ts), H005 only
// ---------------------------------------------------------------------------------------------

const ID = /^[\x21-\x7e]{1,35}$/; // EBICS HostID / PartnerID / UserID / SystemID: 1–35 visible ASCII characters
/** `OrderIDType`, types XSD: `[A-Z][A-Z0-9]{3}`. */
const ORDER_ID = /^[A-Z][A-Z0-9]{3}$/;
const BTF_FIELDS = {
  service: /^[A-Z0-9]{3}$/,
  scope: /^[A-Z0-9]{2,3}$/,
  option: /^[A-Z0-9]{3,10}$/,
  msgName: /^[a-z0-9.]{1,10}$/,
  msgVersion: /^[0-9]{2,3}$/,
  msgVariant: /^[0-9]{2,3}$/,
  msgFormat: /^[A-Z0-9]{1,4}$/,
} as const;
const CONTAINERS: readonly ContainerType[] = ["ZIP", "XML", "SVC"];
const SERVICE_KEYS: ReadonlySet<string> = new Set(["kind", ...Object.keys(BTF_FIELDS), "container"]);
const FILTER_KEYS: ReadonlySet<string> = new Set([...Object.keys(BTF_FIELDS), "container"]);
/** HVT page default (`VeuPage`). */
const DEFAULT_PAGE: VeuPage = Object.freeze({ offset: 0, limit: 100 });

function resolveUnpackLimits(given: unknown, issues: string[]): ResolvedUnpackLimits {
  if (given === undefined) return DEFAULT_UNPACK_LIMITS;
  if (!isObj(given)) {
    issues.push("unpackLimits: must be an object");
    return DEFAULT_UNPACK_LIMITS;
  }
  const out: Record<string, number> = { ...DEFAULT_UNPACK_LIMITS };
  for (const [k, v] of Object.entries(given)) {
    if (!(k in DEFAULT_UNPACK_LIMITS)) issues.push(`unpackLimits.${k}: unknown key`);
    else if (v === undefined) continue;
    else if (k === "maxCompressionRatio" ? !(typeof v === "number" && Number.isFinite(v) && v >= 1) : !posInt(v)) {
      issues.push(`unpackLimits.${k}: must be a positive ${k === "maxCompressionRatio" ? "number ≥ 1" : "integer"}`);
    } else out[k] = v as number;
  }
  return Object.freeze(out) as unknown as ResolvedUnpackLimits;
}

function resolveProduct(given: unknown, version: string, issues: string[]): ProductInfo {
  if (given === undefined) return Object.freeze({ name: `ebicskit ${version}`.slice(0, 64), language: "en" });
  if (!isObj(given)) {
    issues.push("product: must be an object");
    return { name: "", language: "" };
  }
  const { name, language } = given;
  // eslint-disable-next-line no-control-regex -- control characters are refused
  if (typeof name !== "string" || name.trim().length === 0 || name.length > 64 || /[\u0000-\u001f\u007f]/.test(name)) {
    issues.push("product.name: must be 1–64 characters without control characters");
  }
  if (typeof language !== "string" || !/^[a-z]{2}$/.test(language)) issues.push("product.language: must be a two-letter code");
  return Object.freeze({ name: name as string, language: language as string });
}

/** BTF fields of a service or a filter entry; `required` names the fields that must be present. */
function btfIssues(v: Record<string, unknown>, path: string, required: readonly string[], issues: string[]): void {
  for (const [k, re] of Object.entries(BTF_FIELDS)) {
    const x = v[k];
    if (x === undefined) {
      if (required.includes(k)) issues.push(`${path}.${k}: required`);
    } else if (typeof x !== "string" || !re.test(x)) issues.push(`${path}.${k}: invalid value`);
  }
  if (v.container !== undefined && !CONTAINERS.includes(v.container as ContainerType)) issues.push(`${path}.container: must be "ZIP", "XML" or "SVC"`);
}

/** A frozen copy of the known BTF fields of `v`, after `extra`. */
function copyBtf(v: Record<string, unknown>, extra: Record<string, unknown>): Readonly<Record<string, unknown>> {
  const out: Record<string, unknown> = { ...extra };
  for (const k of [...Object.keys(BTF_FIELDS), "container"]) if (v[k] !== undefined) out[k] = v[k];
  return Object.freeze(out);
}

/**
 * Validates an order reference (`HVRequestStructure`) and returns a frozen copy with only its
 * three fields — so a {@link VeuOrder} from `list` can be passed as it is.
 */
function checkRef(ref: unknown, path: string): VeuOrderRef {
  if (!isObj(ref)) throw invalid([`${path}: must be an object`]);
  const issues: string[] = [];
  if (typeof ref.orderId !== "string" || !ORDER_ID.test(ref.orderId)) issues.push(`${path}.orderId: must be four characters [A-Z][A-Z0-9]{3}`);
  if (typeof ref.partnerId !== "string" || !ID.test(ref.partnerId)) issues.push(`${path}.partnerId: must be 1–35 visible ASCII characters`);
  const svc = ref.service;
  if (!isObj(svc)) issues.push(`${path}.service: must be an object`);
  else {
    if (svc.kind !== "btf") issues.push(`${path}.service.kind: must be "btf"`);
    for (const k of Object.keys(svc)) if (!SERVICE_KEYS.has(k)) issues.push(`${path}.service.${k}: unknown key`);
    btfIssues(svc, `${path}.service`, ["service", "msgName"], issues);
  }
  if (issues.length > 0) throw invalid(issues);
  return Object.freeze({
    orderId: ref.orderId as string,
    service: copyBtf(svc as Record<string, unknown>, { kind: "btf" }) as unknown as VeuService,
    partnerId: ref.partnerId as string,
  });
}

/** Validates `ServiceFilter` entries; returns frozen copies. */
function checkFilters(list: unknown): readonly VeuServiceFilter[] {
  if (list === undefined) return Object.freeze([]);
  if (!Array.isArray(list)) throw invalid(["options.serviceFilter: must be an array"]);
  const issues: string[] = [];
  const out = (list as unknown[]).map((f, i): VeuServiceFilter => {
    const path = `options.serviceFilter[${i}]`;
    if (!isObj(f)) {
      issues.push(`${path}: must be an object`);
      return Object.freeze({});
    }
    for (const k of Object.keys(f)) if (!FILTER_KEYS.has(k)) issues.push(`${path}.${k}: unknown key`);
    btfIssues(f, path, [], issues);
    return copyBtf(f, {});
  });
  if (issues.length > 0) throw invalid(issues);
  return Object.freeze(out);
}

function checkSignal(signal: unknown): AbortSignal | undefined {
  if (signal === undefined) return undefined;
  if (!(signal instanceof AbortSignal)) throw invalid(["signal: must be an AbortSignal"]);
  if (signal.aborted) throw refuse("aborted", "the operation was aborted before anything was sent");
  return signal;
}

function onlyKeys(options: Record<string, unknown>, allowed: readonly string[]): void {
  const problems = Object.keys(options)
    .filter((k) => !allowed.includes(k))
    .map((k) => `options.${k}: unknown key`);
  if (problems.length > 0) throw invalid(problems);
}

// ---------------------------------------------------------------------------------------------
// The factory
// ---------------------------------------------------------------------------------------------

/** What `submitSignature` remembers of a request it handed out: the values it will send. */
interface Prepared {
  readonly ref: VeuOrderRef;
  readonly digest: Uint8Array;
}

/** Builds `createVeuClient` from real dependencies (wired in `src/internal/wire.ts`). */
export const createVeuClientFactory: CreateVeuClientFactory = (deps: VeuClientDeps) =>
  function createVeuClient<P extends Profile>(options: VeuClientOptions<P>): VeuClient {
    return buildVeuClient(deps, options);
  };

function buildVeuClient<P extends Profile>(deps: VeuClientDeps, options: VeuClientOptions<P>): VeuClient {
  if (!isObj(options)) throw invalid(["options: must be an object"]);

  // The profile first, as in the core client: a broken profile is `invalid_profile`.
  const profile = deepFreeze(structuredClone(validateProfile(options.profile)));

  const issues: string[] = [];
  const { host, subscriber, protocol } = options;
  if (!isObj(host)) issues.push("host: must be an object");
  else {
    const url = typeof host.url === "string" && URL.canParse(host.url) ? new URL(host.url) : null;
    if (url?.protocol !== "https:") issues.push("host.url: must be an https:// URL");
    else if (url.username !== "" || url.password !== "") issues.push("host.url: must not carry credentials");
    if (typeof host.hostId !== "string" || !ID.test(host.hostId)) issues.push("host.hostId: must be 1–35 visible ASCII characters");
  }
  if (!isObj(subscriber)) issues.push("subscriber: must be an object");
  else {
    if (typeof subscriber.partnerId !== "string" || !ID.test(subscriber.partnerId)) issues.push("subscriber.partnerId: must be 1–35 visible ASCII characters");
    if (typeof subscriber.userId !== "string" || !ID.test(subscriber.userId)) issues.push("subscriber.userId: must be 1–35 visible ASCII characters");
    if (subscriber.systemId !== undefined && (typeof subscriber.systemId !== "string" || !ID.test(subscriber.systemId))) {
      issues.push("subscriber.systemId: must be 1–35 visible ASCII characters");
    }
  }
  // VEU is built for H005 only (veu-plan § 3, "Not in this run": H004 VEU).
  if ((protocol as string) !== "H005") issues.push('protocol: must be "H005" (VEU is built for EBICS 3.0 only)');
  if (!isObj(options.keyring) || !isInternalKeyring(options.keyring)) {
    issues.push("keyring: must be a keyring from createKeyring / openKeyring / importKeyring");
  }
  if (!isFn(options.onKeyringChange)) issues.push("onKeyringChange: required, a function");
  if (options.onEvent !== undefined && !isFn(options.onEvent)) issues.push("onEvent: must be a function");
  if (options.transport !== undefined && !(isObj(options.transport) && isFn((options.transport as { post?: unknown }).post))) issues.push("transport: must have a post() method");
  if (options.rng !== undefined && !(isObj(options.rng) && isFn((options.rng as { randomBytes?: unknown }).randomBytes))) issues.push("rng: must have a randomBytes() method");
  if (options.clock !== undefined && !(isObj(options.clock) && isFn((options.clock as { now?: unknown }).now))) issues.push("clock: must have a now() method");
  const product = resolveProduct(options.product, deps.version, issues);
  const unpackLimits = resolveUnpackLimits(options.unpackLimits, issues);
  if (issues.length > 0) throw invalid(issues);

  if (!profile.protocols.includes("H005")) {
    throw refuse("protocol_not_in_profile", `the profile "${profile.id}" has no mappings for H005 (it lists ${profile.protocols.join(", ")})`);
  }

  const keyring = options.keyring;
  const ring: KeyringInternals = keyringInternals(keyring);

  // § 1.1 — only an external A006 key; anything else is refused, never a fallback to the
  // private-key path. The members are required by the contract; the runtime check stays as
  // defence in depth against an internals object that was cast into shape.
  const members: Partial<Pick<KeyringInternals, "signatureKeyKind" | "externalSignatureKey">> = ring;
  const kind = typeof members.signatureKeyKind === "function" ? ring.signatureKeyKind() : "none";
  const found: ExternalSignatureKeyRecord | null =
    kind === "external" && typeof members.externalSignatureKey === "function" ? ring.externalSignatureKey() : null;
  if (found?.external !== true) {
    throw refuse(
      "veu_needs_external_signer",
      kind === "private"
        ? "the keyring holds its own A006 private key; a VEU client needs a keyring whose signature key is external (createKeyring({ externalSignatureKey }))"
        : "the keyring holds no external A006 key; a VEU client needs a keyring made with createKeyring({ externalSignatureKey })",
    );
  }
  const external: ExternalSignatureKeyRecord = found;

  const hostCfg = Object.freeze({ url: host.url, hostId: host.hostId });
  const subscriberCfg = Object.freeze({
    partnerId: subscriber.partnerId,
    userId: subscriber.userId,
    ...(subscriber.systemId !== undefined && { systemId: subscriber.systemId }),
  });
  const binding: KeyringBinding = Object.freeze({ hostId: hostCfg.hostId, partnerId: subscriberCfg.partnerId, userId: subscriberCfg.userId });
  const bound = ring.binding();
  if (bound && (bound.hostId !== binding.hostId || bound.partnerId !== binding.partnerId || bound.userId !== binding.userId)) {
    throw refuse("keyring_binding_mismatch", "the keyring belongs to another host / partner / user");
  }

  const clock = options.clock ?? deps.defaultClock;
  const rng = options.rng ?? deps.defaultRng;
  const onKeyringChange = options.onKeyringChange;
  const onEvent = options.onEvent;
  const emit = (event: ClientEvent): void => {
    if (!onEvent) return;
    try {
      onEvent(event);
    } catch {
      // A throwing journal hook is ignored (ClientOptions.onEvent).
    }
  };

  const given: Transport = options.transport ?? deps.createDefaultTransport();
  const transport: Transport = Object.freeze({
    async post(request: Parameters<Transport["post"]>[0]) {
      try {
        return await given.post(request);
      } catch (err) {
        if (err instanceof EbicsError) throw err;
        throw new TransportError("transport_failed", "the transport failed with an error that is not an EbicsError; the request may have been sent", true, { cause: err });
      }
    },
  });

  // The key the signer must use, as the keyring states it (the same hashes as `keyring.state`).
  const signatureKeyInfo = ring.keyInfo(external);
  const signatureKey = Object.freeze({
    publicKeyHash: signatureKeyInfo.publicKeyHash,
    // An external key always has a certificate (ExternalSignatureKeyRecord), so this is set.
    certificateHash: signatureKeyInfo.certificateHash ?? "",
  });

  // -------------------------------------------------------------------------------------------
  // The runner, made on first use
  // -------------------------------------------------------------------------------------------

  let runner: VeuTransactionRunner | undefined;
  const veuRunner = (): VeuTransactionRunner =>
    (runner ??= deps.createVeuTransactionRunner({
      host: hostCfg,
      subscriber: subscriberCfg,
      product,
      protocol: "H005",
      kit: deps.protocols.H005,
      crypto: deps.crypto,
      transport,
      rng,
      clock,
      keyring: ring,
      unpacker: deps.unpacker,
      unpackLimits,
      quirks: Object.freeze([...(profile.quirks ?? [])]),
      emit,
      veuRequest: deps.veuRequest,
    }));

  // -------------------------------------------------------------------------------------------
  // Keyring persistence and readiness (the core client's rule)
  // -------------------------------------------------------------------------------------------

  async function persist(sent: boolean): Promise<void> {
    let sealed: Uint8Array;
    try {
      sealed = await ring.seal();
    } catch (err) {
      throw new ClientError("keyring_persist_failed", "the keyring could not be sealed", { sent, cause: err });
    }
    const state = keyring.state;
    try {
      await onKeyringChange(sealed, state);
    } catch (err) {
      throw new ClientError("keyring_persist_failed", "onKeyringChange failed; the keyring change is not stored", { sent, cause: err });
    }
    emit({ type: "keyring", state });
  }

  /** Binding before an exchange: persisted before anything is sent. */
  async function ensureBound(): Promise<void> {
    if (ring.binding()) {
      ring.bind(binding); // same binding: no-op; another client's binding since: throws
      return;
    }
    ring.bind(binding);
    await persist(false);
  }

  /** X002 / E002 present (through `transportKeys()`) and the bank keys activated. */
  function requireReady(): void {
    if (!ring.transportKeys()) throw refuse("keys_missing", "the keyring holds no X002 / E002 keys");
    if (ring.bankKeysStatus() !== "activated") {
      throw refuse("bank_keys_not_activated", "the bank keys are not activated: fetch them (HPB) and activate them with the hashes from the bank's letter");
    }
  }

  /**
   * The runner's errors are all `EbicsError`s and carry their own `sent` (a local failure before
   * the first post is a `ClientError`, `sent: false`; see `src/transaction/veu.ts`). Anything else
   * breaks that contract, and is then treated as possibly sent — the safe direction.
   */
  const asEbicsError = (err: unknown): EbicsError => (err instanceof EbicsError ? err : withSent(err, true));

  /** A VEU download; `null` (090005) is the caller's to interpret. */
  async function download<T>(params: VeuDownloadInitParams, signal: AbortSignal | undefined, read: (data: Uint8Array) => T): Promise<T | null> {
    requireReady();
    await ensureBound();
    try {
      return await veuRunner().veuDownload({ params, ...(signal !== undefined && { signal }) }, read);
    } catch (err) {
      throw asEbicsError(err);
    }
  }

  const noData = (type: "HVD" | "HVT", ref: VeuOrderRef): FunctionalError =>
    new FunctionalError("090005", "the bank delivered no data", { phase: "initialisation", order: veuOrderLabel(type, ref) });

  // -------------------------------------------------------------------------------------------
  // Signing through the external signer
  // -------------------------------------------------------------------------------------------

  /** Requests this client handed out → what it will send for them. Never the request's own fields. */
  const prepared = new WeakMap<object, Prepared>();

  function prepareSignature(input: PrepareSignatureInput): SignatureRequest {
    const ref = checkRef(input, "order");
    const digest = (input as { dataDigest?: unknown }).dataDigest;
    if (!(digest instanceof Uint8Array) || digest.length !== VEU_DIGEST_BYTES) {
      throw invalid([`order.dataDigest: must be the order's ${VEU_DIGEST_BYTES}-byte DataDigest (a Uint8Array), as HVZ / HVD reported it`]);
    }
    const kept = new Uint8Array(digest);
    const request: SignatureRequest = Object.freeze({
      purpose: "HVE",
      order: ref,
      toBeSigned: new Uint8Array(kept),
      algorithm: A006_PARAMETERS,
      signer: Object.freeze({ partnerId: subscriberCfg.partnerId, userId: subscriberCfg.userId }),
      signatureKey,
    });
    prepared.set(request, Object.freeze({ ref, digest: kept }));
    return request;
  }

  async function submitSignature(request: SignatureRequest, signature: Uint8Array, opts?: SubmitSignatureOptions): Promise<VeuSignResult> {
    // 1. A request this client made, unchanged (a typed array cannot be frozen: its bytes are
    //    compared). From here on only the remembered values are used.
    const p = isObj(request) ? prepared.get(request) : undefined;
    if (p === undefined || !(request.toBeSigned instanceof Uint8Array) || !equalBytes(request.toBeSigned, p.digest)) {
      throw refuse("unknown_signature_request", "the signature request was not prepared by this client, or was changed after it was");
    }
    // 2. The signature verifies under the external A006 public key over the digest — before any
    //    other check and before any I/O. The value is first brought to exactly the modulus length
    //    (a fresh copy; a short value left-padded, one leading zero of a k + 1 value dropped), and
    //    THAT copy is verified and sent: never bytes in a length the verifier tolerated but the
    //    bank need not (RFC 8017 § 8.1.1 fixes the length at k).
    const sig = a006SignatureBytes(external.publicKey, signature);
    if (sig === null || !deps.crypto.verifyA006(external.publicKey, p.digest, sig)) {
      throw refuse("invalid_signature", "the signature is not an A006 signature of the external key's modulus length that verifies under the keyring's external A006 key over the request's digest; nothing was sent");
    }
    // 3. Everything else, still before any I/O.
    let signal: AbortSignal | undefined;
    if (opts !== undefined) {
      if (!isObj(opts)) throw invalid(["options: must be an object"]);
      onlyKeys(opts, ["signal"]);
      signal = checkSignal(opts.signal);
    }
    requireReady();
    await ensureBound();
    try {
      return await veuRunner().veuSign({ ref: p.ref, dataDigest: p.digest, signature: sig, ...(signal !== undefined && { signal }) });
    } catch (err) {
      throw asEbicsError(err);
    }
  }

  // -------------------------------------------------------------------------------------------
  // Read-only orders
  // -------------------------------------------------------------------------------------------

  async function list(opts?: VeuListOptions): Promise<readonly VeuOrder[]> {
    let detailed = true;
    let filter: readonly VeuServiceFilter[] = Object.freeze([]);
    let signal: AbortSignal | undefined;
    if (opts !== undefined) {
      if (!isObj(opts)) throw invalid(["options: must be an object"]);
      onlyKeys(opts, ["serviceFilter", "detailed", "signal"]);
      if (opts.detailed !== undefined && typeof opts.detailed !== "boolean") throw invalid(["options.detailed: must be a boolean"]);
      detailed = opts.detailed ?? true;
      filter = checkFilters(opts.serviceFilter);
      signal = checkSignal(opts.signal);
    }
    const order = detailed ? "HVZ" : "HVU";
    const orders = await download({ order, serviceFilter: filter }, signal, (data) => deps.veuOrderData.parseOverview(order, data));
    return orders ?? Object.freeze([]);
  }

  async function status(order: VeuOrderRef): Promise<VeuStatus> {
    const ref = checkRef(order, "order");
    const result = await download({ order: "HVD", ref }, undefined, (data) => deps.veuOrderData.parseStatus(ref, data));
    if (result === null) throw noData("HVD", ref);
    return result;
  }

  async function details(order: VeuOrderRef, page?: VeuPage): Promise<VeuDetails> {
    const ref = checkRef(order, "order");
    let pg = DEFAULT_PAGE;
    if (page !== undefined) {
      if (!isObj(page)) throw invalid(["page: must be an object"]);
      const problems: string[] = [];
      for (const k of Object.keys(page)) if (k !== "offset" && k !== "limit") problems.push(`page.${k}: unknown key`);
      if (!nonNegInt(page.offset)) problems.push("page.offset: must be a non-negative integer");
      if (!nonNegInt(page.limit)) problems.push("page.limit: must be a non-negative integer (0: no limit)");
      if (problems.length > 0) throw invalid(problems);
      pg = Object.freeze({ offset: page.offset, limit: page.limit });
    }
    const result = await download({ order: "HVT", ref, completeOrderData: false, fetchLimit: pg.limit, fetchOffset: pg.offset }, undefined, (data) =>
      deps.veuOrderData.parseDetails(ref, pg, data),
    );
    if (result === null) throw noData("HVT", ref);
    return result;
  }

  async function originalFile(order: VeuOrderRef): Promise<Uint8Array> {
    const ref = checkRef(order, "order");
    const result = await download({ order: "HVT", ref, completeOrderData: true, fetchLimit: 0, fetchOffset: 0 }, undefined, (data) => new Uint8Array(data));
    if (result === null) throw noData("HVT", ref);
    return result;
  }

  const client: VeuClient = {
    protocol: "H005",
    list,
    prepareSignature,
    submitSignature,
    status,
    details,
    originalFile,
  };
  return Object.freeze(client);
}
