/**
 * Package Q — the public client facade.
 * Contract: {@link CreateClientFactory} in `src/internal/contracts.ts`; the public shape is
 * {@link EbicsClient} in `src/types.ts` — no additions without a contracts change.
 *
 * What lives here and nowhere else:
 *
 * - **Validation of everything a caller passes**, before anything is sent: options, profile,
 *   role names and their direction, raw specs against the protocol, dates, limits. Every refusal
 *   is a `ClientError` with `sent: false`.
 * - **Profile resolution**: a role name → the BTF (H005) or order type (H004) of the profile,
 *   with the documented defaults ({@link roleSpecFor}).
 * - **The keyring's persistence rule**: every change of the keyring (binding, generated keys,
 *   INI / HIA accepted, bank keys fetched or activated) is sealed and handed to
 *   `onKeyringChange`, and the next step waits for it. A failing callback is
 *   `keyring_persist_failed`, whose `sent` says whether the bank already has what was persisted.
 * - **The transport guard**: a custom transport that throws anything but an `EbicsError` is
 *   reported as `TransportError` `transport_failed` with `sent: true` (when in doubt, the bank may
 *   have the request).
 *
 * What does not live here: request building, response reading and verification, segmentation and
 * receipts (the transaction runner, package O, over the protocol kits J / K / P). The client hands
 * the runner a validated order and returns what the runner yields; it never touches a response.
 */
import { ClientError, EbicsError, FunctionalError, TransportError, type ClientErrorCode } from "./errors.js";
import {
  DEFAULT_UNPACK_LIMITS,
  isInternalKeyring,
  withSent,
  type BankKeyRecord,
  type ClientDeps,
  type CreateClientFactory,
  type InternalKeyring,
  type KeyringInternals,
  type KeyOrderDataInput,
  type LetterKey,
  type ResolvedUnpackLimits,
  type SignatureKeyKind,
  type SignaturePublicKey,
  type SubscriberKeyRecord,
  type TransactionRunner,
  type TransportKeySet,
} from "./internal/contracts.js";
import { keyringInternals } from "./internal/contracts.js";
import { roleSpecFor, validateProfile, type Profile, type RoleSpec } from "./profiles/schema.js";
import type {
  AdminDownloadOrder,
  BankInfo,
  BankKeyHashes,
  ClientEvent,
  ClientOptions,
  Direction,
  DownloadedFile,
  EbicsClient,
  GenerateKeysOptions,
  InfoOptions,
  InfoOrder,
  InfoPart,
  KeyInfo,
  KeyringState,
  KeysApi,
  Letter,
  LetterOptions,
  OrderSpec,
  PendingBankKeys,
  ProductInfo,
  ProtocolVersion,
  SubscriberKeyRole,
  Transport,
  UploadResult,
  UploadSpec,
  VersionsResult,
} from "./types.js";

// ---------------------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------------------

const refuse = (code: ClientErrorCode, message: string, issues?: readonly string[]): ClientError =>
  new ClientError(code, message, { sent: false, ...(issues !== undefined && { issues }) });

const invalid = (issues: readonly string[]): ClientError =>
  refuse("invalid_options", `invalid options: ${issues.join("; ")}`, issues);

// ---------------------------------------------------------------------------------------------
// Option validation (pure)
// ---------------------------------------------------------------------------------------------

const ID = /^[\x21-\x7e]{1,35}$/; // EBICS HostID / PartnerID / UserID / SystemID: 1–35 visible ASCII characters
const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const PROTOCOLS: readonly ProtocolVersion[] = ["H005", "H004"];
const INFO_ORDERS: readonly InfoOrder[] = ["HAA", "HTD", "HKD", "HPD"];
const ADMIN_ORDERS: readonly AdminDownloadOrder[] = ["HAA", "HTD", "HKD", "HPD", "HAC"];
const BTF_FIELDS = {
  service: /^[A-Z0-9]{3}$/,
  scope: /^[A-Z0-9]{2,3}$/,
  option: /^[A-Z0-9]{3,10}$/,
  msgName: /^[a-z0-9.]{1,10}$/,
  msgVersion: /^[0-9]{2,3}$/,
  msgVariant: /^[0-9]{2,3}$/,
  msgFormat: /^[A-Z0-9]{1,4}$/,
} as const;
const BTF_KEYS = new Set(["kind", ...Object.keys(BTF_FIELDS), "container", "signatureFlag"]);

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
const isFn = (v: unknown): v is (...args: never[]) => unknown => typeof v === "function";
const posInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;

function checkIsoDate(v: unknown, path: string, issues: string[]): v is string {
  const m = typeof v === "string" ? ISO_DATE.exec(v) : null;
  if (!m) {
    issues.push(`${path}: must be a date YYYY-MM-DD`);
    return false;
  }
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d) {
    issues.push(`${path}: ${v as string} is not a calendar date`);
    return false;
  }
  return true;
}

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

function deepFreeze<T>(v: T): T {
  if (isObj(v) && !Object.isFrozen(v)) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

/** Checks the fields of an explicit spec. Returns the issues; protocol mismatch is separate. */
function specIssues(spec: unknown, allowAdmin: boolean): string[] {
  const issues: string[] = [];
  if (!isObj(spec)) return ["spec: must be an object"];
  switch (spec.kind) {
    case "btf": {
      for (const k of Object.keys(spec)) if (!BTF_KEYS.has(k)) issues.push(`spec.${k}: unknown key`);
      for (const [k, re] of Object.entries(BTF_FIELDS)) {
        const v = spec[k];
        const required = k === "service" || k === "msgName";
        if (v === undefined) {
          if (required) issues.push(`spec.${k}: required`);
        } else if (typeof v !== "string" || !re.test(v)) issues.push(`spec.${k}: invalid value`);
      }
      if (spec.container !== undefined && !["ZIP", "XML", "SVC"].includes(spec.container as string)) {
        issues.push('spec.container: must be "ZIP", "XML" or "SVC"');
      }
      if (spec.signatureFlag !== undefined && !["absent", "present", "request-eds"].includes(spec.signatureFlag as string)) {
        issues.push('spec.signatureFlag: must be "absent", "present" or "request-eds"');
      }
      break;
    }
    case "orderType":
      for (const k of Object.keys(spec)) if (k !== "kind" && k !== "orderType" && k !== "attribute") issues.push(`spec.${k}: unknown key`);
      if (typeof spec.orderType !== "string" || !/^[A-Z0-9]{3}$/.test(spec.orderType)) issues.push("spec.orderType: must be 3 of [A-Z0-9]");
      if (spec.attribute !== undefined && spec.attribute !== "DZHNN" && spec.attribute !== "OZHNN") {
        issues.push('spec.attribute: must be "DZHNN" or "OZHNN"');
      }
      break;
    case "admin":
      if (!allowAdmin) return ["spec: an administrative order cannot be uploaded"];
      for (const k of Object.keys(spec)) if (k !== "kind" && k !== "type") issues.push(`spec.${k}: unknown key`);
      if (!ADMIN_ORDERS.includes(spec.type as AdminDownloadOrder)) issues.push(`spec.type: must be one of ${ADMIN_ORDERS.join(", ")}`);
      break;
    default:
      issues.push(`spec.kind: must be ${allowAdmin ? '"btf", "orderType" or "admin"' : '"btf" or "orderType"'}`);
  }
  return issues;
}

/** A copy of a caller's spec, frozen, with only the known keys. */
function copySpec<S extends OrderSpec>(spec: S): S {
  return Object.freeze({ ...spec }) as unknown as S;
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

function pem(der: Uint8Array): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

const upperHex = (b: Uint8Array): string => Buffer.from(b).toString("hex").toUpperCase();

/**
 * An async iterable that runs `prepare` on the first `next()`: a refusal rejects there (nothing
 * was sent). Afterwards every call goes to the runner's own iterator, so its `return()` — the
 * negative receipt for an abandoned file — is reached unchanged.
 */
function lazyIterable<T>(prepare: () => Promise<AsyncIterable<T>>): AsyncIterable<T> {
  return {
    [Symbol.asyncIterator](): AsyncIterator<T> {
      let inner: AsyncIterator<T> | undefined;
      let finished = false;
      const start = async (): Promise<AsyncIterator<T> | undefined> => {
        if (finished) return undefined;
        if (!inner) {
          try {
            inner = (await prepare())[Symbol.asyncIterator]();
          } catch (err) {
            finished = true;
            throw err;
          }
        }
        return inner;
      };
      return {
        async next(): Promise<IteratorResult<T>> {
          const it = await start();
          return it ? it.next() : { done: true, value: undefined };
        },
        async return(value?: unknown): Promise<IteratorResult<T>> {
          finished = true;
          if (inner?.return) return inner.return(value);
          return { done: true, value: undefined };
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Which keys the keyring holds (VEU: the A006 key may be external)
// ---------------------------------------------------------------------------------------------

/**
 * Which A006 key the keyring holds. A keyring package without the VEU member holds no external
 * key (OWNERSHIP.md: an absent member means "not available", never the private-key path).
 */
function signatureKind(ring: KeyringInternals): SignatureKeyKind {
  if (ring.signatureKeyKind) return ring.signatureKeyKind();
  return ring.subscriberKeys() ? "private" : "none";
}

/**
 * The subscriber's X002 and E002 keys, whatever the signature key; `keys_missing` when there are
 * none. An external keyring is read through `transportKeys()` only — `subscriberKeys()` is `null`
 * for it by contract.
 */
function requireTransportKeys(ring: KeyringInternals): TransportKeySet {
  const keys = signatureKind(ring) === "external" ? (ring.transportKeys?.() ?? null) : ring.subscriberKeys();
  if (!keys) throw refuse("keys_missing", "the keyring holds no subscriber keys: generate or import them first");
  return { authentication: keys.authentication, encryption: keys.encryption };
}

/** Transport keys present and bank keys activated, or the refusal that says which is missing. */
function requireReadyKeys(ring: KeyringInternals): void {
  requireTransportKeys(ring);
  if (ring.bankKeysStatus() !== "activated") {
    throw refuse("bank_keys_not_activated", "the bank keys are not activated: fetch them (HPB) and activate them with the hashes from the bank's letter");
  }
}

// ---------------------------------------------------------------------------------------------
// The factory
// ---------------------------------------------------------------------------------------------

/** Builds the public `createClient` from real dependencies (called by `src/internal/wire.ts`). */
export const createClientFactory: CreateClientFactory = (deps: ClientDeps) =>
  function createClient<P extends Profile>(options: ClientOptions<P>): EbicsClient<P> {
    return buildClient(deps, options);
  };

function buildClient<P extends Profile>(deps: ClientDeps, options: ClientOptions<P>): EbicsClient<P> {
  if (!isObj(options)) throw invalid(["options: must be an object"]);

  // The profile first: a broken profile is `invalid_profile`, whatever else is wrong.
  const profile = deepFreeze(structuredClone(validateProfile(options.profile))) as P;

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
  if (!PROTOCOLS.includes(protocol)) issues.push('protocol: must be "H005" or "H004"');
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

  if (!profile.protocols.includes(protocol)) {
    throw refuse("protocol_not_in_profile", `the profile "${profile.id}" has no mappings for ${protocol} (it lists ${profile.protocols.join(", ")})`);
  }

  const hostCfg = Object.freeze({ url: host.url, hostId: host.hostId });
  const subscriberCfg = Object.freeze({
    partnerId: subscriber.partnerId,
    userId: subscriber.userId,
    ...(subscriber.systemId !== undefined && { systemId: subscriber.systemId }),
  });
  const binding = Object.freeze({ hostId: hostCfg.hostId, partnerId: subscriberCfg.partnerId, userId: subscriberCfg.userId });

  const keyring = options.keyring as InternalKeyring;
  const ring: KeyringInternals = keyringInternals(keyring);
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

  // Present for every protocol the profile lists (validateProfile checked it).
  const keyManagementForm: KeyOrderDataInput["form"] = profile.keyManagement[protocol] ?? (protocol === "H005" ? "x509-self-signed" : "rsa-key-value");
  const letterHashForm = profile.letter.hash[protocol] ?? "public-key";
  const quirks = Object.freeze([...(profile.quirks ?? [])]);

  const runner: TransactionRunner = deps.createTransactionRunner({
    host: hostCfg,
    subscriber: subscriberCfg,
    product,
    protocol,
    kit: deps.protocols[protocol],
    crypto: deps.crypto,
    transport,
    rng,
    clock,
    keyring: ring,
    unpacker: deps.unpacker,
    unpackLimits,
    quirks,
    emit,
  });

  // -------------------------------------------------------------------------------------------
  // Keyring persistence
  // -------------------------------------------------------------------------------------------

  /** Seals, hands the bytes to `onKeyringChange` and waits. `sent`: whether the bank already has it. */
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

  /** Binds the keyring to this subscriber if it is not yet; returns whether that changed it. */
  function bindIfNew(): boolean {
    if (ring.binding()) {
      ring.bind(binding); // same binding: no-op; another client's binding since: throws
      return false;
    }
    ring.bind(binding);
    return true;
  }

  /** Binding before an exchange: persisted before anything is sent. */
  async function ensureBound(): Promise<void> {
    if (bindIfNew()) await persist(false);
  }

  /**
   * The A006 key's public facts, for INI and the letter: the keyring's own key, or its external
   * one (VEU F3). `keys_missing` when there is neither.
   */
  function signaturePublicKey(): SubscriberKeyRecord | SignaturePublicKey {
    if (signatureKind(ring) === "external") {
      const ext = ring.externalSignatureKey?.() ?? null;
      if (!ext) throw refuse("keys_missing", "the keyring holds no signature key");
      return ext;
    }
    const keys = ring.subscriberKeys();
    if (!keys) throw refuse("keys_missing", "the keyring holds no subscriber keys: generate or import them first");
    return keys.signature;
  }

  /** VEU § 1.2: a keyring whose A006 key is external cannot upload. Checked before anything else. */
  function refuseExternalUpload(): void {
    if (signatureKind(ring) === "external") {
      throw refuse(
        "external_signature_key",
        "the keyring's A006 key is external: the library cannot sign an upload with it; orders are signed by the external signer and forwarded through ebicskit/veu",
      );
    }
  }

  function requireReady(): void {
    requireReadyKeys(ring);
  }

  function checkSignal(signal: unknown): void {
    if (signal === undefined) return;
    if (!(signal instanceof AbortSignal)) throw invalid(["signal: must be an AbortSignal"]);
    if (signal.aborted) throw refuse("aborted", "the operation was aborted before anything was sent");
  }

  // -------------------------------------------------------------------------------------------
  // Roles and specs
  // -------------------------------------------------------------------------------------------

  function resolveRole(role: unknown, direction: Direction): OrderSpec {
    if (typeof role !== "string" || !Object.hasOwn(profile.roles, role)) {
      throw refuse("unknown_role", `the profile "${profile.id}" has no role ${JSON.stringify(role)}`);
    }
    const spec: RoleSpec | undefined = profile.roles[role];
    if (!spec) throw refuse("unknown_role", `the profile "${profile.id}" has no role ${JSON.stringify(role)}`);
    if (spec.direction !== direction) {
      throw refuse("role_direction_mismatch", `the role "${role}" is a${spec.direction === "upload" ? "n upload" : " download"} role, not a${direction === "upload" ? "n upload" : " download"} role`);
    }
    const order = roleSpecFor(spec, protocol);
    if (!order) throw refuse("role_not_available", `the role "${role}" has no ${protocol} mapping in the profile "${profile.id}"`);
    return Object.freeze(order);
  }

  function checkSpec(spec: unknown, allowAdmin: boolean): OrderSpec {
    const problems = specIssues(spec, allowAdmin);
    if (problems.length > 0) throw invalid(problems);
    const s = spec as OrderSpec;
    if (s.kind === "btf" && protocol !== "H005") throw refuse("spec_protocol_mismatch", "a BTF spec needs protocol H005; this client speaks H004");
    if (s.kind === "orderType" && protocol !== "H004") throw refuse("spec_protocol_mismatch", "an order-type spec needs protocol H004; this client speaks H005");
    return copySpec(s);
  }

  function downloadParams(options: unknown): { range?: { from: string; to: string }; maxFiles: number; signal?: AbortSignal } {
    if (options === undefined) return { maxFiles: 100 };
    if (!isObj(options)) throw invalid(["options: must be an object"]);
    const problems: string[] = [];
    for (const k of Object.keys(options)) if (!["from", "to", "maxFiles", "signal"].includes(k)) problems.push(`options.${k}: unknown key`);
    const { from, to, maxFiles, signal } = options;
    let range: { from: string; to: string } | undefined;
    if (from !== undefined || to !== undefined) {
      if (from === undefined || to === undefined) problems.push("options: a date range needs both from and to");
      else if (checkIsoDate(from, "options.from", problems) && checkIsoDate(to, "options.to", problems)) {
        if (from > to) problems.push("options: from is after to");
        else range = { from, to };
      }
    }
    if (maxFiles !== undefined && !posInt(maxFiles)) problems.push("options.maxFiles: must be a positive integer");
    if (problems.length > 0) throw invalid(problems);
    checkSignal(signal);
    return {
      ...(range && { range }),
      maxFiles: (maxFiles as number | undefined) ?? (range ? 1 : 100),
      ...(signal !== undefined && { signal: signal as AbortSignal }),
    };
  }

  // -------------------------------------------------------------------------------------------
  // Downloads and uploads
  // -------------------------------------------------------------------------------------------

  function startDownload(order: () => OrderSpec, role: string | null, options: unknown): AsyncIterable<DownloadedFile> {
    return lazyIterable(async () => {
      const spec = order();
      const params = downloadParams(options);
      requireReady();
      await ensureBound();
      return runner.download({ order: spec, role, ...params });
    });
  }

  async function startUpload(spec: UploadSpec, data: unknown, options: unknown): Promise<UploadResult> {
    if (!(data instanceof Uint8Array)) throw refuse("invalid_order_data", "the order data must be a Uint8Array");
    if (data.length === 0) throw refuse("invalid_order_data", "the order data is empty");
    let fileName: string | undefined;
    let signal: AbortSignal | undefined;
    if (options !== undefined) {
      if (!isObj(options)) throw invalid(["options: must be an object"]);
      const problems: string[] = [];
      for (const k of Object.keys(options)) if (k !== "fileName" && k !== "signal") problems.push(`options.${k}: unknown key`);
      const fn = options.fileName;
      // eslint-disable-next-line no-control-regex -- control characters are refused
      if (fn !== undefined && (typeof fn !== "string" || fn.length === 0 || fn.length > 255 || /[\u0000-\u001f\u007f]/.test(fn))) {
        problems.push("options.fileName: must be 1–255 characters without control characters");
      }
      if (problems.length > 0) throw invalid(problems);
      checkSignal(options.signal);
      fileName = fn as string | undefined;
      signal = options.signal as AbortSignal | undefined;
    }
    requireReady();
    await ensureBound();
    // The caller's bytes, copied once: what is signed is what is sent, whatever the caller does next.
    const bytes = new Uint8Array(data);
    return runner.upload({
      order: spec,
      data: bytes,
      ...(fileName !== undefined && spec.kind === "btf" && { fileName }),
      ...(signal !== undefined && { signal }),
    });
  }

  // -------------------------------------------------------------------------------------------
  // info()
  // -------------------------------------------------------------------------------------------

  async function infoPart(type: InfoOrder): Promise<InfoPart<unknown>> {
    const order: OrderSpec = Object.freeze({ kind: "admin", type });
    const entry = deps.adminOrders.get(type);
    let it: AsyncIterator<DownloadedFile> | undefined;
    try {
      it = runner.download({ order, role: null, maxFiles: 1 })[Symbol.asyncIterator]();
      const r = await it.next();
      if (r.done) {
        return { ok: false, error: new FunctionalError("090005", "the bank delivered no data", { phase: "initialisation", order: type }) };
      }
      const file = r.value;
      let parsed: unknown;
      try {
        parsed = entry.parse(protocol, file.data);
      } catch (err) {
        await file.acknowledge(false).catch(() => undefined);
        return { ok: false, error: withSent(err, true) };
      }
      await file.acknowledge(true);
      return { ok: true, raw: file.data, parsed };
    } catch (err) {
      // The runner's errors carry their own `sent`; anything else after a request may have left.
      return { ok: false, error: err instanceof EbicsError ? err : withSent(err, true) };
    } finally {
      await it?.return?.().catch(() => undefined);
    }
  }

  async function info(options?: InfoOptions): Promise<BankInfo> {
    let include: readonly InfoOrder[] = INFO_ORDERS;
    if (options !== undefined) {
      if (!isObj(options)) throw invalid(["options: must be an object"]);
      for (const k of Object.keys(options)) if (k !== "include") throw invalid([`options.${k}: unknown key`]);
      if (options.include !== undefined) {
        const list = options.include as unknown;
        if (!Array.isArray(list) || list.length === 0 || list.some((x) => !INFO_ORDERS.includes(x as InfoOrder)) || new Set(list).size !== list.length) {
          throw invalid([`options.include: a non-empty list without repeats of ${INFO_ORDERS.join(", ")}`]);
        }
        include = INFO_ORDERS.filter((o) => (list as unknown[]).includes(o));
      }
    }
    requireReady();
    await ensureBound();
    const out: Record<string, InfoPart<unknown>> = {};
    for (const type of include) out[type] = await infoPart(type);
    return out;
  }

  // -------------------------------------------------------------------------------------------
  // versions()
  // -------------------------------------------------------------------------------------------

  async function versions(): Promise<VersionsResult> {
    const body = deps.keyManagement.hevRequest(hostCfg.hostId);
    const answer = await runner.exchange(body, "HEV");
    let supported;
    try {
      supported = deps.keyManagement.parseHevResponse(answer);
    } catch (err) {
      throw withSent(err, true);
    }
    return Object.freeze({
      supported: Object.freeze(supported.map((v) => Object.freeze({ protocol: v.protocol, version: v.version }))),
      clientProtocolSupported: supported.some((v) => v.protocol === protocol),
    });
  }

  // -------------------------------------------------------------------------------------------
  // keys.*
  // -------------------------------------------------------------------------------------------

  function hashOf(info: KeyInfo): string {
    return letterHashForm === "certificate" ? (info.certificateHash ?? info.publicKeyHash) : info.publicKeyHash;
  }

  function pendingView(keys: { authentication: BankKeyRecord; encryption: BankKeyRecord }): PendingBankKeys {
    const authentication = ring.keyInfo(keys.authentication);
    const encryption = ring.keyInfo(keys.encryption);
    return Object.freeze({
      hashes: Object.freeze({ authentication: hashOf(authentication), encryption: hashOf(encryption) }),
      authentication,
      encryption,
    });
  }

  function keyOrderInput(): KeyOrderDataInput {
    return { protocol, form: keyManagementForm, partnerId: subscriberCfg.partnerId, userId: subscriberCfg.userId, timestamp: clock.now() };
  }

  async function sendIni(): Promise<void> {
    signaturePublicKey();
    if (ring.initialisation().iniSentAt) throw refuse("already_initialised", "INI was already accepted by the bank");
    const data = iniOrderData();
    await ensureBound();
    await runner.sendKeyManagement("INI", data);
    ring.markIniSent(clock.now());
    await persist(true);
  }

  async function sendHia(): Promise<void> {
    const keys = requireTransportKeys(ring);
    if (ring.initialisation().hiaSentAt) throw refuse("already_initialised", "HIA was already accepted by the bank");
    const data = deps.keyManagement.hiaOrderData(keyOrderInput(), { authentication: keys.authentication, encryption: keys.encryption });
    await ensureBound();
    await runner.sendKeyManagement("HIA", data);
    ring.markHiaSent(clock.now());
    await persist(true);
  }

  /**
   * INI order data. The keyring's own key goes through `iniOrderData` as before (a version-1
   * keyring's INI is unchanged); an external key through `iniOrderDataFromPublicKey` (F3). A
   * key-management table without that member cannot serve an external key: refused, never routed
   * through the private-key path.
   */
  function iniOrderData(): Uint8Array {
    if (signatureKind(ring) !== "external") {
      const keys = ring.subscriberKeys();
      if (!keys) throw refuse("keys_missing", "the keyring holds no subscriber keys: generate or import them first");
      return deps.keyManagement.iniOrderData(keyOrderInput(), keys.signature);
    }
    const ext = ring.externalSignatureKey?.() ?? null;
    if (!ext) throw refuse("keys_missing", "the keyring holds no signature key");
    const km = deps.keyManagement;
    if (!km.iniOrderDataFromPublicKey) throw refuse("keys_missing", "INI from an external signature key is not available in this build");
    return km.iniOrderDataFromPublicKey(keyOrderInput(), ext);
  }

  function letterKey(role: SubscriberKeyRole, rec: SubscriberKeyRecord | SignaturePublicKey): LetterKey {
    const { modulus, exponent } = deps.crypto.publicComponents(rec.publicKey);
    return Object.freeze({
      role,
      info: ring.keyInfo(rec),
      exponentHex: upperHex(exponent),
      modulusHex: upperHex(modulus),
      certificatePem: rec.certificate ? pem(rec.certificate) : null,
    });
  }

  const keys: KeysApi = Object.freeze({
    state: (): KeyringState => keyring.state,

    async generate(opts?: GenerateKeysOptions): Promise<KeyringState> {
      if (opts !== undefined && !isObj(opts)) throw invalid(["options: must be an object"]);
      const o: GenerateKeysOptions = opts ?? {};
      for (const k of Object.keys(o)) if (!["bits", "certificates", "subject", "validityDays"].includes(k)) throw invalid([`options.${k}: unknown key`]);
      if (signatureKind(ring) !== "none") throw refuse("keys_exist", "the keyring already holds subscriber keys");
      if (o.certificates !== undefined && typeof o.certificates !== "boolean") throw invalid(["options.certificates: must be a boolean"]);
      const certificates = o.certificates ?? (keyManagementForm === "x509-self-signed" || keyManagementForm === "x509");
      const generated = await deps.keyStore.generateSubscriberKeys({
        bits: o.bits ?? 3072,
        certificates,
        subject: o.subject ?? { commonName: subscriberCfg.userId },
        validityDays: o.validityDays ?? 1826,
      });
      ring.setSubscriberKeys(generated);
      bindIfNew();
      await persist(false);
      return keyring.state;
    },

    sendIni,
    sendHia,

    async sendIniHia(): Promise<void> {
      signaturePublicKey();
      requireTransportKeys(ring);
      const init = ring.initialisation();
      if (init.iniSentAt && init.hiaSentAt) throw refuse("already_initialised", "INI and HIA were already accepted by the bank");
      if (!init.iniSentAt) await sendIni();
      if (!ring.initialisation().hiaSentAt) {
        try {
          await sendHia();
        } catch (err) {
          // INI went to the bank in this call: whatever happened to HIA, something was sent.
          throw init.iniSentAt ? err : withSent(err, true);
        }
      }
    },

    async letter(opts: LetterOptions): Promise<Letter> {
      if (!isObj(opts)) throw invalid(["options: must be an object with lang"]);
      const lang = opts.lang;
      if (!profile.letter.langs.includes(lang)) {
        throw refuse("letter_language", `the profile "${profile.id}" offers the letter in ${profile.letter.langs.join(", ")}, not ${JSON.stringify(lang)}`);
      }
      const signature = signaturePublicKey();
      const k = requireTransportKeys(ring);
      return deps.letter.render({
        lang,
        protocol,
        hashForm: letterHashForm,
        host: hostCfg,
        subscriber: subscriberCfg,
        keys: {
          signature: letterKey("signature", signature),
          authentication: letterKey("authentication", k.authentication),
          encryption: letterKey("encryption", k.encryption),
        },
        date: clock.now(),
      });
    },

    async fetchBankKeys(): Promise<PendingBankKeys> {
      requireTransportKeys(ring);
      await ensureBound();
      const data = await runner.fetchHpb();
      let view: PendingBankKeys;
      try {
        const hpb = deps.keyManagement.parseHpbOrderData(protocol, data);
        const set = {
          authentication: { version: "X002" as const, publicKey: hpb.authentication.publicKey, certificate: hpb.authentication.certificate },
          encryption: { version: "E002" as const, publicKey: hpb.encryption.publicKey, certificate: hpb.encryption.certificate },
        };
        ring.setPendingBankKeys(set, clock.now());
        view = pendingView(ring.pendingBankKeys() ?? set);
      } catch (err) {
        throw withSent(err, true);
      }
      await persist(true);
      return view;
    },

    pendingBankKeyHashes(): BankKeyHashes | null {
      const pending = ring.pendingBankKeys();
      return pending ? pendingView(pending).hashes : null;
    },

    async activateBankKeys(typed: BankKeyHashes): Promise<KeyringState> {
      if (!isObj(typed) || typeof typed.authentication !== "string" || typeof typed.encryption !== "string") {
        throw invalid(["typed: must be { authentication, encryption } hash strings from the bank's letter"]);
      }
      ring.activateBankKeys({ authentication: typed.authentication, encryption: typed.encryption }, letterHashForm, clock.now());
      bindIfNew();
      await persist(false);
      return keyring.state;
    },
  });

  // -------------------------------------------------------------------------------------------
  // The client
  // -------------------------------------------------------------------------------------------

  const client: EbicsClient<P> = {
    protocol,
    profile,
    keys,
    versions,
    info,
    download: (role, opts) => startDownload(() => resolveRole(role, "download"), role, opts),
    downloadRaw: (spec, opts) => startDownload(() => checkSpec(spec, true), null, opts),
    // VEU § 1.2: the external-key refusal comes before the role / spec checks too.
    upload: async (role, data, opts) => (refuseExternalUpload(), startUpload(resolveRole(role, "upload") as UploadSpec, data, opts)),
    uploadRaw: async (spec, data, opts) => (refuseExternalUpload(), startUpload(checkSpec(spec, false) as UploadSpec, data, opts)),
  };
  return Object.freeze(client);
}
