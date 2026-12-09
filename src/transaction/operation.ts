/**
 * Package O — one operation (a download, an upload, one key-management exchange) and the `sent`
 * line it draws. Every request of the operation goes through {@link Operation.post}; every error
 * that leaves the operation goes through {@link Operation.raise}.
 *
 * The rule (`errors.ts`): `sent: false` is a promise that no byte of ANY request of the operation
 * left the process. Once one request may have reached the bank — the transport returned a
 * response, or failed saying `sent: true` — every later error of the operation says `sent: true`
 * ({@link withSent}), whatever the failing step itself would say.
 *
 * Written from the EBICS specification (transaction phases) and this library's contracts; not
 * adapted from another implementation.
 */
import { ClientError, EbicsError, TransportError, VerificationError, type ErrorContext } from "../errors.js";
import {
  NONCE_BYTES,
  withSent,
  type ActivatedBankKeySet,
  type RequestContext,
  type ResponseExpectation,
  type SubscriberKeyRecord,
  type SubscriberKeySet,
  type TransactionDeps,
  type TransactionResponse,
  type TransportKeySet,
  type VeuCrypto,
  type VeuProtocolKit,
} from "../internal/contracts.js";
import type { TransactionPhase } from "../types.js";

/** Error context of one step: the phase is always known here. */
export type StepContext = ErrorContext & { readonly phase: TransactionPhase };

const CONTENT_TYPE = "text/xml; charset=UTF-8";

/**
 * What an operation needs from its dependencies: {@link TransactionDeps} with the A006 signing
 * members optional — the VEU runner's deps (`VeuTransactionDeps`, no `signA006`, no
 * `userSignature`) are one, the core runner's are another. Only uploads (`./upload.ts`, which
 * types its operation with the full {@link TransactionDeps}) reach a signing member.
 */
export type OperationDeps = Omit<TransactionDeps, "crypto" | "kit"> & { readonly crypto: VeuCrypto; readonly kit: VeuProtocolKit };

/** One operation: tracks whether anything may have been sent and wraps the deps' collaborators. */
export class Operation<D extends OperationDeps = TransactionDeps> {
  /** Whether any request of this operation may have reached the bank. Only ever goes to `true`. */
  private sentAny = false;

  constructor(
    readonly deps: D,
    /** The order label for events and errors. */
    readonly order: string,
    readonly signal?: AbortSignal,
  ) {}

  /** See the class doc. */
  get sent(): boolean {
    return this.sentAny;
  }

  /**
   * The error to throw for `err` in this operation: `sent` raised to `true` once anything was sent
   * (a foreign throw then becomes a `TransportError`); before that, the error as it is.
   */
  raise(err: unknown): unknown {
    return this.sentAny ? withSent(err, true) : err;
  }

  /** Runs `fn` and raises whatever it throws through {@link Operation.raise}. */
  async guard<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      throw this.raise(e);
    }
  }

  /** The error for an abort at `ctx`: a local refusal before anything was sent, else a transport abort. */
  abortError(ctx: StepContext): EbicsError {
    if (!this.sentAny) return new ClientError("aborted", "the operation was aborted before anything was sent", { ...ctx, phase: "local", sent: false });
    return new TransportError("aborted", "the operation was aborted after a request had been sent", true, ctx);
  }

  /** Throws {@link Operation.abortError} if the operation's signal fired. */
  checkAbort(ctx: StepContext): void {
    if (this.signal?.aborted) throw this.abortError(ctx);
  }

  /**
   * The subscriber's keys including the private A006 key, or `keys_missing` (sent as far as this
   * operation got). **Uploads only**: `null` for a keyring whose signature key is external, which
   * is the backstop behind `external_signature_key` (veu-plan § 1.2). Every other path uses
   * {@link Operation.transportKeys}.
   */
  subscriberKeys(): SubscriberKeySet {
    const keys = this.deps.keyring.subscriberKeys();
    if (!keys) throw new ClientError("keys_missing", "the keyring holds no subscriber keys; generate or import them first", { sent: this.sentAny, order: this.order });
    return keys;
  }

  /**
   * The subscriber's X002 and E002 keys, whatever its signature key (own or external), or
   * `keys_missing` (sent as far as this operation got). A keyring that does not offer
   * `transportKeys` is treated as holding none: there is no fallback to the accessor that returns
   * the private A006 key.
   */
  transportKeys(): TransportKeySet {
    const keys = this.deps.keyring.transportKeys?.() ?? null;
    if (!keys) throw new ClientError("keys_missing", "the keyring holds no subscriber keys; generate or import them first", { sent: this.sentAny, order: this.order });
    return keys;
  }

  /** The activated bank keys; the key store throws `bank_keys_not_activated` otherwise. */
  bankKeys(): ActivatedBankKeySet {
    return this.deps.keyring.activatedBankKeys();
  }

  /** A fresh request context: new nonce, the clock's time, and the given keys. */
  requestContext(authenticationKey?: SubscriberKeyRecord, bankKeys?: ActivatedBankKeySet): RequestContext {
    const { deps } = this;
    const nonce = deps.rng.randomBytes(NONCE_BYTES);
    if (nonce.length !== NONCE_BYTES) throw new Error(`rng returned ${nonce.length} bytes, ${NONCE_BYTES} asked`);
    return {
      hostId: deps.host.hostId,
      partnerId: deps.subscriber.partnerId,
      userId: deps.subscriber.userId,
      ...(deps.subscriber.systemId !== undefined && { systemId: deps.subscriber.systemId }),
      product: deps.product,
      nonce,
      timestamp: deps.clock.now(),
      ...(authenticationKey && { authenticationKey }),
      ...(bankKeys && { bankKeys }),
    };
  }

  /**
   * Posts one request and returns the HTTP body. Emits the `request` event first. A transport
   * failure keeps the transport's own `sent` (raised if this operation already sent something);
   * any status but 200 is `TransportError` `http_status`, `sent: true`.
   *
   * `useSignal: false` posts without the operation's signal — for the negative receipt that
   * answers an abort, which must still go out.
   */
  async post(body: Uint8Array, ctx: StepContext, useSignal = true): Promise<Uint8Array> {
    const signal = useSignal ? this.signal : undefined;
    if (signal?.aborted) throw this.abortError(ctx);
    this.deps.emit({ type: "request", order: this.order, phase: ctx.phase, ...(ctx.segment !== undefined && { segment: ctx.segment }) });
    let response;
    try {
      response = await this.deps.transport.post({ url: this.deps.host.url, body, headers: { "content-type": CONTENT_TYPE }, ...(signal && { signal }) });
    } catch (e) {
      const err = transportFailure(e, ctx);
      if (err.sent) this.sentAny = true;
      throw this.raise(err);
    }
    this.sentAny = true;
    if (response.status !== 200) {
      throw new TransportError("http_status", `the bank answered HTTP ${response.status}`, true, { ...ctx, httpStatus: response.status });
    }
    return response.body;
  }

  /** Reads (and verifies) a transaction response, then emits the `response` event. */
  read(body: Uint8Array, expect: Omit<ResponseExpectation, "order" | "quirks">): TransactionResponse {
    const r = this.deps.kit.response.readTransaction(body, { ...expect, order: this.order, quirks: this.deps.quirks }, this.bankKeys());
    this.emitResponse(expect.phase, r.technical.code, r.business?.code, r.transactionId ?? expect.transactionId);
    return r;
  }

  /** Emits a `response` event. */
  emitResponse(phase: TransactionPhase, technicalCode: string, businessCode?: string, transactionId?: string | null): void {
    this.deps.emit({
      type: "response",
      order: this.order,
      phase,
      technicalCode,
      ...(businessCode !== undefined && { businessCode }),
      ...(transactionId !== undefined && transactionId !== null && { transactionId }),
    });
  }
}

/**
 * The error for something a transport threw: a `TransportError` gets the step's context if it
 * has none (its `sent` is kept); another `EbicsError` passes; anything else is
 * `transport_failed`, `sent: true` (the transport contract: when in doubt, the bank may have it).
 */
function transportFailure(e: unknown, ctx: StepContext): EbicsError {
  if (e instanceof TransportError) {
    if (e.phase !== "local") return e;
    return new TransportError(e.code, e.message, e.sent, { ...ctx, ...(e.httpStatus !== undefined && { httpStatus: e.httpStatus }), cause: e });
  }
  if (e instanceof EbicsError) return e;
  const what = e instanceof Error ? e.name : typeof e;
  return new TransportError("transport_failed", `the transport failed (${what})`, true, { ...ctx, cause: e });
}

/**
 * A `VerificationError` from a local step (decryption, decompression, unpacking, base64 join) with
 * the step's context added; other errors pass unchanged.
 */
export function inContext(e: unknown, ctx: StepContext): unknown {
  if (e instanceof VerificationError && e.phase === "local") return new VerificationError(e.code, e.message, { ...ctx, cause: e });
  return e;
}

/** Runs a local step whose failures are bank-data failures, adding the step's context to them. */
export function step<T>(ctx: StepContext, fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    throw inContext(e, ctx);
  }
}

/** Lower-case hex. */
export const toHex = (bytes: Uint8Array): string => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
