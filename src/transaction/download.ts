/**
 * Package O — the download state machine: initialisation → transfer × (n − 1) → receipt, one
 * transaction per file, with the receipt as the CALLER's act ({@link DownloadedFile.acknowledge}).
 *
 * Written from the EBICS specification (H005 / H004 "download transactions", segmentation of the
 * order data, the receipt phase) and the contracts in `src/internal/contracts.ts`; not adapted
 * from another implementation. The transaction cases of `@kage0x3b/ebics-client` (MIT) served as
 * the test checklist (see `transaction.test.ts`).
 *
 * Per file:
 *
 * 1. **Initialisation.** `090005` (no data) ends the iteration — not an error. Otherwise the
 *    answer must name a transaction, carry segment 1 with the encrypted transaction key, and say
 *    how many segments follow (`NumSegments`; absent only with the `segment-count-absent` quirk).
 *    The key digest (`EncryptionPubKeyDigest`) must name the subscriber's own encryption key.
 * 2. **Transfer** of segments 2 … n, strictly in order. Each answer is verified by the reader
 *    (bank signature, transaction, segment number); the runner checks the `lastSegment` flag
 *    against `NumSegments` (early or missing last flag is `segment_mismatch`).
 *    The joined text is bounded before it is fetched: a `NumSegments` that, at segment 1's
 *    length, could not fit {@link maxOrderDataChars} is refused at initialisation, and the running
 *    total is checked as each segment arrives (`decompression_failed`, the code the inflate limit
 *    would give once everything was fetched). Only the texts without XML whitespace are kept.
 * 3. **Decoding once.** The segments' base64 TEXTS are joined ({@link joinOrderDataSegments}) and
 *    decoded once — a bank may cut the text anywhere — then the transaction key is decrypted, the
 *    order data decrypted and decompressed (bounded by `unpackLimits.maxTotalBytes`) and unpacked.
 * 4. **The file is yielded unacknowledged.** The caller stores it and calls `acknowledge(true)`
 *    (or `false`). The library sends a receipt on its own only to answer negatively: when the
 *    caller abandons the iterator with the file unacknowledged, asks for the next file without
 *    acknowledging, or aborts.
 *
 * When a file's transaction fails after the bank assigned its ID — an answer that cannot be
 * trusted or used, a transport failure, an abort — the runner sends a NEGATIVE receipt (best
 * effort, without the abort signal) so the bank keeps the data, then throws the original error.
 * It never sends a positive receipt by itself, and none at all after a bank error (technical or
 * business return code): the bank has ended or refused the transaction then.
 */
import { ClientError, FunctionalError, TechnicalError, VerificationError } from "../errors.js";
import {
  joinOrderDataSegments,
  orderLabel,
  type SubscriberKeyRecord,
  type TransactionDeps,
  type TransactionOrder,
  type TransactionResponse,
  type RunDownloadParams,
} from "../internal/contracts.js";
import type { ContainerType, DownloadedFile, FileMember, ReceiptResult } from "../types.js";
import { Operation, inContext, step, toHex, type OperationDeps, type StepContext } from "./operation.js";

/** "No download data available": the end of the iteration, not an error. */
export const NO_DATA = "090005";
/** The receipt answers: postprocessing done (positive) / skipped (negative). */
const RECEIPT_CODES: readonly string[] = ["011000", "011001"];
/**
 * Upper bound on segments when the bank does not say how many (`segment-count-absent`): with
 * 1 MiB segments far beyond any order a bank delivers, and it stops a bank that never sets
 * `lastSegment` from keeping the client in a loop.
 */
const MAX_SEGMENTS_UNANNOUNCED = 100_000;
const XML_SPACE = /[\t\n\r ]+/g;

/**
 * The most base64 characters of order data that can inflate to at most `maxTotalBytes`, with
 * room to spare: compressed data is at most 1/8 larger than its input plus a constant (fixed
 * Huffman codes on incompressible bytes; zlib's own bound is far smaller), encryption adds one
 * padding block, base64 adds a third. Anything longer cannot be a download this client would
 * accept, so it is refused before it is fetched and kept in memory.
 */
export function maxOrderDataChars(maxTotalBytes: number): number {
  const compressed = maxTotalBytes + Math.ceil(maxTotalBytes / 8) + 1024;
  const encrypted = compressed + 16;
  return 4 * Math.ceil(encrypted / 3);
}

/** The receipt bookkeeping of one yielded file (also of one VEU download, `./veu.ts`). */
export interface FileState {
  readonly transactionId: string;
  /** `true` once a receipt was started for it (by the caller or by the runner). */
  consumed: boolean;
  /** The receipt in flight, if any. */
  pending: Promise<unknown> | null;
  /** What was sent and answered, once it was. */
  result: ReceiptResult | null;
}

/** Runs downloads for one client. */
export function runDownload(deps: TransactionDeps, params: RunDownloadParams): AsyncIterable<DownloadedFile> {
  const label = orderLabel(params.order, "download");
  const op = new Operation(deps, label, params.signal);
  return iterate(op, params);
}

async function* iterate(op: Operation, params: RunDownloadParams): AsyncGenerator<DownloadedFile, void, undefined> {
  let current: FileState | null = null;
  try {
    for (let n = 0; n < params.maxFiles; n++) {
      const fetched = await op.guard(() => fetchFile(op, params));
      if (!fetched) return;
      current = fetched.state;
      yield fetched.file;

      // The caller asked for the next file (or the loop ended at maxFiles and asked once more).
      const state: FileState = fetched.state;
      if (state.pending) await state.pending.catch(() => undefined);
      if (op.signal?.aborted && !state.consumed) {
        await negativeReceipt(op, state);
        throw op.abortError({ phase: "receipt", order: op.order, transactionId: state.transactionId });
      }
      if (!state.consumed) {
        await negativeReceipt(op, state);
        throw op.raise(
          new ClientError("unacknowledged_file", "the next file was requested before this one was acknowledged; it was answered with a negative receipt", {
            sent: true,
            phase: "receipt",
            order: op.order,
            transactionId: state.transactionId,
          }),
        );
      }
      // A negative acknowledgement ends the iteration (the bank would deliver the same file again);
      // so does a receipt that failed (the caller saw its error from acknowledge).
      if (state.result?.positive !== true) return;
    }
  } finally {
    // Abandoned (break / return / throw in the caller's loop) with the file unacknowledged.
    if (current && !current.consumed) await negativeReceipt(op, current);
    else if (current?.pending) await current.pending.catch(() => undefined);
  }
}

/** One transaction: the yielded file and its receipt state, or `null` when the bank has no data. */
async function fetchFile(op: Operation, params: RunDownloadParams): Promise<{ file: DownloadedFile; state: FileState } | null> {
  const { deps } = op;
  const initCtx: StepContext = { phase: "initialisation", order: op.order };
  op.checkAbort(initCtx);
  // X002 / E002 only: a keyring with an external signature key downloads too (F3).
  const keys = op.transportKeys();
  const bankKeys = op.bankKeys();
  const request = deps.kit.request.downloadInit(op.requestContext(keys.authentication, bankKeys), {
    order: params.order,
    ...(params.range && { range: params.range }),
  });
  const init = op.read(await op.post(request, initCtx), { phase: "initialisation", acceptCodes: [NO_DATA] });
  if (init.technical.code === NO_DATA || init.business?.code === NO_DATA) return null;

  const transactionId = init.transactionId;
  if (transactionId === null) throw new VerificationError("unexpected_transaction", "the bank started a download without a transaction ID", initCtx);
  const txCtx: StepContext = { ...initCtx, transactionId };

  try {
    if (init.encryptionKeyDigest !== null && !isOwnKey(op, keys.encryption, init.encryptionKeyDigest)) {
      throw new VerificationError("bank_key_unknown", "the bank encrypted the order data for an encryption key this keyring does not hold", txCtx);
    }
    const { texts, segments } = await transferSegments(op, init, transactionId, keys.authentication, deps.unpackLimits.maxTotalBytes);
    const ctx: StepContext = { ...txCtx, phase: "transfer" };
    const encryptedKey = init.encryptedTransactionKey;
    if (encryptedKey === null) throw new VerificationError("malformed_response", "the first segment carries no transaction key", txCtx);
    const data = step(ctx, () => {
      const joined = joinOrderDataSegments(texts, ctx);
      const transactionKey = deps.crypto.decryptTransactionKey(keys.encryption.privateKey, encryptedKey);
      return deps.crypto.inflate(deps.crypto.decryptOrderData(transactionKey, joined), deps.unpackLimits.maxTotalBytes);
    });
    const members: FileMember[] = step(ctx, () => deps.unpacker.unpack(data, containerOf(params.order), deps.unpackLimits, fallbackName(params.order, transactionId)));

    const fileState: FileState = { transactionId, consumed: false, pending: null, result: null };
    const file: DownloadedFile = {
      role: params.role,
      spec: params.order,
      transactionId,
      orderId: init.orderId,
      segments,
      data,
      sha256: toHex(deps.crypto.sha256(data)),
      members,
      get acknowledged() {
        return fileState.result;
      },
      acknowledge: (positive: boolean) => acknowledge(op, fileState, positive),
    };
    return { file, state: fileState };
  } catch (e) {
    // The transaction is open at the bank: ask it to keep the data, unless the bank itself ended it.
    if (!(e instanceof TechnicalError || e instanceof FunctionalError)) {
      await negativeReceipt(op, { transactionId, consumed: false, pending: null, result: null });
    }
    throw inContext(e, txCtx);
  }
}

/** Whether `digest` names `key`: its certificate hash (EBICS 3.0) or its public-key hash. */
export function isOwnKey(op: Operation<OperationDeps>, key: SubscriberKeyRecord, digest: Uint8Array): boolean {
  const { crypto } = op.deps;
  const candidates = [crypto.publicKeyHash(key.publicKey), ...(key.certificate ? [crypto.certificateHash(key.certificate)] : [])];
  return candidates.some((c) => Buffer.from(c).equals(Buffer.from(digest)));
}

/**
 * Segment 1 is in the initialisation answer; fetches 2 … n. Returns the base64 texts in order.
 * `limit` is the most bytes the order data may inflate to (see {@link maxOrderDataChars}).
 */
export async function transferSegments(
  op: Operation<OperationDeps>,
  init: TransactionResponse,
  transactionId: string,
  authenticationKey: SubscriberKeyRecord,
  limit: number,
): Promise<{ texts: string[]; segments: number }> {
  const initCtx: StepContext = { phase: "initialisation", order: op.order, transactionId, segment: 1 };
  if (init.segmentNumber !== 1 || init.segmentBase64 === null) {
    throw new VerificationError("segment_mismatch", `the initialisation answer does not carry segment 1 of the order data`, initCtx);
  }
  const announced = init.numSegments;
  if (announced === null && !op.deps.quirks.includes("segment-count-absent")) {
    throw new VerificationError("malformed_response", "the initialisation answer does not say how many segments there are (NumSegments)", initCtx);
  }
  const isLast = (r: TransactionResponse, n: number, ctx: StepContext): boolean => {
    const flag = r.lastSegment;
    if (announced !== null) {
      if (flag === true && n < announced) throw new VerificationError("segment_mismatch", `segment ${n} of ${announced} is flagged as the last`, ctx);
      if (n === announced && flag === false) throw new VerificationError("segment_mismatch", `segment ${n} of ${announced} is not flagged as the last`, ctx);
      return n === announced;
    }
    if (flag === null) throw new VerificationError("malformed_response", `segment ${n} does not say whether it is the last`, ctx);
    return flag;
  };

  const maxChars = maxOrderDataChars(limit);
  const tooLarge = (what: string, ctx: StepContext): VerificationError =>
    new VerificationError("decompression_failed", `${what}: more than ${maxChars} characters of order data cannot stay within the limit of ${limit} bytes`, ctx);

  const first = init.segmentBase64.replace(XML_SPACE, "");
  // Every segment but the last is cut at the same length (the spec's segment size), so the count
  // announced at segment 1's length says how large the order data will be.
  if (announced !== null && (announced > maxChars + 1 || (announced - 1) * first.length > maxChars)) {
    throw tooLarge(`the bank announces ${announced} segments of ${first.length} characters`, initCtx);
  }
  if (first.length > maxChars) throw tooLarge("segment 1 alone is too large", initCtx);
  const texts = [first];
  let total = first.length;
  let n = 1;
  let last = isLast(init, 1, initCtx);
  while (!last) {
    n++;
    const ctx: StepContext = { phase: "transfer", order: op.order, transactionId, segment: n };
    if (announced === null && n > MAX_SEGMENTS_UNANNOUNCED) {
      throw new VerificationError("segment_mismatch", `no segment was flagged as the last within ${MAX_SEGMENTS_UNANNOUNCED}`, ctx);
    }
    op.checkAbort(ctx);
    const body = op.deps.kit.request.transfer(op.requestContext(authenticationKey, op.bankKeys()), "download", {
      transactionId,
      segmentNumber: n,
      lastSegment: announced !== null && n === announced,
    });
    const r = op.read(await op.post(body, ctx), { phase: "transfer", transactionId, segmentNumber: n });
    if (r.segmentNumber !== n) throw new VerificationError("segment_mismatch", `the answer does not carry segment ${n}`, ctx);
    if (r.segmentBase64 === null) throw new VerificationError("malformed_response", `the answer for segment ${n} carries no order data`, ctx);
    const text = r.segmentBase64.replace(XML_SPACE, "");
    total += text.length;
    if (total > maxChars) throw tooLarge(`the order data passes ${maxChars} characters at segment ${n}`, ctx);
    texts.push(text);
    last = isLast(r, n, ctx);
  }
  return { texts, segments: n };
}

/**
 * The caller's receipt. Once per file; a second call — or one after the runner answered the file
 * negatively — is `already_acknowledged`. An abort before the receipt is sent refuses it and
 * leaves the file to the runner's negative receipt.
 */
function acknowledge(op: Operation, state: FileState, positive: boolean): Promise<ReceiptResult> {
  const ctx: StepContext = { phase: "receipt", order: op.order, transactionId: state.transactionId };
  if (state.consumed) {
    return Promise.reject(new ClientError("already_acknowledged", "this file was already acknowledged", { ...ctx, sent: true }));
  }
  if (op.signal?.aborted) return Promise.reject(op.abortError(ctx));
  state.consumed = true;
  const p = op.guard(() => sendReceipt(op, state, positive, true));
  state.pending = p;
  return p;
}

/** Sends a receipt and records its result. */
export async function sendReceipt(op: Operation<OperationDeps>, state: FileState, positive: boolean, useSignal: boolean): Promise<ReceiptResult> {
  const ctx: StepContext = { phase: "receipt", order: op.order, transactionId: state.transactionId };
  if (useSignal) op.checkAbort(ctx);
  const keys = op.transportKeys();
  const body = op.deps.kit.request.receipt(op.requestContext(keys.authentication, op.bankKeys()), state.transactionId, positive);
  const r = op.read(await op.post(body, ctx, useSignal), { phase: "receipt", transactionId: state.transactionId, acceptCodes: RECEIPT_CODES });
  const returnCode = r.technical.code === "000000" && r.business && r.business.code !== "000000" ? r.business.code : r.technical.code;
  const result: ReceiptResult = { positive, returnCode };
  state.result = result;
  op.deps.emit({ type: "receipt", order: op.order, transactionId: state.transactionId, positive });
  return result;
}

/** A negative receipt the runner sends on its own. Best effort: its failure is swallowed. */
export async function negativeReceipt(op: Operation<OperationDeps>, state: FileState): Promise<void> {
  state.consumed = true;
  try {
    await sendReceipt(op, state, false, false);
  } catch {
    // The original outcome is what the caller needs; without a positive receipt the bank keeps
    // the data anyway.
  }
}

/** The container to unpack: the BTF's `Container`, else "auto" (ZIP only if it looks like one). */
function containerOf(order: TransactionOrder): ContainerType | "auto" {
  return order.kind === "btf" ? (order.container ?? "auto") : "auto";
}

/** A member name for order data without a container: the order and the transaction. */
function fallbackName(order: TransactionOrder, transactionId: string): string {
  const base =
    order.kind === "btf" ? [order.service, order.scope, order.option, order.msgName].filter((p) => p !== undefined && p !== "").join("_") : order.kind === "admin" ? order.type : order.orderType;
  return `${base}_${transactionId}`;
}
