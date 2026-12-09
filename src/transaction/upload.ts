/**
 * Package O — the upload state machine: initialisation → transfer × n, with an A006 transport
 * signature.
 *
 * Written from the EBICS specification (H005 / H004 "upload transactions", "segmentation of the
 * order data", E002 encryption) and the contracts in `src/internal/contracts.ts`; not adapted from
 * another implementation. The transaction cases of `@kage0x3b/ebics-client` (MIT) served as the
 * test checklist (see `transaction.test.ts`).
 *
 * The order of operations is the specification's: the WHOLE order data is compressed (zlib) and
 * encrypted (AES-128-CBC under one fresh transaction key) once, and the ciphertext is then split
 * into segments. A segment is therefore not a compressed or encrypted unit of its own; only the
 * bank's join of all segments decrypts and inflates. (`ebics-client-php` chunks the plain order
 * data per segment instead; this library does not follow it there.)
 *
 * Every segment but the last holds exactly {@link MAX_SEGMENT_BYTES} × 3 / 4 bytes of ciphertext,
 * a multiple of 3, so its base64 text is exactly 1 MiB with no padding, and the texts concatenate
 * to the base64 of the whole ciphertext (`MAX_SEGMENT_BYTES` in the contracts).
 *
 * `sent`: `false` only while nothing has reached the transport, or the transport is certain the
 * initialisation never left the process. From then on every failure says `sent: true` — the bank
 * may hold the order, and it must not be blindly retried.
 */
import { ClientError, VerificationError } from "../errors.js";
import { MAX_SEGMENT_BYTES, TRANSACTION_KEY_BYTES, orderLabel, orderSignatureDigest, type RunUploadParams, type TransactionDeps } from "../internal/contracts.js";
import type { UploadResult } from "../types.js";
import { Operation, toHex, type StepContext } from "./operation.js";

/** Bytes of ciphertext per segment: 1 MiB of base64 text. A multiple of 3. */
export const UPLOAD_SEGMENT_BYTES = (MAX_SEGMENT_BYTES / 4) * 3;

/** Splits `bytes` into slices of at most `size` bytes; never zero slices. */
export function splitSegments(bytes: Uint8Array, size: number = UPLOAD_SEGMENT_BYTES): Uint8Array[] {
  if (!Number.isInteger(size) || size < 3 || size % 3 !== 0) throw new Error("segment size must be a positive multiple of 3 bytes");
  const out: Uint8Array[] = [];
  for (let at = 0; at < bytes.length; at += size) out.push(bytes.subarray(at, Math.min(at + size, bytes.length)));
  if (out.length === 0) out.push(bytes.subarray(0, 0));
  return out;
}

/** Runs one upload. */
export function runUpload(deps: TransactionDeps, params: RunUploadParams): Promise<UploadResult> {
  const op = new Operation(deps, orderLabel(params.order, "upload"), params.signal);
  return op.guard(() => upload(op, params));
}

async function upload(op: Operation, params: RunUploadParams): Promise<UploadResult> {
  const { deps } = op;
  const local: StepContext = { phase: "local", order: op.order };
  const data: unknown = params.data;
  if (!(data instanceof Uint8Array) || data.length === 0) {
    throw new ClientError("invalid_order_data", "the order data to upload is empty", { ...local, sent: false });
  }
  op.checkAbort(local);
  const keys = op.subscriberKeys();
  const bankKeys = op.bankKeys();

  // The user signature (A006, class "transport"): signs the ES hash of the order data, which
  // leaves out CR, LF and Ctrl-Z (EBICS 3.0 §14); the bytes uploaded are the order data unchanged.
  const userSignature = deps.kit.userSignature.build({
    orderData: data,
    signatureKey: keys.signature,
    partnerId: deps.subscriber.partnerId,
    userId: deps.subscriber.userId,
    signatureClass: "transport",
  });

  // One transaction key per upload; the whole order data compressed and encrypted once, then split.
  const transactionKey = deps.rng.randomBytes(TRANSACTION_KEY_BYTES);
  if (transactionKey.length !== TRANSACTION_KEY_BYTES) throw new Error(`rng returned ${transactionKey.length} bytes, ${TRANSACTION_KEY_BYTES} asked`);
  const encryptedUserSignature = deps.crypto.encryptOrderData(transactionKey, deps.crypto.deflate(userSignature));
  const encryptedOrderData = deps.crypto.encryptOrderData(transactionKey, deps.crypto.deflate(data));
  const encryptedTransactionKey = deps.crypto.encryptTransactionKey(bankKeys.encryption.publicKey, transactionKey);
  const segments = splitSegments(encryptedOrderData);
  // DataDigest is "the hash value of the order data that has been signed": the same ES hash.
  const dataDigest = orderSignatureDigest(deps.crypto, data);

  // Initialisation.
  const initCtx: StepContext = { phase: "initialisation", order: op.order };
  const initBody = deps.kit.request.uploadInit(op.requestContext(keys.authentication, bankKeys), {
    order: params.order,
    encryptedUserSignature,
    encryptedTransactionKey,
    numSegments: segments.length,
    dataDigest,
    ...(params.fileName !== undefined && { fileName: params.fileName }),
  });
  const init = op.read(await op.post(initBody, initCtx), { phase: "initialisation" });
  const transactionId = init.transactionId;
  if (transactionId === null) throw new VerificationError("unexpected_transaction", "the bank started the upload without a transaction ID", initCtx);
  let orderId = init.orderId;
  let last = init;

  // Transfer, strictly in order; the first refused segment ends the upload.
  for (let i = 0; i < segments.length; i++) {
    const n = i + 1;
    const ctx: StepContext = { phase: "transfer", order: op.order, transactionId, segment: n };
    op.checkAbort(ctx);
    const body = deps.kit.request.transfer(op.requestContext(keys.authentication, op.bankKeys()), "upload", {
      transactionId,
      segmentNumber: n,
      lastSegment: n === segments.length,
      segment: segments[i] ?? new Uint8Array(0),
    });
    last = op.read(await op.post(body, ctx), { phase: "transfer", transactionId, segmentNumber: n });
    orderId = last.orderId ?? orderId;
  }

  return {
    // EBICS 3.0 returns the order ID in the initialisation or the last transfer answer. A bank that
    // accepts the order without naming one leaves it empty rather than failing an accepted upload.
    orderId: orderId ?? "",
    transactionId,
    sent: true,
    segments: segments.length,
    returnCode: last.business?.code ?? last.technical.code,
    reportText: (last.business ?? last.technical).text,
    // The file's own SHA-256 (raw bytes), for callers to identify it; not the ES hash above.
    sha256: toHex(deps.crypto.sha256(data)),
  };
}
