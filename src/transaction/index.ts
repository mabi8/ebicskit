/**
 * Package O — transaction state machines: downloads (`./download.ts`), uploads (`./upload.ts`)
 * and the key-management exchanges (HEV, INI, HIA, HPB) below, all through one
 * {@link Operation} per call that draws the `sent` line (`./operation.ts`).
 * Contract: {@link CreateTransactionRunner} in `src/internal/contracts.ts`.
 *
 * Written from the EBICS specification and this library's contracts; not adapted from another
 * implementation. The transaction cases of `@kage0x3b/ebics-client` (MIT, test files
 * `downloadTransaction.test.ts`, `uploadTransaction.test.ts`) served as the test checklist.
 */
import type { CreateTransactionRunner, KeyManagementOrderName, TransactionDeps, TransactionRunner } from "../internal/contracts.js";
import { runDownload } from "./download.js";
import { Operation, step, type StepContext } from "./operation.js";
import { runUpload } from "./upload.js";

/** Largest HPB order data accepted after decompression: two keys or certificates fit many times. */
const MAX_HPB_BYTES = 1024 * 1024;

/** Creates the transaction runner for one client. */
export const createTransactionRunner: CreateTransactionRunner = (deps) => {
  const runner: TransactionRunner = {
    exchange: (body, order, signal) => exchange(deps, body, order, signal),
    sendKeyManagement: (order, orderData) => sendKeyManagement(deps, order, orderData),
    fetchHpb: () => fetchHpb(deps),
    download: (params) => runDownload(deps, params),
    upload: (params) => runUpload(deps, params),
  };
  return Object.freeze(runner);
};

/** HEV: posts the document as is, returns the HTTP body. */
function exchange(deps: TransactionDeps, body: Uint8Array, order: KeyManagementOrderName, signal?: AbortSignal): Promise<Uint8Array> {
  const op = new Operation(deps, order, signal);
  const ctx: StepContext = { phase: "key-management", order };
  return op.guard(async () => {
    op.checkAbort(ctx);
    return op.post(body, ctx);
  });
}

/** INI / HIA: unsigned, the order data compressed by the builder. */
function sendKeyManagement(deps: TransactionDeps, order: "INI" | "HIA", orderData: Uint8Array): Promise<void> {
  const op = new Operation(deps, order);
  const ctx: StepContext = { phase: "key-management", order };
  return op.guard(async () => {
    const request = deps.kit.request.keyManagement(op.requestContext(), order, orderData);
    const r = deps.kit.response.readKeyManagement(await op.post(request, ctx), order);
    op.emitResponse("key-management", r.technical.code, r.business?.code);
  });
}

/**
 * HPB: signed with X002, answered with order data encrypted for the subscriber's E002 key. Needs
 * the transport keys only, so a keyring with an external signature key can fetch the bank keys (F3).
 */
function fetchHpb(deps: TransactionDeps): Promise<Uint8Array> {
  const op = new Operation(deps, "HPB");
  const ctx: StepContext = { phase: "key-management", order: "HPB" };
  return op.guard(async () => {
    const keys = op.transportKeys();
    const request = deps.kit.request.hpb(op.requestContext(keys.authentication));
    const r = deps.kit.response.readKeyManagement(await op.post(request, ctx), "HPB");
    op.emitResponse("key-management", r.technical.code, r.business?.code);
    const od = r.orderData;
    if (!od) throw new Error("HPB: the response reader returned no order data");
    return step(ctx, () => {
      const transactionKey = deps.crypto.decryptTransactionKey(keys.encryption.privateKey, od.encryptedTransactionKey);
      return deps.crypto.inflate(deps.crypto.decryptOrderData(transactionKey, od.data), MAX_HPB_BYTES);
    });
  });
}
