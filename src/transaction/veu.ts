/**
 * Package VF — the VEU transactions (veu-plan F5 transport half, F6): HVZ / HVU / HVD / HVT
 * downloads and the HVE signature-only upload, with the `sent` line of every other transaction.
 * Contract: {@link CreateVeuTransactionRunner} in `src/internal/contracts.ts`.
 *
 * **The rule (veu-plan § 1): this module never signs a release.** Its deps carry no `signA006`
 * (`VeuTransactionDeps.crypto` is a `VeuCrypto`) and no user-signature builder (`kit` is a
 * `VeuProtocolKit`); the wiring builds both objects without those members. The HVE signature
 * arrives as bytes, made outside the library; the only A006 operation here is **verification**
 * under the keyring's external PUBLIC key, before any I/O. The subscriber's keys are reached only
 * through `transportKeys()` (X002 to authenticate, E002 to decrypt downloads) and
 * `externalSignatureKey()` (public facts) — never through the accessor that returns a private A006
 * key (`test/contracts/veu-rule.test.ts` scans this file).
 *
 * ## HVE on the wire — UNVERIFIED (PROVENANCE.md "VEU facts", rows 10–11)
 *
 * No section of the EBICS 3.0 specification was available to this package, so the HVE wire form
 * below is **not cited from the specification**. It is the reading the mock bank implements and
 * states (`test/mock-bank/veu.ts`, `WIRE_READING`), which this module follows so the two agree
 * offline; only a bank test (the consumer's T1 / T4) settles it. The evidence is indicative only:
 *
 * - an `ebicsRequest` initialisation with `AdminOrderType` `HVE` and `HVEOrderParams`
 *   (`HVRequestStructure`, orders XSD l. 201–230, 947–956), in the upload body frame
 *   (`DataTransferRequestType`, orders XSD l. 332–400: `DataEncryptionInfo`, `SignatureData`,
 *   `DataDigest`), which the orders XSD documents as "transfer of signature data (ESs) and
 *   transaction key" (l. 340–347);
 * - **`NumSegments` 0 and no transfer phase** ({@link HVE_NUM_SEGMENTS}): `NumSegmentsType` is
 *   `nonNegativeInteger` (types XSD l. 997–1004); ebics-client-php's signature-only SPR sends 0 and
 *   skips the transfer phase (`src/Models/EmptyOrderData.php` l. 50, `src/EbicsClient.php` l. 935);
 *   its error notes cite 091113 for an EBICS 2.x signature-only upload whose `NumSegments` was not 0
 *   (`doc/ebics-errors.md` l. 42). Neither is HVE;
 * - **`DataDigest` = the order's digest** as HVZ / HVD report it (the 32 bytes the signature was
 *   made over): both answers document `DataDigest` as the hash value of the order data (orders XSD
 *   l. 892, 1344), the digest an upload's A006 signature covers (PROVENANCE row 1). Consistent, not
 *   proof;
 * - `SignatureData` = S002 `UserSignatureData` around the external signature
 *   (`VeuRequestBuilder.userSignatureData`), compressed and encrypted under a fresh transaction key
 *   exactly like an upload's user signature (`./upload.ts`).
 *
 * If the specification says otherwise, {@link HVE_NUM_SEGMENTS} and the digest passed in `sign`
 * are the two places to change, together with the mock bank's reading.
 *
 * ## `sent` (F6)
 *
 * The same line as every transaction (`./operation.ts`): every refusal before the HVE is posted
 * says `sent: false` and posts nothing — no external key (`veu_needs_external_signer`), a digest
 * that is not 32 bytes (`invalid_options`), a signature that does not verify under the external key
 * (`invalid_signature`), an abort, missing keys. From the moment the request may have left the
 * process every failure says `sent: true`. **Nothing here retries**: one HVE per call, whatever
 * happened — a signature the bank may already hold is never sent again by the library.
 *
 * ## VEU downloads
 *
 * Initialisation → transfer × (n − 1) → receipt, sharing the segment handling of `./download.ts`.
 * 090005 resolves `null`. The runner, not the caller, sends the receipt: positive once `read`
 * returned; negative when anything after the bank assigned the transaction fails (unless the bank
 * itself ended it with a return code), and the error is rethrown with `sent: true`. A positive
 * receipt that fails rejects the call (`sent: true`) rather than return data the bank was not told
 * it delivered. The order data
 * is bounded by `VEU_LIMITS.maxOrderDataBytes`, except an HVT original file
 * (`completeOrderData=true`): those are the caller's order bytes, bounded like any download by
 * `unpackLimits.maxTotalBytes`.
 *
 * Written from the EBICS schemas above and this library's contracts; not adapted from another
 * implementation (the oracle, ebics-client-php, has no VEU order at all: veu-plan § 2).
 */
import { a006SignatureBytes } from "../crypto/rsa.js";
import { ClientError, EbicsError, FunctionalError, TechnicalError, VerificationError } from "../errors.js";
import {
  TRANSACTION_KEY_BYTES,
  VEU_DIGEST_BYTES,
  VEU_LIMITS,
  joinOrderDataSegments,
  veuOrderLabel,
  type CreateVeuTransactionRunner,
  type RunVeuDownloadParams,
  type RunVeuSignParams,
  type VeuDownloadInitParams,
  type VeuTransactionDeps,
  type VeuTransactionRunner,
} from "../internal/contracts.js";
import type { VeuSignResult } from "../veu/types.js";
import { NO_DATA, isOwnKey, negativeReceipt, sendReceipt, transferSegments, type FileState } from "./download.js";
import { Operation, inContext, step, type StepContext } from "./operation.js";

/**
 * `NumSegments` of an HVE initialisation; no transfer phase follows it. **Unverified** against the
 * specification: the mock bank's reading (see the file header). Not exported: the module's export
 * list is the contract's (`test/contracts/stubs.test.ts`); `veu.test.ts` pins the value on the wire.
 */
const HVE_NUM_SEGMENTS = 0;

/** Creates the VEU transaction runner for one client. */
export const createVeuTransactionRunner: CreateVeuTransactionRunner = (deps) => {
  const runner: VeuTransactionRunner = {
    veuDownload: (params, read) => runVeuDownload(deps, params, read),
    veuSign: (params) => runVeuSign(deps, params),
  };
  return Object.freeze(runner);
};

// ---------------------------------------------------------------------------------------------
// HVE
// ---------------------------------------------------------------------------------------------

/** The order ID of a reference, if it has a string one (for the label only; VB validates it). */
function orderIdOf(ref: unknown): { readonly orderId: string } | undefined {
  if (typeof ref !== "object" || ref === null) return undefined;
  const id: unknown = (ref as { readonly orderId?: unknown }).orderId;
  return typeof id === "string" ? { orderId: id } : undefined;
}

/**
 * {@link Operation.guard}, plus: every error leaves as an `EbicsError` with a `sent` that is true
 * to what happened. `op.guard` already turns every error after the first post into one with
 * `sent: true`; what still arrives here as a plain error was therefore raised before anything left
 * the process (a builder's argument check, an `rng` that returned the wrong length) and becomes a
 * `ClientError` `invalid_options`, `sent: false`. Without this the VEU client, which cannot tell a
 * local plain error from one after a post, would have to report it as possibly sent.
 */
async function veuGuard<T>(op: Operation<VeuTransactionDeps>, fn: () => Promise<T>): Promise<T> {
  try {
    return await op.guard(fn);
  } catch (e) {
    if (e instanceof EbicsError || op.sent) throw e;
    const what = e instanceof Error ? e.message : String(e);
    throw new ClientError("invalid_options", `refused before anything was sent: ${what}`, { phase: "local", order: op.order, sent: false, issues: [what], cause: e });
  }
}

/** HVE: verifies the external signature, then sends it in one initialisation. */
function runVeuSign(deps: VeuTransactionDeps, params: RunVeuSignParams): Promise<VeuSignResult> {
  const op = new Operation(deps, veuOrderLabel("HVE", orderIdOf(params.ref)), params.signal);
  return veuGuard(op, () => sign(op, params));
}

async function sign(op: Operation<VeuTransactionDeps>, params: RunVeuSignParams): Promise<VeuSignResult> {
  const { deps } = op;
  const local: StepContext = { phase: "local", order: op.order };

  // 1. Only a keyring whose A006 key is external signs through VEU (§ 1.1, defence in depth
  //    behind createVeuClient). Anything but an external key is refused — never a fallback.
  const kind = deps.keyring.signatureKeyKind();
  const external = kind === "external" ? (deps.keyring.externalSignatureKey()) : null;
  if (!external) {
    const what = kind === "private" ? "holds its own A006 key" : "holds no external A006 key";
    throw new ClientError("veu_needs_external_signer", `this keyring ${what}; VEU signatures come only from an external signer`, { ...local, sent: false });
  }

  // 2. The digest and the signature, verified under the external PUBLIC key before any I/O.
  const digest: unknown = params.dataDigest;
  if (!(digest instanceof Uint8Array) || digest.length !== VEU_DIGEST_BYTES) {
    const issue = `dataDigest must be the ${VEU_DIGEST_BYTES}-byte SHA-256 digest the signature was made over`;
    throw new ClientError("invalid_options", issue, { ...local, sent: false, issues: [issue] });
  }
  //    The value is brought to exactly the modulus length first (RFC 8017 § 8.1.1), and that copy
  //    is what is verified AND sent — not the caller's bytes in a length only the verifier tolerated.
  const given: unknown = params.signature;
  const signature = given instanceof Uint8Array ? a006SignatureBytes(external.publicKey, given) : null;
  if (signature === null || !deps.crypto.verifyA006(external.publicKey, digest, signature)) {
    throw new ClientError("invalid_signature", "the signature is not an A006 signature of the external key's modulus length that verifies over this digest under the keyring's external signature key; nothing was sent", {
      ...local,
      sent: false,
    });
  }
  op.checkAbort(local);

  // 3. Keys: X002 for AuthSignature, the bank's E002 for the transaction key. No A006 private key.
  const keys = op.transportKeys();
  const bankKeys = op.bankKeys();

  // 4. SignatureData: the external signature in S002 UserSignatureData, compressed and encrypted
  //    under a fresh transaction key, as an upload's user signature is.
  const userSignature = deps.veuRequest.userSignatureData({ signature, partnerId: deps.subscriber.partnerId, userId: deps.subscriber.userId });
  const transactionKey = deps.rng.randomBytes(TRANSACTION_KEY_BYTES);
  if (transactionKey.length !== TRANSACTION_KEY_BYTES) throw new Error(`rng returned ${transactionKey.length} bytes, ${TRANSACTION_KEY_BYTES} asked`);
  const encryptedUserSignature = deps.crypto.encryptOrderData(transactionKey, deps.crypto.deflate(userSignature));
  const encryptedTransactionKey = deps.crypto.encryptTransactionKey(bankKeys.encryption.publicKey, transactionKey);

  // 5. The initialisation, and nothing after it (unverified reading: see the header).
  const initCtx: StepContext = { phase: "initialisation", order: op.order };
  const body = deps.veuRequest.signatureInit(op.requestContext(keys.authentication, bankKeys), {
    order: "HVE",
    ref: params.ref,
    encryptedUserSignature,
    encryptedTransactionKey,
    dataDigest: digest,
    numSegments: HVE_NUM_SEGMENTS,
  });
  const init = op.read(await op.post(body, initCtx), { phase: "initialisation" });
  const transactionId = init.transactionId;
  if (transactionId === null) throw new VerificationError("unexpected_transaction", "the bank answered the HVE without a transaction ID", initCtx);
  const last = init.business ?? init.technical;
  return { order: params.ref, transactionId, sent: true, returnCode: last.code, reportText: last.text };
}

// ---------------------------------------------------------------------------------------------
// HVZ / HVU / HVD / HVT
// ---------------------------------------------------------------------------------------------

/** A VEU download: what `read` made of the order data, or `null` for 090005. */
function runVeuDownload<T>(deps: VeuTransactionDeps, params: RunVeuDownloadParams, read: (data: Uint8Array) => T): Promise<T | null> {
  const p: VeuDownloadInitParams = params.params;
  const ref = p.order === "HVD" || p.order === "HVT" ? orderIdOf(p.ref) : undefined;
  const op = new Operation(deps, veuOrderLabel(p.order, ref), params.signal);
  return veuGuard(op, () => download(op, p, read));
}

async function download<T>(op: Operation<VeuTransactionDeps>, p: VeuDownloadInitParams, read: (data: Uint8Array) => T): Promise<T | null> {
  const { deps } = op;
  const initCtx: StepContext = { phase: "initialisation", order: op.order };
  op.checkAbort(initCtx);
  const keys = op.transportKeys();
  const bankKeys = op.bankKeys();
  const request = deps.veuRequest.downloadInit(op.requestContext(keys.authentication, bankKeys), p);
  const init = op.read(await op.post(request, initCtx), { phase: "initialisation", acceptCodes: [NO_DATA] });
  if (init.technical.code === NO_DATA || init.business?.code === NO_DATA) return null;

  const transactionId = init.transactionId;
  if (transactionId === null) throw new VerificationError("unexpected_transaction", "the bank started a VEU download without a transaction ID", initCtx);
  const txCtx: StepContext = { ...initCtx, transactionId };
  const state: FileState = { transactionId, consumed: false, pending: null, result: null };
  // The HVT original file is the caller's order bytes, bounded like any download; every other VEU
  // answer is bank-written order data under the VEU bound.
  const limit = p.order === "HVT" && p.completeOrderData ? deps.unpackLimits.maxTotalBytes : VEU_LIMITS.maxOrderDataBytes;

  let value: T;
  try {
    if (init.encryptionKeyDigest !== null && !isOwnKey(op, keys.encryption, init.encryptionKeyDigest)) {
      throw new VerificationError("bank_key_unknown", "the bank encrypted the order data for an encryption key this keyring does not hold", txCtx);
    }
    const { texts } = await transferSegments(op, init, transactionId, keys.authentication, limit);
    const ctx: StepContext = { ...txCtx, phase: "transfer" };
    const encryptedKey = init.encryptedTransactionKey;
    if (encryptedKey === null) throw new VerificationError("malformed_response", "the first segment carries no transaction key", txCtx);
    const data = step(ctx, () => {
      const joined = joinOrderDataSegments(texts, ctx);
      const transactionKey = deps.crypto.decryptTransactionKey(keys.encryption.privateKey, encryptedKey);
      return deps.crypto.inflate(deps.crypto.decryptOrderData(transactionKey, joined), limit);
    });
    value = step(ctx, () => read(data));
  } catch (e) {
    // The transaction is open at the bank: answer it negatively, unless the bank itself ended it.
    if (!(e instanceof TechnicalError || e instanceof FunctionalError)) await negativeReceipt(op, state);
    throw inContext(e, txCtx);
  }
  state.consumed = true;
  await sendReceipt(op, state, true, true);
  return value;
}
