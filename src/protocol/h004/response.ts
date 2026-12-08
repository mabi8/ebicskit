/**
 * Package P — H004 (EBICS 2.5) responses: the reader, return codes, bank-signature verification
 * and "not an EBICS answer" errors. Contract: {@link CreateResponseReader} in
 * `src/internal/contracts.ts`.
 *
 * Written from the EBICS 2.5 specification and its schemas (`ebics_response_H004.xsd`,
 * `ebics_keymgmt_response_H004.xsd`, `ebics_orders_H004.xsd`, `ebics_types_H004.xsd`), W3C
 * XML-Signature and Canonical XML 1.0. The rules and their code are this library's H005 reader
 * (package K, `src/protocol/h005/response.ts`), carried over to EBICS 2.5; the response structure
 * of the two versions is the same apart from the namespace, the `Version` attribute and
 * `DataEncryptionInfo` (no `HostID` in 2.5). Not adapted from any other implementation.
 *
 * The rules this file keeps:
 *
 * 1. **Verify before believing.** A transaction response is parsed only far enough to find its
 *    `AuthSignature`; the signature is verified with the ACTIVATED bank X002 key (the branded
 *    {@link ActivatedBankKeySet} — pending keys do not compile here) and the digest over
 *    `//*[@authenticate='true']` is recomputed, before any return code, transaction ID, segment
 *    or order data is read. There is no parameter, option or code path that skips this.
 * 2. **Only what was signed is read.** Every element read from a transaction response lies inside
 *    an element carrying `authenticate="true"` — literally `"true"`: the XPath of the signature
 *    reference compares strings, so `authenticate="1"` (a valid XSD boolean) would sit outside the
 *    signed node-set and is refused. `OrderData` is the one exception, by the protocol's design:
 *    EBICS does not sign it; its integrity rests on the signed transaction key.
 * 3. **No wrapping.** Every element read must occur exactly once where the schema puts it; a
 *    duplicate (e.g. a second, unsigned `header` or body `ReturnCode`) is `malformed_response`.
 *    The `SignedInfo` must name exactly the algorithms EBICS uses (C14N 1.0, RSA-SHA256, SHA-256)
 *    and exactly one reference, to the authenticated node-set.
 * 4. **Strict decoding.** Base64 is canonical (length, alphabet, padding, zero trailing bits);
 *    only XML whitespace is ignored. Return codes are six digits. The one exception is a
 *    download segment's `OrderData`: EBICS segments the base64 text and a bank may cut it at any
 *    character count, so a segment is returned as text, undecoded, checked for what one segment
 *    can show (alphabet; padding only at the end of the last segment; canonical when it is the
 *    whole order data). The runner joins the segments with `joinOrderDataSegments`.
 * 5. **Every error is a {@link VerificationError}, {@link TechnicalError} or
 *    {@link FunctionalError}** — all `sent: true`: an answer arrived, so the request reached
 *    something.
 *
 * EBICS 2.5 specifics: `EncryptionPubKeyDigest` is the EBICS public-key hash of the subscriber's
 * E002 key (SHA-256, 32 bytes) — returned as is, compared by the transaction runner.
 *
 * Key-management responses (INI / HIA / HPB) are not signed by the bank in EBICS; HPB's order
 * data becomes PENDING bank keys that a person must activate against the letter. That is why
 * {@link ResponseReader.readKeyManagement} takes no bank keys and verifies nothing.
 */
import { timingSafeEqual, type KeyObject } from "node:crypto";
import { FunctionalError, TechnicalError, VerificationError, describeReturnCode, type ErrorContext, type VerificationErrorCode } from "../../errors.js";
import {
  ALGORITHMS,
  NS,
  XmlSyntaxError,
  type ActivatedBankKeySet,
  type CreateResponseReader,
  type Crypto,
  type KeyManagementResponse,
  type ResponseExpectation,
  type ReturnInfo,
  type TransactionResponse,
  type XmlCodec,
  type XmlDocument,
  type XmlElement,
} from "../../internal/contracts.js";

type Ctx = ErrorContext;

/** The collaborators {@link verifyAuthSignature} needs. */
interface VerifyDeps {
  readonly crypto: Crypto;
  readonly xml: XmlCodec;
}

const fail = (code: VerificationErrorCode, message: string, ctx: Ctx): never => {
  throw new VerificationError(code, message, ctx);
};

// ---------------------------------------------------------------------------------------------
// Small tree helpers (all strict)
// ---------------------------------------------------------------------------------------------

const elementsOf = (el: XmlElement): XmlElement[] => el.children.filter((c): c is XmlElement => c.type === "element");

const nameOf = (el: XmlElement, ns: string): string => (el.namespaceUri === ns ? el.localName : `{${el.namespaceUri ?? ""}}${el.localName}`);

/** The single child `name` in `ns`, or `null`; a duplicate is `malformed_response`. */
function optional(el: XmlElement, ns: string, name: string, ctx: Ctx): XmlElement | null {
  const found = elementsOf(el).filter((c) => c.namespaceUri === ns && c.localName === name);
  if (found.length > 1) fail("malformed_response", `the answer has ${found.length} <${name}> elements in <${el.localName}>`, ctx);
  return found[0] ?? null;
}

/** The single child `name` in `ns`; absent or duplicated is `malformed_response`. */
function required(el: XmlElement, ns: string, name: string, ctx: Ctx): XmlElement {
  return optional(el, ns, name, ctx) ?? fail("malformed_response", `the answer lacks <${name}> in <${el.localName}>`, ctx);
}

/**
 * Refuses an element child of `el` that is not in `allowed`. Children of another namespace are
 * refused too unless `foreign` (where the schema has `<any namespace="##other">`).
 */
function onlyChildren(el: XmlElement, ns: string, allowed: readonly string[], ctx: Ctx, foreign = false): void {
  for (const c of elementsOf(el)) {
    if (c.namespaceUri === ns ? allowed.includes(c.localName) : foreign) continue;
    fail("malformed_response", `unexpected element <${c.localName}> in <${el.localName}>`, ctx);
  }
}

/** Text of an element that must have no element children. */
function leafText(xml: XmlCodec, el: XmlElement, ctx: Ctx): string {
  if (elementsOf(el).length > 0) fail("malformed_response", `<${el.localName}> must hold text only`, ctx);
  return xml.text(el);
}

/** The unqualified attribute `name`, or `null`. */
const attr = (el: XmlElement, name: string): string | null =>
  el.attributes.find((a) => a.namespaceUri === null && a.localName === name)?.value ?? null;

/** In the signed node-set `//*[@authenticate='true']` (a string comparison, as the XPath makes it). */
const isAuthenticated = (el: XmlElement): boolean => attr(el, "authenticate") === "true";

function mustBeAuthenticated(el: XmlElement, ctx: Ctx): void {
  if (!isAuthenticated(el)) {
    fail("malformed_response", `<${el.localName}> is not marked authenticate="true", so the bank's signature does not cover it`, ctx);
  }
}

const XML_SPACE = /[\t\n\r ]+/g;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** Canonical base64 (XML whitespace ignored), or `null`. */
function base64OrNull(text: string): Uint8Array | null {
  const t = text.replace(XML_SPACE, "");
  if (t.length % 4 !== 0 || !BASE64.test(t)) return null;
  const bytes = Buffer.from(t, "base64");
  if (bytes.toString("base64") !== t) return null;
  return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function base64(text: string, what: string, ctx: Ctx): Uint8Array {
  return base64OrNull(text) ?? fail("invalid_base64", `${what} is not valid base64`, ctx);
}

/**
 * One download segment's `OrderData` text, XML whitespace removed, NOT decoded: a segment boundary
 * need not fall on a multiple of 4 characters. Checks what a single segment can show.
 */
function segmentText(text: string, segmentNumber: number | null, lastSegment: boolean | null, ctx: Ctx): string {
  const t = text.replace(XML_SPACE, "");
  if (!BASE64.test(t)) fail("invalid_base64", "OrderData is not base64 text (a foreign character, or padding before the end)", ctx);
  if (t.endsWith("=") && lastSegment === false) fail("invalid_base64", "OrderData of a segment that is not the last ends in padding", ctx);
  // The whole order data in one answer: nothing more is coming, so it must be canonical now.
  if (segmentNumber === 1 && lastSegment === true) base64(t, "OrderData", ctx);
  return t;
}

/** A six-digit return code with the answer's report text. */
function returnInfo(xml: XmlCodec, codeEl: XmlElement, text: string, ctx: Ctx): ReturnInfo {
  const code = leafText(xml, codeEl, ctx).trim();
  if (!/^\d{6}$/.test(code)) fail("malformed_response", "a ReturnCode is not six digits", ctx);
  return { code, text };
}

/** A positive integer of at most 10 digits (XSD `SegmentNumberType`). */
function positiveInt(xml: XmlCodec, el: XmlElement, what: string, ctx: Ctx): number {
  const t = leafText(xml, el, ctx).trim();
  if (!/^\+?0*[1-9]\d{0,9}$/.test(t)) fail("malformed_response", `${what} is not a positive integer`, ctx);
  return Number(t);
}

/** An XSD boolean. */
function xsdBoolean(value: string | null, what: string, ctx: Ctx): boolean {
  switch (value?.trim()) {
    case "true":
    case "1":
      return true;
    case "false":
    case "0":
      return false;
    default:
      return fail("malformed_response", `${what} is not a boolean`, ctx);
  }
}

// ---------------------------------------------------------------------------------------------
// Parsing: "is this an EBICS answer at all?"
// ---------------------------------------------------------------------------------------------

const EBICS_NS = /^urn:org:ebics:H\d{3}$/;
const EBICS_MARK = Buffer.from("urn:org:ebics:");

/**
 * Parses `body` and checks the root: `rootName` in the H004 namespace with `Version="H004"`.
 * Not XML, or XML of something else → `not_ebics_response`; EBICS-looking but broken, or of
 * another kind / protocol → `malformed_response`.
 */
function parseRoot(xml: XmlCodec, body: Uint8Array, rootName: string, ctx: Ctx): XmlDocument {
  if (body.length === 0) fail("not_ebics_response", "the bank's answer is empty", ctx);
  let doc: XmlDocument;
  try {
    doc = xml.parse(body);
  } catch (e) {
    if (!(e instanceof XmlSyntaxError)) throw e;
    const ebicsLooking = Buffer.from(body.buffer, body.byteOffset, body.byteLength).includes(EBICS_MARK);
    return fail(ebicsLooking ? "malformed_response" : "not_ebics_response", ebicsLooking ? "the answer is not well-formed XML" : "the answer is not XML", {
      ...ctx,
      cause: e,
    });
  }
  const root = doc.root;
  const ns = root.namespaceUri ?? "";
  if (ns !== NS.H004 || root.localName !== rootName) {
    if (EBICS_NS.test(ns) || ns === NS.H000) fail("malformed_response", `expected <${rootName}> of H004, got <${root.localName}> of ${ns}`, ctx);
    fail("not_ebics_response", `the answer is not an EBICS document (root <${root.localName}>)`, ctx);
  }
  if (attr(root, "Version") !== "H004") fail("malformed_response", "the answer's Version attribute is not H004", ctx);
  return doc;
}

// ---------------------------------------------------------------------------------------------
// The bank's signature
// ---------------------------------------------------------------------------------------------

/**
 * Verifies the `AuthSignature` of an EBICS H004 document with `publicKey`: the `SignedInfo` names
 * exactly C14N 1.0 / RSA-SHA256 / one reference to `#xpointer(//*[@authenticate='true'])` with
 * one C14N transform and SHA-256; the X002 signature over the canonical `SignedInfo` verifies; the
 * SHA-256 over the canonical authenticated node-set equals `DigestValue`. Throws
 * {@link VerificationError} (`bank_signature_missing` / `bank_signature_invalid` /
 * `digest_mismatch` / `malformed_response`); returns nothing.
 */
function verifyAuthSignature(deps: VerifyDeps, doc: XmlDocument, publicKey: KeyObject, ctx: Ctx = {}): void {
  const { crypto, xml } = deps;
  const root = doc.root;
  const sigs = elementsOf(root).filter((c) => c.namespaceUri === NS.H004 && c.localName === "AuthSignature");
  if (sigs.length > 1) fail("malformed_response", "the answer carries more than one AuthSignature", ctx);
  const sig = sigs[0] ?? fail("bank_signature_missing", `the answer carries no bank signature${unverifiedCode(xml, root)}`, ctx);
  const invalid = (why: string): never =>
    fail("bank_signature_invalid", `the bank's signature is not acceptable: ${why}${unverifiedCode(xml, root)}`, ctx);

  const sigKids = elementsOf(sig);
  const signedInfos = sigKids.filter((c) => c.namespaceUri === NS.DS && c.localName === "SignedInfo");
  const values = sigKids.filter((c) => c.namespaceUri === NS.DS && c.localName === "SignatureValue");
  const signedInfo = signedInfos.length === 1 ? signedInfos[0] : undefined;
  const valueEl = values.length === 1 ? values[0] : undefined;
  if (!signedInfo || !valueEl) return invalid("it needs exactly one SignedInfo and one SignatureValue");

  // SignedInfo: exactly CanonicalizationMethod, SignatureMethod, one Reference.
  const siKids = elementsOf(signedInfo);
  const siNames = siKids.map((c) => nameOf(c, NS.DS)).join(",");
  const [c14nEl, methodEl, refEl] = siKids;
  if (siNames !== "CanonicalizationMethod,SignatureMethod,Reference" || !c14nEl || !methodEl || !refEl) {
    return invalid(`SignedInfo holds ${siNames || "nothing"}`);
  }
  if (attr(c14nEl, "Algorithm") !== ALGORITHMS.c14n) invalid("the canonicalization method is not C14N 1.0");
  if (attr(methodEl, "Algorithm") !== ALGORITHMS.rsaSha256) invalid("the signature method is not RSA-SHA256");
  if (attr(refEl, "URI") !== ALGORITHMS.authenticateRef) invalid("the reference is not the authenticated node-set");
  const refKids = elementsOf(refEl);
  const refNames = refKids.map((c) => nameOf(c, NS.DS)).join(",");
  const [transformsEl, digestMethodEl, digestValueEl] = refKids;
  if (refNames !== "Transforms,DigestMethod,DigestValue" || !transformsEl || !digestMethodEl || !digestValueEl) {
    return invalid(`Reference holds ${refNames || "nothing"}`);
  }
  const transforms = elementsOf(transformsEl);
  const transform = transforms.length === 1 ? transforms[0] : undefined;
  if (!transform || nameOf(transform, NS.DS) !== "Transform" || attr(transform, "Algorithm") !== ALGORITHMS.c14n) {
    invalid("the reference's transform is not exactly C14N 1.0");
  }
  if (attr(digestMethodEl, "Algorithm") !== ALGORITHMS.sha256) invalid("the digest method is not SHA-256");

  const signatureValue = base64OrNull(leafText(xml, valueEl, ctx)) ?? invalid("SignatureValue is not base64");

  let signedInfoBytes: Uint8Array;
  let authenticatedBytes: Uint8Array;
  try {
    signedInfoBytes = xml.canonicalize(doc, { subtrees: (el) => el === signedInfo });
    authenticatedBytes = xml.canonicalize(doc, { subtrees: isAuthenticated });
  } catch (e) {
    if (!(e instanceof XmlSyntaxError)) throw e;
    return fail("malformed_response", "the answer cannot be canonicalised", { ...ctx, cause: e });
  }
  if (!crypto.verifyX002(publicKey, signedInfoBytes, signatureValue)) invalid("it does not verify with the activated bank authentication key");

  if (authenticatedBytes.length === 0) fail("digest_mismatch", "the answer has no authenticated content", ctx);
  const expected = base64OrNull(leafText(xml, digestValueEl, ctx));
  const actual = crypto.sha256(authenticatedBytes);
  if (expected?.length !== actual.length || !timingSafeEqual(expected, actual)) {
    fail("digest_mismatch", "the signed digest does not match the authenticated content", ctx);
  }
}

/**
 * For a signature error: the header return code as the UNVERIFIED answer states it, so a person
 * reading the error can see e.g. 091008 (the bank changed its keys). Only six digits are echoed;
 * nothing acts on it.
 */
function unverifiedCode(xml: XmlCodec, root: XmlElement): string {
  const pick = (el: XmlElement | undefined, name: string) => (el ? elementsOf(el).find((c) => c.namespaceUri === NS.H004 && c.localName === name) : undefined);
  const rc = pick(pick(pick(root, "header"), "mutable"), "ReturnCode");
  const code = rc ? xml.text(rc).trim() : "";
  return /^\d{6}$/.test(code) ? ` (unverified header return code ${code})` : "";
}

// ---------------------------------------------------------------------------------------------
// Return codes
// ---------------------------------------------------------------------------------------------

/** Throws for a code that is not OK (`00…`) and not in `accept`. Warnings are errors unless accepted. */
function checkCode(info: ReturnInfo, location: "header" | "body", accept: readonly string[], ctx: Ctx): void {
  if (describeReturnCode(info.code, location).severity === "ok" || accept.includes(info.code)) return;
  throw location === "header" ? new TechnicalError(info.code, info.text, ctx) : new FunctionalError(info.code, info.text, ctx);
}

const PHASES: Readonly<Record<string, ResponseExpectation["phase"]>> = {
  Initialisation: "initialisation",
  Transfer: "transfer",
  Receipt: "receipt",
};

/** `DataEncryptionInfo`: the E002 key digest (EBICS public-key hash, SHA-256) and the RSA-encrypted transaction key. */
function readEncryptionInfo(xml: XmlCodec, dei: XmlElement, ctx: Ctx): { digest: Uint8Array; transactionKey: Uint8Array } {
  onlyChildren(dei, NS.H004, ["EncryptionPubKeyDigest", "TransactionKey"], ctx, true);
  const digestEl = required(dei, NS.H004, "EncryptionPubKeyDigest", ctx);
  if (attr(digestEl, "Version") !== "E002") fail("malformed_response", "EncryptionPubKeyDigest is not for an E002 key", ctx);
  if (attr(digestEl, "Algorithm") !== ALGORITHMS.sha256) fail("malformed_response", "EncryptionPubKeyDigest is not SHA-256", ctx);
  const digest = base64(leafText(xml, digestEl, ctx), "EncryptionPubKeyDigest", ctx);
  if (digest.length !== 32) fail("malformed_response", "EncryptionPubKeyDigest is not 32 bytes", ctx);
  const transactionKey = base64(leafText(xml, required(dei, NS.H004, "TransactionKey", ctx), ctx), "TransactionKey", ctx);
  if (transactionKey.length === 0) fail("malformed_response", "TransactionKey is empty", ctx);
  return { digest, transactionKey };
}

// ---------------------------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------------------------

/** Creates the EBICS 2.5 response reader. It always verifies the bank's signature. */
export const createH004ResponseReader: CreateResponseReader = (deps) => {
  const { xml } = deps;

  function readTransaction(body: Uint8Array, expect: ResponseExpectation, bankKeys: ActivatedBankKeySet): TransactionResponse {
    let ctx: Ctx = {
      phase: expect.phase,
      order: expect.order,
      ...(expect.transactionId !== undefined && { transactionId: expect.transactionId }),
      ...(expect.segmentNumber !== undefined && { segment: expect.segmentNumber }),
    };
    const doc = parseRoot(xml, body, "ebicsResponse", ctx);
    const root = doc.root;

    // 1. The signature, before anything in the answer is believed.
    verifyAuthSignature(deps, doc, bankKeys.authentication.publicKey, ctx);

    // 2. Structure: every element read below is unique and inside the signed node-set.
    onlyChildren(root, NS.H004, ["header", "AuthSignature", "body"], ctx);
    required(root, NS.H004, "AuthSignature", ctx);
    const header = required(root, NS.H004, "header", ctx);
    const bodyEl = required(root, NS.H004, "body", ctx);
    mustBeAuthenticated(header, ctx);
    onlyChildren(header, NS.H004, ["static", "mutable"], ctx);
    const staticEl = required(header, NS.H004, "static", ctx);
    const mutable = required(header, NS.H004, "mutable", ctx);
    onlyChildren(staticEl, NS.H004, ["TransactionID", "NumSegments"], ctx);
    onlyChildren(mutable, NS.H004, ["TransactionPhase", "SegmentNumber", "OrderID", "ReturnCode", "ReportText"], ctx, true);
    onlyChildren(bodyEl, NS.H004, ["DataTransfer", "ReturnCode", "TimestampBankParameter"], ctx);

    const reportEl = optional(mutable, NS.H004, "ReportText", ctx);
    const reportText = reportEl ? leafText(xml, reportEl, ctx).trim() : "";
    const technical = returnInfo(xml, required(mutable, NS.H004, "ReturnCode", ctx), reportText, ctx);
    const businessEl = optional(bodyEl, NS.H004, "ReturnCode", ctx);
    if (businessEl) mustBeAuthenticated(businessEl, ctx);
    const business = businessEl ? returnInfo(xml, businessEl, reportText, ctx) : null;
    const phaseText = leafText(xml, required(mutable, NS.H004, "TransactionPhase", ctx), ctx).trim();
    const phase = PHASES[phaseText] ?? fail("malformed_response", "TransactionPhase is not Initialisation, Transfer or Receipt", ctx);

    const txEl = optional(staticEl, NS.H004, "TransactionID", ctx);
    const transactionId = txEl ? leafText(xml, txEl, ctx).trim() : null;
    if (transactionId !== null && !/^[0-9A-Fa-f]{32}$/.test(transactionId)) fail("malformed_response", "TransactionID is not 16 bytes of hex", ctx);

    // 3. Whose answer is it?
    if (transactionId !== null && expect.transactionId !== undefined && transactionId.toUpperCase() !== expect.transactionId.toUpperCase()) {
      fail("unexpected_transaction", "the answer belongs to another transaction", ctx);
    }
    if (transactionId !== null && expect.transactionId === undefined) ctx = { ...ctx, transactionId };

    // 4. Return codes (signed, so now believed).
    const accept = expect.acceptCodes ?? [];
    checkCode(technical, "header", accept, ctx);
    if (business) checkCode(business, "body", accept, ctx);
    else if (describeReturnCode(technical.code).severity === "ok") fail("malformed_response", "the answer has no body ReturnCode", ctx);

    // 5. Segment and phase.
    const segEl = optional(mutable, NS.H004, "SegmentNumber", ctx);
    const segmentNumber = segEl ? positiveInt(xml, segEl, "SegmentNumber", ctx) : null;
    const lastSegment = segEl ? xsdBoolean(attr(segEl, "lastSegment"), "SegmentNumber@lastSegment", ctx) : null;
    if (segmentNumber !== null && expect.segmentNumber !== undefined) {
      if (segmentNumber < expect.segmentNumber) fail("segment_replayed", `segment ${segmentNumber} arrived again instead of ${expect.segmentNumber}`, ctx);
      if (segmentNumber > expect.segmentNumber) fail("segment_mismatch", `segment ${segmentNumber} arrived instead of ${expect.segmentNumber}`, ctx);
    }
    if (phase !== expect.phase) fail("unexpected_transaction", `the answer is for phase ${phaseText}, not ${expect.phase}`, ctx);
    if (transactionId === null && (expect.transactionId !== undefined || expect.phase !== "initialisation")) {
      fail("unexpected_transaction", "the answer names no transaction", ctx);
    }

    const numEl = optional(staticEl, NS.H004, "NumSegments", ctx);
    const numSegments = numEl ? positiveInt(xml, numEl, "NumSegments", ctx) : null;

    const orderIdEl = optional(mutable, NS.H004, "OrderID", ctx);
    const orderId = orderIdEl ? leafText(xml, orderIdEl, ctx).trim() : null;
    if (orderId !== null && !/^[A-Z][A-Z0-9]{3}$/.test(orderId)) fail("malformed_response", "OrderID is not of the form [A-Z][A-Z0-9]{3}", ctx);

    // 6. Order data.
    let encryptedTransactionKey: Uint8Array | null = null;
    let encryptionKeyDigest: Uint8Array | null = null;
    let orderDataText: string | null = null;
    const dt = optional(bodyEl, NS.H004, "DataTransfer", ctx);
    if (dt) {
      if (phase === "receipt") fail("malformed_response", "a receipt answer carries order data", ctx);
      if (transactionId === null) fail("unexpected_transaction", "order data arrived without a transaction", ctx);
      onlyChildren(dt, NS.H004, ["DataEncryptionInfo", "OrderData"], ctx, true);
      const dei = optional(dt, NS.H004, "DataEncryptionInfo", ctx);
      if (phase === "initialisation" && !dei) fail("malformed_response", "the first segment carries no DataEncryptionInfo", ctx);
      if (phase === "transfer" && dei) fail("malformed_response", "a transfer segment carries DataEncryptionInfo", ctx);
      if (dei) {
        mustBeAuthenticated(dei, ctx);
        const info = readEncryptionInfo(xml, dei, ctx);
        encryptedTransactionKey = info.transactionKey;
        encryptionKeyDigest = info.digest;
      }
      orderDataText = leafText(xml, required(dt, NS.H004, "OrderData", ctx), ctx);
      if (segmentNumber === null) fail("malformed_response", "order data arrived without a SegmentNumber", ctx);
      if (phase === "initialisation" && segmentNumber !== 1) fail("segment_mismatch", `the first answer carries segment ${segmentNumber ?? "?"}`, ctx);
      if (phase === "initialisation" && numSegments === null && !expect.quirks.includes("segment-count-absent")) {
        fail("malformed_response", "the first segment does not say how many segments there are (NumSegments)", ctx);
      }
    }
    if (numSegments !== null && segmentNumber !== null && lastSegment !== null) {
      if (segmentNumber > numSegments) fail("segment_mismatch", `segment ${segmentNumber} of ${numSegments}`, ctx);
      if (lastSegment !== (segmentNumber === numSegments)) {
        fail("segment_mismatch", `segment ${segmentNumber} of ${numSegments} is flagged lastSegment=${String(lastSegment)}`, ctx);
      }
    }
    // Decoding checks after the structural ones: a contradictory answer is a segment mismatch first.
    const segmentBase64 = orderDataText === null ? null : segmentText(orderDataText, segmentNumber, lastSegment, ctx);

    return {
      technical,
      business,
      transactionId,
      numSegments,
      segmentNumber,
      lastSegment,
      orderId,
      encryptedTransactionKey,
      encryptionKeyDigest,
      segmentBase64,
    };
  }

  function readKeyManagement(body: Uint8Array, order: "INI" | "HIA" | "HPB"): KeyManagementResponse {
    const ctx: Ctx = { phase: "key-management", order };
    const doc = parseRoot(xml, body, "ebicsKeyManagementResponse", ctx);
    const root = doc.root;
    // The schema has no AuthSignature here; one a bank adds anyway is not read: nothing in this
    // answer is trusted beyond "pending until a person activates it against the letter".
    onlyChildren(root, NS.H004, ["header", "body", "AuthSignature"], ctx);
    const header = required(root, NS.H004, "header", ctx);
    const bodyEl = required(root, NS.H004, "body", ctx);
    onlyChildren(header, NS.H004, ["static", "mutable"], ctx);
    const mutable = required(header, NS.H004, "mutable", ctx);
    onlyChildren(mutable, NS.H004, ["OrderID", "ReturnCode", "ReportText"], ctx, true);
    onlyChildren(bodyEl, NS.H004, ["DataTransfer", "ReturnCode", "TimestampBankParameter"], ctx);

    const reportEl = optional(mutable, NS.H004, "ReportText", ctx);
    const reportText = reportEl ? leafText(xml, reportEl, ctx).trim() : "";
    const technical = returnInfo(xml, required(mutable, NS.H004, "ReturnCode", ctx), reportText, ctx);
    const businessEl = optional(bodyEl, NS.H004, "ReturnCode", ctx);
    const business = businessEl ? returnInfo(xml, businessEl, reportText, ctx) : null;
    checkCode(technical, "header", [], ctx);
    if (!business) return fail("malformed_response", "the answer has no body ReturnCode", ctx);
    checkCode(business, "body", [], ctx);

    const dt = optional(bodyEl, NS.H004, "DataTransfer", ctx);
    if (order !== "HPB") {
      if (dt) fail("malformed_response", `the ${order} answer carries order data`, ctx);
      return { technical, business, orderData: null };
    }
    if (!dt) return fail("malformed_response", "the HPB answer carries no order data", ctx);
    onlyChildren(dt, NS.H004, ["DataEncryptionInfo", "OrderData"], ctx, true);
    const { transactionKey } = readEncryptionInfo(xml, required(dt, NS.H004, "DataEncryptionInfo", ctx), ctx);
    const data = base64(leafText(xml, required(dt, NS.H004, "OrderData", ctx), ctx), "OrderData", ctx);
    return { technical, business, orderData: { encryptedTransactionKey: transactionKey, data } };
  }

  return { protocol: "H004", readTransaction, readKeyManagement };
};
