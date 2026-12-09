/**
 * A minimal EBICS client for the mock bank's own tests: builds signed requests and checks signed
 * responses with the mock bank's XML / crypto helpers and `node:crypto`. Test tooling only; the
 * library's client is tested against the mock bank by packages K, O, P and Q.
 */
import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { inflateSync } from "node:zlib";
import { ALGORITHMS, NS } from "../../src/internal/contracts.js";
import type { ProtocolVersion, TransportResponse } from "../../src/types.js";
import { loadKeyIndex, loadKeyPem } from "../oracle/vectors.js";
import {
  aesDecrypt,
  certificateHash,
  pemToDer,
  publicKeyHash,
  rsaDecryptKey,
  esDigest,
  sha256,
  signA006,
  signX002,
  verifyX002,
  wrapE002,
} from "./crypto.js";
import { build, c14nAuthenticated, c14nElement, child, parse, path, serialize, setText, textOf, type Document, type Element, type Spec } from "./xml.js";

export const HOST = "HOSTID01";
export const PARTNER = "PARTNER1";
export const USER = "USER0001";

export interface Party {
  readonly signature: KeyObject;
  readonly authentication: KeyObject;
  readonly encryption: KeyObject;
  readonly encryptionCertDer: Buffer;
}

export async function vectorParty(bits: 2048 | 3072 | 4096 = 2048): Promise<Party> {
  const idx = await loadKeyIndex();
  const k = async (l: string) => createPrivateKey(await loadKeyPem(`rsa-${bits}-${l}`));
  const enc = idx.keys.find((x) => x.name === `rsa-${bits}-c`);
  if (!enc) throw new Error("no key");
  return { signature: await k("a"), authentication: await k("b"), encryption: await k("c"), encryptionCertDer: pemToDer(enc.certificate) };
}

export async function vectorBankKeys(bits: 2048 | 3072 | 4096 = 2048): Promise<{ auth: KeyObject; enc: KeyObject; authCert: Buffer; encCert: Buffer }> {
  const idx = await loadKeyIndex();
  const cert = (l: string) => pemToDer(idx.keys.find((x) => x.name === `rsa-${bits}-${l}`)?.certificate ?? "");
  return {
    auth: createPublicKey(await loadKeyPem(`rsa-${bits}-d`)),
    enc: createPublicKey(await loadKeyPem(`rsa-${bits}-e`)),
    authCert: cert("d"),
    encCert: cert("e"),
  };
}

const nsOf = (p: ProtocolVersion) => (p === "H005" ? NS.H005 : NS.H004);

export function signRequest(root: Element, key: KeyObject): string {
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
          ["ds:DigestMethod", { Algorithm: ALGORITHMS.sha256 }],
          ["ds:DigestValue", {}, ""],
        ],
      ],
      ["ds:SignatureValue", {}, ""],
    ],
    root,
  );
  root.children.splice(1, 0, sig);
  const doc: Document = { children: [root], root };
  const si = child(sig, "SignedInfo");
  const dv = path(si, "Reference", "DigestValue");
  const sv = child(sig, "SignatureValue");
  if (!si || !dv || !sv) throw new Error("template");
  setText(dv, sha256(c14nAuthenticated(doc)).toString("base64"));
  setText(sv, signX002(key, c14nElement(si)).toString("base64"));
  return serialize(root);
}

export interface Order {
  /** H005 BTF service fields, or an H004 order type, or an admin order. */
  readonly btf?: { service: string; msgName: string; scope?: string; msgVersion?: string; container?: "ZIP" | "XML" | "SVC" };
  readonly orderType?: string;
  readonly admin?: string;
  readonly range?: { from: string; to: string };
}

export interface Bank {
  readonly authCert: Buffer;
  readonly encCert: Buffer;
  readonly auth: KeyObject;
  readonly enc: KeyObject;
}

export function bankDigests(protocol: ProtocolVersion, bank: Bank): Spec {
  const h = (k: KeyObject, cert: Buffer) => (protocol === "H005" ? certificateHash(cert) : publicKeyHash(k)).toString("base64");
  return [
    "BankPubKeyDigests",
    {},
    ["Authentication", { Version: "X002", Algorithm: ALGORITHMS.sha256 }, h(bank.auth, bank.authCert)],
    ["Encryption", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, h(bank.enc, bank.encCert)],
  ];
}

function orderDetails(protocol: ProtocolVersion, order: Order, direction: "download" | "upload"): Spec {
  const range: Spec | null = order.range ? ["DateRange", {}, ["Start", {}, order.range.from], ["End", {}, order.range.to]] : null;
  if (protocol === "H005") {
    if (order.btf) {
      const b = order.btf;
      const svc: Spec = [
        "Service",
        {},
        ["ServiceName", {}, b.service],
        b.scope ? ["Scope", {}, b.scope] : null,
        b.container ? ["Container", { containerType: b.container }] : null,
        ["MsgName", { version: b.msgVersion }, b.msgName],
      ];
      return direction === "download"
        ? ["OrderDetails", {}, ["AdminOrderType", {}, "BTD"], ["BTDOrderParams", {}, svc, range]]
        : ["OrderDetails", {}, ["AdminOrderType", {}, "BTU"], ["BTUOrderParams", { fileName: "f.xml" }, svc]];
    }
    return ["OrderDetails", {}, ["AdminOrderType", {}, order.admin ?? order.orderType ?? ""], ["StandardOrderParams", {}, range]];
  }
  return [
    "OrderDetails",
    {},
    ["OrderType", {}, order.orderType ?? order.admin ?? ""],
    ["OrderAttribute", {}, direction === "upload" ? "OZHNN" : "DZHNN"],
    ["StandardOrderParams", {}, range],
  ];
}

function staticHeader(protocol: ProtocolVersion, bank: Bank, order: Order, direction: "download" | "upload", extra: Spec | null, user = USER): Spec {
  return [
    "static",
    {},
    ["HostID", {}, HOST],
    ["Nonce", {}, "00112233445566778899AABBCCDDEEFF"],
    ["Timestamp", {}, "2026-03-04T05:06:07.089Z"],
    ["PartnerID", {}, PARTNER],
    ["UserID", {}, user],
    orderDetails(protocol, order, direction),
    bankDigests(protocol, bank),
    ["SecurityMedium", {}, "0000"],
    extra,
  ];
}

export const rootAttrs = (p: ProtocolVersion) => ({ xmlns: nsOf(p), "xmlns:ds": NS.DS, Version: p, Revision: "1" });

export function downloadInit(protocol: ProtocolVersion, party: Party, bank: Bank, order: Order, user = USER): string {
  const root = build([
    "ebicsRequest",
    rootAttrs(protocol),
    ["header", { authenticate: "true" }, staticHeader(protocol, bank, order, "download", null, user), ["mutable", {}, ["TransactionPhase", {}, "Initialisation"]]],
    ["body", {}],
  ]);
  return signRequest(root, party.authentication);
}

export function transfer(protocol: ProtocolVersion, party: Party, txId: string, n: number, last: boolean, orderData?: string): string {
  const root = build([
    "ebicsRequest",
    rootAttrs(protocol),
    [
      "header",
      { authenticate: "true" },
      ["static", {}, ["HostID", {}, HOST], ["TransactionID", {}, txId]],
      ["mutable", {}, ["TransactionPhase", {}, "Transfer"], ["SegmentNumber", { lastSegment: String(last) }, String(n)]],
    ],
    ["body", {}, orderData !== undefined ? ["DataTransfer", {}, ["OrderData", {}, orderData]] : null],
  ]);
  return signRequest(root, party.authentication);
}

export function receipt(protocol: ProtocolVersion, party: Party, txId: string, positive: boolean): string {
  const root = build([
    "ebicsRequest",
    rootAttrs(protocol),
    [
      "header",
      { authenticate: "true" },
      ["static", {}, ["HostID", {}, HOST], ["TransactionID", {}, txId]],
      ["mutable", {}, ["TransactionPhase", {}, "Receipt"]],
    ],
    ["body", {}, ["TransferReceipt", { authenticate: "true" }, ["ReceiptCode", {}, positive ? "0" : "1"]]],
  ]);
  return signRequest(root, party.authentication);
}

export function hpb(protocol: ProtocolVersion, party: Party): string {
  const od: Spec =
    protocol === "H005"
      ? ["OrderDetails", {}, ["AdminOrderType", {}, "HPB"]]
      : ["OrderDetails", {}, ["OrderType", {}, "HPB"], ["OrderAttribute", {}, "DZHNN"]];
  const root = build([
    "ebicsNoPubKeyDigestsRequest",
    rootAttrs(protocol),
    [
      "header",
      { authenticate: "true" },
      ["static", {}, ["HostID", {}, HOST], ["Nonce", {}, "00"], ["Timestamp", {}, "2026-03-04T05:06:07.089Z"], ["PartnerID", {}, PARTNER], ["UserID", {}, USER], od, ["SecurityMedium", {}, "0000"]],
      ["mutable", {}],
    ],
    ["body", {}],
  ]);
  return signRequest(root, party.authentication);
}

/** Upload: the init request and the base64 order data segments. */
export function upload(
  protocol: ProtocolVersion,
  party: Party,
  bank: Bank,
  order: Order,
  data: Uint8Array,
  segments: number,
  opts: { signWith?: KeyObject; signature?: Uint8Array } = {},
): { init: string; segments: string[] } {
  const tk = Buffer.alloc(16, 0x5a);
  const usd = build([
    "UserSignatureData",
    { xmlns: protocol === "H005" ? NS.S002 : NS.S001 },
    [
      "OrderSignatureData",
      {},
      ["SignatureVersion", {}, "A006"],
      ["SignatureValue", {}, Buffer.from(opts.signature ?? signA006(opts.signWith ?? party.signature, data)).toString("base64")],
      ["PartnerID", {}, PARTNER],
      ["UserID", {}, USER],
    ],
  ]);
  const sigWrap = wrapE002(bank.enc, tk, Buffer.from(serialize(usd)));
  const dataWrap = wrapE002(bank.enc, tk, data);
  const encDigest = (protocol === "H005" ? certificateHash(bank.encCert) : publicKeyHash(bank.enc)).toString("base64");
  const root = build([
    "ebicsRequest",
    rootAttrs(protocol),
    [
      "header",
      { authenticate: "true" },
      staticHeader(protocol, bank, order, "upload", ["NumSegments", {}, String(segments)]),
      ["mutable", {}, ["TransactionPhase", {}, "Initialisation"]],
    ],
    [
      "body",
      {},
      [
        "DataTransfer",
        {},
        [
          "DataEncryptionInfo",
          { authenticate: "true" },
          ["EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, encDigest],
          ["TransactionKey", {}, sigWrap.encryptedKey.toString("base64")],
        ],
        ["SignatureData", { authenticate: "true" }, sigWrap.encryptedData.toString("base64")],
        protocol === "H005" ? ["DataDigest", { SignatureVersion: "A006" }, esDigest(data).toString("base64")] : null,
      ],
    ],
  ]);
  const b64 = dataWrap.encryptedData.toString("base64");
  const size = Math.ceil(b64.length / segments / 4) * 4;
  const segs: string[] = [];
  for (let i = 0; i < segments; i++) segs.push(b64.slice(i * size, (i + 1) * size));
  return { init: signRequest(root, party.authentication), segments: segs };
}

// ---------------------------------------------------------------------------------------------
// Reading responses
// ---------------------------------------------------------------------------------------------

export interface Checked {
  readonly doc: Document;
  readonly root: Element;
  readonly technical: string | undefined;
  readonly business: string | undefined;
  readonly txId: string | undefined;
  readonly numSegments: number | undefined;
  readonly segment: { n: number; last: boolean } | undefined;
  readonly orderData: string | undefined;
  readonly encryptedKey: string | undefined;
  readonly encryptionDigest: string | undefined;
  /** Whether `AuthSignature` exists, its digest matches and its signature verifies with `bankAuth`. */
  readonly signature: { present: boolean; digestOk: boolean; signatureOk: boolean };
}

export function read(res: TransportResponse, bankAuth?: KeyObject): Checked {
  const doc = parse(res.body);
  const root = doc.root;
  const sig = child(root, "AuthSignature");
  const si = child(sig, "SignedInfo");
  const dv = textOf(path(si, "Reference", "DigestValue")) ?? "";
  const sv = textOf(child(sig, "SignatureValue")) ?? "";
  const digestOk = sig !== undefined && sha256(c14nAuthenticated(doc)).toString("base64") === dv;
  const signatureOk = sig !== undefined && si !== undefined && bankAuth !== undefined && verifyX002(bankAuth, c14nElement(si), Buffer.from(sv, "base64"));
  const seg = path(root, "header", "mutable", "SegmentNumber");
  const num = textOf(path(root, "header", "static", "NumSegments"));
  return {
    doc,
    root,
    technical: textOf(path(root, "header", "mutable", "ReturnCode")),
    business: textOf(path(root, "body", "ReturnCode")),
    txId: textOf(path(root, "header", "static", "TransactionID")),
    numSegments: num === undefined ? undefined : Number(num),
    segment: seg ? { n: Number(textOf(seg)), last: seg.attrs.find((a) => a.local === "lastSegment")?.value === "true" } : undefined,
    orderData: textOf(path(root, "body", "DataTransfer", "OrderData")),
    encryptedKey: textOf(path(root, "body", "DataTransfer", "DataEncryptionInfo", "TransactionKey")),
    encryptionDigest: textOf(path(root, "body", "DataTransfer", "DataEncryptionInfo", "EncryptionPubKeyDigest")),
    signature: { present: sig !== undefined, digestOk, signatureOk },
  };
}

export function decrypt(party: Party, encryptedKey: string, orderDataB64: string): Buffer {
  const tk = rsaDecryptKey(party.encryption, Buffer.from(encryptedKey, "base64"));
  return inflateSync(aesDecrypt(tk, Buffer.from(orderDataB64, "base64")));
}

export const post = (body: string) => ({ url: "https://mock-bank.invalid/ebics", body: Buffer.from(body, "utf8"), headers: { "content-type": "text/xml; charset=UTF-8" } });
