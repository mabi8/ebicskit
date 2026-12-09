/**
 * Package VD — a minimal VEU client for the mock bank's own tests: HVU / HVZ / HVD / HVT download
 * initialisations and the HVE initialisation, in the shape the mock reads (`./veu.ts` header), built
 * with the mock bank's XML / crypto helpers. Test tooling only — never the library's code: the
 * library's VEU client is tested against the mock bank by VF, VQ and integration.
 *
 * The A006 signature is never made here: callers pass signature bytes made elsewhere (the tests use
 * `crypto.subtle`).
 */
import { ALGORITHMS, NS } from "../../src/internal/contracts.js";
import { certificateHash, sha256, wrapE002 } from "./crypto.js";
import { bankDigests, HOST, PARTNER, rootAttrs, signRequest, USER, type Bank, type Party } from "./test-client.js";
import { build, serialize, type Spec } from "./xml.js";

/** A VEU order's BTF, as the request names it. */
export interface VeuSvc {
  readonly service: string;
  readonly msgName: string;
  readonly scope?: string;
  readonly option?: string;
  readonly container?: "ZIP" | "XML" | "SVC";
  readonly msgVersion?: string;
}

/** `HVRequestStructure`: the order's submitter, its service and its ID. */
export interface VeuRefIn {
  readonly partnerId: string;
  readonly service: VeuSvc;
  readonly orderId: string;
}

export const svcSpec = (s: VeuSvc, name = "Service"): Spec => [
  name,
  {},
  ["ServiceName", {}, s.service],
  s.scope ? ["Scope", {}, s.scope] : null,
  s.option ? ["ServiceOption", {}, s.option] : null,
  s.container ? ["Container", { containerType: s.container }] : null,
  ["MsgName", { version: s.msgVersion }, s.msgName],
];

const refSpec = (r: VeuRefIn): Spec[] => [["PartnerID", {}, r.partnerId], svcSpec(r.service), ["OrderID", {}, r.orderId]];

function header(bank: Bank, user: string, orderDetails: Spec, numSegments?: number): Spec {
  return [
    "header",
    { authenticate: "true" },
    [
      "static",
      {},
      ["HostID", {}, HOST],
      ["Nonce", {}, "00112233445566778899AABBCCDDEEFF"],
      ["Timestamp", {}, "2026-03-04T05:06:07.089Z"],
      ["PartnerID", {}, PARTNER],
      ["UserID", {}, user],
      orderDetails,
      bankDigests("H005", bank),
      ["SecurityMedium", {}, "0000"],
      numSegments !== undefined ? ["NumSegments", {}, String(numSegments)] : null,
    ],
    ["mutable", {}, ["TransactionPhase", {}, "Initialisation"]],
  ];
}

export interface VeuListParams {
  readonly type: "HVZ" | "HVU";
  readonly filters?: readonly Partial<VeuSvc>[];
}
export type VeuRefParams =
  | { readonly type: "HVD"; readonly ref: VeuRefIn }
  | { readonly type: "HVT"; readonly ref: VeuRefIn; readonly complete: boolean; readonly fetchLimit?: number; readonly fetchOffset?: number };

/** An HVU / HVZ / HVD / HVT download initialisation, signed with the party's X002 key. */
export function veuDownloadInit(party: Party, bank: Bank, p: VeuListParams | VeuRefParams, user = USER): string {
  let params: Spec;
  if (!("ref" in p)) {
    const filters = (p.filters ?? []).map(
      (f): Spec => [
        "ServiceFilter",
        {},
        f.service ? ["ServiceName", {}, f.service] : null,
        f.scope ? ["Scope", {}, f.scope] : null,
        f.option ? ["ServiceOption", {}, f.option] : null,
        f.container ? ["Container", { containerType: f.container }] : null,
        f.msgName ? ["MsgName", {}, f.msgName] : null,
      ],
    );
    params = [`${p.type}OrderParams`, {}, ...filters];
  } else if (p.type === "HVD") {
    params = ["HVDOrderParams", {}, ...refSpec(p.ref)];
  } else {
    params = [
      "HVTOrderParams",
      {},
      ...refSpec(p.ref),
      ["OrderFlags", { completeOrderData: String(p.complete), fetchLimit: String(p.fetchLimit ?? 100), fetchOffset: String(p.fetchOffset ?? 0) }],
    ];
  }
  const root = build([
    "ebicsRequest",
    rootAttrs("H005"),
    header(bank, user, ["OrderDetails", {}, ["AdminOrderType", {}, p.type], params]),
    ["body", {}],
  ]);
  return signRequest(root, party.authentication);
}

/** S002 `UserSignatureData` around a signature made elsewhere. */
export function userSignatureData(signature: Uint8Array, partnerId = PARTNER, userId = USER, version = "A006"): Buffer {
  const usd = build([
    "UserSignatureData",
    { xmlns: NS.S002 },
    [
      "OrderSignatureData",
      {},
      ["SignatureVersion", {}, version],
      ["SignatureValue", {}, Buffer.from(signature).toString("base64")],
      ["PartnerID", {}, partnerId],
      ["UserID", {}, userId],
    ],
  ]);
  return Buffer.from(serialize(usd), "utf8");
}

/** Options that bend the HVE away from the mock's reading, for the refusal tests. */
export interface HveShape {
  readonly numSegments?: number;
  /** Omit `DataDigest`. */
  readonly noDigest?: boolean;
  /** `SignatureVersion` of `DataDigest`. Default A006. */
  readonly digestVersion?: string;
  /** Replace the whole `UserSignatureData` document (uncompressed XML bytes). */
  readonly userSignature?: Uint8Array;
  /** Omit `HVEOrderParams` children (an incomplete `HVRequestStructure`). */
  readonly brokenParams?: boolean;
  /** The same frame with another order type (HVS: the mock does not read it, P2). */
  readonly order?: "HVE" | "HVS";
}

/**
 * The HVE initialisation as the mock reads it: `NumSegments` 0, `DataEncryptionInfo` +
 * `SignatureData` (compressed, encrypted `UserSignatureData`) + `DataDigest` = `dataDigest`.
 */
export function hveInit(party: Party, bank: Bank, ref: VeuRefIn, dataDigest: Uint8Array, signature: Uint8Array, user = USER, shape: HveShape = {}): string {
  const tk = Buffer.alloc(16, 0x3c);
  const usd = shape.userSignature ?? userSignatureData(signature, PARTNER, user);
  const wrapped = wrapE002(bank.enc, tk, usd); // wrapE002 compresses
  const type = shape.order ?? "HVE";
  const params: Spec = shape.brokenParams ? [`${type}OrderParams`, {}, ["PartnerID", {}, ref.partnerId]] : [`${type}OrderParams`, {}, ...refSpec(ref)];
  const root = build([
    "ebicsRequest",
    rootAttrs("H005"),
    header(bank, user, ["OrderDetails", {}, ["AdminOrderType", {}, type], params], shape.numSegments ?? 0),
    [
      "body",
      {},
      [
        "DataTransfer",
        {},
        [
          "DataEncryptionInfo",
          { authenticate: "true" },
          ["EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, certificateHash(bank.encCert).toString("base64")],
          ["TransactionKey", {}, wrapped.encryptedKey.toString("base64")],
        ],
        ["SignatureData", { authenticate: "true" }, wrapped.encryptedData.toString("base64")],
        shape.noDigest ? null : ["DataDigest", { SignatureVersion: shape.digestVersion ?? "A006" }, Buffer.from(dataDigest).toString("base64")],
      ],
    ],
  ]);
  return signRequest(root, party.authentication);
}

export { sha256 };
