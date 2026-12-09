/**
 * Public types of `ebicskit/veu` — distributed signatures (VEU, German "verteilte elektronische
 * Unterschrift") through an **external signer**.
 *
 * ## The rule this module is built around
 *
 * **The library never signs a release. It forwards a signature made somewhere else.**
 *
 * - A {@link VeuClient} is made only from a keyring whose A006 signature key is external
 *   (`createKeyring({ externalSignatureKey })` in `ebicskit`): public key and certificate, no
 *   private half. A keyring that holds a private A006 key is refused
 *   (`ClientError` `veu_needs_external_signer`, `sent: false`).
 * - A keyring with an external signature key cannot `upload` (`external_signature_key`).
 * - Nothing under `src/veu/**` signs with, or reads, a subscriber private signature key; the HVE
 *   request takes the signature as bytes and has no key parameter. Tests pin all three.
 *
 * A keyring with an external A006 key cannot sign anything. So even with that keyring, its
 * passphrase and the process, nothing in the library can release an order: the signature comes
 * from the caller's signer (a browser holding the key, a token, …). (A keyring with its own A006
 * private key is outside this claim: see `SignatureClass` in `ebicskit`.)
 *
 * ## The flow
 *
 * 1. {@link VeuClient.list} — HVZ (or HVU): the orders waiting for this subscriber's signature.
 * 2. {@link VeuClient.prepareSignature} — pure, no network: what the signer must sign
 *    ({@link SignatureRequest.toBeSigned}, the order's 32-byte `DataDigest`) and how
 *    ({@link A006Parameters}).
 * 3. The caller's signer makes an A006 signature over `toBeSigned`, outside the library.
 * 4. {@link VeuClient.submitSignature} — verifies the signature under the keyring's external A006
 *    public key **before any I/O** (`invalid_signature`, `sent: false`), then sends HVE.
 *
 * ## What is not verified here (see `PROVENANCE.md`, "VEU facts")
 *
 * The HVE request's exact wire form (whether `NumSegments` is 0, whether a transfer phase follows,
 * what the initialisation's `DataDigest` holds) and the bank's reading of the signed digest are
 * **not** settled by the schemas or the reference implementation; the library's mock bank reads
 * them one way and says so. No part of this module has been run against a bank.
 *
 * EBICS 3.0 (H005) only. Element and attribute names in the docs below are those of
 * `ebics_orders_H005.xsd`; line numbers refer to the copy in `test/fixtures/xsd/H005/`.
 *
 * @packageDocumentation
 */

import type { BtfSpec, ClientOptions, ContainerType, Profile } from "../types.js";

export type { VeuOrderType, ExternalSignatureKey, OfferedVeuOrder } from "../types.js";

// ---------------------------------------------------------------------------------------------
// Orders
// ---------------------------------------------------------------------------------------------

/**
 * The BTF of an order in the VEU queue (`RestrictedServiceType`, orders XSD l. 2012): service name
 * and message name always present, the rest where the bank sends it. Same field names as
 * {@link BtfSpec}; an upload's `signatureFlag` has no meaning here.
 */
export type VeuService = Omit<BtfSpec, "signatureFlag">;

/**
 * A filter entry of HVZ / HVU (`ServiceFilter`, `ServiceType`, orders XSD l. 1238 / 1252, 1976):
 * every field optional; an absent field matches anything.
 */
export interface VeuServiceFilter {
  readonly service?: string;
  readonly scope?: string;
  readonly option?: string;
  readonly container?: ContainerType;
  readonly msgName?: string;
  readonly msgVersion?: string;
  readonly msgVariant?: string;
  readonly msgFormat?: string;
}

/**
 * Names one order in the bank's VEU queue — exactly the request structure every HVD / HVT / HVE /
 * HVS carries (`HVRequestStructure`, orders XSD l. 201–230).
 */
export interface VeuOrderRef {
  /** `OrderID`: four characters, `[A-Z][A-Z0-9]{3}` (`OrderIDType`, types XSD l. 971). */
  readonly orderId: string;
  /** `Service` of the order. */
  readonly service: VeuService;
  /** `PartnerID` of the order's **originator** (the submitter), not necessarily this subscriber's. */
  readonly partnerId: string;
}

/** A person in a VEU answer: the originator or a signer (`HVUOriginatorInfoType` / `SignerInfoType`). */
export interface VeuParty {
  readonly partnerId: string;
  readonly userId: string;
  /** `Name`, where the bank sends it. */
  readonly name: string | null;
  /** `Timestamp` as the bank sent it (`xs:dateTime` text): submission or signing time. */
  readonly timestamp: string;
}

/** One signature already on an order (`SignerInfoType`, orders XSD l. 1545). */
export interface VeuSigner extends VeuParty {
  /** `Permission@AuthorisationLevel` of that signer (`E`, `A`, `B`, `T`), as the bank sent it. */
  readonly authorisationLevel: string;
}

/** `SigningInfo` (`HVUSigningInfoType`, orders XSD l. 1261–1280). */
export interface VeuSigningInfo {
  /** `readyToBeSigned`: `true` when this subscriber can sign it now, `false` when they already have. */
  readonly ready: boolean;
  /** `NumSigRequired`: signatures the order needs in total (≥ 1). */
  readonly required: number;
  /** `NumSigDone`: signatures it has (≥ 0). */
  readonly done: number;
}

/** A payment total as HVZ reports it (`TotalAmount`, orders XSD l. 1400–). Decimal text, never a float. */
export interface VeuAmount {
  /** The amount as the bank wrote it, e.g. `"1234.50"`. */
  readonly value: string;
  /** `isCredit`: `true` only credits, `false` only debits, `null` not stated (mixed or not given). */
  readonly isCredit: boolean | null;
}

/**
 * One order waiting in the VEU queue, from HVZ (`HVZOrderDetailsType`, orders XSD l. 1327) or HVU
 * (`HVUOrderDetailsType`, l. 1181). Fields HVU does not carry are `null` for an HVU answer.
 */
export interface VeuOrder extends VeuOrderRef {
  /** Which overview it was read from. */
  readonly source: "HVZ" | "HVU";
  /**
   * `DataDigest` as the bank reports it: what an HVE signature is made over (32 bytes for A006).
   * **`null` from HVU**, which has no `DataDigest` (orders XSD l. 1181–1231): get it from
   * {@link VeuClient.status} (HVD) or list with HVZ before preparing a signature.
   */
  readonly dataDigest: Uint8Array | null;
  /** `DataDigest@SignatureVersion` (e.g. `"A006"`); `null` with `dataDigest`. */
  readonly signatureVersion: string | null;
  /** `OrderDataSize`: size of the uncompressed order data in bytes. */
  readonly dataSize: number;
  /** HVZ `OrderDataAvailable`: the original file can be fetched (HVT `completeOrderData=true`). `null` from HVU. */
  readonly dataAvailable: boolean | null;
  /** HVZ `OrderDetailsAvailable`: details can be fetched (HVT `completeOrderData=false`). `null` from HVU. */
  readonly detailsAvailable: boolean | null;
  /** `SigningInfo`. */
  readonly signing: VeuSigningInfo;
  /** `SignerInfo`, in the bank's order. */
  readonly signers: readonly VeuSigner[];
  /** `OriginatorInfo`: who submitted the order. */
  readonly originator: VeuParty;
  /** `AdditionalOrderInfo` (unstructured, ≤ 255 characters), or `null`. */
  readonly additionalInfo: string | null;
  /** HVZ `TotalOrders`: number of payments over all logical files; `null` when absent or from HVU. */
  readonly totalOrders: number | null;
  /** HVZ `TotalAmount`; `null` when absent or from HVU. */
  readonly totalAmount: VeuAmount | null;
  /** HVZ `Currency` (only when every payment has the same one); `null` otherwise. */
  readonly currency: string | null;
}

/** Options of {@link VeuClient.list}. */
export interface VeuListOptions {
  /**
   * `ServiceFilter`: only orders matching one of these. Absent or empty: every order the
   * subscriber may sign.
   */
  readonly serviceFilter?: readonly VeuServiceFilter[];
  /** `true` (default): HVZ, with digests and totals. `false`: HVU (no digest; {@link VeuOrder.dataDigest} is `null`). */
  readonly detailed?: boolean;
  /** Aborts the request. */
  readonly signal?: AbortSignal;
}

// ---------------------------------------------------------------------------------------------
// Signing through an external signer
// ---------------------------------------------------------------------------------------------

/**
 * How an A006 signature is made — fixed, the same for every request (EBICS signature version
 * A006; RFC 8017 RSASSA-PSS).
 *
 * **The PSS message is {@link SignatureRequest.toBeSigned} itself**: those 32 bytes are already
 * the SHA-256 of the order data, and the signature scheme hashes them once more (SHA-256 twice in
 * total — the same as the library's own `signA006(privateKey, sha256(orderData))` for uploads).
 * Do not hash them first. With WebCrypto:
 *
 * ```ts
 * const signature = new Uint8Array(
 *   await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, a006Key, request.toBeSigned),
 * ); // a006Key: an RSA-PSS key imported with hash SHA-256
 * ```
 */
export interface A006Parameters {
  /** EBICS signature version. */
  readonly version: "A006";
  /** RSASSA-PSS (RFC 8017 8.1). */
  readonly scheme: "RSASSA-PSS";
  /** The hash of EMSA-PSS. */
  readonly hash: "SHA-256";
  /** The mask generation function: MGF1 with SHA-256. */
  readonly mgf: "MGF1-SHA-256";
  /** Salt length in bytes. */
  readonly saltLength: 32;
  /** The PSS message is `toBeSigned` as given (already a digest; do not pre-hash). */
  readonly message: "toBeSigned";
}

/** Input of {@link VeuClient.prepareSignature}: an order reference and the digest to sign. */
export type PrepareSignatureInput = VeuOrderRef & {
  /** The order's `DataDigest` as HVZ / HVD reported it: 32 bytes. Any other length: `invalid_options`. */
  readonly dataDigest: Uint8Array;
};

/**
 * What an external signer must sign, made by {@link VeuClient.prepareSignature}. Plain data, safe
 * to hand to another process or a browser; frozen.
 *
 * {@link VeuClient.submitSignature} accepts a request only from the client that prepared it, and
 * only unchanged (`unknown_signature_request` otherwise).
 */
export interface SignatureRequest {
  /** What the signature does at the bank. Only `"HVE"` (add a signature) in this version. */
  readonly purpose: "HVE";
  /** The order it is for. */
  readonly order: VeuOrderRef;
  /** The 32 bytes the signer signs: the order's `DataDigest` (see {@link A006Parameters} — do not hash again). */
  readonly toBeSigned: Uint8Array;
  /** The fixed A006 parameters. */
  readonly algorithm: A006Parameters;
  /** The subscriber the signature is submitted as (this client's partner and user). */
  readonly signer: { readonly partnerId: string; readonly userId: string };
  /**
   * The key that must sign, so the signer can check it holds the right one: the keyring's external
   * A006 key, as its EBICS public-key hash and its certificate hash (lower-case hex).
   */
  readonly signatureKey: { readonly publicKeyHash: string; readonly certificateHash: string };
}

/** Options of {@link VeuClient.submitSignature}. */
export interface SubmitSignatureOptions {
  /** Aborts the request. An abort after the first request was written is `sent: true`. */
  readonly signal?: AbortSignal;
}

/** Result of an accepted {@link VeuClient.submitSignature}. */
export interface VeuSignResult {
  /** The order the signature was added to. */
  readonly order: VeuOrderRef;
  /** The EBICS transaction ID of the HVE (hex). */
  readonly transactionId: string;
  /** Always `true`: the signature reached the bank. A `sent: true` failure is never retried by the library. */
  readonly sent: true;
  /** Business return code of the last response (normally `000000`). */
  readonly returnCode: string;
  /** The bank's report text of the last response. */
  readonly reportText: string;
}

// ---------------------------------------------------------------------------------------------
// Read-only details (P2)
// ---------------------------------------------------------------------------------------------

/** HVD: one order's status (`HVDResponseOrderDataType`, orders XSD l. 886–936). */
export interface VeuStatus {
  readonly order: VeuOrderRef;
  /** `DataDigest`. */
  readonly dataDigest: Uint8Array;
  /** `DataDigest@SignatureVersion`. */
  readonly signatureVersion: string;
  /** `DisplayFile`: the accompanying ticket as the bank sent it (bytes; usually text). */
  readonly displayFile: Uint8Array;
  /** `OrderDataAvailable`. */
  readonly dataAvailable: boolean;
  /** `OrderDataSize`. */
  readonly dataSize: number;
  /** `OrderDetailsAvailable`. */
  readonly detailsAvailable: boolean;
  /** `SignerInfo`. */
  readonly signers: readonly VeuSigner[];
}

/** One account line of an HVT order info (`HVTAccountInfoType`). As the bank sends it. */
export interface VeuAccount {
  /** `AccountNumber@Role` or the bank's role text, where given. */
  readonly role: string | null;
  readonly accountNumber: string | null;
  readonly bankCode: string | null;
  readonly holder: string | null;
}

/** One single transaction of an order (`HVTOrderInfoType`, orders XSD l. 1012). */
export interface VeuOrderInfo {
  readonly msgName: string | null;
  readonly accounts: readonly VeuAccount[];
  /** `ExecutionDate` (`YYYY-MM-DD`), or `null`. */
  readonly executionDate: string | null;
  readonly amount: { readonly value: string; readonly isCredit: boolean | null; readonly currency: string | null };
  readonly descriptions: readonly { readonly type: "Purpose" | "Details" | "Comment"; readonly text: string }[];
}

/** A page of HVT details (`completeOrderData="false"`). */
export interface VeuPage {
  /** `fetchOffset`: index of the first single transaction. Default 0. */
  readonly offset: number;
  /** `fetchLimit`: maximum number returned, 0 for "no limit" as the schema allows. Default 100. */
  readonly limit: number;
}

/** HVT details (`HVTResponseOrderDataType`, orders XSD l. 982). */
export interface VeuDetails {
  readonly order: VeuOrderRef;
  /** `NumOrderInfos`: total single transactions of the order. */
  readonly total: number;
  /** The page asked for. */
  readonly page: VeuPage;
  readonly items: readonly VeuOrderInfo[];
}

// ---------------------------------------------------------------------------------------------
// Client and module
// ---------------------------------------------------------------------------------------------

/**
 * Options of {@link EbicskitVeuApi.createVeuClient}: the core client's options, protocol H005
 * only. The keyring's A006 key must be external; it is the same keyring the core client uses for
 * key setup (INI / HIA / letter / HPB) — a VEU client does no key management of its own.
 */
export type VeuClientOptions<P extends Profile = Profile> = Omit<ClientOptions<P>, "protocol"> & {
  readonly protocol: "H005";
};

/**
 * A VEU client for one subscriber at one bank. Every method that talks to the bank rejects with an
 * `EbicsError` (from `ebicskit`) that says in `sent` whether anything may have reached the bank.
 * Calls are serialised by the caller, as for the core client.
 */
export interface VeuClient {
  /** Always `"H005"`. */
  readonly protocol: "H005";
  /** HVZ (default) or HVU: the orders waiting for this subscriber's signature. No orders: `[]`. */
  list(options?: VeuListOptions): Promise<readonly VeuOrder[]>;
  /** Pure, no I/O: what the external signer must sign. Bad input: `invalid_options`, `sent: false`. */
  prepareSignature(order: PrepareSignatureInput): SignatureRequest;
  /**
   * HVE with a signature made outside the library. Checks, in this order and before any I/O, all
   * with `sent: false`: that this client prepared `request` and it is unchanged
   * (`unknown_signature_request`); that `signature` verifies under the keyring's external A006
   * public key over `request.toBeSigned` (`invalid_signature`) — both before any other
   * precondition such as activated bank keys. Then sends. A rejection after the first request left
   * says `sent: true` and is never retried here.
   */
  submitSignature(request: SignatureRequest, signature: Uint8Array, options?: SubmitSignatureOptions): Promise<VeuSignResult>;
  /** HVD: status, digest, display file and signers of one order. Read-only. */
  status(order: VeuOrderRef): Promise<VeuStatus>;
  /** HVT `completeOrderData="false"`: a page of the order's single transactions. Read-only. */
  details(order: VeuOrderRef, page?: VeuPage): Promise<VeuDetails>;
  /** HVT `completeOrderData="true"`: the order file as the bank holds it. Read-only. */
  originalFile(order: VeuOrderRef): Promise<Uint8Array>;
}

/** The runtime exports of `ebicskit/veu` — exactly these. A test pins the module's export list. */
export interface EbicskitVeuApi {
  /**
   * Creates a VEU client. Validates the options; refuses a keyring that does not hold an external
   * A006 key (`ClientError` `veu_needs_external_signer`, `sent: false`). Sends nothing.
   */
  createVeuClient<P extends Profile>(options: VeuClientOptions<P>): VeuClient;
}
