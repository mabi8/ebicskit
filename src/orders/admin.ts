/**
 * Package L — the generic admin-order table (HAA, HTD, HKD, HPD, HAC).
 * Contract: {@link CreateAdminOrders} in `src/internal/contracts.ts`.
 *
 * One table, one entry per order (plan § 7.1: `adminOrder(type, …)`, entries in a table). An entry
 * says the direction and reads the order data; the request itself is the protocol builder's
 * (`downloadInit` with an {@link AdminOrderSpec}). No VEU order (HVU, HVZ, HVD, HVT, HVE, HVS) is
 * in the table, and `get` refuses any type outside it.
 *
 * Written from the EBICS XSDs (`ebics_orders_H005.xsd`, `ebics_types_H005.xsd`,
 * `ebics_orders_H004.xsd`, `ebics_types_H004.xsd`). No file here is adapted from another
 * implementation.
 *
 * Reading rules, where the data leaves room:
 *
 * - **Orders** are the partner's `OrderInfo` entries that the public types can name (H005: `BTD` /
 *   `BTU` with a `Service`, or one of the five admin orders; H004: any order type), followed by
 *   orders that appear only in the user's `Permission`s. Others are skipped; the raw order data is
 *   returned next to the parsed form.
 * - **VEU orders** (HVU, HVZ, HVD, HVT, HVE, HVS) are never in `orders`: HTD / HKD report them in
 *   `veuOrders` (VEU F9, package VQ) — every one the partner's `OrderInfo`s or the users'
 *   `Permission`s name, once, with this user's strongest level when the user is known (as for
 *   `orders`). They are reported, not made sendable: only `ebicskit/veu` sends a VEU order.
 * - **Permissions** are joined to orders: H005 by `AdminOrderType` and an equal `Service` (a
 *   permission without `Service` covers every order of its `AdminOrderType`); H004 by order type.
 *   Several matching permissions report the **strongest** level (E > A > B > T): a caller looking
 *   for "transport only" (level T) is never told T while one of its permissions is stronger.
 *   `accountIds` is reported only when every matching permission names an account; `maxAmount`
 *   only when every matching permission carries the same limit.
 * - **HKD** lists every user of the partner and the reader does not know which one is "this
 *   subscriber": levels are reported only when HKD holds exactly one user.
 * - XSD defaults are applied: an account's or amount's `Currency` defaults to `EUR`, a support
 *   flag's `supported` to `true`. An absent support element is "unknown" (`undefined`).
 */
import { VerificationError } from "../errors.js";
import {
  NS,
  XmlSyntaxError,
  type AdminOrderEntry,
  type AdminOrderResults,
  type AdminOrders,
  type AdminOrderType,
  type CreateAdminOrders,
  type XmlCodec,
  type XmlElement,
} from "../internal/contracts.js";
import type {
  BankAccount,
  BtfSpec,
  ContainerType,
  Direction,
  HaaInfo,
  HpdInfo,
  HtdInfo,
  OfferedOrder,
  OfferedVeuOrder,
  OrderSpec,
  ProtocolVersion,
  VeuOrderType,
} from "../types.js";

/** The table's order types, in table order. */
const TYPES: readonly AdminOrderType[] = ["HAA", "HTD", "HKD", "HPD", "HAC"];
const ADMIN_SET: ReadonlySet<string> = new Set(TYPES);
const CONTAINERS: readonly ContainerType[] = ["ZIP", "XML", "SVC"];
const ORDER_NS: Readonly<Record<ProtocolVersion, string>> = { H005: NS.H005, H004: NS.H004 };
/** The VEU orders HTD / HKD may list (F9). Reported in `veuOrders`, never in `orders`. */
const VEU_TYPES: ReadonlySet<string> = new Set<VeuOrderType>(["HVU", "HVZ", "HVD", "HVT", "HVE", "HVS"]);
/** Authorisation levels, weakest first. An unknown level ranks above all (reported as is). */
const LEVEL_RANK: Readonly<Record<string, number>> = { T: 0, B: 1, A: 2, E: 3 };

type Mutable<T> = { -readonly [K in keyof T]: T[K] };

const invalid = (order: AdminOrderType, message: string, cause?: unknown): VerificationError =>
  new VerificationError("order_data_invalid", `${order} order data: ${message}`, { order, ...(cause !== undefined && { cause }) });

/** Deep-freezes plain data (objects and arrays). */
function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Reads order data of one admin order type: parse, root check, and small typed accessors. */
class Reader {
  readonly ns: string;
  constructor(
    readonly xml: XmlCodec,
    readonly order: AdminOrderType,
    readonly protocol: ProtocolVersion,
  ) {
    this.ns = ORDER_NS[protocol];
  }

  fail(message: string, cause?: unknown): never {
    throw invalid(this.order, message, cause);
  }

  root(data: Uint8Array, rootName: string): XmlElement {
    let root: XmlElement;
    try {
      root = this.xml.parse(data).root;
    } catch (cause) {
      if (cause instanceof XmlSyntaxError) this.fail("not well-formed XML", cause);
      throw cause;
    }
    if (root.namespaceUri !== this.ns || root.localName !== rootName) this.fail(`root element is not {${this.ns}}${rootName}`);
    return root;
  }

  all(el: XmlElement, name: string): XmlElement[] {
    return this.xml.children(el, this.ns, name);
  }

  opt(el: XmlElement, name: string): XmlElement | null {
    const found = this.all(el, name);
    if (found.length > 1) this.fail(`more than one ${name} in ${el.localName}`);
    return found[0] ?? null;
  }

  req(el: XmlElement, name: string): XmlElement {
    const found = this.opt(el, name);
    if (found === null) this.fail(`${el.localName} has no ${name}`);
    return found;
  }

  /** Trimmed text of an optional child; empty counts as absent. */
  optText(el: XmlElement, name: string): string | undefined {
    const c = this.opt(el, name);
    const t = c === null ? "" : this.xml.text(c).trim();
    return t === "" ? undefined : t;
  }

  reqText(el: XmlElement, name: string): string {
    const t = this.optText(el, name);
    if (t === undefined) this.fail(`${el.localName} has no ${name}`);
    return t;
  }

  attr(el: XmlElement, name: string): string | undefined {
    const v = this.xml.attribute(el, null, name)?.trim();
    return v === undefined || v === "" ? undefined : v;
  }

  /** An XSD boolean attribute with a default. */
  bool(el: XmlElement, name: string, dflt: boolean): boolean {
    const v = this.attr(el, name);
    if (v === undefined) return dflt;
    if (v === "true" || v === "1") return true;
    if (v === "false" || v === "0") return false;
    return this.fail(`${el.localName}@${name} is not a boolean`);
  }

  /** A support flag element (`supported`, default true); absent element = unknown. */
  flag(el: XmlElement, name: string): boolean | undefined {
    const f = this.opt(el, name);
    return f === null ? undefined : this.bool(f, "supported", true);
  }

  /** An XSD list of tokens. */
  list(text: string): string[] {
    return text.split(/[\t\n\r ]+/).filter((s) => s !== "");
  }

  /** H005 `RestrictedServiceType` → a BTF spec. */
  service(el: XmlElement): BtfSpec {
    const spec: Mutable<BtfSpec> = { kind: "btf", service: this.reqText(el, "ServiceName"), msgName: "" };
    const scope = this.optText(el, "Scope");
    if (scope !== undefined) spec.scope = scope;
    const option = this.optText(el, "ServiceOption");
    if (option !== undefined) spec.option = option;
    const container = this.opt(el, "Container");
    if (container !== null) {
      const t = this.attr(container, "containerType");
      if (t === undefined || !(CONTAINERS as readonly string[]).includes(t)) this.fail("Container@containerType is not ZIP, XML or SVC");
      spec.container = t as ContainerType;
    }
    const msg = this.req(el, "MsgName");
    spec.msgName = this.xml.text(msg).trim();
    if (spec.msgName === "") this.fail("MsgName is empty");
    const version = this.attr(msg, "version");
    if (version !== undefined) spec.msgVersion = version;
    const variant = this.attr(msg, "variant");
    if (variant !== undefined) spec.msgVariant = variant;
    const format = this.attr(msg, "format");
    if (format !== undefined) spec.msgFormat = format;
    return spec;
  }

  /** An H004 order type (or one of the admin orders) → a spec. */
  orderType(t: string): OrderSpec {
    return ADMIN_SET.has(t) ? { kind: "admin", type: t as AdminOrderType } : { kind: "orderType", orderType: t };
  }
}

/** Stable key of a spec, for joining and de-duplication. */
function specKey(spec: OrderSpec): string {
  switch (spec.kind) {
    case "admin":
      return `admin ${spec.type}`;
    case "orderType":
      return `type ${spec.orderType}`;
    case "btf":
      return ["btf", spec.service, spec.scope, spec.option, spec.msgName, spec.msgVersion, spec.msgVariant, spec.msgFormat, spec.container]
        .map((p) => p ?? "")
        .join("\u0000");
  }
}

// =============================================================================================
// HAA
// =============================================================================================

function parseHaa(r: Reader, data: Uint8Array): HaaInfo {
  const root = r.root(data, "HAAResponseOrderData");
  const orders: OrderSpec[] =
    r.protocol === "H005" ? r.all(root, "Service").map((s) => r.service(s)) : r.list(r.xml.text(r.req(root, "OrderTypes"))).map((t) => r.orderType(t));
  return freeze({ orders });
}

// =============================================================================================
// HTD / HKD
// =============================================================================================

/** One `OrderInfo` the public types can name. */
interface OrderRow {
  readonly spec: OrderSpec;
  /** H005 `AdminOrderType` (`BTD`, `BTU`, `HAC`, …); H004 the order type. */
  readonly adminType: string;
  readonly direction?: Direction;
  readonly requiredSignatures?: number;
}

/** One `Permission`, flattened. H004 permissions with several order types become several rows. */
interface PermissionRow {
  /** H005 `AdminOrderType`; H004 the order type. */
  readonly adminType: string;
  /** H005 only: the service, if the permission names one. */
  readonly service: BtfSpec | null;
  readonly level?: string;
  readonly accountId?: string;
  readonly maxAmount?: { readonly amount: string; readonly currency: string };
}

function parseAccounts(r: Reader, partner: XmlElement): BankAccount[] {
  return r.all(partner, "AccountInfo").map((a) => {
    const id = r.attr(a, "ID");
    if (id === undefined) r.fail("AccountInfo without ID");
    const account: Mutable<BankAccount> = { id, currency: r.attr(a, "Currency") ?? "EUR" };
    const numbers = r.all(a, "AccountNumber");
    const number =
      numbers.find((n) => r.bool(n, "international", false)) ?? numbers[0] ?? r.all(a, "NationalAccountNumber")[0];
    if (number !== undefined) {
      const t = r.xml.text(number).trim();
      if (t !== "") account.accountNumber = t;
    }
    const codes = r.all(a, "BankCode");
    const code = codes.find((c) => r.bool(c, "international", false)) ?? codes[0] ?? r.all(a, "NationalBankCode")[0];
    if (code !== undefined) {
      const t = r.xml.text(code).trim();
      if (t !== "") account.bankCode = t;
    }
    const holder = r.optText(a, "AccountHolder");
    if (holder !== undefined) account.holder = holder;
    const description = r.attr(a, "Description");
    if (description !== undefined) account.description = description;
    return account;
  });
}

function parseOrderInfos(r: Reader, partner: XmlElement): OrderRow[] {
  const rows: OrderRow[] = [];
  const els = r.all(partner, "OrderInfo");
  if (els.length === 0) r.fail("PartnerInfo has no OrderInfo");
  for (const o of els) {
    const sigs = r.optText(o, "NumSigRequired");
    let requiredSignatures: number | undefined;
    if (sigs !== undefined) {
      if (!/^\d{1,9}$/.test(sigs)) r.fail("NumSigRequired is not a non-negative integer");
      requiredSignatures = Number(sigs);
    }
    const extra = requiredSignatures === undefined ? {} : { requiredSignatures };
    if (r.protocol === "H005") {
      const t = r.reqText(o, "AdminOrderType");
      const svc = r.opt(o, "Service");
      if ((t === "BTD" || t === "BTU") && svc !== null) {
        rows.push({ spec: r.service(svc), adminType: t, direction: t === "BTD" ? "download" : "upload", ...extra });
      } else if (ADMIN_SET.has(t)) {
        rows.push({ spec: { kind: "admin", type: t as AdminOrderType }, adminType: t, direction: "download", ...extra });
      }
      // Anything else (a VEU order, a BTD without Service) cannot be named by the public types.
    } else {
      const t = r.reqText(o, "OrderType");
      const tt = r.reqText(o, "TransferType");
      if (tt !== "Download" && tt !== "Upload") r.fail("TransferType is not Download or Upload");
      rows.push({ spec: r.orderType(t), adminType: t, direction: tt === "Download" ? "download" : "upload", ...extra });
    }
  }
  return rows;
}

function parsePermissions(r: Reader, user: XmlElement): PermissionRow[] {
  const rows: PermissionRow[] = [];
  for (const p of r.all(user, "Permission")) {
    const level = r.attr(p, "AuthorisationLevel");
    const accountId = r.optText(p, "AccountID");
    const amountEl = r.opt(p, "MaxAmount");
    let maxAmount: PermissionRow["maxAmount"];
    if (amountEl !== null) {
      const amount = r.xml.text(amountEl).trim();
      if (!/^\d+(\.\d+)?$/.test(amount)) r.fail("MaxAmount is not an amount");
      maxAmount = { amount, currency: r.attr(amountEl, "Currency") ?? "EUR" };
    }
    const common = { ...(level !== undefined && { level }), ...(accountId !== undefined && { accountId }), ...(maxAmount !== undefined && { maxAmount }) };
    if (r.protocol === "H005") {
      const svc = r.opt(p, "Service");
      rows.push({ adminType: r.reqText(p, "AdminOrderType"), service: svc === null ? null : r.service(svc), ...common });
    } else {
      for (const t of r.list(r.xml.text(r.req(p, "OrderTypes")))) rows.push({ adminType: t, service: null, ...common });
    }
  }
  return rows;
}

/** Whether a permission covers an order. */
function covers(p: PermissionRow, o: OrderRow): boolean {
  if (p.adminType !== o.adminType) return false;
  return p.service === null || specKey(p.service) === specKey(o.spec);
}

/** The order a permission names by itself, when no `OrderInfo` lists it; `null` if it cannot be named. */
function permissionOrder(r: Reader, p: PermissionRow): OrderRow | null {
  if (r.protocol === "H004") {
    return { spec: r.orderType(p.adminType), adminType: p.adminType };
  }
  if ((p.adminType === "BTD" || p.adminType === "BTU") && p.service !== null) {
    return { spec: p.service, adminType: p.adminType, direction: p.adminType === "BTD" ? "download" : "upload" };
  }
  if (ADMIN_SET.has(p.adminType)) return { spec: { kind: "admin", type: p.adminType as AdminOrderType }, adminType: p.adminType, direction: "download" };
  return null;
}

function offered(o: OrderRow, perms: readonly PermissionRow[] | null): OfferedOrder {
  const out: Mutable<OfferedOrder> = { spec: o.spec };
  if (o.direction !== undefined) out.direction = o.direction;
  if (perms !== null && perms.length > 0) {
    const levels = perms.flatMap((p) => (p.level === undefined ? [] : [p.level]));
    const level = strongest(levels);
    if (level !== undefined) out.authorisationLevel = level;
    if (perms.every((p) => p.accountId !== undefined)) {
      out.accountIds = [...new Set(perms.map((p) => p.accountId ?? ""))];
    }
    const [first] = perms;
    if (first?.maxAmount !== undefined && perms.every((p) => p.maxAmount?.amount === first.maxAmount?.amount && p.maxAmount?.currency === first.maxAmount?.currency)) {
      out.maxAmount = first.maxAmount;
    }
  }
  if (o.requiredSignatures !== undefined) out.requiredSignatures = o.requiredSignatures;
  return out;
}

/** The strongest of `levels` (E > A > B > T; an unknown level ranks above all), or `undefined`. */
function strongest(levels: readonly string[]): string | undefined {
  return levels.length === 0 ? undefined : levels.reduce((a, b) => ((LEVEL_RANK[b] ?? 99) > (LEVEL_RANK[a] ?? 99) ? b : a));
}

/**
 * F9: the VEU orders the partner's `OrderInfo`s and the user's `Permission`s name (H005
 * `AdminOrderType`, H004 `OrderType` / `OrderTypes`), in order of first appearance. The level is
 * the strongest of this user's permissions for that order type — only when the user is known
 * (`perms` not `null`), as for {@link offered}. Permissions that name a `Service` count too: a VEU
 * permission may be limited to a service, and the level is still this user's for that order type.
 */
function veuOrdersOf(r: Reader, partner: XmlElement, perms: readonly PermissionRow[] | null, allPerms: readonly PermissionRow[]): OfferedVeuOrder[] {
  const types: string[] = [];
  const add = (t: string): void => {
    if (VEU_TYPES.has(t) && !types.includes(t)) types.push(t);
  };
  for (const o of r.all(partner, "OrderInfo")) add(r.reqText(o, r.protocol === "H005" ? "AdminOrderType" : "OrderType"));
  for (const p of allPerms) add(p.adminType);
  return types.map((t) => {
    const level = perms === null ? undefined : strongest(perms.filter((p) => p.adminType === t).flatMap((p) => (p.level === undefined ? [] : [p.level])));
    return { type: t as VeuOrderType, ...(level !== undefined && { authorisationLevel: level }) };
  });
}

function parseHtdLike(r: Reader, data: Uint8Array, rootName: string, users: "one" | "many"): HtdInfo {
  const root = r.root(data, rootName);
  const partner = r.req(root, "PartnerInfo");
  const userEls = r.all(root, "UserInfo");
  if (users === "one" ? userEls.length !== 1 : userEls.length === 0) r.fail(`expected ${users === "one" ? "exactly one" : "at least one"} UserInfo, found ${userEls.length}`);
  const orderRows = parseOrderInfos(r, partner);
  const accounts = parseAccounts(r, partner);
  const addressInfo = r.opt(partner, "AddressInfo");
  const partnerName = addressInfo === null ? undefined : r.optText(addressInfo, "Name");

  // Levels only for a known single user (always for HTD; for HKD only if it lists one user).
  const [onlyUser] = userEls;
  const perms = userEls.length === 1 && onlyUser !== undefined ? parsePermissions(r, onlyUser) : null;
  // Parse every user's permissions anyway, so malformed data is refused whatever the count.
  const allPerms = perms ?? userEls.flatMap((u) => parsePermissions(r, u));

  const orders: OfferedOrder[] = [];
  const seen = new Set<string>();
  for (const o of orderRows) {
    const key = specKey(o.spec);
    if (seen.has(key)) continue;
    seen.add(key);
    orders.push(offered(o, perms === null ? null : perms.filter((p) => covers(p, o))));
  }
  if (perms !== null) {
    for (const p of perms) {
      if (orderRows.some((o) => covers(p, o))) continue;
      const o = permissionOrder(r, p);
      if (o === null) continue;
      const key = specKey(o.spec);
      if (seen.has(key)) continue;
      seen.add(key);
      orders.push(offered(o, perms.filter((q) => covers(q, o))));
    }
  }
  const info: Mutable<HtdInfo> = { accounts, orders, veuOrders: veuOrdersOf(r, partner, perms, allPerms) };
  if (partnerName !== undefined) info.partnerName = partnerName;
  return freeze(info);
}

// =============================================================================================
// HPD
// =============================================================================================

function parseHpd(r: Reader, data: Uint8Array): HpdInfo {
  const root = r.root(data, "HPDResponseOrderData");
  const params = r.req(root, "ProtocolParams");
  const version = r.req(params, "Version");
  const protocolVersions = r.list(r.reqText(version, "Protocol"));
  const info: Mutable<HpdInfo> = { protocolVersions };
  const set = (key: "recovery" | "prevalidation" | "x509Data" | "clientDataDownload" | "downloadableOrderData", name: string) => {
    const v = r.flag(params, name);
    if (v !== undefined) info[key] = v;
  };
  set("recovery", "Recovery");
  set("prevalidation", "PreValidation");
  set("x509Data", "X509Data");
  set("clientDataDownload", "ClientDataDownload");
  set("downloadableOrderData", "DownloadableOrderData");
  return freeze(info);
}

// =============================================================================================
// The table
// =============================================================================================

/** Creates the admin-order table. */
export const createAdminOrders: CreateAdminOrders = ({ xml }) => {
  const entry = <T extends AdminOrderType>(type: T, parse: (r: Reader, data: Uint8Array) => AdminOrderResults[T]): AdminOrderEntry<T> =>
    Object.freeze({ type, direction: "download" as const, parse: (protocol: ProtocolVersion, data: Uint8Array) => parse(new Reader(xml, type, protocol), data) });

  const table: { readonly [T in AdminOrderType]: AdminOrderEntry<T> } = {
    HAA: entry("HAA", parseHaa),
    HTD: entry("HTD", (r, d) => parseHtdLike(r, d, "HTDResponseOrderData", "one")),
    HKD: entry("HKD", (r, d) => parseHtdLike(r, d, "HKDResponseOrderData", "many")),
    HPD: entry("HPD", parseHpd),
    // HAC is ISO 20022 (pain.002): returned raw, never parsed here.
    HAC: entry("HAC", () => null),
  };
  const entries: readonly AdminOrderEntry[] = Object.freeze(TYPES.map((t) => table[t] as AdminOrderEntry));

  const orders: AdminOrders = {
    entries,
    get<T extends AdminOrderType>(type: T): AdminOrderEntry<T> {
      if (!ADMIN_SET.has(type)) throw new Error(`${type as string} is not an admin order of this library`);
      return table[type];
    },
  };
  return Object.freeze(orders);
};
