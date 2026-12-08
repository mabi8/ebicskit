/**
 * The profile schema: bank variants as data.
 *
 * A **profile** says, for one market (Germany's DK rules, Switzerland's SIX rules, …), which
 * business **roles** exist — "statement.camt053", "payment.sepa", … — and which EBICS order each
 * role is at the bank: a BTF for EBICS 3.0 (H005), an order type for EBICS 2.5 (H004).
 *
 * Rules a profile must follow, all checked by {@link checkProfile}:
 *
 * - **No entry without a source.** Every role cites a document in `sources` and the page or
 *   section where the mapping is written.
 * - **Nothing is guessed.** A mapping not found in a primary document has `status: "unverified"`;
 *   it becomes `"bank-confirmed"` only with a compatibility report linked in `report`.
 * - **Behaviour differences are named quirks**, from a closed list ({@link QuirkName}), each with a
 *   test in the library — never `if (profile.id === …)` in protocol code.
 * - **The bank wins over the profile.** A profile is the default and the documentation; the
 *   bank's own HTD / HAA list is the authority, and {@link EbicsClient.downloadRaw} /
 *   {@link EbicsClient.uploadRaw} take the bank's spec directly.
 *
 * A new country is one new data file plus its mock-bank scenario: no change under `src/protocol/`.
 * A user can write their own profile, or spread a shipped one and override a role:
 *
 * ```ts
 * const mine = { ...profiles.de, id: "de-mybank", roles: { ...profiles.de.roles, "statement.camt053": { … } } };
 * ```
 *
 * @packageDocumentation
 */

import { ClientError } from "../errors.js";
import type { ContainerType, Direction, ProtocolVersion, SignatureFlag, LetterLanguage } from "../types.js";

/** A document a profile's mappings are taken from. */
export interface ProfileSource {
  /** Short ID the roles cite, e.g. `"dk-anlage3"`, `"ebics-3.0"`. Lower case, digits, dots, dashes. */
  readonly id: string;
  /** Title of the document. */
  readonly title: string;
  /** Where it is published. `https://` only. */
  readonly url: string;
  /** The version or date of the document that was read. */
  readonly version: string;
}

/**
 * Where a role's mapping is written: a source from {@link Profile.sources} and a locator inside it
 * ("p. 42", "§ 2.3, table 7", "annex 3, row CCT").
 */
export interface RoleSource {
  /** The {@link ProfileSource.id}. */
  readonly ref: string;
  /** Page, section or table. Required, non-empty. */
  readonly locator: string;
}

/**
 * How well a role's mapping is established.
 *
 * - `"spec"` — taken from the market's published specification.
 * - `"unverified"` — believed, but not found in a primary document, or the document is ambiguous.
 *   The default for anything in doubt.
 * - `"bank-confirmed"` — a real bank delivered or accepted it; {@link RoleSpec.report} links the
 *   compatibility report.
 */
export type RoleStatus = "spec" | "unverified" | "bank-confirmed";

/** A role's order in EBICS 3.0 (H005): a BTF. Field names as in {@link BtfSpec}. */
export interface H005RoleSpec {
  /** `ServiceName`, exactly 3 of `[A-Z0-9]`. */
  readonly service: string;
  /** `Scope`, 2–3 of `[A-Z0-9]`. */
  readonly scope?: string;
  /** `ServiceOption`, 3–10 of `[A-Z0-9]`. */
  readonly option?: string;
  /** `MsgName`, 1–10 of `[a-z0-9.]`. */
  readonly msgName: string;
  /** `MsgName@version`, 2–3 digits. */
  readonly msgVersion?: string;
  /** `MsgName@variant`, 2–3 digits. */
  readonly msgVariant?: string;
  /** `MsgName@format`, 1–4 of `[A-Z0-9]`. */
  readonly msgFormat?: string;
  /** `Container@containerType`. */
  readonly container?: ContainerType;
  /** Upload roles only: the `SignatureFlag`. Default `"absent"`. Rejected on download roles. */
  readonly signatureFlag?: SignatureFlag;
}

/** A role's order in EBICS 2.5 (H004): an order type and attribute. */
export interface H004RoleSpec {
  /** The order type, exactly 3 of `[A-Z0-9]`. */
  readonly orderType: string;
  /**
   * The order attribute; default `DZHNN` in both directions (for an upload: authorised outside
   * EBICS, the same as H005's default `signatureFlag` "absent"). `OZHNN` must be stated.
   */
  readonly attribute?: "DZHNN" | "OZHNN";
}

/** One business role of a profile. At least one of `h005` / `h004` is present. */
export interface RoleSpec {
  /** Whether the client downloads or uploads this role. */
  readonly direction: Direction;
  /** One line saying what the role is, for documentation. */
  readonly description: string;
  /** The H005 mapping. Allowed only if the profile lists `"H005"` in `protocols`. */
  readonly h005?: H005RoleSpec;
  /** The H004 mapping. Allowed only if the profile lists `"H004"` in `protocols`. */
  readonly h004?: H004RoleSpec;
  /** How well established the mapping is. */
  readonly status: RoleStatus;
  /** Where the mapping is written. */
  readonly source: RoleSource;
  /** For `"bank-confirmed"`: link to the compatibility report. Required then, rejected otherwise. */
  readonly report?: string;
}

/**
 * How subscriber keys are presented in INI / HIA, per protocol.
 *
 * - `"x509-self-signed"` — the subscriber sends self-signed X.509 certificates (EBICS 3.0 default).
 * - `"x509-ca"` — certificates issued by a CA (not generated by this library; import them).
 * - `"rsa-key-value"` — bare RSA key values (modulus + exponent), the EBICS 2.5 default.
 * - `"x509"` — EBICS 2.5 with X.509 data in addition to the key value.
 */
export type KeyManagementForm = "x509-self-signed" | "x509-ca" | "rsa-key-value" | "x509";

/**
 * What the INI / HIA letter's hash is computed over.
 *
 * - `"public-key"` — SHA-256 of the public key in the EBICS key-hash form (exponent + modulus).
 * - `"certificate"` — SHA-256 of the DER-encoded certificate.
 */
export type LetterHashForm = "public-key" | "certificate";

/**
 * Named behaviour differences of real banks, each with a test in the library. Closed list: a new
 * quirk is a change to this type, its implementation and its test, in one PR.
 *
 * - `"segment-count-absent"` — download responses may omit `NumSegments`; the client then relies
 *   on the `lastSegment` flag of each segment to know the transfer is complete.
 */
export type QuirkName = "segment-count-absent";

/** All quirk names, for validation. */
export const QUIRK_NAMES: readonly QuirkName[] = ["segment-count-absent"];

/**
 * A bank variant. A plain object: no functions, no classes, JSON-serialisable.
 */
export interface Profile {
  /** Stable ID, lower case: `"de"`, `"ch"`, `"de-mybank"`. `[a-z][a-z0-9-]{0,31}`. */
  readonly id: string;
  /** Human-readable name. */
  readonly label: string;
  /** The documents the roles cite. At least one. */
  readonly sources: readonly ProfileSource[];
  /** Protocol versions the profile has mappings for. At least one, no duplicates. */
  readonly protocols: readonly ProtocolVersion[];
  /**
   * Key presentation per protocol. A value is required for each protocol in `protocols`.
   * H005 allows `x509-self-signed` / `x509-ca`; H004 allows `rsa-key-value` / `x509`.
   */
  readonly keyManagement: {
    readonly H005?: "x509-self-signed" | "x509-ca";
    readonly H004?: "rsa-key-value" | "x509";
  };
  /** The initialisation letter. */
  readonly letter: {
    /** Hash form per protocol; required for each protocol in `protocols`. */
    readonly hash: { readonly H005?: LetterHashForm; readonly H004?: LetterHashForm };
    /** Languages the letter can be rendered in. At least one. */
    readonly langs: readonly LetterLanguage[];
  };
  /**
   * The roles, by name. A name is lower case, dot-separated, at least two parts:
   * `"statement.camt053"`, `"payment.sepa"`, `"documents.zip"`. Each part `[a-z0-9][a-z0-9-]*`.
   */
  readonly roles: Readonly<Record<string, RoleSpec>>;
  /** Quirks this market's banks are known to need. */
  readonly quirks?: readonly QuirkName[];
}

/** One problem found by {@link checkProfile}. */
export interface ProfileIssue {
  /** JSON-path-like location, e.g. `roles["payment.sepa"].h005.service`. */
  readonly path: string;
  /** What is wrong. */
  readonly message: string;
}

const RE = {
  id: /^[a-z][a-z0-9-]{0,31}$/,
  sourceId: /^[a-z0-9][a-z0-9.-]{0,47}$/,
  role: /^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$/,
  service: /^[A-Z0-9]{3}$/,
  scope: /^[A-Z0-9]{2,3}$/,
  option: /^[A-Z0-9]{3,10}$/,
  msgName: /^[a-z0-9.]{1,10}$/,
  num: /^[0-9]{2,3}$/,
  msgFormat: /^[A-Z0-9]{1,4}$/,
  orderType: /^[A-Z0-9]{3}$/,
  https: /^https:\/\/[^\s]+$/,
};

const PROTOCOLS: readonly ProtocolVersion[] = ["H005", "H004"];
const CONTAINERS: readonly ContainerType[] = ["ZIP", "XML", "SVC"];
const SIGNATURE_FLAGS: readonly SignatureFlag[] = ["absent", "present", "request-eds"];
const LANGS: readonly LetterLanguage[] = ["de", "en", "fr"];
const HASH_FORMS: readonly LetterHashForm[] = ["public-key", "certificate"];
const KEY_FORMS = { H005: ["x509-self-signed", "x509-ca"], H004: ["rsa-key-value", "x509"] } as const;

const ROLE_KEYS = new Set(["direction", "description", "h005", "h004", "status", "source", "report"]);
const H005_KEYS = new Set([
  "service", "scope", "option", "msgName", "msgVersion", "msgVariant", "msgFormat", "container", "signatureFlag",
]);
const H004_KEYS = new Set(["orderType", "attribute"]);
const PROFILE_KEYS = new Set(["id", "label", "sources", "protocols", "keyManagement", "letter", "roles", "quirks"]);

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function nonEmpty(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

/**
 * Lists every problem of a candidate profile. Unknown keys are problems too (a typo must not
 * silently drop a setting). Returns an empty array for a valid profile.
 */
export function checkProfile(input: unknown): ProfileIssue[] {
  const issues: ProfileIssue[] = [];
  const add = (path: string, message: string): void => {
    issues.push({ path, message });
  };
  if (!isObj(input)) {
    add("", "profile must be an object");
    return issues;
  }
  for (const k of Object.keys(input)) if (!PROFILE_KEYS.has(k)) add(k, "unknown key");

  if (typeof input.id !== "string" || !RE.id.test(input.id)) add("id", "must match [a-z][a-z0-9-]{0,31}");
  if (!nonEmpty(input.label)) add("label", "must be a non-empty string");

  // sources
  const sourceIds = new Set<string>();
  if (!Array.isArray(input.sources) || input.sources.length === 0) {
    add("sources", "must be a non-empty array");
  } else {
    input.sources.forEach((s: unknown, i) => {
      const p = `sources[${i}]`;
      if (!isObj(s)) return add(p, "must be an object");
      for (const k of Object.keys(s)) if (!["id", "title", "url", "version"].includes(k)) add(`${p}.${k}`, "unknown key");
      if (typeof s.id !== "string" || !RE.sourceId.test(s.id)) add(`${p}.id`, "must match [a-z0-9][a-z0-9.-]*");
      else if (sourceIds.has(s.id)) add(`${p}.id`, `duplicate source id "${s.id}"`);
      else sourceIds.add(s.id);
      if (!nonEmpty(s.title)) add(`${p}.title`, "must be a non-empty string");
      if (typeof s.url !== "string" || !RE.https.test(s.url)) add(`${p}.url`, "must be an https:// URL");
      if (!nonEmpty(s.version)) add(`${p}.version`, "must be a non-empty string");
    });
  }

  // protocols
  const protocols = new Set<ProtocolVersion>();
  if (!Array.isArray(input.protocols) || input.protocols.length === 0) {
    add("protocols", "must be a non-empty array");
  } else {
    input.protocols.forEach((p: unknown, i) => {
      if (!PROTOCOLS.includes(p as ProtocolVersion)) add(`protocols[${i}]`, 'must be "H005" or "H004"');
      else if (protocols.has(p as ProtocolVersion)) add(`protocols[${i}]`, "duplicate protocol");
      else protocols.add(p as ProtocolVersion);
    });
  }

  // keyManagement
  if (!isObj(input.keyManagement)) {
    add("keyManagement", "must be an object");
  } else {
    const km = input.keyManagement;
    for (const k of Object.keys(km)) if (!PROTOCOLS.includes(k as ProtocolVersion)) add(`keyManagement.${k}`, "unknown key");
    for (const proto of PROTOCOLS) {
      const v = km[proto];
      if (v === undefined) {
        if (protocols.has(proto)) add(`keyManagement.${proto}`, `required because protocols lists ${proto}`);
      } else if (!(KEY_FORMS[proto] as readonly string[]).includes(v as string)) {
        add(`keyManagement.${proto}`, `must be one of ${KEY_FORMS[proto].join(", ")}`);
      } else if (!protocols.has(proto)) {
        add(`keyManagement.${proto}`, `${proto} is not in protocols`);
      }
    }
  }

  // letter
  if (!isObj(input.letter)) {
    add("letter", "must be an object");
  } else {
    const l = input.letter;
    for (const k of Object.keys(l)) if (k !== "hash" && k !== "langs") add(`letter.${k}`, "unknown key");
    if (!isObj(l.hash)) {
      add("letter.hash", "must be an object");
    } else {
      const h = l.hash;
      for (const k of Object.keys(h)) if (!PROTOCOLS.includes(k as ProtocolVersion)) add(`letter.hash.${k}`, "unknown key");
      for (const proto of PROTOCOLS) {
        const v = h[proto];
        if (v === undefined) {
          if (protocols.has(proto)) add(`letter.hash.${proto}`, `required because protocols lists ${proto}`);
        } else if (!HASH_FORMS.includes(v as LetterHashForm)) {
          add(`letter.hash.${proto}`, 'must be "public-key" or "certificate"');
        } else if (!protocols.has(proto)) {
          add(`letter.hash.${proto}`, `${proto} is not in protocols`);
        }
      }
    }
    if (!Array.isArray(l.langs) || l.langs.length === 0) add("letter.langs", "must be a non-empty array");
    else
      l.langs.forEach((x: unknown, i) => {
        if (!LANGS.includes(x as LetterLanguage)) add(`letter.langs[${i}]`, 'must be "de", "en" or "fr"');
      });
  }

  // roles
  if (!isObj(input.roles)) {
    add("roles", "must be an object");
  } else {
    for (const [name, role] of Object.entries(input.roles)) {
      const p = `roles[${JSON.stringify(name)}]`;
      if (!RE.role.test(name)) add(p, "role name must be lower case, dot-separated, at least two parts");
      checkRole(role, p, protocols, sourceIds, add);
    }
  }

  // quirks
  if (input.quirks !== undefined) {
    if (!Array.isArray(input.quirks)) add("quirks", "must be an array");
    else
      input.quirks.forEach((q: unknown, i) => {
        if (!QUIRK_NAMES.includes(q as QuirkName)) add(`quirks[${i}]`, `unknown quirk; known: ${QUIRK_NAMES.join(", ")}`);
      });
  }
  return issues;
}

function checkRole(
  role: unknown,
  p: string,
  protocols: ReadonlySet<ProtocolVersion>,
  sourceIds: ReadonlySet<string>,
  add: (path: string, message: string) => void,
): void {
  if (!isObj(role)) return add(p, "must be an object");
  for (const k of Object.keys(role)) if (!ROLE_KEYS.has(k)) add(`${p}.${k}`, "unknown key");

  const direction = role.direction;
  if (direction !== "download" && direction !== "upload") add(`${p}.direction`, 'must be "download" or "upload"');
  if (!nonEmpty(role.description)) add(`${p}.description`, "must be a non-empty string");

  if (role.h005 === undefined && role.h004 === undefined) add(p, "needs an h005 or an h004 mapping");

  if (role.h005 !== undefined) {
    const q = `${p}.h005`;
    if (!protocols.has("H005")) add(q, "H005 is not in protocols");
    const h = role.h005;
    if (!isObj(h)) add(q, "must be an object");
    else {
      for (const k of Object.keys(h)) if (!H005_KEYS.has(k)) add(`${q}.${k}`, "unknown key");
      const str = (k: string, re: RegExp, required: boolean, what: string): void => {
        const v = h[k];
        if (v === undefined) {
          if (required) add(`${q}.${k}`, "required");
        } else if (typeof v !== "string" || !re.test(v)) add(`${q}.${k}`, `must be ${what}`);
      };
      str("service", RE.service, true, "3 of [A-Z0-9]");
      str("scope", RE.scope, false, "2-3 of [A-Z0-9]");
      str("option", RE.option, false, "3-10 of [A-Z0-9]");
      str("msgName", RE.msgName, true, "1-10 of [a-z0-9.]");
      str("msgVersion", RE.num, false, "2-3 digits");
      str("msgVariant", RE.num, false, "2-3 digits");
      str("msgFormat", RE.msgFormat, false, "1-4 of [A-Z0-9]");
      if (h.container !== undefined && !CONTAINERS.includes(h.container as ContainerType))
        add(`${q}.container`, 'must be "ZIP", "XML" or "SVC"');
      if (h.signatureFlag !== undefined) {
        if (!SIGNATURE_FLAGS.includes(h.signatureFlag as SignatureFlag))
          add(`${q}.signatureFlag`, 'must be "absent", "present" or "request-eds"');
        else if (direction === "download") add(`${q}.signatureFlag`, "only allowed on upload roles");
      }
    }
  }

  if (role.h004 !== undefined) {
    const q = `${p}.h004`;
    if (!protocols.has("H004")) add(q, "H004 is not in protocols");
    const h = role.h004;
    if (!isObj(h)) add(q, "must be an object");
    else {
      for (const k of Object.keys(h)) if (!H004_KEYS.has(k)) add(`${q}.${k}`, "unknown key");
      if (typeof h.orderType !== "string" || !RE.orderType.test(h.orderType)) add(`${q}.orderType`, "must be 3 of [A-Z0-9]");
      if (h.attribute !== undefined && h.attribute !== "DZHNN" && h.attribute !== "OZHNN")
        add(`${q}.attribute`, 'must be "DZHNN" or "OZHNN"');
    }
  }

  const status = role.status;
  if (status !== "spec" && status !== "unverified" && status !== "bank-confirmed")
    add(`${p}.status`, 'must be "spec", "unverified" or "bank-confirmed"');

  const src = role.source;
  if (!isObj(src)) add(`${p}.source`, "required: { ref, locator } citing a profile source");
  else {
    for (const k of Object.keys(src)) if (k !== "ref" && k !== "locator") add(`${p}.source.${k}`, "unknown key");
    if (typeof src.ref !== "string" || !sourceIds.has(src.ref)) add(`${p}.source.ref`, "must name an id in sources");
    if (!nonEmpty(src.locator)) add(`${p}.source.locator`, "must be a non-empty page / section");
  }

  if (status === "bank-confirmed") {
    if (typeof role.report !== "string" || !RE.https.test(role.report))
      add(`${p}.report`, "bank-confirmed needs an https:// link to the compatibility report");
  } else if (role.report !== undefined) {
    add(`${p}.report`, 'only allowed with status "bank-confirmed"');
  }
}

/**
 * Validates a profile and returns it typed. Throws a {@link ClientError} with code
 * `invalid_profile` whose `issues` list every problem as `path: message`.
 */
export function validateProfile(input: unknown): Profile {
  const issues = checkProfile(input);
  if (issues.length > 0) {
    const lines = issues.map((i) => (i.path ? `${i.path}: ${i.message}` : i.message));
    throw new ClientError("invalid_profile", `invalid profile: ${lines.length} issue(s): ${lines.join("; ")}`, {
      sent: false,
      issues: lines,
    });
  }
  return input as Profile;
}

/**
 * The order a role maps to for a protocol, or `null` when the role has no mapping for it.
 * Fills the documented defaults: H005 `signatureFlag` "absent" on uploads, H004 attribute "DZHNN"
 * in both directions. The two upload defaults mean the same thing (authorised outside EBICS), so a
 * caller gets the same authority whichever protocol the bank speaks.
 */
export function roleSpecFor(
  role: RoleSpec,
  protocol: ProtocolVersion,
): import("../types.js").OrderSpec | null {
  if (protocol === "H005") {
    const h = role.h005;
    if (!h) return null;
    return {
      kind: "btf",
      service: h.service,
      msgName: h.msgName,
      ...(h.scope !== undefined && { scope: h.scope }),
      ...(h.option !== undefined && { option: h.option }),
      ...(h.msgVersion !== undefined && { msgVersion: h.msgVersion }),
      ...(h.msgVariant !== undefined && { msgVariant: h.msgVariant }),
      ...(h.msgFormat !== undefined && { msgFormat: h.msgFormat }),
      ...(h.container !== undefined && { container: h.container }),
      ...(role.direction === "upload" && { signatureFlag: h.signatureFlag ?? "absent" }),
    };
  }
  const h = role.h004;
  if (!h) return null;
  return {
    kind: "orderType",
    orderType: h.orderType,
    attribute: h.attribute ?? "DZHNN",
  };
}
