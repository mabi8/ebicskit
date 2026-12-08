/**
 * Compatibility reports: the files in `compat/*.json`, their validation, and the matrix
 * `docs/compatibility.md` generated from them. A report says which roles of a profile worked
 * against which bank; it carries no payload (see `docs/doctor.md`).
 */
import { profiles } from "ebicskit";
import type { Profile, ProtocolVersion } from "ebicskit";

function shippedProfile(id: string): Profile | undefined {
  return (Object.entries(profiles) as [string, Profile][]).find(([name]) => name === id)?.[1];
}

export const COMPAT_FORMAT = "ebicskit-compat/1";

export type RoleResult = "works" | "fails";

/** One report: one bank (or the mock bank), one protocol, one profile. */
export interface CompatReport {
  readonly format: typeof COMPAT_FORMAT;
  /** `mock`: the repository's own mock bank. `bank`: a real bank, reported by someone with a contract. */
  readonly kind: "mock" | "bank";
  /** The bank's public name, as its own format sheet writes it. */
  readonly bank: string;
  /** ISO 3166-1 alpha-2, upper case. */
  readonly country: string;
  /** The host's product, if the bank publishes it. */
  readonly hostProduct?: string;
  readonly protocol: ProtocolVersion;
  /** `de`, `ch`, or the id of a profile that is in the repository. */
  readonly profile: string;
  /** Exact library version the report was made with. */
  readonly libraryVersion: string;
  /** `YYYY-MM-DD`. */
  readonly date: string;
  /** A GitHub login or a team name. */
  readonly reporter: string;
  /** Roles that were tried. A role of the profile that is absent here is `untested`. */
  readonly roles: Readonly<Record<string, RoleResult>>;
  /** For a `fails`: only the EBICS return code and the phase, never a payload. */
  readonly failures?: Readonly<Record<string, { readonly returnCode?: string; readonly phase?: string }>>;
  readonly notes?: string;
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const RETURN_CODE = /^\d{6}$/;
const KNOWN_PHASES = ["key-management", "initialisation", "transfer", "receipt", "local"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Lists what is wrong with a parsed report; empty means valid. */
export function checkReport(input: unknown): string[] {
  const problems: string[] = [];
  if (!isRecord(input)) return ["report is not an object"];
  const allowed = new Set(["format", "kind", "bank", "country", "hostProduct", "protocol", "profile", "libraryVersion", "date", "reporter", "roles", "failures", "notes"]);
  for (const key of Object.keys(input)) if (!allowed.has(key)) problems.push(`unknown field "${key}"`);
  if (input.format !== COMPAT_FORMAT) problems.push(`format must be "${COMPAT_FORMAT}"`);
  if (input.kind !== "mock" && input.kind !== "bank") problems.push(`kind must be "mock" or "bank"`);
  for (const key of ["bank", "libraryVersion", "reporter"] as const) {
    const value = input[key];
    if (typeof value !== "string" || value.trim() === "") problems.push(`${key} must be a non-empty string`);
  }
  if (input.hostProduct !== undefined && typeof input.hostProduct !== "string") problems.push("hostProduct must be a string");
  if (input.notes !== undefined && typeof input.notes !== "string") problems.push("notes must be a string");
  if (typeof input.country !== "string" || !/^[A-Z]{2}$/.test(input.country)) problems.push("country must be two upper-case letters");
  if (input.protocol !== "H005" && input.protocol !== "H004") problems.push(`protocol must be "H005" or "H004"`);
  if (typeof input.date !== "string" || !ISO_DATE.test(input.date) || Number.isNaN(Date.parse(input.date))) problems.push("date must be YYYY-MM-DD");

  const profileId = input.profile;
  const profile = typeof profileId === "string" ? shippedProfile(profileId) : undefined;
  if (typeof profileId !== "string" || profileId === "") problems.push("profile must be a profile id");

  const roles = input.roles;
  if (!isRecord(roles) || Object.keys(roles).length === 0) {
    problems.push("roles must list at least one tried role");
  } else {
    for (const [role, result] of Object.entries(roles)) {
      if (result !== "works" && result !== "fails") problems.push(`roles.${role} must be "works" or "fails"`);
      if (profile && !(role in profile.roles)) problems.push(`roles.${role} is not a role of profile "${String(profileId)}"`);
    }
  }
  const failures = input.failures;
  if (failures !== undefined) {
    if (!isRecord(failures)) problems.push("failures must be an object");
    else
      for (const [role, detail] of Object.entries(failures)) {
        if (!isRecord(roles) || roles[role] !== "fails") problems.push(`failures.${role} needs roles.${role} to be "fails"`);
        if (!isRecord(detail)) {
          problems.push(`failures.${role} must be an object`);
          continue;
        }
        for (const key of Object.keys(detail)) if (key !== "returnCode" && key !== "phase") problems.push(`failures.${role}.${key} is not allowed: a report carries no payload`);
        const code = detail.returnCode;
        if (code !== undefined && (typeof code !== "string" || !RETURN_CODE.test(code))) problems.push(`failures.${role}.returnCode must be six digits`);
        const phase = detail.phase;
        if (phase !== undefined && (typeof phase !== "string" || !KNOWN_PHASES.includes(phase))) problems.push(`failures.${role}.phase must be one of ${KNOWN_PHASES.join(", ")}`);
      }
  }
  return problems;
}

/** Parses and checks; throws with every problem and the file name. */
export function parseReport(text: string, file: string): CompatReport {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`${file}: not valid JSON`);
  }
  const problems = checkReport(json);
  if (problems.length > 0) throw new Error(`${file}: ${problems.join("; ")}`);
  return json as CompatReport;
}

function cell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function rolesCell(report: CompatReport): string {
  const profile = shippedProfile(report.profile);
  const works = Object.entries(report.roles).filter(([, r]) => r === "works").map(([n]) => `\`${n}\``);
  const fails = Object.entries(report.roles).filter(([, r]) => r === "fails").map(([n]) => `\`${n}\``);
  const total = profile ? Object.keys(profile.roles).length : Object.keys(report.roles).length;
  const untested = total - works.length - fails.length;
  const parts = [`works: ${works.length > 0 ? works.join(", ") : "none"}`];
  if (fails.length > 0) parts.push(`fails: ${fails.join(", ")}`);
  parts.push(`untested: ${untested}`);
  return parts.join("; ");
}

/** The text of `docs/compatibility.md`, deterministic for a set of reports. */
export function renderMatrix(reports: readonly CompatReport[]): string {
  const sorted = [...reports].sort((a, b) =>
    `${a.kind}|${a.bank}|${a.protocol}|${a.profile}`.localeCompare(`${b.kind}|${b.bank}|${b.protocol}|${b.profile}`),
  );
  const real = sorted.filter((r) => r.kind === "bank");
  const lines: string[] = [
    "# Compatibility matrix",
    "",
    "<!-- Generated by `npx tsx --tsconfig examples/tsconfig.json compat/generate.ts` from compat/*.json. Do not edit by hand. -->",
    "",
  ];
  if (real.length === 0) {
    lines.push(
      "**No real bank is on this matrix yet.** ebicskit has not been run against a bank; the rows below are the",
      "library's own mock bank. If you hold an EBICS contract, ten minutes of `doctor` puts your bank here",
      "(see [Reporting a bank](doctor.md)).",
      "",
    );
  }
  lines.push(
    "| Bank | Country | Host product | Protocol | Profile | Roles | Date | Library | Reporter |",
    "|---|---|---|---|---|---|---|---|---|",
  );
  for (const r of sorted) {
    const bank = r.kind === "mock" ? `${r.bank} (mock)` : r.bank;
    lines.push(
      `| ${[bank, r.country, r.hostProduct ?? "", r.protocol, `\`${r.profile}\``, rolesCell(r), r.date, r.libraryVersion, r.reporter].map(cell).join(" | ")} |`,
    );
  }
  lines.push(
    "",
    "A role is `works` when the report's author ran it against the bank and it did what the profile says, `fails`",
    "when it did not (the report then carries the EBICS return code and the phase, nothing else), and `untested`",
    "when it is a role of the profile that the report does not mention. A profile role stays `spec` or",
    "`unverified` until a report moves it to `bank-confirmed` through a pull request that cites the bank's public format sheet.",
    "",
  );
  return lines.join("\n");
}
