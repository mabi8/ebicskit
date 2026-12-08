/**
 * The report `ebicskit doctor` prints (specification: `docs/doctor.md`). It runs the read-only
 * orders HEV, HTD, HAA and HPB against a subscriber's own bank and keeps only what is safe to paste
 * into a public compatibility report: which calls worked, the EBICS return code and the phase of
 * those that did not, and which roles of the profile the bank offers. No payload, no error message
 * text, no key, no account data; host, partner and user ID appear as hashes.
 */
import { createHash } from "node:crypto";
import { isEbicsError, profiles } from "ebicskit";
import type { EbicsClient, KeyInfo, OrderSpec, Profile, ProtocolVersion } from "ebicskit";

export const DOCTOR_FORMAT = "ebicskit-doctor/1";

export type DoctorStepName = "HEV" | "HPB" | "HTD" | "HAA";

export interface DoctorStep {
  readonly step: DoctorStepName;
  readonly result: "ok" | "failed" | "skipped";
  /** Failed: the error's kind, stable code, phase, `sent` and the bank's return code if it sent one. */
  readonly kind?: string;
  readonly code?: string;
  readonly phase?: string;
  readonly sent?: boolean;
  readonly returnCode?: string;
  /** Skipped: why. */
  readonly reason?: "bank-keys-not-activated";
}

export interface DoctorReport {
  readonly format: typeof DOCTOR_FORMAT;
  readonly libraryVersion: string;
  readonly generatedAt: string;
  readonly protocol: ProtocolVersion;
  /** `de` or `ch` for a shipped profile, `custom` for anything else (a custom id could name the bank). */
  readonly profile: string;
  /** Hashed per field name (a host ID and a user ID that are equal give different hashes): lets maintainers tell two reports apart, hides nothing from someone who can guess an ID. */
  readonly ids: { readonly hostId: string; readonly partnerId: string; readonly userId: string };
  /** The bank's own list of supported protocol versions (HEV). */
  readonly supportedVersions?: readonly string[];
  /** HPB: whether the keys the bank delivers now are the ones activated before. `null` when nothing was activated. */
  readonly bankKeysMatchActivated: boolean | null;
  readonly steps: readonly DoctorStep[];
  /** Which roles of the profile the bank lists in HTD / HAA. Absent when neither could be read. */
  readonly roles?: Readonly<Record<string, "offered" | "not-offered">>;
}

/** `sha256("ebicskit-doctor/1:<field>:<value>")`, first 16 hex characters. */
export function hashId(field: "hostId" | "partnerId" | "userId", value: string): string {
  return createHash("sha256").update(`${DOCTOR_FORMAT}:${field}:${value}`).digest("hex").slice(0, 16);
}

/** Does the bank's order `spec` mean the same order as the profile's role? Fields the role leaves out are not compared. */
export function roleMatches(role: Profile["roles"][string], spec: OrderSpec): boolean {
  if (spec.kind === "btf") {
    const want = role.h005;
    if (!want) return false;
    return (
      want.service === spec.service &&
      want.msgName === spec.msgName &&
      (want.scope === undefined || want.scope === spec.scope) &&
      (want.option === undefined || want.option === spec.option)
    );
  }
  if (spec.kind === "orderType") return role.h004?.orderType === spec.orderType;
  return false;
}

function failure(step: DoctorStepName, error: unknown): DoctorStep {
  if (!isEbicsError(error)) return { step, result: "failed", kind: "unexpected" };
  const json = error.toJSON();
  return {
    step,
    result: "failed",
    kind: json.kind,
    code: json.code,
    phase: json.phase,
    sent: json.sent,
    ...(json.returnCode !== undefined && /^\d{6}$/.test(json.returnCode) ? { returnCode: json.returnCode } : {}),
  };
}

function sameKey(a: KeyInfo | null, b: KeyInfo): boolean {
  return a !== null && a.publicKeyHash === b.publicKeyHash && a.certificateHash === b.certificateHash;
}

export interface DoctorOptions {
  readonly libraryVersion: string;
  readonly now?: () => Date;
}

/**
 * Runs the four read-only checks. Build the client with an `onKeyringChange` that discards what it
 * is given: doctor must not write the user's keyring (the CLI does this; see `examples/doctor.ts`).
 *
 * HPB runs last, so a set of bank keys that arrives pending can never get in the way of HTD / HAA.
 * The steps are reported in the documented order.
 */
export async function runDoctor(
  client: EbicsClient,
  ids: { hostId: string; partnerId: string; userId: string },
  options: DoctorOptions,
): Promise<DoctorReport> {
  const steps = new Map<DoctorStepName, DoctorStep>();
  let supportedVersions: string[] | undefined;
  const activated = client.keys.state().bank;
  const isActivated = activated.status === "activated";

  try {
    const result = await client.versions();
    supportedVersions = result.supported.map((v) => `${v.protocol} ${v.version}`);
    steps.set("HEV", { step: "HEV", result: "ok" });
  } catch (error) {
    steps.set("HEV", failure("HEV", error));
  }

  const specs: OrderSpec[] = [];
  let anyOrders = false;
  if (isActivated) {
    try {
      const info = await client.info({ include: ["HTD", "HAA"] });
      for (const name of ["HTD", "HAA"] as const) {
        const part = info[name];
        if (!part) steps.set(name, { step: name, result: "skipped" });
        else if (part.ok) steps.set(name, { step: name, result: "ok" });
        else steps.set(name, failure(name, part.error));
      }
      if (info.HTD?.ok) specs.push(...info.HTD.parsed.orders.map((o) => o.spec));
      if (info.HAA?.ok) specs.push(...info.HAA.parsed.orders);
      anyOrders = info.HTD?.ok === true || info.HAA?.ok === true;
    } catch (error) {
      steps.set("HTD", failure("HTD", error));
      steps.set("HAA", failure("HAA", error));
    }
  } else {
    steps.set("HTD", { step: "HTD", result: "skipped", reason: "bank-keys-not-activated" });
    steps.set("HAA", { step: "HAA", result: "skipped", reason: "bank-keys-not-activated" });
  }

  let matches: boolean | null = null;
  try {
    const pending = await client.keys.fetchBankKeys();
    steps.set("HPB", { step: "HPB", result: "ok" });
    if (isActivated && activated.authentication && activated.encryption) {
      matches = sameKey(activated.authentication, pending.authentication) && sameKey(activated.encryption, pending.encryption);
    }
  } catch (error) {
    steps.set("HPB", failure("HPB", error));
  }

  const shipped = (Object.keys(profiles) as (keyof typeof profiles)[]).find((id) => profiles[id] === client.profile);
  const order: DoctorStepName[] = ["HEV", "HPB", "HTD", "HAA"];
  const roles = anyOrders
    ? Object.fromEntries(
        Object.entries(client.profile.roles).map(([name, role]) => [name, specs.some((s) => roleMatches(role, s)) ? "offered" : "not-offered"] as const),
      )
    : undefined;

  return {
    format: DOCTOR_FORMAT,
    libraryVersion: options.libraryVersion,
    generatedAt: (options.now ?? (() => new Date()))().toISOString(),
    protocol: client.protocol,
    profile: shipped ?? "custom",
    ids: { hostId: hashId("hostId", ids.hostId), partnerId: hashId("partnerId", ids.partnerId), userId: hashId("userId", ids.userId) },
    ...(supportedVersions ? { supportedVersions } : {}),
    bankKeysMatchActivated: matches,
    steps: order.map((name) => steps.get(name) ?? { step: name, result: "skipped" as const }),
    ...(roles ? { roles } : {}),
  };
}
