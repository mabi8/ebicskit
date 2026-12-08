/**
 * Example 4: write a profile. A profile says which EBICS order each of your roles is at your bank.
 * Spread a shipped one and override what your bank does differently.
 *
 *   npx tsx examples/write-a-profile.ts
 */
import { checkProfile, profiles, validateProfile } from "ebicskit";
import type { Profile } from "ebicskit";
import { isMain } from "./lib.js";

/**
 * The German profile plus one role of our own: the same statement, under a name our code uses.
 * `validateProfile` throws, listing every problem, when something is missing; a role without a
 * source is a problem, and so is a status that claims more than the source supports.
 */
export function myBankProfile(): Profile {
  return validateProfile({
    ...profiles.de,
    id: "de-example",
    label: "Example bank, based on the German profile",
    roles: {
      ...profiles.de.roles,
      "statement.daily": {
        direction: "download",
        description: "Daily statement under the name our code uses.",
        h005: { service: "EOP", scope: "DE", msgName: "camt.053", container: "ZIP" },
        h004: { orderType: "C53" },
        // Believed, not proven: stays "unverified" until a real bank has delivered it.
        status: "unverified",
        source: { ref: "dk-anlage3", locator: "same mapping as statement.camt053" },
      },
    },
  });
}

/** What the checker says about a profile that is not valid: one line per problem, nothing thrown. */
export function describeProblems(input: unknown): string[] {
  return checkProfile(input).map((issue) => `${issue.path}: ${issue.message}`);
}

if (isMain(import.meta.url)) {
  const profile = myBankProfile();
  process.stdout.write(`${profile.id}: ${Object.keys(profile.roles).length} roles\n`);
  const broken = { ...profiles.de, roles: { "statement.daily": { direction: "download" } } };
  for (const line of describeProblems(broken)) process.stdout.write(`  ${line}\n`);
}
