/**
 * Package F — profile `de` (German DK rules). STUB from P0: F fills `sources` and `roles`,
 * every role with a page-level source and a status. Must stay `as const satisfies Profile`.
 */
import type { Profile } from "./schema.js";

/** The German (DK) bank variant. STUB: no roles yet. */
export const de = {
  id: "de",
  label: "Germany (Deutsche Kreditwirtschaft)",
  sources: [
    {
      id: "ebics-3.0",
      title: "EBICS specification, version 3.0",
      url: "https://www.ebics.org/en/technical-information/ebics-specification",
      version: "3.0 (to be pinned by package F)",
    },
  ],
  protocols: ["H005", "H004"],
  keyManagement: { H005: "x509-self-signed", H004: "rsa-key-value" },
  letter: { hash: { H005: "certificate", H004: "public-key" }, langs: ["de", "en"] },
  roles: {},
} as const satisfies Profile;
