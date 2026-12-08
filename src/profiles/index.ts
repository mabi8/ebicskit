/**
 * Package F — the shipped profiles. STUB from P0 (the two data files are stubs too).
 */
import { ch } from "./ch.js";
import { de } from "./de.js";

/** The shipped bank variants, each a plain, validated-at-use data object. */
export const profiles = { de, ch } as const;
