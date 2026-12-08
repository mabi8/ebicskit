/**
 * Package E — the mock EBICS bank. STUB from P0: replace the body, keep the exported signature.
 * Contract: {@link CreateMockBank} in `test/harness/mock-bank.d.ts`. Must not import `src/crypto`
 * (its bank-side crypto is its own code on `node:crypto`).
 */
import { notImplemented } from "../../src/internal/contracts.js";
import type { CreateMockBank } from "../harness/mock-bank.js";

/** Starts a mock bank for a scenario. */
export const createMockBank: CreateMockBank = () => notImplemented("E mock bank", "createMockBank");
