/**
 * Package E — the mock EBICS bank. Contract: {@link CreateMockBank} in
 * `test/harness/mock-bank.d.ts`; the implementation is `./bank.ts`. Must not import `src/crypto`,
 * `src/xml`, `src/keys` or `src/protocol` (its bank-side crypto and XML are its own code).
 */
import type { CreateMockBank } from "../harness/mock-bank.js";
import { createMockBankImpl } from "./bank.js";

export type { MockBankExt, MockBankScenarioExt, MockFaultExt, MockFaultExtra } from "./bank.js";

/**
 * Starts a mock bank for a scenario. Accepts the contract's {@link CreateMockBank} scenario and
 * the extensions of `./bank.ts` (`bank-key-unknown`, `signed-by-pending-key`, `bankKeys.next`,
 * `rotateBankKeys()`).
 */
export const createMockBank = createMockBankImpl;

// The implementation must stay assignable to the contract.
const _contract: CreateMockBank = createMockBank;
void _contract;
