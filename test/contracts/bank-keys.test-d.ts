/**
 * QA-0: pending bank keys (from an unsigned HPB answer) must not reach anything that verifies or
 * encrypts against a bank key. Enforced by the brand on ActivatedBankKeySet.
 */
import { describe, expectTypeOf, test } from "vitest";
import type {
  ActivatedBankKeySet,
  BankKeySet,
  KeyringInternals,
  RequestContext,
  ResponseReader,
} from "../../src/internal/contracts.js";

type Pending = NonNullable<ReturnType<KeyringInternals["pendingBankKeys"]>>;
type ReadTransactionKeys = Parameters<ResponseReader["readTransaction"]>[2];

describe("ActivatedBankKeySet", () => {
  test("only activatedBankKeys() returns the branded type", () => {
    expectTypeOf<ReturnType<KeyringInternals["activatedBankKeys"]>>().toEqualTypeOf<ActivatedBankKeySet>();
    expectTypeOf<Pending>().toEqualTypeOf<BankKeySet>();
  });
  test("readTransaction and RequestContext require activated keys", () => {
    expectTypeOf<ReadTransactionKeys>().toEqualTypeOf<ActivatedBankKeySet>();
    expectTypeOf<NonNullable<RequestContext["bankKeys"]>>().toEqualTypeOf<ActivatedBankKeySet>();
  });
  test("pending (or any plain) keys are refused there", () => {
    expectTypeOf<Pending>().not.toExtend<ReadTransactionKeys>();
    expectTypeOf<BankKeySet>().not.toExtend<NonNullable<RequestContext["bankKeys"]>>();
    expectTypeOf<ActivatedBankKeySet>().toExtend<BankKeySet>();
    const use = (_r: ResponseReader, _k: KeyringInternals): void => {
      const pending = _k.pendingBankKeys();
      if (pending) {
        // @ts-expect-error -- a pending key set cannot be used to verify a response
        _r.readTransaction(new Uint8Array(), {} as Parameters<ResponseReader["readTransaction"]>[1], pending);
      }
      _r.readTransaction(new Uint8Array(), {} as Parameters<ResponseReader["readTransaction"]>[1], _k.activatedBankKeys());
    };
    expectTypeOf(use).toBeFunction();
  });
});
