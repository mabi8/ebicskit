/**
 * P0 acceptance: the error taxonomy and the `sent` flag.
 */
import { describe, expect, test } from "vitest";
import {
  ClientError,
  EbicsError,
  FunctionalError,
  RETURN_CODES,
  TechnicalError,
  TransportError,
  VerificationError,
  describeReturnCode,
  isEbicsError,
} from "../../src/errors.js";
import { withSent } from "../../src/internal/contracts.js";

describe("kinds and the sent flag", () => {
  test("transport errors carry sent as the transport knows it", () => {
    const before = new TransportError("connect_failed", "connection refused", false, { phase: "initialisation", order: "HPB" });
    const after = new TransportError("timeout", "no response", true, { phase: "transfer", segment: 2 });
    expect([before.kind, before.sent, before.phase, before.order]).toEqual(["transport", false, "initialisation", "HPB"]);
    expect([after.sent, after.segment]).toEqual([true, 2]);
    const http = new TransportError("http_status", "HTTP 503", true, { httpStatus: 503 });
    expect(http.toJSON().httpStatus).toBe(503);
  });

  test("bank errors are always sent: true; header → technical, body → functional", () => {
    const t = new TechnicalError("091103", "  replay  ", { phase: "initialisation" });
    const f = new FunctionalError("090003", "not allowed");
    expect([t.kind, t.sent, t.code, t.returnCode, t.reportText]).toEqual([
      "technical", true, "EBICS_TX_MESSAGE_REPLAY", "091103", "replay",
    ]);
    expect([f.kind, f.sent, f.code]).toEqual(["functional", true, "EBICS_AUTHORISATION_ORDER_TYPE_FAILED"]);
    expect(t.message).toBe("091103 EBICS_TX_MESSAGE_REPLAY: replay");
  });

  test("the code with two meanings is named by location", () => {
    expect(new TechnicalError("091002", "").code).toBe("EBICS_INVALID_USER_OR_USER_STATE");
    expect(new FunctionalError("091002", "").code).toBe("EBICS_DOWNLOAD_UNSIGNED_ONLY");
  });

  test("unknown bank codes keep the digits", () => {
    const e = new FunctionalError("099999", "x");
    expect(e.code).toBe("EBICS_UNKNOWN_099999");
    expect(e.returnCode).toBe("099999");
  });

  test("verification errors are always sent: true", () => {
    const v = new VerificationError("bank_signature_invalid", "AuthSignature does not verify", { phase: "transfer" });
    expect([v.kind, v.sent]).toEqual(["verification", true]);
  });

  test("client errors have no sent default: the thrower states it (QA-0)", () => {
    expect(new ClientError("unknown_role", "no such role", { sent: false }).sent).toBe(false);
    expect(new ClientError("keyring_persist_failed", "persist threw", { sent: true, phase: "key-management" }).sent).toBe(true);
    // A thrower that forgets `sent` does not compile, and is refused at run time (JS callers).
    // @ts-expect-error -- context with sent is required
    expect(() => new ClientError("unacknowledged_file", "x")).toThrow(TypeError);
    // @ts-expect-error -- sent is required in the context
    expect(() => new ClientError("unacknowledged_file", "x", { phase: "transfer" })).toThrow(/sent is required/);
  });

  describe("withSent (QA-0): raising sent after a request of the operation went out", () => {
    test("a transport error that said false for its own request becomes true; the original is untouched", () => {
      const seg2 = new TransportError("connect_failed", "refused", false, { phase: "transfer", segment: 2, transactionId: "T1", order: "BTD" });
      const raised = withSent(seg2, true);
      expect(raised).not.toBe(seg2);
      expect(seg2.sent).toBe(false);
      expect(raised).toBeInstanceOf(TransportError);
      expect(raised.sent).toBe(true);
      expect(raised.toJSON()).toEqual({ ...seg2.toJSON(), sent: true });
      expect(raised.message).toBe(seg2.message);
      expect(raised.stack).toBe(seg2.stack);
      expect(() => {
        (raised as { sent: boolean }).sent = false;
      }).toThrow(TypeError);
    });
    test("client errors too (unacknowledged_file after the negative receipt)", () => {
      const e = new ClientError("unacknowledged_file", "previous file not acknowledged", { sent: false, phase: "receipt" });
      const r = withSent(e, true);
      expect([r.kind, r.code, r.sent]).toEqual(["client", "unacknowledged_file", true]);
      expect(r).toBeInstanceOf(ClientError);
      expect(r instanceof ClientError && r.issues).toEqual([]);
    });
    test("already true: the same object", () => {
      const v = new VerificationError("bank_signature_invalid", "x");
      expect(withSent(v, true)).toBe(v);
    });
    test("a foreign throw becomes transport_failed, sent: true, with the cause kept", () => {
      const boom = new RangeError("bug");
      const r = withSent(boom, true);
      expect(r).toBeInstanceOf(TransportError);
      expect([r.code, r.sent, r.cause]).toEqual(["transport_failed", true, boom]);
    });
    test("cannot lower", () => {
      // @ts-expect-error -- only the literal true is accepted
      expect(() => withSent(new TransportError("timeout", "t", true), false)).toThrow(TypeError);
    });
  });

  test("report text is cut to 500 characters", () => {
    expect(new FunctionalError("091116", "x".repeat(2000)).reportText).toHaveLength(500);
  });

  test("every error is an EbicsError and an Error; name is the class name", () => {
    for (const e of [
      new TransportError("aborted", "a", false),
      new TechnicalError("061001", ""),
      new FunctionalError("090004", ""),
      new VerificationError("not_ebics_response", "html"),
      new ClientError("aborted", "a", { sent: false }),
    ]) {
      expect(e).toBeInstanceOf(EbicsError);
      expect(e).toBeInstanceOf(Error);
      expect(isEbicsError(e)).toBe(true);
      expect(e.name).toBe(e.constructor.name);
      expect(typeof e.sent).toBe("boolean");
    }
    expect(isEbicsError(new Error("x"))).toBe(false);
  });

  test("toJSON is plain data without the cause", () => {
    const secret = new Error("SENTINEL-CAUSE-TEXT must never be serialised");
    const e = new VerificationError("decryption_failed", "padding", { cause: secret, transactionId: "ABCD" });
    const json = JSON.stringify(e);
    expect(json).not.toContain("SENTINEL-CAUSE-TEXT");
    expect(JSON.parse(json)).toEqual({
      name: "VerificationError", kind: "verification", code: "decryption_failed", message: "padding",
      sent: true, phase: "local", transactionId: "ABCD",
    });
    expect(e.cause).toBe(secret);
  });
});

describe("describeReturnCode", () => {
  test.each([
    ["000000", "ok", "EBICS_OK"],
    ["011000", "warning", "EBICS_DOWNLOAD_POSTPROCESS_DONE"],
    ["031001", "warning", "EBICS_ORDER_PARAMS_IGNORED"],
    ["061001", "error", "EBICS_AUTHENTICATION_FAILED"],
    ["090005", "error", "EBICS_NO_DOWNLOAD_DATA_AVAILABLE"],
    ["091008", "error", "EBICS_BANK_PUBKEY_UPDATE_REQUIRED"],
  ])("%s → %s %s", (code, severity, name) => {
    expect(describeReturnCode(code)).toEqual({ code, name, severity, known: true });
  });
  test("unknown and malformed codes", () => {
    expect(describeReturnCode("012345")).toEqual({ code: "012345", name: null, severity: "warning", known: false });
    expect(describeReturnCode("abc").severity).toBe("error");
  });
  test("every table entry is six digits and EBICS_-named", () => {
    for (const [code, name] of Object.entries(RETURN_CODES)) {
      expect(code).toMatch(/^\d{6}$/);
      expect(name).toMatch(/^EBICS_[A-Z0-9_]+$/);
    }
  });
});
