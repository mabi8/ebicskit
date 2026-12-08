/**
 * Int-2: the wave-2 packages are reachable through `src/internal/wire.ts` as real objects built
 * from the shared crypto (A) and xml (B): the H005 kit (J, K), key-management and admin orders
 * (L), the default HTTPS transport (M) and the letter renderer (G).
 */
import { describe, expect, test } from "vitest";
import { ClientError } from "../../src/index.js";
import {
  createDefaultTransport,
  realAdminOrders,
  realH005Kit,
  realKeyManagement,
  realLetter,
} from "../../src/internal/wire.js";

describe("wire (Int-2)", () => {
  test("the H005 kit is real and built once", () => {
    const kit = realH005Kit();
    expect(Object.keys(kit).sort()).toEqual(["request", "response", "userSignature"]);
    expect(realH005Kit()).toBe(kit);
  });

  test("HEV order data comes from the real key-management orders", () => {
    const text = new TextDecoder().decode(realKeyManagement().hevRequest("EBIXHOST"));
    expect(text).toContain("ebicsHEVRequest");
    expect(text).toContain("<HostID>EBIXHOST</HostID>");
  });

  test("the admin-order table holds the five public orders", () => {
    expect(realAdminOrders().entries.map((e) => e.type).sort()).toEqual(["HAA", "HAC", "HKD", "HPD", "HTD"]);
  });

  test("the letter renderer is real (no NotImplementedError)", () => {
    expect(typeof realLetter().render).toBe("function");
  });

  test("the default transport is the HTTPS transport: a non-https URL is refused locally, never sent", async () => {
    const transport = createDefaultTransport();
    const err = await transport
      .post({ url: "http://127.0.0.1:1/ebics", headers: {}, body: new Uint8Array(1) })
      .then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(ClientError);
    expect((err as ClientError).sent).toBe(false);
  });
});
