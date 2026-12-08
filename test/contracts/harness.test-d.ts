/**
 * Type-level tests of the harness formats: a sample of each must type-check, and a few
 * plausible mistakes must not.
 */
import { describe, expectTypeOf, test } from "vitest";
import type { MockBankScenario, MockFault, CreateMockBank } from "../harness/mock-bank.js";
import type { OracleRequest, OracleResponse, RunOracle } from "../harness/oracle.js";
import type { VectorFile } from "../harness/vectors.js";
import type { Transport } from "../../src/types.js";

describe("oracle protocol", () => {
  test("request and response envelopes per command", () => {
    const req = {
      v: 1,
      command: "sign-x002",
      input: { privateKey: "rsa-2048-a", data: "PFNpZ25lZEluZm8vPg==" },
    } as const satisfies OracleRequest<"sign-x002">;
    void req;
    expectTypeOf<OracleResponse<"verify-a006">>().toExtend<{ ok: boolean }>();
    expectTypeOf<Extract<OracleResponse<"hash">, { ok: true }>["output"]>().toEqualTypeOf<{ readonly hash: string }>();
    expectTypeOf<RunOracle>().returns.resolves.toExtend<{ v: 1 }>();
  });
  test("build-request takes nonce and timestamp as input (determinism)", () => {
    type I = OracleRequest<"build-request">["input"];
    expectTypeOf<I["nonce"]>().toEqualTypeOf<string>();
    expectTypeOf<I["timestamp"]>().toEqualTypeOf<string>();
  });
});

describe("golden vectors", () => {
  test("a vector file", () => {
    const f = {
      format: "ebicskit-vectors/1",
      command: "hash",
      suite: "basic",
      description: "key hashes of the committed test keys",
      generator: {
        tool: "test/oracle",
        reference: {
          name: "ebics-client-php",
          url: "https://github.com/ebics-api/ebics-client-php",
          commit: "6f6d430c4adb2d93fd485abe36f20767bc8444bd",
        },
        image: "php:8.5-cli@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        patch: null,
        regenerate: "npm run test:ebics-oracle -- --update",
      },
      cases: [
        {
          name: "pk-2048-a",
          description: "EBICS public-key hash",
          compare: "byte-equal",
          input: { kind: "public-key", key: "rsa-2048-a" },
          output: { hash: "00" },
        },
      ],
    } as const satisfies VectorFile<"hash">;
    void f;
  });
});

describe("mock-bank scenarios", () => {
  test("a scenario with downloads, uploads and faults", () => {
    const s = {
      format: "ebicskit-mock-bank/1",
      name: "de-h005-basic",
      description: "one subscriber, segmented statement, one upload, one replayed segment",
      protocols: ["H005"],
      hostId: "MOCKHOST",
      bankKeys: { authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
      subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
      downloads: [
        {
          order: { btf: { service: "EOP", msgName: "camt.053" } },
          files: [{ zip: [{ name: "a.xml", payload: { text: "<a/>" } }] }, { payload: { random: { bytes: 3_000_000, seed: 1 } } }],
          segmentSize: 1024,
        },
      ],
      uploads: [{ order: { btf: { service: "SCT" } } }],
      faults: [{ when: { phase: "transfer", segment: 2 }, fault: { kind: "replayed-segment" } }],
    } as const satisfies MockBankScenario;
    void s;
  });
  test("the plan's fault list is expressible", () => {
    expectTypeOf<
      "bad-signature" | "wrong-digest" | "missing-return-code" | "html-page" | "segment-count-mismatch" | "replayed-segment" | "truncated-base64"
    >().toExtend<MockFault["kind"]>();
    expectTypeOf<"refuse-connection" | "drop-after-request">().toExtend<MockFault["kind"]>();
  });
  test("the mock bank is a Transport for the client", () => {
    expectTypeOf<Awaited<ReturnType<CreateMockBank>>["transport"]>().toEqualTypeOf<Transport>();
  });
});
