/**
 * Type-level tests of the public API (P0 acceptance). Run by `vitest` in typecheck mode and by
 * `npm run typecheck`. They pin the shapes of § 7.1 so that a later package cannot drift.
 */
import { describe, expectTypeOf, test } from "vitest";
import type * as Index from "../../src/index.js";
import type {
  AdminOrderSpec,
  BankInfo,
  BankKeyHashes,
  BtfSpec,
  ClientOptions,
  DownloadOptions,
  DownloadedFile,
  EbicsClient,
  EbicskitApi,
  KeysApi,
  Keyring,
  KeyringState,
  OrderSpec,
  OrderTypeSpec,
  Profile,
  ReceiptResult,
  RoleName,
  SignatureClass,
  UploadResult,
  UploadSpec,
  VersionsResult,
} from "../../src/index.js";
import type { ClientError, EbicsError } from "../../src/errors.js";

const demoProfile = {
  id: "demo",
  label: "Demo",
  sources: [{ id: "s", title: "t", url: "https://example.org", version: "1" }],
  protocols: ["H005"],
  keyManagement: { H005: "x509-self-signed" },
  letter: { hash: { H005: "certificate" }, langs: ["en"] },
  roles: {
    "statement.camt053": {
      direction: "download",
      description: "end-of-day statement",
      h005: { service: "EOP", msgName: "camt.053", container: "ZIP" },
      status: "spec",
      source: { ref: "s", locator: "p. 1" },
    },
    "payment.sepa": {
      direction: "upload",
      description: "SEPA credit transfer",
      h005: { service: "SCT", msgName: "pain.001" },
      status: "unverified",
      source: { ref: "s", locator: "p. 2" },
    },
  },
} as const satisfies Profile;

declare const api: EbicskitApi;
declare const keyring: Keyring;

describe("module surface", () => {
  test("src/index.ts exports exactly EbicskitApi's runtime members", () => {
    type RuntimeKeys = keyof typeof Index;
    expectTypeOf<RuntimeKeys>().toEqualTypeOf<keyof EbicskitApi>();
    expectTypeOf<typeof Index>().toExtend<EbicskitApi>();
  });
});

describe("createClient", () => {
  test("takes the § 7.1 options and returns a typed client", () => {
    const client = api.createClient({
      host: { url: "https://bank.example/ebics", hostId: "HOST01" },
      subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
      protocol: "H005",
      profile: demoProfile,
      keyring,
      onKeyringChange: async (sealed, state) => {
        expectTypeOf(sealed).toEqualTypeOf<Uint8Array>();
        expectTypeOf(state).toEqualTypeOf<KeyringState>();
      },
    });
    expectTypeOf(client).toEqualTypeOf<EbicsClient<typeof demoProfile>>();
  });

  test("onKeyringChange is required: the library never drops a key the bank knows", () => {
    type Opts = ClientOptions;
    expectTypeOf<Opts["onKeyringChange"]>().not.toBeUndefined();
    // @ts-expect-error -- missing onKeyringChange
    const o: Opts = { host: { url: "", hostId: "" }, subscriber: { partnerId: "", userId: "" }, protocol: "H005", profile: demoProfile, keyring };
    void o;
  });

  test("protocol is H005 or H004 only", () => {
    expectTypeOf<ClientOptions["protocol"]>().toEqualTypeOf<"H005" | "H004">();
  });

  test("transport, rng and clock are injectable", () => {
    expectTypeOf<ClientOptions>().toHaveProperty("transport");
    expectTypeOf<ClientOptions>().toHaveProperty("rng");
    expectTypeOf<ClientOptions>().toHaveProperty("clock");
  });
});

describe("roles are checked against an `as const` profile", () => {
  test("download / upload role names by direction", () => {
    expectTypeOf<RoleName<typeof demoProfile, "download">>().toEqualTypeOf<"statement.camt053">();
    expectTypeOf<RoleName<typeof demoProfile, "upload">>().toEqualTypeOf<"payment.sepa">();
    expectTypeOf<RoleName<Profile, "download">>().toEqualTypeOf<string>();
  });

  test("a wrong-direction role does not compile", () => {
    const client = {} as EbicsClient<typeof demoProfile>;
    client.download("statement.camt053");
    // @ts-expect-error -- upload role passed to download
    client.download("payment.sepa");
    // @ts-expect-error -- download role passed to upload
    void client.upload("statement.camt053", new Uint8Array());
  });
});

describe("downloads: the receipt is the caller's act", () => {
  test("download yields DownloadedFile with acknowledge(boolean)", () => {
    expectTypeOf<EbicsClient["download"]>().returns.toEqualTypeOf<AsyncIterable<DownloadedFile>>();
    expectTypeOf<DownloadedFile["acknowledge"]>().parameters.toEqualTypeOf<[positive: boolean]>();
    expectTypeOf<DownloadedFile["acknowledge"]>().returns.resolves.toEqualTypeOf<ReceiptResult>();
    expectTypeOf<DownloadedFile>().toHaveProperty("members");
    expectTypeOf<DownloadedFile>().toHaveProperty("sha256");
  });

  test("a date range is both ends or none", () => {
    expectTypeOf<{ from: "2026-01-01"; to: "2026-01-31" }>().toExtend<DownloadOptions>();
    expectTypeOf<{ maxFiles: 3 }>().toExtend<DownloadOptions>();
    expectTypeOf<{ from: "2026-01-01" }>().not.toExtend<DownloadOptions>();
  });

  test("downloadRaw takes any OrderSpec, including admin orders like HAC", () => {
    expectTypeOf<EbicsClient["downloadRaw"]>().parameter(0).toEqualTypeOf<OrderSpec>();
    expectTypeOf<OrderSpec>().toEqualTypeOf<BtfSpec | OrderTypeSpec | AdminOrderSpec>();
    expectTypeOf<AdminOrderSpec["type"]>().toEqualTypeOf<"HAA" | "HTD" | "HKD" | "HPD" | "HAC">();
  });
});

describe("uploads", () => {
  test("upload returns { orderId, transactionId, sent: true }", () => {
    expectTypeOf<EbicsClient["upload"]>().returns.resolves.toEqualTypeOf<UploadResult>();
    expectTypeOf<UploadResult["sent"]>().toEqualTypeOf<true>();
    expectTypeOf<UploadResult>().toHaveProperty("orderId");
    expectTypeOf<UploadResult>().toHaveProperty("transactionId");
  });

  test("uploadRaw refuses admin specs at compile time", () => {
    expectTypeOf<EbicsClient["uploadRaw"]>().parameter(0).toEqualTypeOf<UploadSpec>();
    expectTypeOf<AdminOrderSpec>().not.toExtend<UploadSpec>();
  });

  test("the only signature class is transport (no VEU in v1)", () => {
    expectTypeOf<SignatureClass>().toEqualTypeOf<"transport">();
  });
});

describe("keys", () => {
  test("§ 7.1 key methods", () => {
    expectTypeOf<KeysApi["generate"]>().toBeCallableWith({ bits: 3072 });
    expectTypeOf<KeysApi["sendIniHia"]>().returns.resolves.toBeVoid();
    expectTypeOf<KeysApi["letter"]>().toBeCallableWith({ lang: "de" });
    expectTypeOf<KeysApi["pendingBankKeyHashes"]>().returns.toEqualTypeOf<BankKeyHashes | null>();
    expectTypeOf<KeysApi["activateBankKeys"]>().parameter(0).toEqualTypeOf<BankKeyHashes>();
  });

  test("the keyring is a value: state + seal, no key getters", () => {
    expectTypeOf<keyof Keyring>().toEqualTypeOf<"state" | "seal">();
    expectTypeOf<Keyring["seal"]>().returns.resolves.toEqualTypeOf<Uint8Array>();
  });
});

describe("info and versions", () => {
  test("versions() is HEV, info() returns per-order parts", () => {
    expectTypeOf<EbicsClient["versions"]>().returns.resolves.toEqualTypeOf<VersionsResult>();
    expectTypeOf<EbicsClient["info"]>().returns.resolves.toEqualTypeOf<BankInfo>();
    expectTypeOf<keyof BankInfo>().toEqualTypeOf<"HAA" | "HTD" | "HKD" | "HPD">();
  });
});

describe("errors", () => {
  test("every error carries kind, code, sent", () => {
    expectTypeOf<EbicsError["sent"]>().toEqualTypeOf<boolean>();
    expectTypeOf<EbicsError["kind"]>().toEqualTypeOf<"transport" | "technical" | "functional" | "verification" | "client">();
    expectTypeOf<ClientError["kind"]>().toEqualTypeOf<"client">();
  });
});

describe("no option to skip bank-signature verification", () => {
  test("ClientOptions has no verify / insecure switch", () => {
    type Keys = keyof ClientOptions;
    expectTypeOf<Extract<Keys, `${string}erif${string}` | `${string}nsecure${string}` | `${string}kip${string}`>>().toBeNever();
  });
});
