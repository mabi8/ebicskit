/**
 * P0 acceptance: every later package has a stub with its contract signature (the compiler checks
 * the signatures; this checks the stubs exist, are wired to the right names, and fail loudly).
 */
import { describe, expect, test } from "vitest";
import { NotImplementedError } from "../../src/internal/contracts.js";

const stubs: [pkg: string, module: string, exports: string[]][] = [
  ["A crypto", "../../src/crypto/index.js", ["createCrypto"]],
  ["B xml", "../../src/xml/index.js", ["createXmlCodec"]],
  ["C keys", "../../src/keys/index.js", ["createKeyStore"]],
  ["E mock bank", "../mock-bank/index.js", ["createMockBank"]],
  ["G letter", "../../src/letter/index.js", ["createLetterRenderer"]],
  ["J request h005", "../../src/protocol/h005/request.js", ["createH005RequestBuilder"]],
  ["J request h005", "../../src/protocol/h005/user-signature.js", ["createH005UserSignature"]],
  ["K response h005", "../../src/protocol/h005/response.js", ["createH005ResponseReader"]],
  ["L key-management orders", "../../src/orders/keymgmt.js", ["createKeyManagementOrders"]],
  ["L key-management orders", "../../src/orders/admin.js", ["createAdminOrders"]],
  ["M transport", "../../src/transport/index.js", ["createHttpsTransport"]],
  ["O transaction", "../../src/transaction/index.js", ["createTransactionRunner"]],
  ["P h004", "../../src/protocol/h004/index.js", ["createH004RequestBuilder", "createH004UserSignature", "createH004ResponseReader"]],
  ["Q client", "../../src/client.js", ["createClientFactory"]],
  ["Q client", "../../src/unpack.js", ["createUnpacker"]],
  // VEU run (veu-plan § 6): V0 wrote these as stubs; each owner replaces its module, same exports.
  ["VA keys", "../../src/keys/external-certificate.js", ["signatureCertificateTbs", "assembleSignatureCertificate"]],
  ["VB requests", "../../src/protocol/h005/veu-request.js", ["createVeuRequestBuilder"]],
  ["VC order data", "../../src/orders/veu.js", ["createVeuOrderDataReader"]],
  ["VF transaction", "../../src/transaction/veu.js", ["createVeuTransactionRunner"]],
  ["VQ client", "../../src/veu/client.js", ["createVeuClientFactory"]],
];

describe("stub signature files", () => {
  test.each(stubs)("%s: %s", async (_pkg, path, names) => {
    const mod = (await import(path)) as Record<string, unknown>;
    expect(Object.keys(mod).sort()).toEqual([...names].sort());
    for (const n of names) expect(typeof mod[n]).toBe("function");
  });

  test("a stub throws NotImplementedError naming its package", async () => {
    // Every package stub is built on `notImplemented`; Q (wave 3) was the last facade stub, so the
    // helper itself is the contract checked here — independent of which wave is still stubbed.
    const { notImplemented } = await import("../../src/internal/contracts.js");
    expect(() => notImplemented("O transaction", "createTransactionRunner")).toThrow(NotImplementedError);
    expect(() => notImplemented("O transaction", "createTransactionRunner")).toThrow(/package O transaction/);
  });

  test("Q client is no longer a stub", async () => {
    const { createClientFactory } = await import("../../src/client.js");
    let thrown: unknown;
    try {
      createClientFactory({} as never)({} as never);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).not.toBeInstanceOf(NotImplementedError);
  });

  test("F profiles export de and ch", async () => {
    const { profiles } = await import("../../src/profiles/index.js");
    expect(Object.keys(profiles).sort()).toEqual(["ch", "de"]);
  });
});

describe("public entry point", () => {
  test("exports exactly the EbicskitApi runtime members", async () => {
    const mod = await import("../../src/index.js");
    expect(Object.keys(mod).sort()).toEqual(
      [
        "createClient", "createKeyring", "openKeyring", "importKeyring", "createHttpsTransport", "profiles",
        "signatureCertificateTbs", "assembleSignatureCertificate",
        "validateProfile", "checkProfile", "describeReturnCode", "isEbicsError",
        "EbicsError", "TransportError", "TechnicalError", "FunctionalError", "VerificationError", "ClientError",
      ].sort(),
    );
  });
});

describe("ebicskit/veu entry point", () => {
  test("exports exactly the EbicskitVeuApi runtime members", async () => {
    const mod = await import("../../src/veu/index.js");
    expect(Object.keys(mod).sort()).toEqual(["createVeuClient"]);
  });

  test("package.json maps the ./veu subpath to the built entry point", async () => {
    const { readFileSync } = await import("node:fs");
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      readonly exports: Readonly<Record<string, unknown>>;
    };
    expect(pkg.exports["./veu"]).toEqual({ types: "./dist/veu/index.d.ts", import: "./dist/veu/index.js" });
    expect(Object.keys(pkg.exports)).toEqual([".", "./veu", "./package.json"]);
  });
});
