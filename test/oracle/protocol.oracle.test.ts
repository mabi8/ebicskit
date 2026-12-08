/**
 * The oracle CLI protocol of test/harness/oracle.d.ts: envelopes, exit codes, error codes,
 * determinism switch, no network, and the pins (base image digest, reference commit, patch).
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { DOCKER_DIR, REFERENCE_COMMIT, baseImage, okOutput, patchInfo, runOracle, startOracle, type OracleSession } from "./oracle.js";

const HPB = {
  protocol: "H005",
  order: "HPB",
  host: { hostId: "HOSTID01" },
  subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
  nonce: "00112233445566778899aabbccddeeff",
  timestamp: "2026-01-02T03:04:05.678Z",
  keys: { authentication: { privateKey: "rsa-2048-b" } },
} as const;

let oracle: OracleSession;
beforeAll(async () => {
  oracle = await startOracle();
});
afterAll(async () => {
  await oracle?.close();
});

describe("envelopes and exit codes", () => {
  test("success: exit 0, one JSON object, nothing else on stdout", async () => {
    const d = await oracle.raw(JSON.stringify({ v: 1, command: "hash", input: { kind: "sha256", data: "YWJj" } }));
    expect(d.code).toBe(0);
    expect(d.stdout.trim().split("\n")).toHaveLength(1);
    expect(JSON.parse(d.stdout)).toEqual({
      v: 1,
      ok: true,
      output: { hash: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
    });
  });

  test.each([
    ["not JSON", "{nope"],
    ["not an object", "[1,2]"],
    ["unknown v", JSON.stringify({ v: 2, command: "hash", input: {} })],
    ["no command", JSON.stringify({ v: 1, input: {} })],
  ])("broken envelope (%s): exit 2, bad_input", async (_n, stdin) => {
    const d = await oracle.raw(stdin);
    expect(d.code).toBe(2);
    expect(JSON.parse(d.stdout)).toMatchObject({ v: 1, ok: false, error: { code: "bad_input" } });
  });

  test("unknown command: exit 1, unknown_command", async () => {
    const d = await oracle.raw(JSON.stringify({ v: 1, command: "sign-a005", input: {} }));
    expect(d.code).toBe(1);
    expect(JSON.parse(d.stdout)).toMatchObject({ ok: false, error: { code: "unknown_command" } });
  });

  test.each([
    ["missing field", { v: 1, command: "sign-x002", input: { privateKey: "rsa-2048-b" } }],
    ["non-canonical base64", { v: 1, command: "hash", input: { kind: "sha256", data: "YWJj\n" } }],
    ["unknown key reference", { v: 1, command: "sign-x002", input: { privateKey: "rsa-2048-z", data: "" } }],
    ["path in a key reference", { v: 1, command: "sign-x002", input: { privateKey: "../../etc/passwd", data: "" } }],
    ["public key where a private key is needed", { v: 1, command: "sign-x002", input: { privateKey: "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n", data: "" } }],
    ["short transaction key", { v: 1, command: "wrap-e002", input: { publicKey: "rsa-2048-c", transactionKey: "AAAA", data: "", compress: false } }],
    ["bad nonce", { v: 1, command: "build-request", input: { ...HPB, nonce: "xyz" } }],
    ["bad timestamp", { v: 1, command: "build-request", input: { ...HPB, timestamp: "2026-01-02 03:04:05" } }],
    ["H005 without bank keys for HTD", { v: 1, command: "build-request", input: { ...HPB, order: "HTD" } }],
  ])("refused input (%s): exit 1, bad_input", async (_n, request) => {
    const d = await oracle.raw(JSON.stringify(request));
    expect(d.code).toBe(1);
    expect(JSON.parse(d.stdout)).toMatchObject({ ok: false, error: { code: "bad_input" } });
  });

  test.each([
    ["SystemID", { ...HPB, subscriber: { ...HPB.subscriber, systemId: "SYSTEM01" } }],
    ["SignatureFlag without requestEDS", { ...HPB, order: "BTU" as const, keys: { signature: { privateKey: "rsa-2048-a" }, authentication: { privateKey: "rsa-2048-b" }, bank: { authentication: "rsa-2048-d", encryption: "rsa-2048-e" } }, params: { btf: { service: "SCT", msgName: "pain.001", signatureFlag: "present" as const }, data: "PGEvPg==", transactionKey: "AAAAAAAAAAAAAAAAAAAAAA==" } }],
  ])("what the reference cannot express (%s): exit 1, unsupported", async (_n, input) => {
    const d = await oracle.raw(JSON.stringify({ v: 1, command: "build-request", input }));
    expect(d.code).toBe(1);
    expect(JSON.parse(d.stdout)).toMatchObject({ ok: false, error: { code: "unsupported" } });
  });

  test("an exception inside PHP: exit 1, php_exception (here: an XSD violation of the built request)", async () => {
    const d = await oracle.raw(JSON.stringify({ v: 1, command: "build-request", input: { ...HPB, host: { hostId: "H".repeat(36) } } }));
    expect(d.code).toBe(1);
    expect(JSON.parse(d.stdout)).toMatchObject({ ok: false, error: { code: "php_exception" } });
    expect(JSON.parse(d.stdout).error.message).toContain("Schema validation failed");
  });

  test("runOracle (one container per call) answers like the session", async () => {
    const r = await runOracle({ v: 1, command: "hash", input: { kind: "public-key", key: "rsa-2048-a" } });
    const s = await oracle.run({ v: 1, command: "hash", input: { kind: "public-key", key: "rsa-2048-a" } });
    expect(r).toEqual(s);
    expect(okOutput(r).hash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("determinism", () => {
  test("build-request with fixed nonce / timestamp is deterministic without seeding", async () => {
    const one = okOutput(await oracle.run({ v: 1, command: "build-request", input: HPB }));
    const two = okOutput(await oracle.run({ v: 1, command: "build-request", input: HPB }));
    expect(one).toEqual(two);
    expect(one.xml).toContain("<Nonce>00112233445566778899AABBCCDDEEFF</Nonce>");
    expect(one.xml).toContain("<Timestamp>2026-01-02T03:04:05.678Z</Timestamp>");
  });

  test("seeded mode makes PSS reproducible; unseeded it is random", async () => {
    const req = { v: 1, command: "sign-a006", input: { privateKey: "rsa-2048-a", data: "YWJj" } } as const;
    const s1 = okOutput(await oracle.runDeterministic(req));
    const s2 = okOutput(await oracle.runDeterministic(req));
    const r1 = okOutput(await oracle.run(req));
    expect(s1).toEqual(s2);
    expect(r1).not.toEqual(s1);
  });
});

describe("isolation and pins", () => {
  test("the container has no network", () => {
    const mode = execFileSync("docker", ["inspect", "--format", "{{.HostConfig.NetworkMode}}", oracle.id]).toString().trim();
    expect(mode).toBe("none");
  });

  test("the base image is pinned by digest and the reference by full commit, as PROVENANCE.md pins it", () => {
    expect(baseImage()).toMatch(/^php:8\.5-cli@sha256:[0-9a-f]{64}$/);
    const dockerfile = readFileSync(DOCKER_DIR + "Dockerfile", "utf8");
    expect(dockerfile).toContain(`ARG EBICS_CLIENT_PHP_COMMIT=${REFERENCE_COMMIT}`);
    expect(readFileSync(new URL("../../PROVENANCE.md", import.meta.url), "utf8")).toContain(REFERENCE_COMMIT);
  });

  test("the installed reference is the pinned commit, patched only by the one patch file", () => {
    const head = execFileSync("docker", ["exec", oracle.id, "git", "-c", "safe.directory=*", "-C", "/oracle/vendor/ebics-api/ebics-client-php", "rev-parse", "HEAD"]).toString().trim();
    expect(head).toBe(REFERENCE_COMMIT);
    const changed = execFileSync("docker", ["exec", oracle.id, "git", "-c", "safe.directory=*", "-C", "/oracle/vendor/ebics-api/ebics-client-php", "diff", "--name-only"]).toString().trim().split("\n").sort();
    expect(changed).toEqual(["src/Models/Crypt/RSA.php", "src/Services/CryptService.php", "src/Services/RandomService.php"]);
    expect(patchInfo().sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
