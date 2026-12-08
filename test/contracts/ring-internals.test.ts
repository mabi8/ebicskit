/**
 * Fix-3 (QA, seams): a keyring's internals — private keys and the mutating `KeyringInternals` API —
 * are not reachable through the public keyring object. They live in a module-private WeakMap in
 * `src/internal/contracts.ts`, never on the object behind a symbol (the old
 * `Symbol.for("ebicskit.keyring.internals")` was in the global registry, so any code in the process
 * could read the private keys and call `markIniSent` & co.), and a forged object cannot pass
 * `createClient`'s keyring check.
 */
import { KeyObject } from "node:crypto";
import { describe, expect, test } from "vitest";
import { ClientError, createClient, createKeyring, profiles } from "../../src/index.js";
import type { Keyring, Transport } from "../../src/index.js";
import { attachKeyringInternals, isInternalKeyring, keyringInternals } from "../../src/internal/contracts.js";
import { exportKeyring } from "../../src/keys/export.js";

const T = 60_000;
const noTransport: Transport = {
  post: () => Promise.reject(new Error("no network in this test")),
};

/** Every value reachable from `root` through own properties (string and symbol keys), getters included. */
function reachable(root: unknown): unknown[] {
  const seen = new Set<unknown>();
  const out: unknown[] = [];
  const walk = (v: unknown, depth: number): void => {
    if (v === null || (typeof v !== "object" && typeof v !== "function") || seen.has(v) || depth > 8) {
      out.push(v);
      return;
    }
    seen.add(v);
    out.push(v);
    for (const key of Reflect.ownKeys(v)) {
      let child: unknown;
      try {
        child = (v as Record<PropertyKey, unknown>)[key];
      } catch {
        continue;
      }
      walk(child, depth + 1);
    }
  };
  walk(root, 0);
  return out;
}

const clientOptions = (keyring: Keyring) => ({
  host: { url: "https://bank.invalid/ebics", hostId: "HOSTID01" },
  subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
  protocol: "H005" as const,
  profile: profiles.de,
  keyring,
  transport: noTransport,
  onKeyringChange: () => undefined,
});

describe("keyring internals are not reachable from the keyring object", { timeout: T }, () => {
  test("no symbol-keyed property, nothing under the old global-registry symbol", async () => {
    const k = await createKeyring({ passphrase: "pw" });
    expect(Object.getOwnPropertySymbols(k)).toEqual([]);
    expect(Reflect.ownKeys(k).every((key) => typeof key === "string")).toBe(true);
    expect(Symbol.for("ebicskit.keyring.internals") in k).toBe(false);
    expect(isInternalKeyring(k)).toBe(true);
  });

  test("after keys.generate, no private key is reachable by walking the keyring", async () => {
    const k = await createKeyring({ passphrase: "pw" });
    const client = createClient(clientOptions(k));
    await client.keys.generate({ bits: 2048 });
    // The keys exist (the library's own code reaches them) ...
    expect(keyringInternals(k).subscriberKeys()?.signature.privateKey.type).toBe("private");
    // ... but nothing hanging off the public object is a private key, or a function returning one.
    const values = reachable(k);
    expect(values.some((v) => v instanceof KeyObject)).toBe(false);
    for (const v of values) {
      if (typeof v === "function" && v.length === 0 && v !== k.seal) {
        let r: unknown;
        try {
          r = (v as () => unknown).call(k);
        } catch {
          continue;
        }
        expect(reachable(r).some((x) => x instanceof KeyObject)).toBe(false);
      }
    }
  });

  test("a forged object carrying the old symbol is not a keyring", async () => {
    const real = await createKeyring({ passphrase: "pw" });
    const forged = {
      state: real.state,
      seal: () => real.seal(),
      toJSON: () => real.state,
      [Symbol.for("ebicskit.keyring.internals")]: {},
    } as unknown as Keyring;
    expect(isInternalKeyring(forged)).toBe(false);
    expect(() => createClient(clientOptions(forged))).toThrow(ClientError);
    try {
      createClient(clientOptions(forged));
    } catch (e) {
      expect((e as ClientError).code).toBe("invalid_options");
      expect((e as ClientError).sent).toBe(false);
    }
    expect(() => exportKeyring(forged)).toThrow(ClientError);
  });

  test("a copy of a real keyring is not a keyring either", async () => {
    const real = await createKeyring({ passphrase: "pw" });
    const copy = { ...real } as Keyring;
    const proto = Object.create(real) as Keyring;
    expect(isInternalKeyring(copy)).toBe(false);
    expect(isInternalKeyring(proto)).toBe(false);
    expect(() => createClient(clientOptions(copy))).toThrow(ClientError);
    expect(() => createClient(clientOptions(proto))).toThrow(ClientError);
  });

  test("internals attach once; a second attach is refused", async () => {
    const real = await createKeyring({ passphrase: "pw" });
    expect(() => attachKeyringInternals(real, keyringInternals(real))).toThrow();
    const plain = Object.freeze({ state: real.state, seal: () => real.seal(), toJSON: () => real.state }) as unknown as Keyring;
    expect(() => keyringInternals(plain)).toThrow();
  });

  test("isInternalKeyring is false for non-objects", () => {
    for (const v of [null, undefined, 0, "k", Symbol("k"), () => undefined]) {
      expect(isInternalKeyring(v as never)).toBe(false);
    }
  });
});
