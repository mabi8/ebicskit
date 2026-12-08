/**
 * Shared plumbing of the examples: how to build a client, where the sealed keyring lives, and how
 * a file is stored. Nothing here is part of the library; copy what you need.
 */
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { createClient, createKeyring, openKeyring, profiles } from "ebicskit";
import type { EbicsClient, HostConfig, Profile, ProtocolVersion, SubscriberConfig, Transport } from "ebicskit";

/** What an example prints and where it puts files. */
export interface Io {
  log(line: string): void;
  /** Stores a file. Must be durable when it resolves: the examples acknowledge only after it. */
  save(name: string, data: Uint8Array): Promise<void>;
}

/** Where the sealed keyring is kept between runs. The library never writes to disk itself. */
export interface KeyringStore {
  load(): Promise<Uint8Array | undefined>;
  save(sealed: Uint8Array): Promise<void>;
}

/** A keyring file: written to a temporary file and renamed, readable by the owner only. */
export function fileKeyringStore(path: string): KeyringStore {
  return {
    async load() {
      try {
        return new Uint8Array(await readFile(path));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw error;
      }
    },
    async save(sealed) {
      await mkdir(dirname(path), { recursive: true });
      const tmp = `${path}.tmp`;
      await writeFile(tmp, sealed, { mode: 0o600 });
      await rename(tmp, path);
    },
  };
}

/** A keyring held in memory (tests, and the mock-bank run). */
export function memoryKeyringStore(): KeyringStore & { saves: number } {
  let bytes: Uint8Array | undefined;
  const store = {
    saves: 0,
    load: () => Promise.resolve(bytes),
    save(sealed: Uint8Array) {
      bytes = sealed;
      store.saves += 1;
      return Promise.resolve();
    },
  };
  return store;
}

/** Stores files in a directory. */
export function directoryIo(dir: string, log: (line: string) => void = (line) => process.stdout.write(`${line}\n`)): Io {
  return {
    log,
    async save(name, data) {
      const target = join(dir, name);
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, data);
    },
  };
}

/** Collects what an example does, for tests and for the mock-bank run. */
export function memoryIo(): Io & { lines: string[]; files: Map<string, Uint8Array> } {
  const lines: string[] = [];
  const files = new Map<string, Uint8Array>();
  return {
    lines,
    files,
    log: (line) => void lines.push(line),
    save(name, data) {
      files.set(name, data);
      return Promise.resolve();
    },
  };
}

/** Everything `connect` needs. */
export interface ConnectOptions {
  host: HostConfig;
  subscriber: SubscriberConfig;
  protocol: ProtocolVersion;
  profile: Profile;
  store: KeyringStore;
  passphrase: string;
  /** Leave out for the real HTTPS transport. */
  transport?: Transport;
}

/**
 * Opens the stored keyring (or starts an empty one) and builds a client whose keyring changes are
 * written back to the store before the library goes on.
 */
export async function connect(options: ConnectOptions): Promise<EbicsClient> {
  const stored = await options.store.load();
  const keyring = stored
    ? await openKeyring(stored, { passphrase: options.passphrase })
    : await createKeyring({ passphrase: options.passphrase });
  return createClient({
    host: options.host,
    subscriber: options.subscriber,
    protocol: options.protocol,
    profile: options.profile,
    keyring,
    onKeyringChange: (sealed) => options.store.save(sealed),
    ...(options.transport ? { transport: options.transport } : {}),
  });
}

function required(env: Record<string, string | undefined>, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`environment variable ${name} is not set`);
  return value;
}

/**
 * Reads a connection from the environment: `EBICS_URL`, `EBICS_HOST_ID`, `EBICS_PARTNER_ID`,
 * `EBICS_USER_ID`, `EBICS_PROTOCOL` (`H005` or `H004`), `EBICS_PROFILE` (`de` or `ch`),
 * `EBICS_KEYRING` (path of the sealed keyring) and `EBICS_PASSPHRASE`.
 */
export function optionsFromEnv(env: Record<string, string | undefined> = process.env): ConnectOptions {
  const protocol = required(env, "EBICS_PROTOCOL");
  if (protocol !== "H005" && protocol !== "H004") throw new Error("EBICS_PROTOCOL must be H005 or H004");
  const profileId = required(env, "EBICS_PROFILE");
  if (profileId !== "de" && profileId !== "ch") throw new Error("EBICS_PROFILE must be de or ch");
  return {
    host: { url: required(env, "EBICS_URL"), hostId: required(env, "EBICS_HOST_ID") },
    subscriber: { partnerId: required(env, "EBICS_PARTNER_ID"), userId: required(env, "EBICS_USER_ID") },
    protocol,
    profile: profiles[profileId],
    store: fileKeyringStore(required(env, "EBICS_KEYRING")),
    passphrase: required(env, "EBICS_PASSPHRASE"),
  };
}

/** True when `file` is the script node was started with (`node file.ts`, `npx tsx file.ts`). */
export function isMain(metaUrl: string): boolean {
  const entry = process.argv[1];
  return entry !== undefined && new URL(metaUrl).pathname === new URL(`file://${entry}`).pathname;
}
