/**
 * Package M acceptance (plan § 12.1 "M transport"), written before the implementation.
 *
 * The table test: a failure before connect / before the first byte / after the write /
 * mid-response gives `sent` false / false / true / true. Every row runs against a real local TLS
 * server whose certificate is generated here at run time (no key is committed), and every
 * `sent: false` row additionally asserts that the server received **no application byte at all**
 * — the promise `sent: false` makes, checked from the other side of the wire. Every `sent: true`
 * row asserts that the server did receive the request.
 *
 * Also covered: success (status, lower-cased headers, body), non-200 resolves, header merge and
 * `content-length`, the response size limit, TLS minimum version, Node's roots kept beside an
 * extra CA, option validation, a non-https URL refused before any connection.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer as createNetServer, type AddressInfo, type LookupFunction, type Server as NetServer, type Socket } from "node:net";
import { createServer as createTlsServer, rootCertificates, type TLSSocket } from "node:tls";
import { afterEach, describe, expect, test } from "vitest";
import { ClientError, TransportError } from "../errors.js";
import type { HttpsTransportOptions, Transport, TransportRequest } from "../types.js";
import { createHttpsTransport } from "./index.js";
import { createHttpsTransportWith, trustedCertificates } from "./https.js";

// -------------------------------------------------------------------------------------------
// A self-signed certificate, built here (RFC 5280 DER, ECDSA P-256 / SHA-256)
// -------------------------------------------------------------------------------------------

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const n = body.length;
  const len =
    n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}
const seq = (...p: Uint8Array[]): Buffer => der(0x30, ...p);
function oid(dotted: string): Buffer {
  const [a = 0, b = 0, ...rest] = dotted.split(".").map(Number);
  const out = [40 * a + b];
  for (const v of rest) {
    const bytes = [v & 0x7f];
    for (let x = v >> 7; x > 0; x >>= 7) bytes.unshift((x & 0x7f) | 0x80);
    out.push(...bytes);
  }
  return der(0x06, Buffer.from(out));
}
const utcTime = (d: Date): Buffer =>
  der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z", "ascii"));
const cn = (name: string): Buffer => seq(der(0x31, seq(oid("2.5.4.3"), der(0x0c, Buffer.from(name, "utf8")))));

interface TestCert {
  readonly key: KeyObject;
  readonly certPem: string;
}

/** A self-signed CA:TRUE certificate for `localhost` and 127.0.0.1. */
function makeCert(name: string, validDays = 2): TestCert {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ecdsaSha256 = seq(oid("1.2.840.10045.4.3.2"));
  const now = Date.now();
  const san = seq(der(0x82, Buffer.from("localhost", "ascii")), der(0x87, Buffer.from([127, 0, 0, 1])));
  const extensions = der(
    0xa3,
    seq(
      seq(oid("2.5.29.19"), der(0x01, Buffer.from([0xff])), der(0x04, seq(der(0x01, Buffer.from([0xff]))))),
      seq(oid("2.5.29.17"), der(0x04, san)),
    ),
  );
  const serial = createHash("sha256").update(name).digest().subarray(0, 8);
  serial[0] = (serial[0] ?? 0) & 0x7f;
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, serial),
    ecdsaSha256,
    cn(name),
    seq(utcTime(new Date(now - 86_400_000)), utcTime(new Date(now + validDays * 86_400_000))),
    cn(name),
    publicKey.export({ type: "spki", format: "der" }),
    extensions,
  );
  const signature = sign("sha256", tbs, privateKey);
  const cert = seq(tbs, ecdsaSha256, der(0x03, Buffer.from([0]), signature));
  const b64 = cert.toString("base64").replace(/.{64}/g, "$&\n");
  return { key: privateKey, certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n` };
}

const trusted = makeCert("ebicskit transport test");
const untrusted = makeCert("ebicskit untrusted");

// -------------------------------------------------------------------------------------------
// A scripted TLS server that records what it received
// -------------------------------------------------------------------------------------------

/** What the server does once it has read one complete HTTP request. */
type Behaviour =
  | { readonly kind: "respond"; readonly status?: number; readonly headers?: Record<string, string>; readonly body?: Buffer }
  | { readonly kind: "reset" }
  | { readonly kind: "silent" }
  | { readonly kind: "partial"; readonly declared: number; readonly send: number }
  | { readonly kind: "stall-mid-body" }
  | { readonly kind: "chunked-endless" };

interface Recorder {
  /** TCP connections accepted. */
  connections: number;
  /** Decrypted application bytes received (all connections). */
  appBytes: number;
  /** Complete requests received. */
  requests: { readonly head: string; readonly body: Buffer }[];
}

const open: { close(): void }[] = [];
afterEach(() => {
  for (const s of open.splice(0)) s.close();
});

function track(server: NetServer): void {
  const sockets = new Set<Socket>();
  server.on("connection", (s: Socket) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
  });
  open.push({
    close: () => {
      for (const s of sockets) s.destroy();
      server.close();
    },
  });
}

async function listen(server: NetServer): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

async function tlsServer(
  behaviour: Behaviour,
  opts: { cert?: TestCert; maxVersion?: "TLSv1.2" | "TLSv1.3" } = {},
): Promise<{ url: string; rec: Recorder }> {
  const c = opts.cert ?? trusted;
  const rec: Recorder = { connections: 0, appBytes: 0, requests: [] };
  const server = createTlsServer({
    key: c.key.export({ type: "pkcs8", format: "pem" }),
    cert: c.certPem,
    ...(opts.maxVersion !== undefined && { maxVersion: opts.maxVersion }),
  });
  server.on("connection", () => rec.connections++);
  server.on("tlsClientError", () => undefined);
  server.on("secureConnection", (sock: TLSSocket) => {
    sock.on("error", () => undefined);
    let buf = Buffer.alloc(0);
    let done = false;
    sock.on("data", (chunk: Buffer) => {
      rec.appBytes += chunk.length;
      if (done) return;
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      const head = buf.subarray(0, end).toString("latin1");
      const m = /\r\ncontent-length:\s*(\d+)/i.exec(head);
      const len = m ? Number(m[1]) : 0;
      if (buf.length < end + 4 + len) return;
      done = true;
      rec.requests.push({ head, body: buf.subarray(end + 4, end + 4 + len) });
      act(sock, behaviour);
    });
  });
  track(server);
  const port = await listen(server);
  return { url: `https://localhost:${port}/ebicsweb`, rec };
}

function act(sock: TLSSocket, b: Behaviour): void {
  switch (b.kind) {
    case "respond": {
      const body = b.body ?? Buffer.from("<ok/>");
      const headers = { "Content-Type": "text/xml", "Content-Length": String(body.length), "X-Mixed-Case": "Yes", ...b.headers };
      const head = Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join("");
      sock.end(Buffer.concat([Buffer.from(`HTTP/1.1 ${b.status ?? 200} X\r\n${head}\r\n`), body]));
      return;
    }
    case "reset":
      sock.destroy();
      return;
    case "silent":
      return;
    case "partial":
      sock.write(`HTTP/1.1 200 OK\r\nContent-Length: ${b.declared}\r\n\r\n`);
      sock.write(Buffer.alloc(b.send, 0x41), () => setTimeout(() => sock.destroy(), 20));
      return;
    case "stall-mid-body":
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789");
      return;
    case "chunked-endless": {
      sock.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
      const chunk = Buffer.alloc(4096, 0x42);
      const pump = (): void => {
        if (sock.destroyed) return;
        sock.write(`${chunk.length.toString(16)}\r\n`);
        sock.write(Buffer.concat([chunk, Buffer.from("\r\n")]), () => setImmediate(pump));
      };
      pump();
      return;
    }
  }
}

/** A TCP server that accepts and then does `then` (no TLS at all). */
async function rawServer(then: "close" | "stall"): Promise<{ url: string; rec: Recorder }> {
  const rec: Recorder = { connections: 0, appBytes: 0, requests: [] };
  const server = createNetServer((s) => {
    rec.connections++;
    s.on("error", () => undefined);
    if (then === "close") s.destroy();
  });
  track(server);
  const port = await listen(server);
  return { url: `https://localhost:${port}/`, rec };
}

/** A port nothing listens on. */
async function closedPort(): Promise<number> {
  const s = createNetServer();
  const port = await listen(s);
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

/** A `lookup` for the injected transport: every name resolves to `address`, or fails (ENOTFOUND). */
function resolveTo(address: string | null): LookupFunction {
  return (hostname, options, cb) => {
    process.nextTick(() => {
      if (address === null) {
        const e = Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: "ENOTFOUND" });
        cb(e, "", 4);
      } else if (options.all) {
        (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address, family: 4 }]);
      } else {
        cb(null, address, 4);
      }
    });
  };
}

const BODY = Buffer.from('<?xml version="1.0" encoding="UTF-8"?><ebicsRequest/>', "utf8");

function req(url: string, extra: Partial<TransportRequest> = {}): TransportRequest {
  return { url, body: BODY, headers: { "content-type": "text/xml; charset=UTF-8" }, ...extra };
}

function transport(o: HttpsTransportOptions = {}): Transport {
  return createHttpsTransport({ ca: trusted.certPem, connectTimeoutMs: 2_000, requestTimeoutMs: 4_000, ...o });
}

async function failure(p: Promise<unknown>): Promise<TransportError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(TransportError);
    return e as TransportError;
  }
  throw new Error("expected the transport to reject");
}

/** Waits until `cond` holds (polling), for scenarios driven from the server side. */
async function until(cond: () => boolean, ms = 3_000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("condition not reached");
    await new Promise((r) => setTimeout(r, 5));
  }
}

// -------------------------------------------------------------------------------------------
// The table
// -------------------------------------------------------------------------------------------

interface Row {
  readonly stage: "before connect" | "before first byte" | "after write" | "mid-response";
  readonly name: string;
  readonly code: TransportError["code"];
  readonly run: () => Promise<{ err: TransportError; rec: Recorder | null }>;
}

const rows: Row[] = [
  {
    stage: "before connect",
    name: "connection refused",
    code: "connect_failed",
    run: async () => ({ err: await failure(transport().post(req(`https://127.0.0.1:${await closedPort()}/`))), rec: null }),
  },
  {
    stage: "before connect",
    name: "DNS failure",
    code: "connect_failed",
    run: async () => {
      const t = createHttpsTransportWith(
        { connectTimeoutMs: 2_000 },
        { lookup: resolveTo(null) },
      );
      return { err: await failure(t.post(req("https://bank.invalid/ebics"))), rec: null };
    },
  },
  {
    stage: "before connect",
    name: "already-aborted signal: no connection is even opened",
    code: "aborted",
    run: async () => {
      const s = await tlsServer({ kind: "respond" });
      const err = await failure(transport().post(req(s.url, { signal: AbortSignal.abort() })));
      await new Promise((r) => setTimeout(r, 50));
      expect(s.rec.connections).toBe(0);
      return { err, rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "TCP accepted, closed before the TLS handshake",
    code: "tls_failed",
    run: async () => {
      const s = await rawServer("close");
      return { err: await failure(transport().post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "untrusted server certificate",
    code: "tls_failed",
    run: async () => {
      const s = await tlsServer({ kind: "respond" }, { cert: untrusted });
      return { err: await failure(transport().post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "certificate does not name the host",
    code: "tls_failed",
    run: async () => {
      const s = await tlsServer({ kind: "respond" });
      // The certificate names localhost and 127.0.0.1; the URL names another host that resolves
      // to the same listener.
      const t = createHttpsTransportWith({ ca: trusted.certPem, connectTimeoutMs: 2_000 }, { lookup: resolveTo("127.0.0.1") });
      return { err: await failure(t.post(req(s.url.replace("localhost", "bank.example")))), rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "server's TLS version below the minimum",
    code: "tls_failed",
    run: async () => {
      const s = await tlsServer({ kind: "respond" }, { maxVersion: "TLSv1.2" });
      return { err: await failure(transport({ minTlsVersion: "TLSv1.3" }).post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "handshake never completes (connect timeout)",
    code: "timeout",
    run: async () => {
      const s = await rawServer("stall");
      return { err: await failure(transport({ connectTimeoutMs: 150 }).post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "before first byte",
    name: "aborted during the handshake",
    code: "aborted",
    run: async () => {
      const s = await rawServer("stall");
      const ac = new AbortController();
      const p = transport().post(req(s.url, { signal: ac.signal }));
      await until(() => s.rec.connections > 0);
      ac.abort();
      return { err: await failure(p), rec: s.rec };
    },
  },
  {
    stage: "after write",
    name: "connection reset after the request was read",
    code: "connection_reset",
    run: async () => {
      const s = await tlsServer({ kind: "reset" });
      return { err: await failure(transport().post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "after write",
    name: "no answer (request timeout)",
    code: "timeout",
    run: async () => {
      const s = await tlsServer({ kind: "silent" });
      return { err: await failure(transport({ requestTimeoutMs: 200 }).post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "after write",
    name: "aborted while waiting for the answer",
    code: "aborted",
    run: async () => {
      const s = await tlsServer({ kind: "silent" });
      const ac = new AbortController();
      const p = transport().post(req(s.url, { signal: ac.signal }));
      await until(() => s.rec.requests.length > 0);
      ac.abort();
      return { err: await failure(p), rec: s.rec };
    },
  },
  {
    stage: "mid-response",
    name: "connection closed inside the body (content-length short)",
    code: "connection_reset",
    run: async () => {
      const s = await tlsServer({ kind: "partial", declared: 1_000, send: 10 });
      return { err: await failure(transport().post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "mid-response",
    name: "body stalls (request timeout)",
    code: "timeout",
    run: async () => {
      const s = await tlsServer({ kind: "stall-mid-body" });
      return { err: await failure(transport({ requestTimeoutMs: 300 }).post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "mid-response",
    name: "body larger than maxResponseBytes (chunked, no length)",
    code: "response_too_large",
    run: async () => {
      const s = await tlsServer({ kind: "chunked-endless" });
      return { err: await failure(transport({ maxResponseBytes: 64 * 1024 }).post(req(s.url))), rec: s.rec };
    },
  },
  {
    stage: "mid-response",
    name: "declared content-length above maxResponseBytes",
    code: "response_too_large",
    run: async () => {
      const s = await tlsServer({ kind: "respond", body: Buffer.alloc(2_000, 0x43) });
      return { err: await failure(transport({ maxResponseBytes: 1_000 }).post(req(s.url))), rec: s.rec };
    },
  },
];

const expectedSent = {
  "before connect": false,
  "before first byte": false,
  "after write": true,
  "mid-response": true,
} as const;

describe("the sent table: before connect / before first byte / after write / mid-response → false / false / true / true", () => {
  test.each(rows.map((r) => [r.stage, r.name, r] as const))("%s: %s", async (stage, _name, row) => {
    const { err, rec } = await row.run();
    expect(err.code).toBe(row.code);
    expect(err.sent).toBe(expectedSent[stage]);
    expect(err.kind).toBe("transport");
    if (rec) {
      if (expectedSent[stage]) {
        // The server has the complete request: sent: true is the truth, not only the safe guess.
        expect(rec.requests).toHaveLength(1);
        expect(rec.requests[0]?.body.equals(BODY)).toBe(true);
      } else {
        // sent: false is a promise: not one application byte reached the server.
        expect(rec.appBytes).toBe(0);
        expect(rec.requests).toHaveLength(0);
      }
    }
  });

  test("every stage of the table has at least one row", () => {
    expect(new Set(rows.map((r) => r.stage))).toEqual(new Set(Object.keys(expectedSent)));
  });

  test("an error message carries no body, header value or URL path", async () => {
    const s = await tlsServer({ kind: "reset" });
    const t = createHttpsTransport({ ca: trusted.certPem, headers: { "x-proxy-token": "sekret-token-value" } });
    const err = await failure(t.post(req(s.url)));
    const text = JSON.stringify(err.toJSON()) + err.message;
    expect(text).not.toContain("sekret-token-value");
    expect(text).not.toContain("ebicsRequest");
    expect(text).not.toContain("/ebicsweb");
  });
});

// -------------------------------------------------------------------------------------------
// Success path and options
// -------------------------------------------------------------------------------------------

describe("successful exchange", () => {
  test("returns status, lower-cased headers and the body; sends the body byte for byte", async () => {
    const s = await tlsServer({ kind: "respond", body: Buffer.from("<ebicsResponse/>") });
    const res = await transport().post(req(s.url));
    expect(res.status).toBe(200);
    expect(Buffer.from(res.body).toString()).toBe("<ebicsResponse/>");
    expect(res.headers["x-mixed-case"]).toBe("Yes");
    expect(Object.keys(res.headers).every((k) => k === k.toLowerCase())).toBe(true);
    expect(s.rec.requests[0]?.body.equals(BODY)).toBe(true);
    expect(s.rec.requests[0]?.head).toMatch(/^POST \/ebicsweb HTTP\/1\.1\r\n/);
  });

  test("a non-200 status resolves (the client decides what it means)", async () => {
    const s = await tlsServer({ kind: "respond", status: 500, body: Buffer.from("<html>error</html>") });
    const res = await transport().post(req(s.url));
    expect(res.status).toBe(500);
    expect(Buffer.from(res.body).toString()).toBe("<html>error</html>");
  });

  test("headers: transport options, then the request's own; content-length always matches the body", async () => {
    const s = await tlsServer({ kind: "respond" });
    await transport({ headers: { "x-proxy": "a", "x-both": "option" } }).post(
      req(s.url, { headers: { "content-type": "text/xml; charset=UTF-8", "x-both": "request", "content-length": "1" } }),
    );
    const head = s.rec.requests[0]?.head ?? "";
    expect(head).toMatch(/\r\nx-proxy: a(\r\n|$)/i);
    expect(head).toMatch(/\r\nx-both: request(\r\n|$)/i);
    expect(head).toMatch(new RegExp(`\\r\\ncontent-length: ${BODY.length}(\\r\\n|$)`, "i"));
    expect(head).toMatch(/\r\ncontent-type: text\/xml; charset=UTF-8(\r\n|$)/i);
  });

  test("a body exactly at maxResponseBytes is accepted", async () => {
    const s = await tlsServer({ kind: "respond", body: Buffer.alloc(1_000, 0x44) });
    const res = await transport({ maxResponseBytes: 1_000 }).post(req(s.url));
    expect(res.body.length).toBe(1_000);
  });

  test("two requests in a row on one transport each open their own connection", async () => {
    const s = await tlsServer({ kind: "respond" });
    const t = transport();
    await t.post(req(s.url));
    await t.post(req(s.url));
    expect(s.rec.connections).toBe(2);
  });

  test("an abort after the answer arrived changes nothing", async () => {
    const s = await tlsServer({ kind: "respond" });
    const ac = new AbortController();
    const res = await transport().post(req(s.url, { signal: ac.signal }));
    ac.abort();
    expect(res.status).toBe(200);
  });
});

describe("refusals before anything is sent", () => {
  test("a non-https URL is refused, no connection opened", async () => {
    const s = await tlsServer({ kind: "respond" });
    const err = await transport()
      .post(req(s.url.replace("https:", "http:")))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ClientError);
    expect((err as ClientError).code).toBe("invalid_options");
    expect((err as ClientError).sent).toBe(false);
    expect(s.rec.connections).toBe(0);
  });

  test("a malformed URL is refused with sent false", async () => {
    const err = await transport().post(req("not a url")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ClientError);
    expect((err as ClientError).sent).toBe(false);
  });

  test("a header with a line break is refused with sent false", async () => {
    const s = await tlsServer({ kind: "respond" });
    const err = await transport()
      .post(req(s.url, { headers: { "x-evil": "a\r\nx-injected: b" } }))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ClientError);
    expect((err as ClientError).sent).toBe(false);
    await new Promise((r) => setTimeout(r, 50));
    expect(s.rec.appBytes).toBe(0);
  });

  test.each([
    ["connectTimeoutMs", { connectTimeoutMs: 0 }],
    ["requestTimeoutMs", { requestTimeoutMs: -1 }],
    ["maxResponseBytes", { maxResponseBytes: 1.5 }],
    ["minTlsVersion", { minTlsVersion: "TLSv1.1" as "TLSv1.2" }],
    ["ca", { ca: "not a certificate" }],
  ] as const)("invalid option %s → ClientError invalid_options at creation", (_n, o) => {
    expect(() => createHttpsTransport(o)).toThrow(ClientError);
    try {
      createHttpsTransport(o);
    } catch (e) {
      expect((e as ClientError).code).toBe("invalid_options");
      expect((e as ClientError).sent).toBe(false);
    }
  });
});

describe("trust store", () => {
  test("an extra CA is added to Node's bundled roots, never instead of them", () => {
    const list = trustedCertificates(trusted.certPem);
    expect(list.length).toBe(rootCertificates.length + 1);
    for (const r of rootCertificates) expect(list).toContain(r);
    expect(list).toContain(trusted.certPem);
    expect(trustedCertificates(undefined)).toEqual([...rootCertificates]);
    expect(trustedCertificates([trusted.certPem, untrusted.certPem]).length).toBe(rootCertificates.length + 2);
  });

  test("without the extra CA the test server is not trusted (no way to switch verification off)", async () => {
    const s = await tlsServer({ kind: "respond" });
    const err = await failure(createHttpsTransport({ connectTimeoutMs: 2_000 }).post(req(s.url)));
    expect(err.code).toBe("tls_failed");
    expect(err.sent).toBe(false);
  });

  test("the public key of the generated certificate parses (sanity of the test helper)", () => {
    expect(createPublicKey(trusted.certPem).asymmetricKeyType).toBe("ec");
  });
});
