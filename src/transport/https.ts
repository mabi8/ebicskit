/**
 * Package M — the library's HTTPS transport, and the `sent` line it draws.
 *
 * Written from the contract in `src/types.ts` ({@link Transport}, {@link HttpsTransportOptions})
 * and Node's `node:https` / `node:tls` documentation; nothing adapted from another client.
 *
 * **How `sent` is decided.** The request body — and with it the request line and headers, which
 * Node's `ClientRequest` holds back until the first write — is handed to the socket only after
 * the TLS handshake has completed **and** the server certificate has been verified (the socket's
 * `secureConnect` event, which Node emits only after `rejectUnauthorized` and the host-name check
 * passed). Until that moment not one application byte exists outside the process, so every
 * failure before it (DNS, refused, unreachable, TLS alert, untrusted or mismatched certificate,
 * handshake timeout, abort) is `sent: false`. From the moment the body is handed over, every
 * failure is `sent: true` — even one a microsecond later, before the kernel has sent anything:
 * when in doubt, the bank may have the request.
 *
 * Other rules:
 *
 * - One connection per request (`agent: false`, `connection: close`). A pooled keep-alive socket
 *   would make "connected" ambiguous: a request written into a socket the server has just closed
 *   fails after the write, and could never be reported as `sent: false`.
 * - Certificate verification is always on; there is no option to turn it off. An extra CA is
 *   added to Node's bundled roots, never instead of them.
 * - Error messages carry the failure class and Node's error code only — never the body, a
 *   header value or the URL path.
 */
import { X509Certificate } from "node:crypto";
import type { ClientRequest, IncomingMessage, OutgoingHttpHeaders } from "node:http";
import { request as httpsRequest, type RequestOptions } from "node:https";
import type { LookupFunction, Socket } from "node:net";
import { createSecureContext, rootCertificates, type SecureContext } from "node:tls";
import { ClientError, TransportError, type TransportErrorCode } from "../errors.js";
import type { HttpsTransportOptions, Transport, TransportRequest, TransportResponse } from "../types.js";

/** Defaults of {@link HttpsTransportOptions}. */
export const HTTPS_DEFAULTS = {
  connectTimeoutMs: 30_000,
  requestTimeoutMs: 120_000,
  minTlsVersion: "TLSv1.2",
  maxResponseBytes: 64 * 1024 * 1024,
} as const;

/** Test seams that are not part of the public options. */
export interface HttpsTransportInternals {
  /** Replaces DNS resolution (`net.connect`'s `lookup`). */
  readonly lookup?: LookupFunction;
}

/**
 * The certificates the transport trusts: Node's bundled roots, always, plus the caller's extra
 * CAs (PEM). Exported for the test that pins "added to, never instead of".
 */
export function trustedCertificates(ca: string | readonly string[] | undefined): string[] {
  const extra = ca === undefined ? [] : typeof ca === "string" ? [ca] : [...ca];
  return [...rootCertificates, ...extra];
}

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

function invalidOption(issue: string): ClientError {
  return new ClientError("invalid_options", `invalid transport option: ${issue}`, { sent: false, issues: [issue] });
}

function positiveInteger(name: string, value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0) throw invalidOption(`${name}: must be a positive integer`);
  return value;
}

/** Validates every extra CA: each entry holds at least one PEM certificate, and each parses. */
function checkCa(ca: string | readonly string[] | undefined): void {
  if (ca === undefined) return;
  const entries: readonly unknown[] = typeof ca === "string" ? [ca] : ca;
  entries.forEach((entry, i) => {
    const blocks = typeof entry === "string" ? entry.match(PEM_CERT_RE) : null;
    if (!blocks) throw invalidOption(`ca[${i}]: not a PEM certificate`);
    for (const block of blocks) {
      try {
        new X509Certificate(block);
      } catch {
        throw invalidOption(`ca[${i}]: a certificate does not parse`);
      }
    }
  });
}

interface Settings {
  readonly connectTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly maxResponseBytes: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly secureContext: SecureContext;
  readonly lookup: LookupFunction | undefined;
}

function settings(options: HttpsTransportOptions, internals: HttpsTransportInternals): Settings {
  // Checked as `unknown`: JavaScript callers are not held to the type.
  const minTlsVersion: unknown = options.minTlsVersion ?? HTTPS_DEFAULTS.minTlsVersion;
  if (minTlsVersion !== "TLSv1.2" && minTlsVersion !== "TLSv1.3") {
    throw invalidOption('minTlsVersion: must be "TLSv1.2" or "TLSv1.3"');
  }
  checkCa(options.ca);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(options.headers ?? {})) {
    if (typeof v !== "string") throw invalidOption(`headers.${k}: must be a string`);
    headers[k] = v;
  }
  let secureContext: SecureContext;
  try {
    secureContext = createSecureContext({ ca: trustedCertificates(options.ca), minVersion: minTlsVersion });
  } catch {
    throw invalidOption("ca: not accepted by TLS");
  }
  return {
    connectTimeoutMs: positiveInteger("connectTimeoutMs", options.connectTimeoutMs, HTTPS_DEFAULTS.connectTimeoutMs),
    requestTimeoutMs: positiveInteger("requestTimeoutMs", options.requestTimeoutMs, HTTPS_DEFAULTS.requestTimeoutMs),
    maxResponseBytes: positiveInteger("maxResponseBytes", options.maxResponseBytes, HTTPS_DEFAULTS.maxResponseBytes),
    headers,
    secureContext,
    lookup: internals.lookup,
  };
}

/** Request headers: the transport's, then the request's; `content-length` always from the body. */
function requestHeaders(base: Readonly<Record<string, string>>, own: Readonly<Record<string, string>>, length: number): OutgoingHttpHeaders {
  // Keyed by the lower-cased name, so a request header replaces a transport header of any case.
  const byName = new Map<string, readonly [name: string, value: string]>();
  for (const [k, v] of [...Object.entries(base), ...Object.entries(own)]) {
    const lower = k.toLowerCase();
    if (lower === "content-length" || lower === "connection" || lower === "transfer-encoding") continue;
    byName.set(lower, [k, v]);
  }
  return { ...Object.fromEntries(byName.values()), "content-length": String(length), connection: "close" };
}

function responseHeaders(res: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

function errCode(err: unknown): string {
  const code = (err as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : err instanceof Error ? err.name : "unknown";
}

/** One POST. All state of the `sent` line lives here. */
function exchange(s: Settings, request: TransportRequest): Promise<TransportResponse> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return Promise.reject(invalidOption("url: not a valid URL"));
  }
  if (url.protocol !== "https:") return Promise.reject(invalidOption("url: must be https"));
  const { signal } = request;
  if (signal?.aborted) {
    return Promise.reject(new TransportError("aborted", "aborted before a connection was opened", false, { cause: signal.reason }));
  }
  const body = request.body;

  return new Promise<TransportResponse>((resolve, reject) => {
    /** The TCP connection is up (distinguishes connect_failed from tls_failed). */
    let tcp = false;
    /** The body was handed to the socket: from here on everything is `sent: true`. */
    let written = false;
    let settled = false;
    /** Filled in once they exist; `fail` destroys whatever there is. */
    const open: { req?: ClientRequest; socket?: Socket } = {};

    const cleanup = (): void => {
      clearTimeout(connectTimer);
      clearTimeout(requestTimer);
      signal?.removeEventListener("abort", onAbort);
    };
    const fail = (code: TransportErrorCode, message: string, cause?: unknown): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new TransportError(code, message, written, cause === undefined ? {} : { cause }));
      open.req?.destroy();
      open.socket?.destroy();
    };
    const succeed = (res: TransportResponse): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
      open.req?.destroy();
    };

    const stage = (): string => (written ? "after the request was written" : tcp ? "during the TLS handshake" : "before connecting");
    const onAbort = (): void => fail("aborted", `aborted ${stage()}`, signal?.reason);
    const connectTimer = setTimeout(
      () => fail("timeout", `no TLS connection within ${s.connectTimeoutMs} ms (${stage()})`),
      s.connectTimeoutMs,
    );
    const requestTimer = setTimeout(
      () => fail("timeout", `no complete answer within ${s.requestTimeoutMs} ms (${stage()})`),
      s.requestTimeoutMs,
    );
    signal?.addEventListener("abort", onAbort, { once: true });

    // `secureContext` is a `tls.connect` option that node:https passes through; @types/node does
    // not list it on https.RequestOptions.
    const requestOptions: RequestOptions & { readonly secureContext: SecureContext } = {
      protocol: "https:",
      hostname: url.hostname.startsWith("[") ? url.hostname.slice(1, -1) : url.hostname,
      port: url.port === "" ? 443 : Number(url.port),
      path: `${url.pathname}${url.search}`,
      method: "POST",
      headers: requestHeaders(s.headers, request.headers, body.length),
      agent: false,
      secureContext: s.secureContext,
      rejectUnauthorized: true,
      ...(s.lookup !== undefined && { lookup: s.lookup }),
    };
    let r: ClientRequest;
    try {
      r = httpsRequest(requestOptions);
    } catch (e) {
      // Header or option validation inside node:http, synchronous: nothing was opened.
      settled = true;
      cleanup();
      reject(invalidOption(`request: refused by node:http (${errCode(e)})`));
      return;
    }
    open.req = r;

    r.on("error", (err) => {
      if (written) fail("connection_reset", `connection failed after the request was written (${errCode(err)})`, err);
      else if (tcp) fail("tls_failed", `TLS handshake failed (${errCode(err)})`, err);
      else fail("connect_failed", `could not connect (${errCode(err)})`, err);
    });

    r.on("socket", (sock: Socket) => {
      open.socket = sock;
      sock.once("connect", () => {
        tcp = true;
      });
      // Emitted only once the handshake is complete and the certificate and host name verified.
      sock.once("secureConnect", () => {
        tcp = true;
        if (settled) return;
        clearTimeout(connectTimer);
        written = true;
        r.end(body);
      });
    });

    r.on("response", (res: IncomingMessage) => {
      const declared = res.headers["content-length"];
      if (declared !== undefined && Number(declared) > s.maxResponseBytes) {
        fail("response_too_large", `declared response length exceeds ${s.maxResponseBytes} bytes`);
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > s.maxResponseBytes) {
          fail("response_too_large", `response exceeds ${s.maxResponseBytes} bytes`);
          return;
        }
        chunks.push(chunk);
      });
      res.on("error", (err) => fail("connection_reset", `connection broke inside the response (${errCode(err)})`, err));
      res.on("end", () => {
        if (!res.complete) {
          fail("connection_reset", "connection closed inside the response");
          return;
        }
        succeed({ status: res.statusCode ?? 0, headers: responseHeaders(res), body: new Uint8Array(Buffer.concat(chunks)) });
      });
      res.on("close", () => {
        if (!res.complete) fail("connection_reset", "connection closed inside the response");
      });
    });
  });
}

/**
 * The transport with test seams. Validates the options once (a {@link ClientError}
 * `invalid_options`, `sent: false`) and builds one TLS context for every request.
 */
export function createHttpsTransportWith(options: HttpsTransportOptions = {}, internals: HttpsTransportInternals = {}): Transport {
  const s = settings(options, internals);
  return { post: (request) => exchange(s, request) };
}
