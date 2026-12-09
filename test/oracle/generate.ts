/**
 * Generates every golden-vector file under test/vectors/ from the PHP oracle.
 *
 * `generateVectors(outDir)` writes the complete tree (keys/index.json, <command>/<suite>.json) into
 * `outDir` and returns the relative paths written. The seed-derived test keys are written to
 * `outDir/keys/*.pem` for the container only and are not part of the returned (committed) tree.
 * It is called by test/oracle/vectors.oracle.test.ts, which runs it twice into two temporary
 * directories, requires byte-identical results, and compares them with the committed tree
 * (or, with EBICS_ORACLE_UPDATE=1, replaces the committed tree).
 *
 * Reproducibility: all inputs are synthetic and derived from fixed labels; the oracle runs in its
 * seeded mode (EBICS_ORACLE_DETERMINISTIC=1), so even the PSS salt and the PKCS#1 v1.5 padding
 * PHP draws are reproducible; the test certificates are made by `openssl req -x509` with fixed
 * subject, serial and validity. The RSA keys themselves are derived from seeds (test/oracle/test-keys.ts).
 *
 * IDs are synthetic (HOSTID01 / PARTNER1 / USER0001 style). Nothing here names a real bank.
 */
import { createHash, createPrivateKey, createPublicKey, sign as nodeSign, type KeyObject } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import type { OracleCommand, OracleInputs, OracleOutputs, OracleRequest, OracleResponse, RunOracle } from "../harness/oracle.js";
import type { VectorCase, VectorCompare, VectorFile, VectorGenerator, VectorKeyFile, VectorKeyIndex } from "../harness/vectors.js";
import { aesEncrypt, pkcs1EncryptDeterministic, pssSignChecked, stream } from "./det.js";
import { REFERENCE_COMMIT, VECTORS_DIR, baseImage, patchInfo, startOracle, type OracleSession } from "./oracle.js";
import { materializeTestKeys, testKeyPem, testKeySeed } from "./test-keys.js";
import { EXTERNAL_CERTIFICATES_FILE, externalCertificate, webCryptoSigner, type ExternalCertificate, type ExternalCertificateFile, type ExternalCertificateVector } from "./veu.js";

export const REGENERATE = "EBICS_ORACLE_UPDATE=1 npm run test:ebics-oracle";

const SIZES = [2048, 3072, 4096] as const;
type Bits = (typeof SIZES)[number];

/** Role of each committed key letter (see test/oracle/README.md). */
const ROLE = { signature: "a", authentication: "b", encryption: "c", bankAuthentication: "d", bankEncryption: "e" } as const;
const key = (bits: Bits, letter: string): string => `rsa-${bits}-${letter}`;

const b64 = (b: Uint8Array | string): string => Buffer.from(b).toString("base64");

function generator(): VectorGenerator {
  return {
    tool: "test/oracle",
    reference: { name: "ebics-client-php", url: "https://github.com/ebics-api/ebics-client-php", commit: REFERENCE_COMMIT },
    image: baseImage(),
    patch: patchInfo(),
    regenerate: REGENERATE,
  };
}

function json(value: unknown): string {
  return JSON.stringify(value, null, 2) + "\n";
}

function ok<C extends OracleCommand>(r: OracleResponse<C>, what: string): OracleOutputs[C] {
  if (!r.ok) throw new Error(`oracle refused ${what}: ${r.error.code}: ${r.error.message}`);
  return r.output;
}

interface Ctx {
  readonly session: OracleSession;
  readonly run: RunOracle;
  readonly keysDir: string;
  readonly priv: (name: string) => KeyObject;
  readonly pub: (name: string) => KeyObject;
}

async function call<C extends OracleCommand>(ctx: Ctx, command: C, input: OracleInputs[C], name: string): Promise<OracleOutputs[C]> {
  const request = { v: 1, command, input } as OracleRequest<C>;
  return ok(await ctx.run(request), `${command} ${name}`);
}

/** Builds a case with the property order of VectorCase. */
async function vcase<C extends OracleCommand>(
  ctx: Ctx,
  command: C,
  name: string,
  description: string,
  compare: VectorCompare,
  input: OracleInputs[C],
): Promise<VectorCase<C>> {
  const output = await call(ctx, command, input, name);
  return { name, description, compare, input, output: normalise(command, output) };
}

/** Re-emits an output with the key order of OracleOutputs (PHP's order is not relied on). */
function normalise<C extends OracleCommand>(command: C, o: OracleOutputs[C]): OracleOutputs[C] {
  const x = o as Record<string, unknown>;
  const pick = (...keys: string[]): Record<string, unknown> => {
    const r: Record<string, unknown> = {};
    for (const k of keys) if (x[k] !== undefined) r[k] = x[k];
    const extra = Object.keys(x).filter((k) => !keys.includes(k));
    if (extra.length > 0) throw new Error(`unexpected output fields of ${command}: ${extra.join(", ")}`);
    return r;
  };
  const orders: Record<OracleCommand, string[]> = {
    hash: ["hash"],
    "sign-x002": ["signature"],
    "verify-x002": ["valid"],
    "sign-a006": ["signature"],
    "verify-a006": ["valid"],
    "wrap-e002": ["encryptedTransactionKey", "encryptedData"],
    "unwrap-e002": ["transactionKey", "data"],
    c14n: ["canonical"],
    "build-request": ["xml", "digestValue", "signatureValue", "signedInfoC14n"],
  };
  return pick(...orders[command]) as OracleOutputs[C];
}

function file<C extends OracleCommand>(command: C, suite: string, description: string, cases: VectorCase<C>[]): VectorFile<C> {
  const names = new Set<string>();
  for (const c of cases) {
    if (names.has(c.name)) throw new Error(`duplicate case ${c.name}`);
    names.add(c.name);
  }
  return { format: "ebicskit-vectors/1", command, suite, description, generator: generator(), cases };
}

// ------------------------------------------------------------------------------------------------
// keys
// ------------------------------------------------------------------------------------------------

/** Serial number of a test certificate: 8 bytes of SHA-256 of its name, top bit clear. */
function serialOf(name: string): string {
  const s = stream(`ebicskit-test-certificate-serial:${name}`, 8);
  s[0] = (s[0]!) & 0x7f;
  return "0x" + s.toString("hex");
}

async function certificate(ctx: Ctx, name: string): Promise<string> {
  const r = await ctx.session.exec([
    "openssl", "req", "-new", "-x509", "-sha256",
    "-config", "/oracle/cert.cnf",
    "-key", `/vectors/keys/${name}.pem`,
    "-subj", `/O=ebicskit test keys/CN=${name}`,
    "-set_serial", serialOf(name),
    "-not_before", "20260101000000Z",
    "-not_after", "20460101000000Z",
  ]);
  if (r.code !== 0 || !r.stdout.startsWith("-----BEGIN CERTIFICATE-----")) throw new Error(`openssl req failed for ${name}: ${r.stderr}`);
  return r.stdout;
}

async function keyIndex(ctx: Ctx, names: readonly string[]): Promise<VectorKeyIndex> {
  const keys: VectorKeyFile[] = [];
  for (const name of names) {
    const bits = Number(name.split("-")[1]) as Bits;
    const cert = await certificate(ctx, name);
    const publicKey = ctx.pub(name).export({ type: "spki", format: "pem" }).toString();
    const pk = await call(ctx, "hash", { kind: "public-key", key: name }, name);
    const ch = await call(ctx, "hash", { kind: "certificate", certificate: cert }, name);
    keys.push({ name, bits, seed: testKeySeed(name), publicKey, certificate: cert, publicKeyHash: pk.hash, certificateHash: ch.hash });
  }
  return {
    format: "ebicskit-vectors/1",
    note:
      "Synthetic RSA test keys (e = 65537), each derived from its seed by syntheticKeyPem(seed, bits) of " +
      "scripts/gen-fixtures.mjs (test/oracle/test-keys.ts); no private key is committed. " +
      "Letters: a = user A006, b = user X002, c = user E002, d = bank X002, e = bank E002. " +
      "Certificates are self-signed by `openssl req -x509` with test/oracle/docker/cert.cnf, a fixed serial and validity " +
      "2026-01-01..2046-01-01, so they regenerate byte-identically. Hashes come from the oracle. Test keys only.",
    keys,
  };
}

// ------------------------------------------------------------------------------------------------
// suites
// ------------------------------------------------------------------------------------------------

const SIGNED_INFO =
  '<ds:SignedInfo xmlns="urn:org:ebics:H005" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
  '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></ds:CanonicalizationMethod>' +
  '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>' +
  '<ds:Reference URI="#xpointer(//*[@authenticate=\'true\'])"><ds:Transforms>' +
  '<ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></ds:Transform></ds:Transforms>' +
  '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>' +
  "<ds:DigestValue>" + b64(stream("digest", 32)) + "</ds:DigestValue></ds:Reference></ds:SignedInfo>";

async function hashSuite(ctx: Ctx, index: VectorKeyIndex): Promise<VectorFile<"hash">> {
  const cases: VectorCase<"hash">[] = [];
  const data: [string, string, Buffer][] = [
    ["sha256-empty", "SHA-256 of the empty string", Buffer.alloc(0)],
    ["sha256-abc", "SHA-256 of \"abc\" (FIPS 180-2 example)", Buffer.from("abc")],
    ["sha256-signedinfo", "SHA-256 of a canonical SignedInfo", Buffer.from(SIGNED_INFO)],
    ["sha256-20k", "SHA-256 of 20 000 synthetic bytes", stream("sha256-20k", 20_000)],
  ];
  for (const [name, description, d] of data) cases.push(await vcase(ctx, "hash", name, description, "byte-equal", { kind: "sha256", data: b64(d) }));
  for (const k of index.keys) {
    cases.push(await vcase(ctx, "hash", `public-key-${k.name}`, `EBICS public-key hash of ${k.name} (by KeyRef)`, "byte-equal", { kind: "public-key", key: k.name }));
  }
  for (const bits of SIZES) {
    const k = index.keys.find((x) => x.name === key(bits, "a"));
    if (!k) throw new Error("missing key");
    cases.push(await vcase(ctx, "hash", `public-key-spki-${bits}`, `EBICS public-key hash of ${k.name} given as SPKI PEM`, "byte-equal", { kind: "public-key", key: k.publicKey }));
  }
  for (const k of index.keys) {
    cases.push(await vcase(ctx, "hash", `certificate-${k.name}`, `SHA-256 of the DER of the test certificate of ${k.name}`, "byte-equal", { kind: "certificate", certificate: k.certificate }));
  }
  return file("hash", "basic", "SHA-256, EBICS public-key hashes and certificate hashes of the seed-derived test keys", cases);
}

function x002Data(): [string, string, Buffer][] {
  return [
    ["signedinfo", "a canonical SignedInfo", Buffer.from(SIGNED_INFO)],
    ["empty", "the empty string", Buffer.alloc(0)],
    ["1000-bytes", "1000 synthetic bytes", stream("x002-1000", 1000)],
  ];
}

async function signX002Suite(ctx: Ctx): Promise<VectorFile<"sign-x002">> {
  const cases: VectorCase<"sign-x002">[] = [];
  for (const bits of SIZES) {
    for (const [n, d, data] of x002Data()) {
      cases.push(await vcase(ctx, "sign-x002", `x002-${bits}-${n}`, `X002 (RSASSA-PKCS1-v1_5 SHA-256) of ${d} with ${key(bits, ROLE.authentication)}`, "byte-equal", { privateKey: key(bits, ROLE.authentication), data: b64(data) }));
    }
  }
  return file("sign-x002", "basic", "X002 signatures; PKCS#1 v1.5 is deterministic, so the library must produce the same bytes", cases);
}

async function verifyX002Suite(ctx: Ctx): Promise<VectorFile<"verify-x002">> {
  const cases: VectorCase<"verify-x002">[] = [];
  for (const bits of SIZES) {
    const k = key(bits, ROLE.authentication);
    const data = Buffer.from(SIGNED_INFO);
    const sig = nodeSign("sha256", data, ctx.priv(k));
    const bad = Buffer.from(sig);
    bad[bad.length - 1] = (bad[bad.length - 1]!) ^ 0x01;
    const add = async (n: string, d: string, input: OracleInputs["verify-x002"]) =>
      cases.push(await vcase(ctx, "verify-x002", `x002-${bits}-${n}`, d, "byte-equal", input));
    await add("node-signature", `a node:crypto X002 signature by ${k}: valid`, { publicKey: k, data: b64(data), signature: b64(sig) });
    await add("flipped-bit", "the same signature with its last bit flipped: invalid", { publicKey: k, data: b64(data), signature: b64(bad) });
    await add("other-data", "the signature against other data: invalid", { publicKey: k, data: b64(Buffer.concat([data, Buffer.from(" ")])), signature: b64(sig) });
    await add("other-key", `the signature checked with ${key(bits, ROLE.signature)}: invalid`, { publicKey: key(bits, ROLE.signature), data: b64(data), signature: b64(sig) });
  }
  return file("verify-x002", "basic", "X002 verification of Node-made signatures, valid and tampered", cases);
}

async function signA006Suite(ctx: Ctx): Promise<VectorFile<"sign-a006">> {
  const cases: VectorCase<"sign-a006">[] = [];
  for (const bits of SIZES) {
    const k = key(bits, ROLE.signature);
    cases.push(await vcase(ctx, "sign-a006", `a006-${bits}-digest`, `A006 (RSASSA-PSS SHA-256, salt 32) by ${k} over a 32-byte digest, as ebics-client-php signs order data`, "verify", { privateKey: k, data: b64(stream("a006-digest", 32)) }));
    cases.push(await vcase(ctx, "sign-a006", `a006-${bits}-order-data`, `A006 by ${k} over 2000 bytes of synthetic order data`, "verify", { privateKey: k, data: b64(stream("a006-order-data", 2000)) }));
  }
  return file("sign-a006", "basic", "A006 signatures made by PHP; the salt is random by design, so the library must VERIFY them (the committed bytes come from the oracle's seeded mode)", cases);
}

async function verifyA006Suite(ctx: Ctx): Promise<VectorFile<"verify-a006">> {
  const cases: VectorCase<"verify-a006">[] = [];
  for (const bits of SIZES) {
    const k = key(bits, ROLE.signature);
    const data = stream("verify-a006-data", 500);
    const sig = pssSignChecked(ctx.priv(k), ctx.pub(k), data, stream(`verify-a006-salt-${bits}`, 32));
    const bad = Buffer.from(sig);
    bad[10] = (bad[10]!) ^ 0x40;
    const salt20 = pssSignChecked(ctx.priv(k), ctx.pub(k), data, stream(`verify-a006-salt20-${bits}`, 20));
    const add = async (n: string, d: string, input: OracleInputs["verify-a006"]) =>
      cases.push(await vcase(ctx, "verify-a006", `a006-${bits}-${n}`, d, "byte-equal", input));
    await add("node-pss-salt-32", `a PSS signature (salt 32, checked by node:crypto) by ${k}: valid`, { publicKey: k, data: b64(data), signature: b64(sig) });
    await add("tampered", "the same signature with one bit flipped: invalid", { publicKey: k, data: b64(data), signature: b64(bad) });
    await add("salt-20", "a PSS signature with salt length 20 (valid PSS, but not A006): invalid", { publicKey: k, data: b64(data), signature: b64(salt20) });
  }
  return file("verify-a006", "basic", "A006 verification of Node-side PSS signatures (fixed salts so the file is reproducible; live node:crypto signatures are checked in the oracle tests)", cases);
}

async function wrapSuite(ctx: Ctx): Promise<VectorFile<"wrap-e002">> {
  const cases: VectorCase<"wrap-e002">[] = [];
  for (const bits of SIZES) {
    for (const compress of [true, false]) {
      const k = key(bits, ROLE.encryption);
      cases.push(await vcase(ctx, "wrap-e002", `e002-${bits}-${compress ? "zlib" : "raw"}`, `E002 wrap for ${k}${compress ? ", zlib-compressed first" : ""}; encryptedData is deterministic, encryptedTransactionKey is not`, "verify", {
        publicKey: k,
        transactionKey: b64(stream(`wrap-key-${bits}`, 16)),
        data: b64(Buffer.from(`<Document>${stream(`wrap-data-${bits}`, 600).toString("hex")}</Document>`)),
        compress,
      }));
    }
  }
  return file("wrap-e002", "basic", "E002 wrap by PHP: the library must unwrap the output to the input (the RSA padding is random by design)", cases);
}

async function unwrapSuite(ctx: Ctx): Promise<VectorFile<"unwrap-e002">> {
  const cases: VectorCase<"unwrap-e002">[] = [];
  for (const bits of SIZES) {
    for (const compress of [true, false]) {
      const k = key(bits, ROLE.encryption);
      const txKey = stream(`unwrap-key-${bits}-${String(compress)}`, 16);
      const plain = Buffer.from(`<Document>${stream(`unwrap-data-${bits}`, 900).toString("hex")}</Document>`);
      const body = compress ? deflateSync(plain) : plain;
      cases.push(await vcase(ctx, "unwrap-e002", `e002-${bits}-${compress ? "zlib" : "raw"}`, `E002 unwrap by ${k} of a Node-side wrap (fixed padding bytes)${compress ? ", zlib inside" : ""}`, "byte-equal", {
        privateKey: k,
        encryptedTransactionKey: b64(pkcs1EncryptDeterministic(ctx.pub(k), txKey, `unwrap-pad-${bits}-${String(compress)}`)),
        encryptedData: b64(aesEncrypt(txKey, body)),
        decompress: compress,
      }));
    }
  }
  return file("unwrap-e002", "basic", "E002 unwrap of Node-side ciphertexts: transaction key and order data must come out byte-equal", cases);
}

/** Synthetic EBICS-shaped fragments for inclusive C14N 1.0 (without comments). */
const C14N_FRAGMENTS: [string, string, "document" | "authenticate", string][] = [
  ["default-ns", "default namespace on the root", "document", '<ebicsRequest xmlns="urn:org:ebics:H005" Version="H005" Revision="1"><header authenticate="true"><static><HostID>HOSTID01</HostID></static></header></ebicsRequest>'],
  ["prefixed-ns", "prefixed namespaces, ds prefix declared on the root", "document", '<ebics:ebicsRequest xmlns:ebics="urn:org:ebics:H005" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ebics:header><ds:Sig/></ebics:header></ebics:ebicsRequest>'],
  ["attribute-order", "attributes sorted: unqualified by name, then by namespace URI", "document", '<r xmlns="urn:a" xmlns:b="urn:b" xmlns:a="urn:c" z="1" b:y="2" a="3" a:x="4" b:a="5"/>'],
  ["ns-declaration-order", "namespace declarations sorted by prefix, default first", "document", '<r xmlns:z="urn:z" xmlns:a="urn:a" xmlns="urn:d"><z:e a:at="1"/></r>'],
  ["redundant-ns", "a redeclared namespace with the same URI is dropped", "document", '<r xmlns="urn:x" xmlns:p="urn:p"><e xmlns="urn:x"><p:f xmlns:p="urn:p"/></e></r>'],
  ["undeclare-default", "xmlns=\"\" under a default namespace is kept where it changes scope", "document", '<r xmlns="urn:x"><e xmlns=""><f/></e></r>'],
  ["empty-elements", "empty-element tags become start/end pairs", "document", '<r><a/><b></b><c x="1"/></r>'],
  ["whitespace-content", "whitespace in content is kept, whitespace in tags is normalised", "document", '<r  a = "1" >\n  <e>  text  </e>\n\t<f\n/>\n</r>'],
  ["attribute-whitespace", "attribute values: tab, newline and CR become character references", "document", '<r a="x&#9;y&#10;z&#13;w" b="p  q"/>'],
  ["entities-text", "character and predefined entity references in text", "document", "<r>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#x20AC;</r>"],
  ["entities-attribute", "quotes, <, & and > in attribute values", "document", "<r a=\"&quot;&lt;&amp;&gt;'\" b='\"'/>"],
  ["cdata", "CDATA sections become escaped text", "document", "<r><![CDATA[a < b && c > d]]></r>"],
  ["comments-removed", "comments are removed (C14N without comments)", "document", "<!-- head --><r><!-- inner -->x<!--y--></r><!-- tail -->"],
  ["pi-kept", "processing instructions outside and inside the root are kept", "document", '<?xml version="1.0" encoding="UTF-8"?><?pi before?><r><?inner data ?></r><?pi after?>'],
  ["xml-declaration-dropped", "the XML declaration is dropped", "document", '<?xml version="1.0" encoding="utf-8"?>\n<r/>'],
  ["utf8-text", "non-ASCII text is UTF-8, not escaped", "document", "<r a=\"Zürich\">Grüße, 日本, €</r>"],
  ["base64-text", "base64 text with line breaks (as in OrderData) is kept as is", "document", "<r><OrderData>QUJD\nREVG\r\nR0hJ</OrderData></r>"],
  ["xml-lang", "xml:lang and xml:space attributes", "document", '<r xml:lang="de"><e xml:space="preserve"> x </e></r>'],
  ["auth-header-body", "authenticate node-set: header and a body element, namespaces inherited from the root", "authenticate", '<ebicsRequest xmlns="urn:org:ebics:H005" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Version="H005"><header authenticate="true"><static><HostID>HOSTID01</HostID><Nonce>00FF</Nonce></static><mutable><TransactionPhase>Initialisation</TransactionPhase></mutable></header><AuthSignature><ds:SignedInfo/></AuthSignature><body><DataTransfer><DataEncryptionInfo authenticate="true"><TransactionKey>QUJD</TransactionKey></DataEncryptionInfo><SignatureData authenticate="true">REVG</SignatureData></DataTransfer></body></ebicsRequest>'],
  ["auth-nested", "authenticate node-set: a selected element inside another is not repeated", "authenticate", '<r xmlns="urn:x"><a authenticate="true"><b authenticate="true">1</b></a><c authenticate="true">2</c></r>'],
  ["auth-prefixed", "authenticate node-set with prefixed elements and an extra prefix on the root", "authenticate", '<e:r xmlns:e="urn:org:ebics:H004" xmlns:x="urn:x"><e:header authenticate="true" x:a="1"><e:static/></e:header><e:body/></e:r>'],
  ["auth-none", "authenticate node-set when no element is selected: empty", "authenticate", "<r><a/></r>"],
];

async function c14nSuite(ctx: Ctx): Promise<VectorFile<"c14n">> {
  const cases: VectorCase<"c14n">[] = [];
  for (const [name, description, mode, xml] of C14N_FRAGMENTS) cases.push(await vcase(ctx, "c14n", name, description, "byte-equal", { xml, mode }));
  return file("c14n", "ebics-fragments", "Inclusive C14N 1.0 (no comments) by libxml2 through ebics-client-php, of synthetic EBICS-shaped fragments", cases);
}

// ------------------------------------------------------------------------------------------------
// build-request
// ------------------------------------------------------------------------------------------------

type BR = OracleInputs["build-request"];
const HOST = { hostId: "HOSTID01", url: "https://bank.invalid/ebics" } as const;
const SUBSCRIBER = { partnerId: "PARTNER1", userId: "USER0001" } as const;
const TX_ID = "0123456789abcdef0123456789abcdef";
const TIMESTAMP = "2026-03-04T05:06:07.089Z";

function keysFor(bits: Bits): BR["keys"] {
  return {
    signature: { privateKey: key(bits, ROLE.signature) },
    authentication: { privateKey: key(bits, ROLE.authentication) },
    encryption: { privateKey: key(bits, ROLE.encryption) },
    bank: { authentication: key(bits, ROLE.bankAuthentication), encryption: key(bits, ROLE.bankEncryption) },
  };
}

/**
 * Looks like an iban to a naive grep: a country code and two digits followed by 11+ upper-case
 * letters or digits, anywhere in a string (upper-case hex can contain "DE12…" or "BE34…").
 */
export const ACCOUNT_SHAPED = /(DE|ES|GB|FR|IT|NL|AT|CH|BE|IE|PT|LU|DK|SE|NO|FI)[0-9]{2}[A-Z0-9]{11,28}/;

/**
 * A fixed nonce per case. Re-derived until its upper-case form (as the request carries it) is not
 * iban-shaped, so that no provenance or secret scanner mistakes a synthetic nonce for an account.
 */
function nonceFor(name: string): string {
  for (let i = 0; ; i++) {
    const n = stream(`nonce:${name}:${i}`, 16).toString("hex");
    if (!ACCOUNT_SHAPED.test(n.toUpperCase())) return n;
  }
}

function req(protocol: "H005" | "H004", order: BR["order"], name: string, bits: Bits, params?: BR["params"], extra?: { product?: BR["product"] }): BR {
  return {
    protocol,
    order,
    host: HOST,
    subscriber: SUBSCRIBER,
    ...(extra?.product ? { product: extra.product } : {}),
    nonce: nonceFor(name),
    timestamp: TIMESTAMP,
    keys: keysFor(bits),
    ...(params ? { params } : {}),
  };
}

// No CR, LF or Ctrl-Z: ebics-client-php hashes the raw order data for its A006 signature, while
// EBICS 3.0 §14 leaves those bytes out of the ES hash (ebicskit follows the spec). The two agree
// only on data without them; vectors.test.ts checks every BTU input for it.
const ORDER_DATA = (label: string, n: number): string =>
  b64(Buffer.from(`<?xml version="1.0" encoding="UTF-8"?><Document xmlns="urn:example:synthetic">${stream(label, n).toString("hex")}</Document>`));

async function buildSuite(ctx: Ctx, protocol: "H005" | "H004"): Promise<VectorFile<"build-request">> {
  const p = protocol.toLowerCase();
  const cases: VectorCase<"build-request">[] = [];
  const add = async (name: string, description: string, input: BR, compare: VectorCompare = "structural") =>
    cases.push(await vcase(ctx, "build-request", `${p}-${name}`, description, compare, input));
  const range = { from: "2026-02-01", to: "2026-02-28" };
  const txKey = b64(stream(`tx-key-${p}`, 16));

  if (protocol === "H005") {
    await add("hev-2048", "HEV (H000), not signed", req(protocol, "HEV", "hev", 2048));
  }
  for (const bits of SIZES) {
    await add(`ini-${bits}`, `INI with the ${bits}-bit A006 key${protocol === "H005" ? " (X.509 form)" : " (RSAKeyValue form)"}`, req(protocol, "INI", `${p}-ini-${bits}`, bits));
    await add(`hia-${bits}`, `HIA with the ${bits}-bit X002 and E002 keys`, req(protocol, "HIA", `${p}-hia-${bits}`, bits));
    await add(`hpb-${bits}`, `HPB signed with the ${bits}-bit X002 key`, req(protocol, "HPB", `${p}-hpb-${bits}`, bits));
  }
  for (const order of ["HAA", "HTD", "HKD", "HPD"] as const) {
    await add(`${order.toLowerCase()}-2048`, `${order} (admin download, initialisation)`, req(protocol, order, `${p}-${order}`, 2048));
  }
  await add("hac-range-2048", "HAC with a date range", req(protocol, "HAC", `${p}-hac`, 2048, { range }));
  await add("hac-no-range-2048", "HAC without a date range", req(protocol, "HAC", `${p}-hac-nr`, 2048));
  await add("product-2048", "HTD with a product name and language other than the default", req(protocol, "HTD", `${p}-product`, 2048, undefined, { product: { name: "ebicskit test", language: "de" } }));

  if (protocol === "H005") {
    await add("btd-camt053-range-2048", "BTD EOP / DE / camt.053 version 08, ZIP container, date range", req(protocol, "BTD", "h005-btd-1", 2048, { btf: { service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" }, range }));
    await add("btd-minimal-2048", "BTD with service and message name only", req(protocol, "BTD", "h005-btd-2", 2048, { btf: { service: "STM", msgName: "mt940" } }));
    await add("btd-option-variant-format-4096", "BTD with option, variant and format, 4096-bit keys", req(protocol, "BTD", "h005-btd-3", 4096, { btf: { service: "REP", scope: "CH", option: "XDCI", msgName: "pain.002", msgVersion: "10", msgVariant: "001", msgFormat: "XML" } }));
    await add("btu-sct-2048", "BTU SCT / pain.001, no SignatureFlag (initialisation; user signature and RSA padding are random)", req(protocol, "BTU", "h005-btu-1", 2048, { btf: { service: "SCT", msgName: "pain.001", msgVersion: "09" }, data: ORDER_DATA("btu-1", 400), transactionKey: txKey, fileName: "payment.xml" }), "verify");
    await add("btu-request-eds-3072", "BTU with SignatureFlag requestEDS=\"true\" (OZHNN), 3072-bit keys", req(protocol, "BTU", "h005-btu-2", 3072, { btf: { service: "SCT", scope: "DE", msgName: "pain.001", signatureFlag: "request-eds" }, data: ORDER_DATA("btu-2", 300), transactionKey: txKey }), "verify");
  } else {
    await add("btd-c53-range-2048", "download order type C53 (DZHNN, StandardOrderParams) with a date range", req(protocol, "BTD", "h004-btd-1", 2048, { orderType: "C53", range }));
    await add("btd-sta-2048", "download order type STA without a date range", req(protocol, "BTD", "h004-btd-2", 2048, { orderType: "STA" }));
    await add("btd-z53-4096", "download order type Z53, 4096-bit keys", req(protocol, "BTD", "h004-btd-3", 4096, { orderType: "Z53" }));
    await add("btu-cct-ozhnn-2048", "upload order type CCT, OZHNN (initialisation; user signature and RSA padding are random)", req(protocol, "BTU", "h004-btu-1", 2048, { orderType: "CCT", orderAttribute: "OZHNN", data: ORDER_DATA("h004-btu-1", 400), transactionKey: txKey }), "verify");
    await add("btu-cct-dzhnn-3072", "upload order type CCT, DZHNN, 3072-bit keys", req(protocol, "BTU", "h004-btu-2", 3072, { orderType: "CCT", orderAttribute: "DZHNN", data: ORDER_DATA("h004-btu-2", 300), transactionKey: txKey }), "verify");
  }
  await add("transfer-download-2048", "download transfer phase, segment 2, not the last", req(protocol, "TRANSFER_DOWNLOAD", `${p}-td`, 2048, { transactionId: TX_ID, segmentNumber: 2, lastSegment: false }));
  await add("transfer-download-last-2048", "download transfer phase, segment 3, the last", req(protocol, "TRANSFER_DOWNLOAD", `${p}-td-last`, 2048, { transactionId: TX_ID, segmentNumber: 3, lastSegment: true }));
  await add("transfer-upload-2048", "upload transfer phase, segment 1 of 1 (PHP compresses and encrypts the given chunk)", req(protocol, "TRANSFER_UPLOAD", `${p}-tu`, 2048, { transactionId: TX_ID, segmentNumber: 1, lastSegment: true, data: ORDER_DATA(`${p}-tu`, 300), transactionKey: txKey }));
  await add("receipt-positive-2048", "receipt phase, positive", req(protocol, "RECEIPT", `${p}-rp`, 2048, { transactionId: TX_ID, receiptPositive: true }));
  await add("receipt-negative-2048", "receipt phase, negative", req(protocol, "RECEIPT", `${p}-rn`, 2048, { transactionId: TX_ID, receiptPositive: false }));

  return file(
    "build-request",
    p,
    `Complete ${protocol} requests as ebics-client-php builds them, for fixed nonce, timestamp and transaction key. ` +
      "structural = equal after C14N, and DigestValue / SignatureValue / signedInfoC14n byte-equal; " +
      "verify = random parts inside (A006 user signature, PKCS#1 v1.5 padding of the transaction key)" +
      (protocol === "H004" ? ". BTD / BTU are order-type requests assembled from ebics-client-php's builders (see test/oracle/README.md)" : ""),
    cases,
  );
}

// ------------------------------------------------------------------------------------------------
// VEU (package VE, veu-plan F8 and § 5): what the oracle can check of the parts VEU shares with it
// ------------------------------------------------------------------------------------------------
//
// The oracle has no HVx order (its src/Orders/ ends at BTD … SPR), so these suites cover only the
// shared parts: A006 signatures made OUTSIDE node:crypto's key objects (WebCrypto), the
// certificate of an external A006 key (encoded by test tooling, signed by WebCrypto), and INI with
// such a certificate. The HVE frame is compared with the existing BTU initialisation vectors
// (build-request/h005.json) by test/vectors/vectors.test.ts.

interface FixtureGen {
  veuFixtureSpecs(): { path: string; order: string; bytes(): Uint8Array }[];
}
let fixtureGen: Promise<FixtureGen> | undefined;
const fixtures = (): Promise<FixtureGen> =>
  (fixtureGen ??= import(new URL("../../scripts/gen-fixtures.mjs", import.meta.url).href) as Promise<FixtureGen>);

/** The synthetic VEU order files (test/fixtures/veu/orders/) and their SHA-256 (the HVZ DataDigest). */
export async function veuOrderFiles(): Promise<{ orderId: string; data: Buffer; digest: Buffer }[]> {
  const specs = (await fixtures()).veuFixtureSpecs().filter((s) => s.order === "file");
  return specs.map((s) => {
    const data = Buffer.from(s.bytes());
    return { orderId: /orders\/(\w+)\.xml$/.exec(s.path)?.[1] ?? "?", data, digest: createHash("sha256").update(data).digest() };
  });
}

/**
 * WebCrypto cannot be seeded (the PSS salt is drawn inside `subtle.sign`), so a WebCrypto signature
 * that is an INPUT of a committed case is pinned: the generator reuses the signature already in the
 * committed file (or made earlier in this process) as long as WebCrypto itself still verifies it
 * for the same key, message and salt length, and makes a new one otherwise. That keeps two runs and
 * the committed tree byte-identical; fresh WebCrypto signatures are checked live, unseeded, by
 * test/oracle/veu.oracle.test.ts.
 */
const pinnedSignatures = new Map<string, string>();
function committedWebCryptoSignatures(): Map<string, string> {
  const out = new Map<string, string>();
  const path = `${VECTORS_DIR}verify-a006/webcrypto.json`;
  if (!existsSync(path)) return out;
  const f = JSON.parse(readFileSync(path, "utf8")) as VectorFile<"verify-a006">;
  for (const c of f.cases) out.set(c.name, c.input.signature);
  return out;
}

async function pinnedPss(caseName: string, key: string, message: Uint8Array, saltLength: number): Promise<Buffer> {
  const signer = await webCryptoSigner(key);
  for (const candidate of [pinnedSignatures.get(caseName), committedWebCryptoSignatures().get(caseName)]) {
    if (candidate === undefined) continue;
    const sig = Buffer.from(candidate, "base64");
    if (await signer.verifyPss(message, sig, saltLength)) {
      pinnedSignatures.set(caseName, candidate);
      return sig;
    }
  }
  const fresh = Buffer.from(await signer.signPss(message, saltLength));
  if (!(await signer.verifyPss(message, fresh, saltLength))) throw new Error(`WebCrypto refused its own signature for ${caseName}`);
  pinnedSignatures.set(caseName, b64(fresh));
  return fresh;
}

async function webCryptoA006Suite(ctx: Ctx): Promise<VectorFile<"verify-a006">> {
  const cases: VectorCase<"verify-a006">[] = [];
  const orders = await veuOrderFiles();
  const add = async (n: string, d: string, input: OracleInputs["verify-a006"]) =>
    cases.push(await vcase(ctx, "verify-a006", n, d, "byte-equal", input));
  for (const bits of SIZES) {
    const k = key(bits, ROLE.signature);
    const these = bits === 2048 ? orders : orders.slice(0, 1);
    for (const o of these) {
      const name = `webcrypto-${bits}-${o.orderId}`;
      const sig = await pinnedPss(name, k, o.digest, 32);
      await add(name, `subtle.sign RSA-PSS saltLength 32 by ${k} (WebCrypto) over the 32-byte DataDigest of ${o.orderId} (SHA-256 of test/fixtures/veu/orders/${o.orderId}.xml): valid`, { publicKey: k, data: b64(o.digest), signature: b64(sig) });
    }
    const o = orders[0];
    if (!o) throw new Error("no VEU order files");
    const valid = await pinnedPss(`webcrypto-${bits}-${o.orderId}`, k, o.digest, 32);
    const tampered = Buffer.from(valid);
    tampered[tampered.length >> 1] = (tampered[tampered.length >> 1]!) ^ 0x10;
    await add(`webcrypto-${bits}-tampered`, "the valid WebCrypto signature with one bit flipped: invalid", { publicKey: k, data: b64(o.digest), signature: b64(tampered) });
    await add(`webcrypto-${bits}-other-key`, `the valid WebCrypto signature checked with ${key(bits, ROLE.authentication)}: invalid`, { publicKey: key(bits, ROLE.authentication), data: b64(o.digest), signature: b64(valid) });
    const overData = await pinnedPss(`webcrypto-${bits}-over-order-data`, k, o.data, 32);
    await add(`webcrypto-${bits}-over-order-data`, "WebCrypto signed the order FILE instead of its digest; checked against the digest: invalid (A006 hashes the 32-byte digest once more, SHA-256 twice in total)", { publicKey: k, data: b64(o.digest), signature: b64(overData) });
    const preHashed = createHash("sha256").update(o.digest).digest();
    const twice = await pinnedPss(`webcrypto-${bits}-pre-hashed-digest`, k, preHashed, 32);
    await add(`webcrypto-${bits}-pre-hashed-digest`, "the signer hashed the digest itself before subtle.sign (SHA-256 three times); checked against the digest: invalid", { publicKey: k, data: b64(o.digest), signature: b64(twice) });
    for (const salt of [20, 0]) {
      const n = `webcrypto-${bits}-salt-${salt}`;
      const s = await pinnedPss(n, k, o.digest, salt);
      await add(n, `subtle.sign RSA-PSS saltLength ${salt} over the digest (valid PSS, not A006): invalid`, { publicKey: k, data: b64(o.digest), signature: b64(s) });
    }
  }
  return file(
    "verify-a006",
    "webcrypto",
    "A006 signatures made with WebCrypto (crypto.subtle RSA-PSS) over VEU order digests, as an external signer makes them; verdicts by PHP. " +
      "The signatures are inputs pinned by this file (WebCrypto cannot be seeded); each is re-verified by WebCrypto on regeneration",
    cases,
  );
}

async function externalCertificates(ctx: Ctx): Promise<{ certs: ExternalCertificate[]; file: ExternalCertificateFile; hashes: VectorFile<"hash"> }> {
  const certs: ExternalCertificate[] = [];
  const vectors: ExternalCertificateVector[] = [];
  const hashCases: VectorCase<"hash">[] = [];
  for (const bits of SIZES) {
    const k = key(bits, ROLE.signature);
    const c = await externalCertificate(k);
    certs.push(c);
    const der = c.der.toString("base64");
    const ossl = await ctx.session.exec(["sh", "-c", 'printf %s "$0" | base64 -d > /tmp/veu-cert.der && openssl x509 -inform DER -in /tmp/veu-cert.der -out /tmp/veu-cert.pem && openssl verify -check_ss_sig -CAfile /tmp/veu-cert.pem /tmp/veu-cert.pem', der]);
    if (ossl.code !== 0) throw new Error(`openssl refused the external certificate of ${k}: ${ossl.stderr}${ossl.stdout}`);
    const php = await ctx.session.exec(["php", "-r", '$c = "-----BEGIN CERTIFICATE-----\\n" . chunk_split($argv[1], 64, "\\n") . "-----END CERTIFICATE-----\\n"; echo openssl_x509_verify($c, openssl_pkey_get_public($c));', der]);
    if (php.code !== 0 || php.stdout.trim() !== "1") throw new Error(`PHP openssl_x509_verify refused the external certificate of ${k}: ${php.stderr}${php.stdout}`);
    const spkiPem = derToPemSpki(c.input.spki);
    const certCase = await vcase(ctx, "hash", `veu-certificate-${k}`, `SHA-256 of the DER of the external certificate of ${k} (TBS by test tooling, signed by WebCrypto)`, "byte-equal", { kind: "certificate", certificate: c.pem });
    const keyCase = await vcase(ctx, "hash", `veu-public-key-${k}`, `EBICS public-key hash of ${k} given as the SPKI WebCrypto exported`, "byte-equal", { kind: "public-key", key: spkiPem });
    hashCases.push(certCase, keyCase);
    vectors.push({
      name: `veu-external-${k}`,
      key: k,
      bits,
      subject: { organisation: c.input.organisation, commonName: c.input.commonName },
      serial: Buffer.from(c.input.serial).toString("hex"),
      notBefore: c.input.notBefore.toISOString(),
      notAfter: c.input.notAfter.toISOString(),
      spki: b64(c.input.spki),
      tbs: b64(c.tbs),
      signature: b64(c.signature),
      certificate: c.pem,
      certificateHash: certCase.output.hash,
      publicKeyHash: keyCase.output.hash,
      checks: { opensslVerify: ossl.stdout.trim().replace("/tmp/veu-cert.pem", "certificate"), phpOpensslX509Verify: 1 },
    });
  }
  return {
    certs,
    file: {
      format: "ebicskit-vectors/1",
      suite: "external-certificates",
      description:
        "Self-signed certificates of external A006 keys made outside the library: TBSCertificate encoded by test/oracle/veu.ts (no code shared with src/keys), " +
        "signed sha256WithRSAEncryption by WebCrypto (deterministic). Checked by OpenSSL (openssl verify -check_ss_sig) and PHP openssl_x509_verify in the oracle image; hashes from the oracle",
      generator: generator(),
      cases: vectors,
    },
    hashes: file("hash", "veu-certificates", "Certificate and public-key hashes of the external A006 certificates (test/vectors/veu/external-certificates.json)", hashCases),
  };
}

const derToPemSpki = (spki: Uint8Array): string =>
  `-----BEGIN PUBLIC KEY-----\n${(Buffer.from(spki).toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END PUBLIC KEY-----\n`;

async function veuIniSuite(ctx: Ctx, certs: readonly ExternalCertificate[]): Promise<VectorFile<"build-request">> {
  const cases: VectorCase<"build-request">[] = [];
  for (const c of certs) {
    const bits = Number(c.key.split("-")[1]) as Bits;
    const base = req("H005", "INI", `h005-veu-ini-${bits}`, bits);
    // INI needs only the public key and the certificate; the oracle's Signature object wants a
    // private key as well, which INI never uses (the order data is public facts only).
    const input: BR = { ...base, keys: { signature: { privateKey: c.key, certificate: c.pem } } };
    cases.push(await vcase(ctx, "build-request", `h005-veu-ini-${bits}`, `INI with the ${bits}-bit A006 key and its EXTERNAL certificate (test/vectors/veu/external-certificates.json)`, "structural", input));
  }
  return file(
    "build-request",
    "veu-ini",
    "H005 INI as ebics-client-php builds it for an external A006 key's certificate (made outside the library). " +
      "The order data must equal, byte for byte after inflating, the library's INI from a keyring holding only that public key and certificate",
    cases,
  );
}

// ------------------------------------------------------------------------------------------------
// entry point
// ------------------------------------------------------------------------------------------------

export async function generateVectors(outDir: string): Promise<string[]> {
  const out = outDir.endsWith("/") ? outDir : outDir + "/";
  const keysDir = out + "keys/";
  mkdirSync(keysDir, { recursive: true });
  // The container runs as www-data; the staging tree must be readable by it.
  chmodSync(out, 0o755);
  chmodSync(keysDir, 0o755);
  // The keys are derived from their seeds and written only into the scratch tree the container
  // mounts; they are not part of the generated (committed) output.
  const names = materializeTestKeys(keysDir);
  if (names.length !== 15) throw new Error(`expected 15 test keys, got ${names.length}`);

  const session = await startOracle({ keysDir });
  const cache = new Map<string, KeyObject>();
  const priv = (n: string): KeyObject => {
    let k = cache.get(n);
    if (!k) {
      k = createPrivateKey(testKeyPem(n));
      cache.set(n, k);
    }
    return k;
  };
  const ctx: Ctx = { session, run: session.runDeterministic, keysDir, priv, pub: (n) => createPublicKey(priv(n)) };
  const written: string[] = [];
  const write = (rel: string, value: unknown): void => {
    const dir = out + rel.slice(0, rel.lastIndexOf("/"));
    mkdirSync(dir, { recursive: true });
    writeFileSync(out + rel, json(value));
    written.push(rel);
  };
  try {
    const index = await keyIndex(ctx, names);
    // index.json first: build-request reads the certificates of KeyRefs from it.
    write("keys/index.json", index);
    chmodSync(keysDir + "index.json", 0o644);
    write("hash/basic.json", await hashSuite(ctx, index));
    write("sign-x002/basic.json", await signX002Suite(ctx));
    write("verify-x002/basic.json", await verifyX002Suite(ctx));
    write("sign-a006/basic.json", await signA006Suite(ctx));
    write("verify-a006/basic.json", await verifyA006Suite(ctx));
    write("wrap-e002/basic.json", await wrapSuite(ctx));
    write("unwrap-e002/basic.json", await unwrapSuite(ctx));
    write("c14n/ebics-fragments.json", await c14nSuite(ctx));
    write("build-request/h005.json", await buildSuite(ctx, "H005"));
    write("build-request/h004.json", await buildSuite(ctx, "H004"));
    // VEU (package VE)
    write("verify-a006/webcrypto.json", await webCryptoA006Suite(ctx));
    const ext = await externalCertificates(ctx);
    write(EXTERNAL_CERTIFICATES_FILE, ext.file);
    write("hash/veu-certificates.json", ext.hashes);
    write("build-request/veu-ini.json", await veuIniSuite(ctx, ext.certs));
  } finally {
    await session.close();
  }
  return [...written].sort();
}
