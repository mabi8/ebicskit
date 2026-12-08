<?php

/**
 * ebicskit differential oracle — a JSON CLI around ebics-client-php (MIT, pinned commit).
 *
 * Protocol: test/harness/oracle.d.ts. One JSON request on stdin, one JSON response on stdout.
 *   exit 0  {"v":1,"ok":true,"output":{...}}
 *   exit 1  {"v":1,"ok":false,"error":{"code":"bad_input"|"unknown_command"|"unsupported"|"php_exception","message":"..."}}
 *   exit 2  the same error shape, for a broken envelope (not JSON, not an object, unknown "v")
 * Diagnostics go to stderr. Nothing on stdout but the one JSON object.
 *
 * Every operation is done by ebics-client-php's own classes (CryptService, the vendored RSA, the
 * request builders, the C14N trait). The only code of ours that shapes a request is the two
 * EBICS 2.5 business orders at the end of this file: ebics-client-php 3.2.1 has BTD / BTU only for
 * EBICS 3.0 and FDL / FUL (French) for 2.5, so `BTD` / `BTU` with `orderType` are assembled from
 * its builders exactly as its HAC / FUL orders are, with `StandardOrderParams` instead of
 * `FULOrderParams`. See test/oracle/README.md.
 *
 * Test-only hooks (test/oracle/docker/ebics-client-php.patch): a fixed nonce, a fixed transaction
 * key, and — when EBICS_ORACLE_DETERMINISTIC=1 — a byte stream seeded from SHA-256 of the request
 * that replaces openssl_random_pseudo_bytes() in the RSA class (PSS salt, PKCS#1 v1.5 padding).
 * The seeded mode is used only to make committed golden vectors reproducible.
 *
 * No command contacts a network host: the HTTP client below refuses every call, and the container
 * runs with --network none.
 *
 * Copyright (c) 2026 B8N Pty Ltd. MIT licence.
 */

declare(strict_types=1);

require '/oracle/vendor/autoload.php';

use EbicsApi\Ebics\Builders\Request\BodyBuilder;
use EbicsApi\Ebics\Builders\Request\DataEncryptionInfoBuilder;
use EbicsApi\Ebics\Builders\Request\DataTransferBuilder;
use EbicsApi\Ebics\Builders\Request\HeaderBuilder;
use EbicsApi\Ebics\Builders\Request\MutableBuilder;
use EbicsApi\Ebics\Builders\Request\OrderDetailsBuilder;
use EbicsApi\Ebics\Builders\Request\RootBuilder;
use EbicsApi\Ebics\Builders\Request\StaticBuilder;
use EbicsApi\Ebics\Contexts\BTDContext;
use EbicsApi\Ebics\Contexts\BTUContext;
use EbicsApi\Ebics\Contexts\RequestContext;
use EbicsApi\Ebics\Contracts\Crypt\X509Interface;
use EbicsApi\Ebics\Contracts\HttpClientInterface;
use EbicsApi\Ebics\Contracts\SignatureInterface;
use EbicsApi\Ebics\Contracts\X509GeneratorInterface;
use EbicsApi\Ebics\EbicsClient;
use EbicsApi\Ebics\Factories\Crypt\RSAFactory;
use EbicsApi\Ebics\Handlers\Traits\C14NTrait;
use EbicsApi\Ebics\Models\Bank;
use EbicsApi\Ebics\Models\Crypt\Key;
use EbicsApi\Ebics\Models\Crypt\RSA;
use EbicsApi\Ebics\Models\EbicsClientOptions;
use EbicsApi\Ebics\Models\Http\Request;
use EbicsApi\Ebics\Models\Http\Response;
use EbicsApi\Ebics\Models\Keyring;
use EbicsApi\Ebics\Models\Order\DownloadOrder;
use EbicsApi\Ebics\Models\Order\UploadOrder;
use EbicsApi\Ebics\Models\Signature;
use EbicsApi\Ebics\Models\TxtDocument;
use EbicsApi\Ebics\Models\User;
use EbicsApi\Ebics\Models\UserSignature;
use EbicsApi\Ebics\Models\X509\X509Context;
use EbicsApi\Ebics\Orders\BTD;
use EbicsApi\Ebics\Orders\BTU;
use EbicsApi\Ebics\Orders\HAA;
use EbicsApi\Ebics\Orders\HAC;
use EbicsApi\Ebics\Orders\HEV;
use EbicsApi\Ebics\Orders\HIA;
use EbicsApi\Ebics\Orders\HKD;
use EbicsApi\Ebics\Orders\HPB;
use EbicsApi\Ebics\Orders\HPD;
use EbicsApi\Ebics\Orders\HTD;
use EbicsApi\Ebics\Orders\INI;
use EbicsApi\Ebics\Services\CryptService;
use EbicsApi\Ebics\Services\Processor\AESEncryptor;
use EbicsApi\Ebics\Services\Processor\Base64Encoder;
use EbicsApi\Ebics\Services\Processor\ZipCompressor;
use EbicsApi\Ebics\Services\RandomService;
use EbicsApi\Ebics\Services\TransactionKeyResolver;

const KEY_DIR = '/vectors/keys';
const SCHEMA_DIR = '/oracle/vendor/ebics-api/ebics-client-php/doc/schema';
const DEFAULT_URL = 'https://oracle.invalid/ebics';

/** A refused input (exit 1). */
final class OracleError extends RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message)
    {
        parent::__construct($message);
    }
}

/** The broken-envelope case (exit 2). */
final class EnvelopeError extends RuntimeException
{
}

function fail(string $code, string $message): never
{
    throw new OracleError($code, $message);
}

// ------------------------------------------------------------------------------------------------
// Input helpers
// ------------------------------------------------------------------------------------------------

/** @param array<string,mixed> $o */
function field(array $o, string $name, string $type, bool $required = true): mixed
{
    if (!array_key_exists($name, $o)) {
        if ($required) {
            fail('bad_input', "missing field \"$name\"");
        }
        return null;
    }
    $v = $o[$name];
    $ok = match ($type) {
        'string' => is_string($v),
        'bool' => is_bool($v),
        'int' => is_int($v),
        'object' => is_array($v) && ($v === [] || !array_is_list($v)),
        default => false,
    };
    if (!$ok) {
        fail('bad_input', "field \"$name\" must be a $type");
    }
    return $v;
}

function b64(array $o, string $name, bool $required = true): ?string
{
    $s = field($o, $name, 'string', $required);
    if ($s === null) {
        return null;
    }
    // Strict: decodes, and re-encodes to the same text (standard alphabet, padding, no whitespace).
    $d = base64_decode($s, true);
    if ($d === false || base64_encode($d) !== $s) {
        fail('bad_input', "field \"$name\" is not standard padded base64");
    }
    return $d;
}

function hexField(array $o, string $name, int $bytes): string
{
    $s = field($o, $name, 'string');
    if (preg_match('/^[0-9a-fA-F]{' . ($bytes * 2) . '}$/', $s) !== 1) {
        fail('bad_input', "field \"$name\" must be $bytes bytes of hex");
    }
    return $s;
}

function isPem(string $s): bool
{
    return str_contains($s, '-----BEGIN ');
}

/** Resolves a KeyRef or inline PEM to PEM text. */
function resolvePem(string $refOrPem): string
{
    if (isPem($refOrPem)) {
        return $refOrPem;
    }
    if (preg_match('/^[a-z0-9][a-z0-9-]{0,63}$/', $refOrPem) !== 1) {
        fail('bad_input', 'not a PEM and not a key reference');
    }
    $file = KEY_DIR . '/' . $refOrPem . '.pem';
    if (!is_file($file)) {
        fail('bad_input', "unknown key reference \"$refOrPem\"");
    }
    return (string)file_get_contents($file);
}

/** The committed self-signed certificate of a KeyRef, from keys/index.json. */
function certificateOfRef(string $ref): ?string
{
    if (isPem($ref)) {
        return null;
    }
    $file = KEY_DIR . '/index.json';
    if (!is_file($file)) {
        return null;
    }
    $index = json_decode((string)file_get_contents($file), true);
    foreach (($index['keys'] ?? []) as $k) {
        if (($k['name'] ?? null) === $ref && is_string($k['certificate'] ?? null)) {
            return $k['certificate'];
        }
    }
    return null;
}

function privateKeyOf(string $refOrPem): Key
{
    $pem = resolvePem($refOrPem);
    // PKCS#8 ("PRIVATE KEY") or PKCS#1 ("RSA PRIVATE KEY") PEM.
    if (!str_contains($pem, ' PRIVATE KEY-----')) {
        fail('bad_input', 'a private key (PKCS#8 PEM) is required');
    }
    return new Key($pem, RSA::PRIVATE_FORMAT_PKCS1);
}

/** Public key (SPKI PEM) of a private key, public key or certificate, as a library Key. */
function publicKeyOf(string $refOrPem): Key
{
    $pem = resolvePem($refOrPem);
    if (str_contains($pem, '-----BEGIN PUBLIC KEY-----')) {
        return new Key($pem, RSA::PUBLIC_FORMAT_PKCS1);
    }
    $k = str_contains($pem, '-----BEGIN CERTIFICATE-----') ? openssl_pkey_get_public($pem) : openssl_pkey_get_private($pem);
    if ($k === false) {
        fail('bad_input', 'cannot read the key');
    }
    $details = openssl_pkey_get_details($k);
    if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
        fail('bad_input', 'not an RSA key');
    }
    return new Key($details['key'], RSA::PUBLIC_FORMAT_PKCS1);
}

function cryptService(): CryptService
{
    $aes = new AESEncryptor(new TransactionKeyResolver());
    return new CryptService(new RSAFactory($aes), $aes, new RandomService(), new Base64Encoder());
}

function rsaFactory(): RSAFactory
{
    return new RSAFactory(new AESEncryptor(new TransactionKeyResolver()));
}

// ------------------------------------------------------------------------------------------------
// Commands
// ------------------------------------------------------------------------------------------------

function cmdHash(array $in): array
{
    $crypt = cryptService();
    $kind = field($in, 'kind', 'string');
    switch ($kind) {
        case 'sha256':
            return ['hash' => bin2hex($crypt->hash(b64($in, 'data')))];
        case 'public-key':
            $sig = new Signature(SignatureInterface::TYPE_X, publicKeyOf(field($in, 'key', 'string')), null);
            return ['hash' => bin2hex($crypt->calculatePublicKeyDigest($sig))];
        case 'certificate':
            $pem = field($in, 'certificate', 'string');
            if (!str_contains($pem, '-----BEGIN CERTIFICATE-----')) {
                fail('bad_input', 'certificate must be X.509 PEM');
            }
            return ['hash' => bin2hex($crypt->calculateCertificateFingerprint($pem))];
        default:
            fail('bad_input', "unknown hash kind \"$kind\"");
    }
}

function cmdSignX002(array $in): array
{
    $crypt = cryptService();
    // As AuthSignatureHandler does: SHA-256 of the canonical SignedInfo, then CryptService::encrypt
    // with the X002 version (DigestInfo prefix + RSA private-key operation, block type 1).
    $sig = $crypt->encrypt(privateKeyOf(field($in, 'privateKey', 'string')), '', SignatureInterface::X_VERSION2, $crypt->hash(b64($in, 'data')));
    return ['signature' => base64_encode($sig)];
}

function cmdVerify(array $in, string $version): array
{
    $sig = b64($in, 'signature');
    return ['valid' => cryptService()->verify(publicKeyOf(field($in, 'publicKey', 'string')), b64($in, 'data'), $sig, $version)];
}

function cmdSignA006(array $in): array
{
    // CryptService::encrypt with A006: RSASSA-PSS, SHA-256, MGF1-SHA-256, salt = hash length (32).
    $sig = cryptService()->encrypt(privateKeyOf(field($in, 'privateKey', 'string')), '', SignatureInterface::A_VERSION6, b64($in, 'data'));
    return ['signature' => base64_encode($sig)];
}

function cmdWrapE002(array $in): array
{
    $crypt = cryptService();
    $key = b64($in, 'transactionKey');
    if (strlen($key) !== 16) {
        fail('bad_input', 'transactionKey must be 16 bytes');
    }
    $data = b64($in, 'data');
    $plain = field($in, 'compress', 'bool') ? (new ZipCompressor())->compress($data) : $data;
    return [
        'encryptedTransactionKey' => base64_encode($crypt->encryptTransactionKey(publicKeyOf(field($in, 'publicKey', 'string')), $key)),
        'encryptedData' => base64_encode($crypt->encryptByKey($key, $plain)),
    ];
}

function cmdUnwrapE002(array $in): array
{
    $crypt = cryptService();
    $rsa = rsaFactory()->createPrivate(privateKeyOf(field($in, 'privateKey', 'string')), '');
    $key = $rsa->decrypt(b64($in, 'encryptedTransactionKey'));
    $plain = $crypt->decryptByKey($key, b64($in, 'encryptedData'));
    $data = field($in, 'decompress', 'bool') ? (new ZipCompressor())->uncompress($plain) : $plain;
    return ['transactionKey' => base64_encode($key), 'data' => base64_encode($data)];
}

/** ebics-client-php's own C14N code, made callable. */
final class OracleC14N
{
    use C14NTrait;

    public function authenticate(DOMDocument $dom): string
    {
        $nodes = (new DOMXPath($dom))->query("//*[@authenticate='true']");
        return $this->canonicalizeNodeSet($nodes, false);
    }
}

function cmdC14n(array $in): array
{
    $xml = field($in, 'xml', 'string');
    $mode = field($in, 'mode', 'string');
    $dom = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $ok = $dom->loadXML($xml, LIBXML_NONET);
    libxml_use_internal_errors($prev);
    if ($ok !== true) {
        fail('bad_input', 'not well-formed XML');
    }
    $out = match ($mode) {
        'document' => $dom->C14N(false, false),
        'authenticate' => (new OracleC14N())->authenticate($dom),
        default => fail('bad_input', "unknown c14n mode \"$mode\""),
    };
    if ($out === false) {
        fail('php_exception', 'C14N failed');
    }
    return ['canonical' => base64_encode($out)];
}

// ------------------------------------------------------------------------------------------------
// build-request
// ------------------------------------------------------------------------------------------------

/** Refuses every request: the oracle never sends anything. */
final class RefusingHttpClient implements HttpClientInterface
{
    public function post(string $url, Request $request): Response
    {
        throw new LogicException('the oracle does not send requests');
    }
}

/** Marks a keyring as certified (X.509 forms); never asked to generate anything. */
final class CertifiedMarker implements X509GeneratorInterface
{
    public function generateAX509(): X509Interface { throw new LogicException('not used'); }
    public function generateEX509(): X509Interface { throw new LogicException('not used'); }
    public function generateXX509(): X509Interface { throw new LogicException('not used'); }
    public function generateIssuerX509(): X509Interface { throw new LogicException('not used'); }
    public function getAX509Context(): X509Context { throw new LogicException('not used'); }
    public function getEX509Context(): X509Context { throw new LogicException('not used'); }
    public function getXX509Context(): X509Context { throw new LogicException('not used'); }
    public function getIssuerX509Context(): X509Context { throw new LogicException('not used'); }
}

function prop(object $o, string $name): mixed
{
    return (new ReflectionProperty($o, $name))->getValue($o);
}

/** A user key as a library Signature, with its certificate where the form needs one. */
function userSignature(string $type, ?array $spec, bool $h005, string $what): ?Signature
{
    if ($spec === null) {
        return null;
    }
    $ref = field($spec, 'privateKey', 'string');
    $cert = field($spec, 'certificate', 'string', false);
    // H005 needs the certificate; for a committed key it is the committed one. H004 uses the
    // certificate only when one is given explicitly (otherwise the RSAKeyValue form).
    if ($cert === null && $h005) {
        $cert = certificateOfRef($ref);
        if ($cert === null) {
            fail('bad_input', "keys.$what.certificate is required for H005 with an inline key");
        }
    }
    $sig = new Signature($type, publicKeyOf($ref), privateKeyOf($ref));
    if ($cert !== null) {
        $sig->setCertificateContent($cert);
    }
    return $sig;
}

function bankSignature(string $type, string $refOrPem, bool $h005, string $what): Signature
{
    $cert = str_contains($refOrPem, '-----BEGIN CERTIFICATE-----') ? $refOrPem : certificateOfRef($refOrPem);
    if ($cert === null && $h005) {
        fail('bad_input', "keys.bank.$what must be a committed key or a certificate for H005");
    }
    $sig = new Signature($type, publicKeyOf($refOrPem), null);
    if ($cert !== null && $h005) {
        $sig->setCertificateContent($cert);
    }
    return $sig;
}

/** A RequestContext with a fixed time, product and language (product is readonly upstream). */
function requestContext(DateTimeImmutable $time, string $product, string $language): RequestContext
{
    $rc = (new ReflectionClass(RequestContext::class))->newInstanceWithoutConstructor();
    (function () use ($time, $product, $language): void {
        $this->dateTime = DateTime::createFromImmutable($time);
        $this->withES = false;
        $this->product = $product;
        $this->language = $language;
    })->call($rc);
    return $rc;
}

function parseTimestamp(string $s, string $name): DateTimeImmutable
{
    if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/', $s) !== 1) {
        fail('bad_input', "$name must be ISO 8601 UTC with milliseconds");
    }
    $t = DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.vT', $s, new DateTimeZone('UTC'));
    if ($t === false) {
        fail('bad_input', "$name is not a valid time");
    }
    return $t->setTimezone(new DateTimeZone('UTC'));
}

function parseDate(string $s, string $name): DateTimeImmutable
{
    $t = DateTimeImmutable::createFromFormat('!Y-m-d', $s, new DateTimeZone('UTC'));
    if ($t === false || $t->format('Y-m-d') !== $s) {
        fail('bad_input', "$name must be YYYY-MM-DD");
    }
    return $t;
}

function cmdBuildRequest(array $in): array
{
    $protocol = field($in, 'protocol', 'string');
    if ($protocol !== 'H005' && $protocol !== 'H004') {
        fail('bad_input', 'protocol must be H005 or H004');
    }
    $h005 = $protocol === 'H005';
    $order = field($in, 'order', 'string');
    $host = field($in, 'host', 'object');
    $hostId = field($host, 'hostId', 'string');
    $url = field($host, 'url', 'string', false) ?? DEFAULT_URL;
    $sub = field($in, 'subscriber', 'object');
    if (array_key_exists('systemId', $sub)) {
        fail('unsupported', 'ebics-client-php does not write SystemID');
    }
    $product = field($in, 'product', 'object', false);
    $nonce = strtoupper(hexField($in, 'nonce', 16));
    $time = parseTimestamp(field($in, 'timestamp', 'string'), 'timestamp');
    $keys = field($in, 'keys', 'object');
    $params = field($in, 'params', 'object', false) ?? [];

    $keyring = new Keyring($h005 ? Keyring::VERSION_30 : Keyring::VERSION_25);
    $keyring->setPassword('');
    $keyring->setUserSignatureAVersion(SignatureInterface::A_VERSION6);
    $a = userSignature(SignatureInterface::TYPE_A, field($keys, 'signature', 'object', false), $h005, 'signature');
    $x = userSignature(SignatureInterface::TYPE_X, field($keys, 'authentication', 'object', false), $h005, 'authentication');
    $e = userSignature(SignatureInterface::TYPE_E, field($keys, 'encryption', 'object', false), $h005, 'encryption');
    $keyring->setUserSignatureA($a);
    $keyring->setUserSignatureX($x);
    $keyring->setUserSignatureE($e);
    $certified = false;
    foreach ([$a, $x, $e] as $s) {
        $certified = $certified || ($s !== null && $s->getCertificateContent() !== null);
    }
    if ($certified) {
        $keyring->setCertificateGenerator(new CertifiedMarker());
    }
    $bank = field($keys, 'bank', 'object', false);
    if ($bank !== null) {
        $keyring->setBankSignatureX(bankSignature(SignatureInterface::TYPE_X, field($bank, 'authentication', 'string'), $h005, 'authentication'));
        $keyring->setBankSignatureE(bankSignature(SignatureInterface::TYPE_E, field($bank, 'encryption', 'string'), $h005, 'encryption'));
    }

    RandomService::$oracleNonce = $nonce;
    $txKey = b64($params, 'transactionKey', false);
    if ($txKey !== null && strlen($txKey) !== 16) {
        fail('bad_input', 'params.transactionKey must be 16 bytes');
    }
    RandomService::$oracleTransactionKey = $txKey;

    $options = (new EbicsClientOptions())->setHttpClient(new RefusingHttpClient())->setSchemaDir(SCHEMA_DIR);
    $client = new EbicsClient(new Bank($hostId, $url), new User(field($sub, 'partnerId', 'string'), field($sub, 'userId', 'string')), $keyring, $options);
    $rf = prop($client, 'requestFactory');
    $odh = prop($client, 'orderDataHandler');
    $ush = prop($client, 'userSignatureHandler');
    $crypt = prop($client, 'cryptService');

    $ctx = fn () => requestContext(
        $time,
        $product === null ? 'Ebics client PHP' : field($product, 'name', 'string'),
        $product === null ? 'en' : field($product, 'language', 'string'),
    );
    $range = field($params, 'range', 'object', false);
    $from = $range === null ? null : DateTime::createFromImmutable(parseDate(field($range, 'from', 'string'), 'params.range.from'));
    $to = $range === null ? null : DateTime::createFromImmutable(parseDate(field($range, 'to', 'string'), 'params.range.to'));
    $needs = function (bool $cond, string $what): void {
        if (!$cond) {
            fail('bad_input', "this order needs $what");
        }
    };

    $request = null;
    $upload = null;
    switch ($order) {
        case 'HEV':
            $o = new HEV();
            break;
        case 'INI':
            $needs($a !== null, 'keys.signature');
            $o = new INI($ctx());
            break;
        case 'HIA':
            $needs($x !== null && $e !== null, 'keys.authentication and keys.encryption');
            $o = new HIA($ctx());
            break;
        case 'HPB':
            $needs($x !== null, 'keys.authentication');
            $o = new HPB($ctx());
            break;
        case 'HAA':
        case 'HTD':
        case 'HKD':
        case 'HPD':
            $needs($x !== null && $bank !== null, 'keys.authentication and keys.bank');
            $o = match ($order) { 'HAA' => new HAA($ctx()), 'HTD' => new HTD($ctx()), 'HKD' => new HKD($ctx()), 'HPD' => new HPD($ctx()) };
            break;
        case 'HAC':
            $needs($x !== null && $bank !== null, 'keys.authentication and keys.bank');
            $o = new HAC($from, $to, $ctx());
            break;
        case 'BTD':
            $needs($x !== null && $bank !== null, 'keys.authentication and keys.bank');
            if ($h005) {
                $o = new BTD(btfContext(new BTDContext(), $params, false), $from, $to, $ctx());
            } else {
                $o = new OracleH004Download(h004OrderType($params), h004Attribute($params, 'DZHNN'), $from, $to, $ctx());
            }
            break;
        case 'BTU':
            $needs($a !== null && $x !== null && $bank !== null, 'keys.signature, keys.authentication and keys.bank');
            $needs($txKey !== null, 'params.transactionKey');
            $data = b64($params, 'data');
            $doc = new TxtDocument();
            $doc->setContent($data);
            $c = $ctx();
            if ($h005) {
                $btu = btfContext(new BTUContext(), $params, true);
                $btu->setFileName(field($params, 'fileName', 'string', false) ?? 'order.xml');
                if ((field($params, 'btf', 'object')['signatureFlag'] ?? 'absent') === 'request-eds') {
                    $c->setWithES(true);
                }
                $o = new BTU($btu, $doc, $c);
            } else {
                if (array_key_exists('fileName', $params)) {
                    fail('unsupported', 'H004 has no file name');
                }
                $o = new OracleH004Upload(h004OrderType($params), h004Attribute($params, 'OZHNN'), $doc, $c);
            }
            $upload = $doc;
            break;
        case 'TRANSFER_DOWNLOAD':
            $needs($x !== null && $bank !== null, 'keys.authentication and keys.bank');
            $request = $rf->createTransferDownload(transactionId($params), segmentNumber($params), lastSegment($params));
            break;
        case 'TRANSFER_UPLOAD':
            $needs($x !== null && $bank !== null && $txKey !== null, 'keys.authentication, keys.bank and params.transactionKey');
            $request = $rf->createTransferUpload(transactionId($params), $txKey, b64($params, 'data'), segmentNumber($params), lastSegment($params));
            break;
        case 'RECEIPT':
            $needs($x !== null && $bank !== null, 'keys.authentication and keys.bank');
            $request = $rf->createTransferReceipt(transactionId($params), field($params, 'receiptPositive', 'bool'));
            break;
        default:
            fail('bad_input', "unknown order \"$order\"");
    }

    if ($request === null) {
        $o->useRequestFactory($rf);
        $o->useOrderDataHandler($odh);
        $o->useUserSignatureHandler($ush);
        $o->prepareContext();
        if ($upload !== null) {
            // As EbicsClient::executeUploadOrder does, minus the network.
            $t = prop($client, 'transactionFactory')->createUploadTransaction();
            $t->setKey($crypt->generateTransactionKey());
            $t->setOrderData($upload->getChunks());
            $t->setNumSegments($upload->getNumChunks());
            $t->setDigest($crypt->hash($upload->getTrimmedContent()));
            $o->setTransaction($t);
        }
        $request = $o->createRequest();
    }

    return describeRequest($request, $x?->getPublicKey());
}

function btfContext(BTDContext|BTUContext $c, array $params, bool $upload): BTDContext|BTUContext
{
    $btf = field($params, 'btf', 'object');
    $c->setServiceName(field($btf, 'service', 'string'));
    $c->setMsgName(field($btf, 'msgName', 'string'));
    if (($v = field($btf, 'scope', 'string', false)) !== null) {
        $c->setScope($v);
    }
    if (($v = field($btf, 'option', 'string', false)) !== null) {
        $c->setServiceOption($v);
    }
    if (($v = field($btf, 'msgVersion', 'string', false)) !== null) {
        $c->setMsgNameVersion($v);
    }
    if (($v = field($btf, 'msgVariant', 'string', false)) !== null) {
        $c->setMsgNameVariant($v);
    }
    if (($v = field($btf, 'msgFormat', 'string', false)) !== null) {
        $c->setMsgNameFormat($v);
    }
    if (($v = field($btf, 'container', 'string', false)) !== null) {
        if (!in_array($v, ['ZIP', 'XML', 'SVC'], true)) {
            fail('bad_input', 'params.btf.container must be ZIP, XML or SVC');
        }
        if ($upload) {
            fail('unsupported', 'ebics-client-php writes Container only for BTD');
        }
        $c->setContainerType($v);
    }
    $flag = field($btf, 'signatureFlag', 'string', false);
    if ($flag !== null) {
        if (!$upload) {
            fail('bad_input', 'signatureFlag applies to BTU only');
        }
        match ($flag) {
            'absent' => null,
            'request-eds' => null,
            'present' => fail('unsupported', 'ebics-client-php writes SignatureFlag only with requestEDS="true"'),
            default => fail('bad_input', 'unknown signatureFlag'),
        };
    }
    return $c;
}

function h004OrderType(array $params): string
{
    if (array_key_exists('btf', $params)) {
        fail('bad_input', 'H004 takes params.orderType, not params.btf');
    }
    $t = field($params, 'orderType', 'string');
    if (preg_match('/^[A-Z0-9]{3}$/', $t) !== 1) {
        fail('bad_input', 'params.orderType must be three upper-case letters or digits');
    }
    return $t;
}

function h004Attribute(array $params, string $default): string
{
    $v = field($params, 'orderAttribute', 'string', false) ?? $default;
    if ($v !== 'DZHNN' && $v !== 'OZHNN') {
        fail('bad_input', 'params.orderAttribute must be DZHNN or OZHNN');
    }
    return $v;
}

function transactionId(array $params): string
{
    return strtoupper(hexField($params, 'transactionId', 16));
}

function segmentNumber(array $params): int
{
    $n = field($params, 'segmentNumber', 'int');
    if ($n < 1) {
        fail('bad_input', 'params.segmentNumber must be >= 1');
    }
    return $n;
}

function lastSegment(array $params): bool
{
    return field($params, 'lastSegment', 'bool');
}

/** Output of build-request: the request as serialised, and its AuthSignature parts if signed. */
function describeRequest(Request $request, ?Key $authKey): array
{
    $xml = $request->getContent();
    $out = ['xml' => $xml];
    $dom = new DOMDocument();
    $dom->loadXML($xml, LIBXML_NONET);
    $xp = new DOMXPath($dom);
    $xp->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');
    $digest = $xp->query('//ds:SignedInfo/ds:Reference/ds:DigestValue');
    $value = $xp->query('//ds:SignatureValue');
    $signedInfo = $xp->query('//ds:SignedInfo');
    if ($digest->length === 1 && $value->length === 1 && $signedInfo->length === 1) {
        $out['digestValue'] = trim($digest->item(0)->textContent);
        $out['signatureValue'] = trim($value->item(0)->textContent);
        // The bytes AuthSignatureHandler signed: C14N of //AuthSignature/* — the only child at
        // signing time was SignedInfo (SignatureValue is appended afterwards).
        $signed = $signedInfo->item(0)->C14N(false, false);
        $out['signedInfoC14n'] = base64_encode($signed);
        // Self-check on the re-parsed request, so the three values are known to belong together.
        $crypt = cryptService();
        if (!hash_equals(base64_encode($crypt->hash((new OracleC14N())->authenticate($dom))), $out['digestValue'])) {
            throw new LogicException('self-check: DigestValue does not match the authenticated nodes');
        }
        if ($authKey !== null && !$crypt->verify($authKey, $signed, (string)base64_decode($out['signatureValue'], true), SignatureInterface::X_VERSION2)) {
            throw new LogicException('self-check: SignatureValue does not verify over SignedInfo');
        }
    }
    return $out;
}

// ------------------------------------------------------------------------------------------------
// EBICS 2.5 business orders (see the file header)
// ------------------------------------------------------------------------------------------------

/** H004 download with an order type, built as ebics-client-php builds HAC (StandardOrderParams + DateRange). */
final class OracleH004Download extends DownloadOrder
{
    public function __construct(
        private readonly string $type,
        private readonly string $attribute,
        private readonly ?DateTimeInterface $start,
        private readonly ?DateTimeInterface $end,
        ?RequestContext $context,
    ) {
        $this->context = $context;
    }

    public function getOrderType(): string
    {
        return $this->type;
    }

    public function getParserFormat(): string
    {
        return 'text';
    }

    public function createRequest(): Request
    {
        $this->context->setOrderType($this->type)->setStartDateTime($this->start)->setEndDateTime($this->end);

        return $this->requestFactory
            ->createRequestBuilderInstance()
            ->addContainerSecured(function (RootBuilder $builder) {
                $builder->addHeader(function (HeaderBuilder $builder) {
                    $builder->addStatic(function (StaticBuilder $builder) {
                        $builder
                            ->addHostId($this->context->getBank()->getHostId())
                            ->addRandomNonce()
                            ->addTimestamp($this->context->getDateTime())
                            ->addPartnerId($this->context->getUser()->getPartnerId())
                            ->addUserId($this->context->getUser()->getUserId())
                            ->addProduct($this->context->getProduct(), $this->context->getLanguage())
                            ->addOrderDetails(function (OrderDetailsBuilder $orderDetailsBuilder) {
                                $this->requestFactory
                                    ->addOrderType($orderDetailsBuilder, $this->context->getOrderType(), $this->attribute)
                                    ->addStandardOrderParams($this->context->getStartDateTime(), $this->context->getEndDateTime());
                            })
                            ->addBankPubKeyDigests(
                                $this->context->getKeyring()->getBankSignatureXVersion(),
                                $this->requestFactory->signDigest($this->context->getKeyring()->getBankSignatureX()),
                                $this->context->getKeyring()->getBankSignatureEVersion(),
                                $this->requestFactory->signDigest($this->context->getKeyring()->getBankSignatureE())
                            )
                            ->addSecurityMedium(StaticBuilder::SECURITY_MEDIUM_0000);
                    })->addMutable(function (MutableBuilder $builder) {
                        $builder->addTransactionPhase(MutableBuilder::PHASE_INITIALIZATION);
                    });
                })->addBody();
            })
            ->popInstance();
    }
}

/** H004 upload with an order type, built as ebics-client-php builds FUL, with StandardOrderParams. */
final class OracleH004Upload extends UploadOrder
{
    public function __construct(
        private readonly string $type,
        private readonly string $attribute,
        TxtDocument $orderData,
        ?RequestContext $context,
    ) {
        $this->orderData = $orderData;
        $this->context = $context;
    }

    public function getOrderType(): string
    {
        return $this->type;
    }

    public function createRequest(): Request
    {
        $signatureData = new UserSignature();
        $this->userSignatureHandler->handle($signatureData, $this->transaction->getDigest());
        $this->context
            ->setOrderType($this->type)
            ->setTransactionKey($this->transaction->getKey())
            ->setNumSegments($this->transaction->getNumSegments())
            ->setSignatureData($signatureData);

        return $this->requestFactory
            ->createRequestBuilderInstance()
            ->addContainerSecured(function (RootBuilder $builder) {
                $builder->addHeader(function (HeaderBuilder $builder) {
                    $builder->addStatic(function (StaticBuilder $builder) {
                        $builder
                            ->addHostId($this->context->getBank()->getHostId())
                            ->addRandomNonce()
                            ->addTimestamp($this->context->getDateTime())
                            ->addPartnerId($this->context->getUser()->getPartnerId())
                            ->addUserId($this->context->getUser()->getUserId())
                            ->addProduct($this->context->getProduct(), $this->context->getLanguage())
                            ->addOrderDetails(function (OrderDetailsBuilder $orderDetailsBuilder) {
                                $this->requestFactory
                                    ->addOrderType($orderDetailsBuilder, $this->context->getOrderType(), $this->attribute)
                                    ->addStandardOrderParams();
                            })
                            ->addBankPubKeyDigests(
                                $this->context->getKeyring()->getBankSignatureXVersion(),
                                $this->requestFactory->signDigest($this->context->getKeyring()->getBankSignatureX()),
                                $this->context->getKeyring()->getBankSignatureEVersion(),
                                $this->requestFactory->signDigest($this->context->getKeyring()->getBankSignatureE())
                            )
                            ->addSecurityMedium(StaticBuilder::SECURITY_MEDIUM_0000)
                            ->addNumSegments($this->context->getNumSegments());
                    })->addMutable(function (MutableBuilder $builder) {
                        $builder->addTransactionPhase(MutableBuilder::PHASE_INITIALIZATION);
                    });
                })->addBody(function (BodyBuilder $builder) {
                    $builder->addDataTransfer(function (DataTransferBuilder $builder) {
                        $builder
                            ->addDataEncryptionInfo(function (DataEncryptionInfoBuilder $builder) {
                                $builder
                                    ->addEncryptionPubKeyDigest($this->context->getKeyring())
                                    ->addTransactionKey($this->context->getTransactionKey(), $this->context->getKeyring());
                            })
                            ->addSignatureData($this->context->getSignatureData(), $this->context->getTransactionKey());
                    });
                });
            })
            ->popInstance();
    }
}

// ------------------------------------------------------------------------------------------------
// Main
// ------------------------------------------------------------------------------------------------

function respond(array $body, int $exit): never
{
    fwrite(STDOUT, json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
    exit($exit);
}

function errorBody(string $code, string $message): array
{
    return ['v' => 1, 'ok' => false, 'error' => ['code' => $code, 'message' => $message]];
}

$raw = stream_get_contents(STDIN);
try {
    try {
        $req = json_decode((string)$raw, true, 64, JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        throw new EnvelopeError('stdin is not JSON: ' . $e->getMessage());
    }
    if (!is_array($req) || array_is_list($req)) {
        throw new EnvelopeError('the request must be a JSON object');
    }
    if (($req['v'] ?? null) !== 1) {
        throw new EnvelopeError('unknown envelope version');
    }
    $command = $req['command'] ?? null;
    $input = $req['input'] ?? null;
    if (!is_string($command)) {
        throw new EnvelopeError('missing command');
    }
    if (getenv('EBICS_ORACLE_DETERMINISTIC') === '1') {
        RandomService::oracleSeed(hash('sha256', "ebicskit-oracle/1\n" . $raw, true));
    }
    $commands = [
        'hash' => 'cmdHash',
        'sign-x002' => 'cmdSignX002',
        'verify-x002' => fn (array $i) => cmdVerify($i, SignatureInterface::X_VERSION2),
        'sign-a006' => 'cmdSignA006',
        'verify-a006' => fn (array $i) => cmdVerify($i, SignatureInterface::A_VERSION6),
        'wrap-e002' => 'cmdWrapE002',
        'unwrap-e002' => 'cmdUnwrapE002',
        'c14n' => 'cmdC14n',
        'build-request' => 'cmdBuildRequest',
    ];
    if (!array_key_exists($command, $commands)) {
        throw new OracleError('unknown_command', "unknown command \"$command\"");
    }
    if (!is_array($input) || ($input !== [] && array_is_list($input))) {
        throw new OracleError('bad_input', 'input must be a JSON object');
    }
    $output = $commands[$command]($input);
    respond(['v' => 1, 'ok' => true, 'output' => $output], 0);
} catch (EnvelopeError $e) {
    respond(errorBody('bad_input', $e->getMessage()), 2);
} catch (OracleError $e) {
    respond(errorBody($e->errorCode, $e->getMessage()), 1);
} catch (Throwable $e) {
    fwrite(STDERR, get_class($e) . ': ' . $e->getMessage() . "\n" . $e->getTraceAsString() . "\n");
    respond(errorBody('php_exception', get_class($e) . ': ' . $e->getMessage()), 1);
}
