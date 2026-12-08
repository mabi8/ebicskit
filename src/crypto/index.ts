/**
 * Package A — crypto: the primitives EBICS needs, all on `node:crypto` / `node:zlib`.
 * Contract: {@link CreateCrypto} in `src/internal/contracts.ts`.
 *
 * - A006 (RSASSA-PSS SHA-256, salt 32), X002 (RSASSA-PKCS1-v1_5 SHA-256), E002 (RSAES-PKCS1-v1_5
 *   transaction key + AES-128-CBC order data): `rsa.ts`, `symmetric.ts`.
 * - Hashes: SHA-256, the EBICS public-key hash, the certificate hash: `hashes.ts`.
 *
 * Written from the EBICS specification and RFC 8017 / RFC 1950; no file here is adapted from
 * another implementation. No private-key arithmetic happens outside `node:crypto`.
 */
import type { CreateCrypto, Crypto } from "../internal/contracts.js";
import { certificateHash, publicKeyHash, sha256 } from "./hashes.js";
import {
  decryptTransactionKey,
  encryptTransactionKey,
  generateRsaKeyPair,
  modulusBits,
  publicComponents,
  publicKeyFromComponents,
  signA006,
  signX002,
  verifyA006,
  verifyX002,
} from "./rsa.js";
import { decryptOrderData, deflate, encryptOrderData, inflate } from "./symmetric.js";

/**
 * Creates the crypto primitives (A006, X002, E002, AES, zlib, hashes).
 *
 * `rng` is accepted for the contract's sake and not used: the only random values this package
 * needs are the PSS salt and the PKCS#1 v1.5 encryption padding, which `node:crypto` draws
 * itself, and key generation, which is node's. Transaction keys and nonces are drawn by their
 * callers from the same `Rng`.
 */
export const createCrypto: CreateCrypto = (_deps) => {
  const crypto: Crypto = {
    generateRsaKeyPair,
    signA006,
    verifyA006,
    signX002,
    verifyX002,
    encryptTransactionKey,
    decryptTransactionKey,
    encryptOrderData,
    decryptOrderData,
    deflate,
    inflate,
    sha256,
    publicKeyHash: (publicKey) => publicKeyHash(publicComponents(publicKey)),
    certificateHash,
    publicComponents,
    publicKeyFromComponents,
    modulusBits,
  };
  return Object.freeze(crypto);
};
