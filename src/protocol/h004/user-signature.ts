/**
 * Package P — EBICS 2.5 user signature data (S001), class "transport" only.
 * Contract: {@link CreateUserSignatureBuilder} in `src/internal/contracts.ts`.
 *
 * Sources: the EBICS 2.5 specification (A006 order signature) and `ebics_signature_S001.xsd`
 * (copy in `test/fixtures/xsd/H004`). Checked against ebics-client-php's H004 upload user
 * signature (golden vectors, `test/vectors/build-request/h004.json`): same structure, and its
 * signature verifies under the same reading of A006. No code is adapted from it.
 *
 * The document:
 *
 * ```xml
 * <UserSignatureData xmlns="http://www.ebics.org/S001">
 *   <OrderSignatureData>
 *     <SignatureVersion>A006</SignatureVersion>
 *     <SignatureValue>base64(RSASSA-PSS over SHA-256(order data))</SignatureValue>
 *     <PartnerID>…</PartnerID><UserID>…</UserID>
 *   </OrderSignatureData>
 * </UserSignatureData>
 * ```
 *
 * - **What is signed** (pinned by `contracts.ts`, `Crypto.signA006`): the PSS *message* is the
 *   32-byte SHA-256 of the order data exactly as uploaded (before compression), so SHA-256 is
 *   applied twice in total.
 * - **Nothing claims a class.** S001 has no class field; the builder writes only the schema's
 *   `OrderSignatureData` elements and leaves out the optional `ds:X509Data`. Whether the signature
 *   authorises is the bank's class for this subscriber together with the order attribute
 *   (`DZHNN` by default: authorised outside EBICS; see `SignatureClass` in `types.ts`).
 * - Uncompressed, unencrypted UTF-8 XML; the transaction runner compresses and encrypts it.
 */
import { NS, type CreateUserSignatureBuilder, type UserSignatureBuilder } from "../../internal/contracts.js";

const SIGNATURE_VERSION = "A006";

/** Creates the EBICS 2.5 user-signature builder. */
export const createH004UserSignature: CreateUserSignatureBuilder = ({ crypto, xml }) => {
  const s = (name: string, children: readonly string[] = []) => xml.element(name, { namespaceUri: NS.S001, children });

  const builder: UserSignatureBuilder = {
    protocol: "H004",
    build(input) {
      const signatureClass: unknown = input.signatureClass;
      if (signatureClass !== "transport") {
        throw new Error(`H004 user signature: only the signature class "transport" exists, got ${JSON.stringify(signatureClass)}`);
      }
      if (input.signatureKey.version !== SIGNATURE_VERSION) {
        throw new Error(`H004 user signature: the signature key must be the subscriber's ${SIGNATURE_VERSION} key, got ${input.signatureKey.version}`);
      }
      const signature = crypto.signA006(input.signatureKey.privateKey, crypto.sha256(input.orderData));
      const value = Buffer.from(signature.buffer, signature.byteOffset, signature.byteLength).toString("base64");
      const root = xml.element("UserSignatureData", {
        namespaceUri: NS.S001,
        namespaces: [{ prefix: null, uri: NS.S001 }],
        children: [
          xml.element("OrderSignatureData", {
            namespaceUri: NS.S001,
            children: [s("SignatureVersion", [SIGNATURE_VERSION]), s("SignatureValue", [value]), s("PartnerID", [input.partnerId]), s("UserID", [input.userId])],
          }),
        ],
      });
      return xml.serialize(xml.document(root));
    },
  };
  return Object.freeze(builder);
};
