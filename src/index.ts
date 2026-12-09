/**
 * ebicskit — the public entry point. Package Q owns this file; P0 wrote it so that the export
 * list exists from the start. The list must equal {@link EbicskitApi} (a test pins it): adding or
 * removing an export is a contracts change.
 *
 * @packageDocumentation
 */
export { createClient, createKeyring, openKeyring, importKeyring } from "./internal/wire.js";
export { createHttpsTransport } from "./transport/index.js";
// VEU F2 (VA implements; V0 added the export line so the list equals EbicskitApi from the start).
export { signatureCertificateTbs, assembleSignatureCertificate } from "./keys/external-certificate.js";
export { profiles } from "./profiles/index.js";
export { validateProfile, checkProfile } from "./profiles/schema.js";
export {
  describeReturnCode,
  isEbicsError,
  EbicsError,
  TransportError,
  TechnicalError,
  FunctionalError,
  VerificationError,
  ClientError,
} from "./errors.js";

export type * from "./types.js";
export type {
  ErrorKind,
  TransportErrorCode,
  VerificationErrorCode,
  ClientErrorCode,
  ReturnCodeInfo,
  ReturnCodeLocation,
  ReturnCodeSeverity,
  EbicsErrorJson,
  ErrorContext,
} from "./errors.js";
