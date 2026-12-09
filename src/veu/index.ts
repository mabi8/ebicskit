/**
 * `ebicskit/veu` — the entry point of the VEU subpath export. Package VQ owns this file; V0 wrote
 * it so that the export list exists from the start. The list must equal {@link EbicskitVeuApi} (a
 * test pins it): adding or removing an export is a contracts change.
 *
 * `createVeuClient` comes from the wiring (`src/internal/wire.ts`), which builds it from
 * `createVeuClientFactory` (`./client.ts`, VQ) over real dependencies — the same pattern as
 * `createClient` in `src/index.ts`. VQ implements the factory; this file stays a re-export.
 *
 * The rule: the library never signs a release; it forwards a signature made somewhere else
 * (see `./types.ts`).
 *
 * @packageDocumentation
 */
export { createVeuClient } from "../internal/wire.js";

export type * from "./types.js";
