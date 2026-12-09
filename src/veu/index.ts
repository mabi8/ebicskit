/**
 * `ebicskit/veu` — the entry point of the VEU subpath export. Package VQ owns this file; V0 wrote
 * it so that the export list exists from the start. The list must equal {@link EbicskitVeuApi} (a
 * test pins it): adding or removing an export is a contracts change.
 *
 * The rule: the library never signs a release; it forwards a signature made somewhere else
 * (see `./types.ts`).
 *
 * @packageDocumentation
 */
import { notImplemented } from "../internal/contracts.js";
import type { EbicskitVeuApi } from "./types.js";

/** Creates a VEU client. Stub until VQ wires it (through `src/internal/wire.ts`). */
export const createVeuClient: EbicskitVeuApi["createVeuClient"] = () => notImplemented("VQ client", "createVeuClient");

export type * from "./types.js";
