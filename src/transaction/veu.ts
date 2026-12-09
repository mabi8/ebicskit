/**
 * Package VF (stub written by V0) — the VEU transactions: HVZ / HVU / HVD / HVT downloads and the
 * HVE signature-only upload, with the `sent` line of every other transaction (F6). Contract:
 * {@link CreateVeuTransactionRunner} in `src/internal/contracts.ts`.
 */
import { notImplemented, type CreateVeuTransactionRunner } from "../internal/contracts.js";

/** Creates the VEU transaction runner for one client. */
export const createVeuTransactionRunner: CreateVeuTransactionRunner = () => notImplemented("VF transaction", "createVeuTransactionRunner");
