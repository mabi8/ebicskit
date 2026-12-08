/**
 * Generates `docs/compatibility.md` from `compat/*.json`.
 *
 *   npx tsx --tsconfig examples/tsconfig.json compat/generate.ts           write the file
 *   npx tsx --tsconfig examples/tsconfig.json compat/generate.ts --check   exit 1 when the file on disk is not what the reports give
 */
import { readdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { parseReport, renderMatrix, type CompatReport } from "./report.js";

const COMPAT_DIR = fileURLToPath(new URL(".", import.meta.url));
export const MATRIX_PATH = fileURLToPath(new URL("../docs/compatibility.md", import.meta.url));

/** Reads and validates every `compat/*.json`; throws on the first invalid file. */
export async function loadReports(dir = COMPAT_DIR): Promise<{ file: string; report: CompatReport }[]> {
  const names = (await readdir(dir)).filter((n) => n.endsWith(".json")).sort();
  const out: { file: string; report: CompatReport }[] = [];
  for (const name of names) out.push({ file: name, report: parseReport(await readFile(`${dir}${name}`, "utf8"), name) });
  return out;
}

/** The matrix as it should be on disk. */
export async function generateMatrix(dir = COMPAT_DIR): Promise<string> {
  return renderMatrix((await loadReports(dir)).map((r) => r.report));
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  const wanted = await generateMatrix();
  if (process.argv.includes("--check")) {
    const actual = await readFile(MATRIX_PATH, "utf8").catch(() => "");
    if (actual !== wanted) {
      process.stderr.write("docs/compatibility.md is stale: run `npx tsx --tsconfig examples/tsconfig.json compat/generate.ts`\n");
      process.exit(1);
    }
  } else {
    await writeFile(MATRIX_PATH, wanted);
  }
}
