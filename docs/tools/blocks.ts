/**
 * Extracts the fenced code blocks of the Markdown sources (README.md and docs/**) and type-checks
 * every `ts` block against the library's real types. A block is a module of its own, so it carries
 * its own imports; the block can import `ebicskit`, `@ebicskit/mock-bank` and the repository's
 * files by relative path, exactly as `examples/tsconfig.json` allows.
 *
 * Rules, each enforced by `docs/docs.test.ts`:
 * - every fence names its language, from a closed list;
 * - `ts` blocks type-check under the repository's strict options, with no escape hatch;
 * - `json` blocks parse.
 */
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join, relative } from "node:path";
import ts from "typescript";

export const ROOT = fileURLToPath(new URL("../../", import.meta.url));

/** Languages a fence may name. Anything else, or no language at all, is an error. */
export const LANGUAGES = new Set(["ts", "json", "sh", "text", "xml"]);

export interface Block {
  /** Repository-relative path of the Markdown file. */
  readonly file: string;
  /** 1-based line of the opening fence. */
  readonly line: number;
  readonly lang: string;
  readonly code: string;
}

/** Splits a Markdown text into its fenced blocks. A fence is three or more backticks at the start of a line. */
export function extractBlocks(markdown: string, file: string): Block[] {
  const blocks: Block[] = [];
  const lines = markdown.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const open = /^(`{3,})\s*([^\s`]*)\s*$/.exec(lines[i] ?? "");
    if (!open) continue;
    const fence = open[1] ?? "```";
    const body: string[] = [];
    let j = i + 1;
    while (j < lines.length && !(lines[j] ?? "").startsWith(fence)) body.push(lines[j++] ?? "");
    if (j >= lines.length) throw new Error(`${file}:${i + 1}: code fence is never closed`);
    blocks.push({ file, line: i + 1, lang: open[2] ?? "", code: body.join("\n") });
    i = j;
  }
  return blocks;
}

/** The Markdown sources: README.md and every page under docs/, except the generated profile pages (package F's). */
export async function markdownFiles(root = ROOT): Promise<string[]> {
  const out = ["README.md"];
  const walk = async (dir: string): Promise<void> => {
    for (const entry of await readdir(join(root, dir), { withFileTypes: true })) {
      const path = `${dir}/${entry.name}`;
      if (entry.isDirectory()) {
        if (path !== "docs/profiles" && entry.name !== "tools") await walk(path);
      } else if (entry.name.endsWith(".md")) out.push(path);
    }
  };
  await walk("docs");
  return out.sort();
}

export async function readBlocks(root = ROOT): Promise<Block[]> {
  const blocks: Block[] = [];
  for (const file of await markdownFiles(root)) blocks.push(...extractBlocks(await readFile(join(root, file), "utf8"), file));
  return blocks;
}

export interface BlockProblem {
  readonly file: string;
  readonly line: number;
  readonly message: string;
}

/** Fence and JSON checks (no compiler involved). */
export function checkFences(blocks: readonly Block[]): BlockProblem[] {
  const problems: BlockProblem[] = [];
  for (const b of blocks) {
    if (!LANGUAGES.has(b.lang)) {
      problems.push({ file: b.file, line: b.line, message: `fence language "${b.lang}" is not one of ${[...LANGUAGES].join(", ")}` });
    } else if (b.lang === "json") {
      try {
        JSON.parse(b.code);
      } catch {
        problems.push({ file: b.file, line: b.line, message: "json block does not parse" });
      }
    }
  }
  return problems;
}

/** Type-checks every `ts` block as a module of its own; returns one problem per diagnostic, mapped to the Markdown line. */
export function typecheckBlocks(blocks: readonly Block[], root = ROOT): BlockProblem[] {
  const tsBlocks = blocks.filter((b) => b.lang === "ts");
  if (tsBlocks.length === 0) return [];

  const configPath = join(root, "examples/tsconfig.json");
  const read = ts.readConfigFile(configPath, (f) => ts.sys.readFile(f));
  if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, "\n"));
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, join(root, "examples"));
  const options: ts.CompilerOptions = { ...parsed.options, noEmit: true };

  const virtual = new Map<string, { block: Block; text: string }>();
  tsBlocks.forEach((b, i) => {
    // Next to its Markdown file, so a relative import reads the same in the page and in the check.
    const name = join(root, dirname(b.file), `__block_${b.file.replace(/[^A-Za-z0-9]+/g, "_")}_${b.line}_${i}.ts`);
    // `export {}` makes a block with no import a module, so top-level names do not collide.
    virtual.set(name, { block: b, text: `${b.code}\nexport {};\n` });
  });

  const host = ts.createCompilerHost(options);
  const real = {
    getSourceFile: host.getSourceFile.bind(host),
    fileExists: host.fileExists.bind(host),
    readFile: host.readFile.bind(host),
  };
  host.fileExists = (f) => virtual.has(f) || real.fileExists(f);
  host.readFile = (f) => virtual.get(f)?.text ?? real.readFile(f);
  host.getSourceFile = (f, languageVersion, onError, shouldCreate) => {
    const v = virtual.get(f);
    return v ? ts.createSourceFile(f, v.text, languageVersion, true) : real.getSourceFile(f, languageVersion, onError, shouldCreate);
  };

  const program = ts.createProgram({ rootNames: [...virtual.keys()], options, host });
  const problems: BlockProblem[] = [];
  for (const [name, v] of virtual) {
    const source = program.getSourceFile(name);
    if (!source) continue;
    for (const d of [...program.getSyntacticDiagnostics(source), ...program.getSemanticDiagnostics(source)]) {
      const at = d.start === undefined ? 0 : source.getLineAndCharacterOfPosition(d.start).line;
      problems.push({
        file: v.block.file,
        line: v.block.line + 1 + at,
        message: `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`,
      });
    }
  }
  return problems;
}

/** `file:line: message` lines, for assertion messages. */
export const format = (problems: readonly BlockProblem[]): string[] => problems.map((p) => `${relative("", p.file)}:${p.line}: ${p.message}`);
