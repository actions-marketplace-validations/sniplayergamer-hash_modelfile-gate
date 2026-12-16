#!/usr/bin/env node
// Zero-dependency CLI for modelfile-gate.
// Exit codes: 0 = pass, 1 = lint failures found, 2 = CLI / I/O / configuration error.

import fs from "node:fs";
import { lintModelfile } from "../src/linter.mjs";
import { diffModelfiles } from "../src/differ.mjs";
import { formatDiffResult, formatLintResults } from "../src/formatters.mjs";
import { MAX_FILE_BYTES, discoverModelfiles, readModelfileSafe } from "../src/fs-utils.mjs";
import { RULES_METADATA } from "../src/spec.mjs";

const VERSION = "1.0.0";
const VALID_FORMATS = new Set(["text", "json", "sarif", "github", "md"]);
const VALID_DIFF_FORMATS = new Set(["text", "json", "md"]);

const HELP_TEXT = `modelfile-gate v${VERSION}
Zero-dependency CLI & GitHub Action to lint Ollama Modelfiles for syntax, Go templates, secrets, and CI policy.

Usage:
  modelfile-gate [lint] <file-or-dir...> [options]
  modelfile-gate diff <old-modelfile> <new-modelfile> [--format text|json|md]
  cat Modelfile | modelfile-gate -

Options:
  --format <fmt>              Output format: text (default), json, sarif, github, md
  --strict                    Treat warnings as errors (non-zero exit code)
  --require-pinned-tag        Fail if FROM omits a tag or uses :latest (elevates MF305 to error)
  --max-ctx <N>               Enforce maximum PARAMETER num_ctx budget (triggers MF105)
  --max-system-tokens <N>     Enforce maximum estimated SYSTEM prompt tokens (triggers MF306)
  --ignore <MF305,MF104>      Comma-separated rule IDs to suppress
  --output <path>             Write formatted report to a file instead of stdout
  -v, --version               Print version and exit
  -h, --help                  Show this help text

Exit codes:
  0  All checks passed
  1  Lint errors (or warnings under --strict) detected
  2  Invalid CLI usage, unknown rule/flag, or I/O error
`;

function readStdinSafe() {
  const chunks = [];
  let total = 0;
  const fd = 0;
  const buf = Buffer.alloc(16384);
  while (true) {
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
    } catch (err) {
      if (err.code === "EAGAIN") continue;
      throw err;
    }
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > MAX_FILE_BYTES) {
      throw new Error(`Stdin input exceeds maximum allowed size (${MAX_FILE_BYTES} bytes).`);
    }
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
  }
  const combined = Buffer.concat(chunks);
  if (combined.includes(0)) {
    throw new Error("Stdin input appears to be binary (contains NUL byte).");
  }
  return combined.toString("utf8");
}

function parsePositiveInt(raw, flagName) {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Flag ${flagName} requires a positive integer, got '${raw}'.`);
  }
  const n = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`Flag ${flagName} must be > 0, got '${raw}'.`);
  }
  return n;
}

function parseArgs(argv) {
  const args = argv.slice(2);
  if (args.length === 0) {
    return { mode: "help" };
  }

  let mode = "lint";
  let idx = 0;
  if (args[0] === "lint" || args[0] === "diff") {
    mode = args[0];
    idx = 1;
  }

  const options = {
    format: "text",
    strict: false,
    requirePinnedTag: false,
    maxCtx: null,
    maxSystemTokens: null,
    ignore: [],
    output: null,
  };
  const positionals = [];

  for (; idx < args.length; idx++) {
    const a = args[idx];
    if (a === "-h" || a === "--help") return { mode: "help" };
    if (a === "-v" || a === "--version") return { mode: "version" };
    if (a === "--strict") {
      options.strict = true;
    } else if (a === "--require-pinned-tag") {
      options.requirePinnedTag = true;
    } else if (a === "--format") {
      if (idx + 1 >= args.length) throw new Error("Flag --format requires a value.");
      options.format = args[++idx].toLowerCase();
    } else if (a === "--max-ctx") {
      if (idx + 1 >= args.length) throw new Error("Flag --max-ctx requires a value.");
      options.maxCtx = parsePositiveInt(args[++idx], "--max-ctx");
    } else if (a === "--max-system-tokens") {
      if (idx + 1 >= args.length) throw new Error("Flag --max-system-tokens requires a value.");
      options.maxSystemTokens = parsePositiveInt(args[++idx], "--max-system-tokens");
    } else if (a === "--ignore") {
      if (idx + 1 >= args.length) throw new Error("Flag --ignore requires a comma-separated list of rule IDs.");
      const list = args[++idx]
        .split(",")
        .map((x) => x.trim().toUpperCase())
        .filter(Boolean);
      for (const r of list) {
        if (!Object.prototype.hasOwnProperty.call(RULES_METADATA, r)) {
          throw new Error(`Unknown rule ID in --ignore: '${r}'.`);
        }
      }
      options.ignore.push(...list);
    } else if (a === "--output" || a === "-o") {
      if (idx + 1 >= args.length) throw new Error(`Flag ${a} requires a file path.`);
      options.output = args[++idx];
    } else if (a === "-") {
      positionals.push("-");
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown option: '${a}'. Run 'modelfile-gate --help' for usage.`);
    } else {
      positionals.push(a);
    }
  }

  return { mode, options, positionals };
}

function writeOutput(text, outputPath) {
  if (outputPath) {
    fs.writeFileSync(outputPath, text + "\n", "utf8");
  } else {
    process.stdout.write(text + "\n");
  }
}

function main() {
  try {
    const parsed = parseArgs(process.argv);

    if (parsed.mode === "help") {
      process.stdout.write(HELP_TEXT);
      process.exit(0);
    }
    if (parsed.mode === "version") {
      process.stdout.write(`${VERSION}\n`);
      process.exit(0);
    }

    if (parsed.mode === "diff") {
      if (!VALID_DIFF_FORMATS.has(parsed.options.format)) {
        throw new Error(
          `Unsupported diff format '${parsed.options.format}'. Expected one of: text, json, md.`
        );
      }
      if (parsed.positionals.length !== 2) {
        throw new Error("diff requires exactly two file paths: modelfile-gate diff <old> <new>");
      }
      const [oldPath, newPath] = parsed.positionals;
      const oldContent = readModelfileSafe(oldPath);
      const newContent = readModelfileSafe(newPath);
      const diff = diffModelfiles(oldContent, newContent, oldPath, newPath);
      writeOutput(formatDiffResult(diff, parsed.options.format), parsed.options.output);
      process.exit(0);
    }

    // Lint mode
    if (!VALID_FORMATS.has(parsed.options.format)) {
      throw new Error(
        `Unsupported format '${parsed.options.format}'. Expected one of: text, json, sarif, github, md.`
      );
    }
    if (parsed.positionals.length === 0) {
      throw new Error("No target files or directories provided. Pass a Modelfile path, directory, or '-' for stdin.");
    }

    const reports = [];
    const fsTargets = [];
    let hasStdin = false;

    for (const p of parsed.positionals) {
      if (p === "-") {
        hasStdin = true;
      } else {
        fsTargets.push(p);
      }
    }

    if (hasStdin) {
      const content = readStdinSafe();
      reports.push(lintModelfile(content, { ...parsed.options, filePath: "<stdin>" }));
    }

    if (fsTargets.length > 0) {
      const files = discoverModelfiles(fsTargets);
      if (files.length === 0) {
        throw new Error(`No Modelfiles found under: ${fsTargets.join(", ")}`);
      }
      for (const file of files) {
        const content = readModelfileSafe(file);
        reports.push(lintModelfile(content, { ...parsed.options, filePath: file }));
      }
    }

    const rendered = formatLintResults(reports, parsed.options.format);
    writeOutput(rendered, parsed.options.output);

    const allOk = reports.every((r) => r.ok);
    process.exit(allOk ? 0 : 1);
  } catch (err) {
    process.stderr.write(`modelfile-gate error: ${err.message}\n`);
    process.exit(2);
  }
}

main();
