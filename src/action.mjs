// Zero-dependency GitHub Action entrypoint (Node 20+).
// Reads INPUT_* environment variables, emits workflow annotations, writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY.

import fs from "node:fs";
import { lintModelfile } from "./linter.mjs";
import { escapeGithubData, formatLintResults } from "./formatters.mjs";
import { discoverModelfiles, readModelfileSafe } from "./fs-utils.mjs";
import { RULES_METADATA } from "./spec.mjs";

function getInput(name, fallback = "") {
  // GitHub Actions passes hyphenated inputs as INPUT_FOO-BAR; also accept INPUT_FOO_BAR fallback.
  const exactKey = `INPUT_${name.replace(/\s+/g, "_").toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/[^A-Za-z0-9_]/g, "_").toUpperCase()}`;
  const val = process.env[exactKey] !== undefined ? process.env[exactKey] : process.env[underscoreKey];
  return val === undefined ? fallback : val.trim();
}

function parseBool(val) {
  return val.toLowerCase() === "true" || val === "1";
}

function setOutput(name, value) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const safeVal = String(value).replace(/\r?\n/g, " ");
  fs.appendFileSync(outputPath, `${name}=${safeVal}\n`, "utf8");
}

function main() {
  try {
    const pathInput = getInput("path", ".");
    const strict = parseBool(getInput("strict", "false"));
    const requirePinnedTag = parseBool(getInput("require-pinned-tag", "false"));
    const maxCtxRaw = getInput("max-ctx", "");
    const maxSysRaw = getInput("max-system-tokens", "");
    const ignoreRaw = getInput("ignore", "");
    const sarifFile = getInput("sarif-file", "");

    const maxCtx = maxCtxRaw ? Number.parseInt(maxCtxRaw, 10) : null;
    if (maxCtxRaw && (!/^\d+$/.test(maxCtxRaw) || maxCtx <= 0)) {
      throw new Error(`Invalid max-ctx input: '${maxCtxRaw}'`);
    }

    const maxSystemTokens = maxSysRaw ? Number.parseInt(maxSysRaw, 10) : null;
    if (maxSysRaw && (!/^\d+$/.test(maxSysRaw) || maxSystemTokens <= 0)) {
      throw new Error(`Invalid max-system-tokens input: '${maxSysRaw}'`);
    }

    const ignore = ignoreRaw
      ? ignoreRaw
          .split(",")
          .map((x) => x.trim().toUpperCase())
          .filter(Boolean)
      : [];
    for (const r of ignore) {
      if (!Object.prototype.hasOwnProperty.call(RULES_METADATA, r)) {
        throw new Error(`Unknown rule ID in ignore input: '${r}'`);
      }
    }

    const targets = pathInput
      .split(/[\n,]/)
      .map((x) => x.trim())
      .filter(Boolean);

    const files = discoverModelfiles(targets);
    if (files.length === 0) {
      throw new Error(`No Modelfiles found under: ${targets.join(", ")}`);
    }

    const reports = files.map((file) =>
      lintModelfile(readModelfileSafe(file), {
        filePath: file,
        strict,
        requirePinnedTag,
        maxCtx,
        maxSystemTokens,
        ignore,
      })
    );

    const totalErrors = reports.reduce((s, r) => s + r.summary.errors, 0);
    const totalWarnings = reports.reduce((s, r) => s + r.summary.warnings, 0);
    const allOk = reports.every((r) => r.ok);

    process.stdout.write(formatLintResults(reports, "github") + "\n");

    if (sarifFile) {
      fs.writeFileSync(sarifFile, formatLintResults(reports, "sarif") + "\n", "utf8");
    }

    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (summaryPath) {
      fs.appendFileSync(summaryPath, formatLintResults(reports, "md") + "\n", "utf8");
    }

    setOutput("ok", allOk ? "true" : "false");
    setOutput("files-checked", String(reports.length));
    setOutput("errors", String(totalErrors));
    setOutput("warnings", String(totalWarnings));

    process.exit(allOk ? 0 : 1);
  } catch (err) {
    process.stderr.write(`::error title=modelfile-gate::${escapeGithubData(err.message)}\n`);
    process.exit(2);
  }
}

main();
