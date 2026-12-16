// Output formatters: text, json, sarif (2.1.0), github (workflow-command-safe), and md.

import { RULES_METADATA } from "./spec.mjs";

// Escape GitHub Actions workflow command parameters to prevent workflow command injection.
export function escapeGithubProperty(value) {
  return String(value ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A")
    .replace(/:/g, "%3A")
    .replace(/,/g, "%2C");
}

export function escapeGithubData(value) {
  return String(value ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function escapeMdCell(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

export function formatLintResults(reports, format = "text") {
  const allFindings = reports.flatMap((r) => r.findings);
  const totalErrors = reports.reduce((s, r) => s + r.summary.errors, 0);
  const totalWarnings = reports.reduce((s, r) => s + r.summary.warnings, 0);
  const allOk = reports.every((r) => r.ok);

  if (format === "json") {
    return JSON.stringify(
      {
        ok: allOk,
        filesChecked: reports.length,
        errors: totalErrors,
        warnings: totalWarnings,
        reports,
      },
      null,
      2
    );
  }

  if (format === "github") {
    const lines = [];
    for (const f of allFindings) {
      const cmd = f.severity === "error" ? "error" : "warning";
      const file = escapeGithubProperty(f.file);
      const title = escapeGithubProperty(`${f.ruleId} (${f.category})`);
      const msg = escapeGithubData(f.message);
      lines.push(`::${cmd} file=${file},line=${f.line},title=${title}::${msg}`);
    }
    if (lines.length === 0) {
      lines.push(`::notice title=modelfile-gate::All ${reports.length} Modelfile(s) passed with 0 issues.`);
    }
    return lines.join("\n");
  }

  if (format === "sarif") {
    const rules = Object.values(RULES_METADATA).map((m) => ({
      id: m.id,
      name: m.title.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: m.title },
      fullDescription: { text: m.help },
      defaultConfiguration: {
        level: m.defaultSeverity === "error" ? "error" : "warning",
      },
      properties: { tags: [m.category, "ollama", "modelfile"] },
    }));

    const results = allFindings.map((f) => ({
      ruleId: f.ruleId,
      level: f.severity === "error" ? "error" : "warning",
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file.replace(/\\/g, "/") },
            region: { startLine: f.line },
          },
        },
      ],
    }));

    return JSON.stringify(
      {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "modelfile-gate",
                version: "1.0.0",
                informationUri: "https://github.com/sniplayergamer-hash/modelfile-gate",
                rules,
              },
            },
            results,
          },
        ],
      },
      null,
      2
    );
  }

  if (format === "md") {
    const status = allOk ? "PASS" : "FAIL";
    const lines = [
      `## modelfile-gate Report (${status})`,
      "",
      `- **Files checked:** ${reports.length}`,
      `- **Errors:** ${totalErrors}`,
      `- **Warnings:** ${totalWarnings}`,
      "",
    ];
    if (allFindings.length > 0) {
      lines.push("| File | Line | Severity | Rule | Message |");
      lines.push("| :--- | ---: | :--- | :--- | :--- |");
      for (const f of allFindings) {
        lines.push(
          `| ${escapeMdCell(f.file)} | ${f.line} | ${escapeMdCell(f.severity)} | ${escapeMdCell(f.ruleId)} | ${escapeMdCell(f.message)} |`
        );
      }
    } else {
      lines.push("No issues detected.");
    }
    return lines.join("\n");
  }

  // Default human-readable text format
  const lines = [];
  for (const r of reports) {
    const badge = r.ok ? "PASS" : "FAIL";
    lines.push(`${badge} ${r.file} (${r.summary.errors} errors, ${r.summary.warnings} warnings)`);
    for (const f of r.findings) {
      const icon = f.severity === "error" ? "ERR " : "WARN";
      lines.push(`  [${icon}] L${f.line} ${f.ruleId}: ${f.message}`);
    }
  }
  lines.push(
    `Summary: ${reports.length} file(s) checked, ${totalErrors} error(s), ${totalWarnings} warning(s).`
  );
  return lines.join("\n");
}

export function formatDiffResult(diff, format = "text") {
  if (format === "json") {
    return JSON.stringify(diff, null, 2);
  }

  if (format === "md") {
    const lines = [
      `## Modelfile Diff: \`${escapeMdCell(diff.oldFile)}\` -> \`${escapeMdCell(diff.newFile)}\``,
      "",
    ];
    if (!diff.changed) {
      lines.push("No structural changes detected.");
      return lines.join("\n");
    }
    lines.push("| Field | Impact | Before | After |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const c of diff.changes) {
      lines.push(
        `| ${escapeMdCell(c.field)} | ${escapeMdCell(c.impact)} | ${escapeMdCell(c.before)} | ${escapeMdCell(c.after)} |`
      );
    }
    return lines.join("\n");
  }

  const lines = [`Diff: ${diff.oldFile} -> ${diff.newFile}`];
  if (!diff.changed) {
    lines.push("  No structural changes detected.");
    return lines.join("\n");
  }
  for (const c of diff.changes) {
    lines.push(`  [${c.impact.toUpperCase()}] ${c.field}: ${c.before} -> ${c.after}`);
  }
  return lines.join("\n");
}
