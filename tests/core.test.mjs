import test from "node:test";
import assert from "node:assert/strict";
import { lintModelfile, diffModelfiles, formatLintResults, parseModelfile } from "../src/index.mjs";

test("passes a clean pinned Modelfile with Turkish UTF-8 SYSTEM prompt and emoji", () => {
  const src = `
# Türkçe üretim asistanı Modelfile
FROM qwen2.5:7b-instruct-q4_K_M

PARAMETER temperature 0.2
PARAMETER num_ctx 8192
PARAMETER top_p 0.9
PARAMETER stop "<|im_end|>"

SYSTEM """
Sen yardımcı bir Türkçe yazılım asistanısın. 🚀
Şifre, ğüşıöçĞÜŞİÖÇ karakterlerini doğru koru ve kısa yanıtlar ver.
"""

TEMPLATE """{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}<|im_start|>assistant
"""
`;
  const report = lintModelfile(src, { filePath: "Modelfile", strict: true, requirePinnedTag: true });
  assert.equal(report.ok, true, JSON.stringify(report.findings, null, 2));
  assert.equal(report.summary.errors, 0);
  assert.equal(report.summary.warnings, 0);
  assert.equal(report.summary.from, "qwen2.5:7b-instruct-q4_K_M");
  assert.equal(report.summary.parameters.num_ctx, 8192);
});

test("catches missing FROM (MF001), duplicate FROM (MF002), unknown instruction (MF003), unclosed quotes (MF004)", () => {
  const missingFrom = `PARAMETER temperature 0.5\n`;
  const r1 = lintModelfile(missingFrom);
  assert.equal(r1.ok, false);
  assert.ok(r1.findings.some((f) => f.ruleId === "MF001"));

  const multiAndBad = `
FROM llama3.2:3b
FROM mistral:7b
PARAMETR temperature 0.7
SYSTEM """unclosed multiline
`;
  const r2 = lintModelfile(multiAndBad);
  assert.ok(r2.findings.some((f) => f.ruleId === "MF002"));
  const mf003 = r2.findings.find((f) => f.ruleId === "MF003");
  assert.ok(mf003 && mf003.message.includes("PARAMETER"));
  assert.ok(r2.findings.some((f) => f.ruleId === "MF004"));
});

test("validates MESSAGE roles and empty content (MF005) and duplicate singletons (MF006)", () => {
  const src = `
FROM llama3.2:3b
SYSTEM "First system"
SYSTEM "Second system"
MESSAGE developer "Bad role"
MESSAGE user ""
`;
  const r = lintModelfile(src);
  assert.ok(r.findings.some((f) => f.ruleId === "MF006"));
  assert.equal(r.findings.filter((f) => f.ruleId === "MF005").length, 2);
});

test("validates PARAMETER typos (MF101), types (MF102), bounds (MF103), duplicates (MF104), and --max-ctx (MF105)", () => {
  const src = `
FROM llama3.2:3b
PARAMETER temprature 0.5
PARAMETER num_ctx 4096.5
PARAMETER temperature 9.5
PARAMETER top_p 0.8
PARAMETER top_p 0.7
PARAMETER stop "END"
PARAMETER stop "DONE"
`;
  const r = lintModelfile(src);
  const mf101 = r.findings.find((f) => f.ruleId === "MF101");
  assert.ok(mf101 && mf101.message.includes("temperature"));
  assert.ok(r.findings.some((f) => f.ruleId === "MF102"));
  assert.ok(r.findings.some((f) => f.ruleId === "MF103"));
  assert.equal(r.findings.filter((f) => f.ruleId === "MF104").length, 1);

  const ctxCheck = lintModelfile("FROM llama3.2:3b\nPARAMETER num_ctx 32768\n", { maxCtx: 8192 });
  assert.equal(ctxCheck.ok, false);
  assert.ok(ctxCheck.findings.some((f) => f.ruleId === "MF105"));
});

test("validates Go TEMPLATE syntax (MF201), unknown vars (MF202), missing stop tokens (MF203), and missing input var (MF204)", () => {
  const badTpl = `
FROM llama3.2:3b
TEMPLATE """
{{- if .Systm }}
<|im_start|>system
{{ .System }}<|im_end|>
"""
`;
  const r = lintModelfile(badTpl);
  assert.ok(r.findings.some((f) => f.ruleId === "MF201"));
  const mf202 = r.findings.find((f) => f.ruleId === "MF202");
  assert.ok(mf202 && mf202.message.includes(".System"));
  assert.ok(r.findings.some((f) => f.ruleId === "MF203" && f.message.includes("<|im_end|>")));
  assert.ok(r.findings.some((f) => f.ruleId === "MF204"));
});

test("checks unpinned FROM tags (MF305) and SYSTEM token budget (MF306)", () => {
  const src = `FROM llama3.2\nSYSTEM "${"word ".repeat(120)}"\n`;
  const r = lintModelfile(src, { requirePinnedTag: true, maxSystemTokens: 50 });
  assert.equal(r.ok, false);
  assert.ok(r.findings.some((f) => f.ruleId === "MF305" && f.severity === "error"));
  assert.ok(r.findings.some((f) => f.ruleId === "MF306" && f.severity === "error"));
});

test("diffModelfiles detects FROM, PARAMETER, SYSTEM token delta, and stop changes", () => {
  const oldMf = `FROM llama3.2:3b\nPARAMETER temperature 0.2\nSYSTEM "Short"\n`;
  const newMf = `FROM qwen2.5:7b\nPARAMETER temperature 0.7\nPARAMETER stop "<|im_end|>"\nSYSTEM "Much longer system prompt with extra instructions"\n`;
  const d = diffModelfiles(oldMf, newMf, "v1/Modelfile", "v2/Modelfile");
  assert.equal(d.changed, true);
  assert.ok(d.systemTokenDelta > 0);
  assert.ok(d.changes.some((c) => c.field === "FROM" && c.impact === "breaking"));
  assert.ok(d.changes.some((c) => c.field === "PARAMETER temperature"));
  assert.ok(d.changes.some((c) => c.field === "PARAMETER stop"));
});

test("handles CRLF, UTF-8 BOM, and inline comments cleanly", () => {
  const src = "\uFEFFFROM llama3.2:3b # pinned\r\nPARAMETER temperature 0.3 # low\r\n";
  const parsed = parseModelfile(src);
  assert.equal(parsed.parseErrors.length, 0);
  const r = lintModelfile(src, { strict: true });
  assert.equal(r.ok, true);
  assert.equal(r.summary.from, "llama3.2:3b");
  assert.equal(r.summary.parameters.temperature, 0.3);
});

test("SARIF 2.1.0 and JSON formatters emit valid structured payloads", () => {
  const r = lintModelfile("FROM llama3.2\nPARAMETER bogus 1\n", { filePath: "Modelfile" });
  const sarif = JSON.parse(formatLintResults([r], "sarif"));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "modelfile-gate");
  assert.ok(sarif.runs[0].results.some((x) => x.ruleId === "MF101"));

  const json = JSON.parse(formatLintResults([r], "json"));
  assert.equal(json.ok, false);
  assert.equal(json.errors, 1);
});
