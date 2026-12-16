// Core Ollama Modelfile linter implementing MF001-MF306 rules.

import { parseModelfile, unescapeQuotedString } from "./parser.mjs";
import {
  PARAMETER_SPECS,
  RULES_METADATA,
  SINGLETON_INSTRUCTIONS,
  TEMPLATE_STOP_TOKENS,
  VALID_INSTRUCTIONS,
  VALID_MESSAGE_ROLES,
  VALID_TEMPLATE_VARS,
  estimateTokens,
  suggestClosest,
} from "./spec.mjs";
import {
  checkPathPortability,
  isLocalFileReference,
  scanInvisibleUnicode,
  scanPromptInjection,
  scanSecrets,
} from "./security.mjs";

const HAS_OWN = Object.prototype.hasOwnProperty;

export function lintModelfile(source, options = {}) {
  const filePath = options.filePath || "<stdin>";
  const strict = Boolean(options.strict);
  const requirePinnedTag = Boolean(options.requirePinnedTag);
  const maxCtx = typeof options.maxCtx === "number" && Number.isFinite(options.maxCtx) ? options.maxCtx : null;
  const maxSystemTokens =
    typeof options.maxSystemTokens === "number" && Number.isFinite(options.maxSystemTokens)
      ? options.maxSystemTokens
      : null;
  const ignoreSet = new Set(
    Array.isArray(options.ignore) ? options.ignore.map((r) => String(r).trim().toUpperCase()) : []
  );

  const findings = [];
  const addFinding = (ruleId, line, message, severityOverride = null) => {
    if (ignoreSet.has(ruleId)) return;
    const meta = RULES_METADATA[ruleId];
    const severity = severityOverride || (meta ? meta.defaultSeverity : "error");
    findings.push({
      ruleId,
      severity,
      category: meta ? meta.category : "syntax",
      line: Math.max(1, line || 1),
      file: filePath,
      message,
    });
  };

  // Whole-file invisible/BiDi Unicode scan (line-by-line for accurate line reporting)
  const rawLines = source.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  for (let idx = 0; idx < rawLines.length; idx++) {
    const inv = scanInvisibleUnicode(rawLines[idx]);
    if (inv.length > 0) {
      const desc = inv.map((x) => `${x.codePoint} (${x.label})`).join(", ");
      addFinding("MF302", idx + 1, `Invisible or BiDi Unicode character(s) detected: ${desc}.`);
    }
  }

  const { directives, parseErrors } = parseModelfile(source);
  for (const err of parseErrors) {
    addFinding(err.ruleId, err.line, err.message);
  }

  const seenSingletons = Object.create(null);
  const seenParams = Object.create(null);
  const stopTokens = new Set();
  const templates = [];
  let fromCount = 0;
  let fromValue = null;
  let systemText = "";
  const paramSummary = Object.create(null);

  for (const dir of directives) {
    const { keyword, line } = dir;

    if (!VALID_INSTRUCTIONS.has(keyword)) {
      const suggestion = suggestClosest(keyword, VALID_INSTRUCTIONS, 3);
      const hint = suggestion ? ` Did you mean '${suggestion}'?` : "";
      addFinding("MF003", line, `Unknown instruction '${dir.rawKeyword}'.${hint}`);
      continue;
    }

    // Track singleton duplicates
    if (SINGLETON_INSTRUCTIONS.has(keyword)) {
      if (keyword === "FROM") {
        fromCount++;
        if (fromCount > 1) {
          addFinding("MF002", line, `Multiple FROM instructions found (first at line ${seenSingletons.FROM}).`);
        } else {
          seenSingletons.FROM = line;
        }
      } else if (seenSingletons[keyword]) {
        addFinding(
          "MF006",
          line,
          `Duplicate ${keyword} instruction (previous at line ${seenSingletons[keyword]}); Ollama silently overwrites earlier values.`
        );
      } else {
        seenSingletons[keyword] = line;
      }
    }

    // Whole-directive security scan for secrets (never leaks raw secret)
    const secretContent = dir.value || dir.rawValue;
    const secrets = scanSecrets(secretContent);
    for (const s of secrets) {
      addFinding(
        "MF301",
        line,
        `Potential ${s.type} detected in ${keyword} (${s.redactedHint}). Remove hardcoded credentials.`
      );
    }

    if (keyword === "FROM") {
      const val = dir.value.trim();
      if (!val) {
        addFinding("MF001", line, "FROM instruction is missing a model name or GGUF path.");
        continue;
      }
      fromValue = val;
      const pathIssue = checkPathPortability(val);
      if (pathIssue) {
        addFinding(
          "MF304",
          line,
          pathIssue.message,
          pathIssue.kind === "traversal" ? "error" : "warning"
        );
      } else if (!isLocalFileReference(val)) {
        // Registry reference: check pinned tag
        const lastSlash = val.lastIndexOf("/");
        const afterSlash = lastSlash === -1 ? val : val.slice(lastSlash + 1);
        const colonIdx = afterSlash.indexOf(":");
        if (colonIdx === -1) {
          addFinding(
            "MF305",
            line,
            `Base model '${val}' has no explicit tag (defaults to :latest). Pin a specific tag for reproducible builds.`,
            requirePinnedTag ? "error" : "warning"
          );
        } else {
          const tag = afterSlash.slice(colonIdx + 1).trim();
          if (!tag || tag.toLowerCase() === "latest") {
            addFinding(
              "MF305",
              line,
              `Base model '${val}' uses mutable ':latest' tag. Pin a specific version/quant tag.`,
              requirePinnedTag ? "error" : "warning"
            );
          }
        }
      }
    } else if (keyword === "ADAPTER") {
      const val = dir.value.trim();
      if (!val) {
        addFinding("MF003", line, "ADAPTER instruction requires a path or model reference.");
        continue;
      }
      const pathIssue = checkPathPortability(val);
      if (pathIssue) {
        addFinding(
          "MF304",
          line,
          pathIssue.message,
          pathIssue.kind === "traversal" ? "error" : "warning"
        );
      }
    } else if (keyword === "PARAMETER") {
      lintParameter(dir, {
        addFinding,
        seenParams,
        stopTokens,
        paramSummary,
        maxCtx,
      });
    } else if (keyword === "MESSAGE") {
      lintMessage(dir, addFinding);
    } else if (keyword === "SYSTEM") {
      systemText = dir.value;
      const inj = scanPromptInjection(dir.value);
      for (const hit of inj) {
        addFinding(
          "MF303",
          line,
          `Suspicious ${hit.label} pattern found in SYSTEM prompt.`
        );
      }
      if (maxSystemTokens !== null) {
        const est = estimateTokens(dir.value);
        if (est > maxSystemTokens) {
          addFinding(
            "MF306",
            line,
            `SYSTEM prompt (~${est} tokens) exceeds --max-system-tokens budget (${maxSystemTokens}).`
          );
        }
      }
    } else if (keyword === "TEMPLATE") {
      templates.push({ text: dir.value, line });
    }
  }

  if (fromCount === 0) {
    addFinding("MF001", 1, "Missing required FROM instruction.");
  }

  // Analyze TEMPLATE directives after collecting all PARAMETER stop entries
  for (const tpl of templates) {
    lintTemplate(tpl.text, tpl.line, stopTokens, addFinding);
  }

  const errors = findings.filter((f) => f.severity === "error").length;
  const warnings = findings.filter((f) => f.severity === "warning").length;
  const ok = strict ? errors === 0 && warnings === 0 : errors === 0;

  return {
    file: filePath,
    ok,
    summary: {
      errors,
      warnings,
      total: findings.length,
      from: fromValue,
      systemTokens: estimateTokens(systemText),
      parameters: paramSummary,
      stopCount: stopTokens.size,
    },
    findings,
  };
}

function lintParameter(dir, ctx) {
  const { addFinding, seenParams, stopTokens, paramSummary, maxCtx } = ctx;
  let paramName = "";
  let paramVal = "";

  if (dir.quoted === "triple") {
    paramName = dir.prefix.trim();
    paramVal = dir.value;
  } else {
    const raw = dir.rawValue.trim();
    const sp = raw.search(/\s/);
    if (sp === -1) {
      addFinding("MF102", dir.line, `PARAMETER '${raw || "<empty>"}' is missing a value.`);
      return;
    }
    paramName = raw.slice(0, sp).trim();
    let restVal = raw.slice(sp).trim();
    // Strip inline comment outside quotes
    if (!restVal.startsWith('"')) {
      const hashIdx = restVal.search(/\s#/);
      if (hashIdx !== -1) restVal = restVal.slice(0, hashIdx).trim();
    }
    if (restVal.startsWith('"') && restVal.endsWith('"') && restVal.length >= 2) {
      paramVal = unescapeQuotedString(restVal.slice(1, -1));
    } else {
      paramVal = restVal;
    }
  }

  const normalizedName = paramName.toLowerCase();
  if (!HAS_OWN.call(PARAMETER_SPECS, normalizedName)) {
    const suggestion = suggestClosest(normalizedName, Object.keys(PARAMETER_SPECS), 3);
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : "";
    addFinding("MF101", dir.line, `Unknown PARAMETER '${paramName}'.${hint}`);
    return;
  }

  const spec = PARAMETER_SPECS[normalizedName];
  if (!spec.multi) {
    if (seenParams[normalizedName]) {
      addFinding(
        "MF104",
        dir.line,
        `Duplicate PARAMETER '${normalizedName}' (previous at line ${seenParams[normalizedName]}).`
      );
    } else {
      seenParams[normalizedName] = dir.line;
    }
  }

  if (spec.type === "int") {
    if (!/^-?\d+$/.test(paramVal)) {
      addFinding("MF102", dir.line, `PARAMETER '${normalizedName}' expects an integer, got '${paramVal}'.`);
      return;
    }
    const num = Number.parseInt(paramVal, 10);
    paramSummary[normalizedName] = num;
    if (num < spec.min || num > spec.max) {
      addFinding(
        "MF103",
        dir.line,
        `PARAMETER '${normalizedName}' value ${num} is outside recommended range [${spec.min}, ${spec.max}].`
      );
    }
    if (normalizedName === "num_ctx" && maxCtx !== null && num > maxCtx) {
      addFinding(
        "MF105",
        dir.line,
        `PARAMETER num_ctx (${num}) exceeds policy --max-ctx (${maxCtx}).`
      );
    }
  } else if (spec.type === "float") {
    if (!/^-?(?:\d+\.?\d*|\.\d+)$/.test(paramVal)) {
      addFinding("MF102", dir.line, `PARAMETER '${normalizedName}' expects a number, got '${paramVal}'.`);
      return;
    }
    const num = Number.parseFloat(paramVal);
    paramSummary[normalizedName] = num;
    if (num < spec.min || num > spec.max) {
      addFinding(
        "MF103",
        dir.line,
        `PARAMETER '${normalizedName}' value ${num} is outside recommended range [${spec.min}, ${spec.max}].`
      );
    }
  } else if (spec.type === "bool") {
    const low = paramVal.toLowerCase();
    if (low !== "true" && low !== "false") {
      addFinding("MF102", dir.line, `PARAMETER '${normalizedName}' expects 'true' or 'false', got '${paramVal}'.`);
      return;
    }
    paramSummary[normalizedName] = low === "true";
  } else if (spec.type === "string") {
    if (paramVal === "") {
      addFinding("MF102", dir.line, `PARAMETER '${normalizedName}' cannot be empty.`);
      return;
    }
    if (normalizedName === "stop") {
      stopTokens.add(paramVal);
      if (!Array.isArray(paramSummary.stop)) paramSummary.stop = [];
      paramSummary.stop.push(paramVal);
    } else {
      paramSummary[normalizedName] = paramVal;
    }
  }
}

function lintMessage(dir, addFinding) {
  let role = "";
  let content = "";

  if (dir.quoted === "triple") {
    role = dir.prefix.trim().toLowerCase();
    content = dir.value;
  } else {
    const raw = dir.rawValue.trim();
    const sp = raw.search(/\s/);
    if (sp === -1) {
      addFinding("MF005", dir.line, "MESSAGE requires a role (system|user|assistant) and content.");
      return;
    }
    role = raw.slice(0, sp).trim().toLowerCase();
    content = raw.slice(sp).trim();
    if (content.startsWith('"') && content.endsWith('"') && content.length >= 2) {
      content = unescapeQuotedString(content.slice(1, -1));
    }
  }

  if (!VALID_MESSAGE_ROLES.has(role)) {
    addFinding(
      "MF005",
      dir.line,
      `Invalid MESSAGE role '${role}'. Expected one of: system, user, assistant.`
    );
  }
  if (!content.trim()) {
    addFinding("MF005", dir.line, `MESSAGE '${role}' has empty content.`);
  }

  const inj = scanPromptInjection(content);
  for (const hit of inj) {
    addFinding("MF303", dir.line, `Suspicious ${hit.label} pattern found in MESSAGE (${role}).`);
  }
}

function lintTemplate(templateText, baseLine, stopTokens, addFinding) {
  if (!templateText.trim()) {
    addFinding("MF201", baseLine, "TEMPLATE block is empty.");
    return;
  }

  const blockStack = [];
  const referencedVars = new Set();
  const unknownVarsReported = new Set();

  let pos = 0;
  let lineOffset = 0;

  while (pos < templateText.length) {
    const openIdx = templateText.indexOf("{{", pos);
    const strayClose = templateText.indexOf("}}", pos);

    if (strayClose !== -1 && (openIdx === -1 || strayClose < openIdx)) {
      const errLine = baseLine + countNewlines(templateText, 0, strayClose);
      addFinding("MF201", errLine, "Unmatched closing '}}' in TEMPLATE.");
      pos = strayClose + 2;
      continue;
    }

    if (openIdx === -1) break;

    lineOffset = countNewlines(templateText, 0, openIdx);
    const closeIdx = templateText.indexOf("}}", openIdx + 2);
    if (closeIdx === -1) {
      addFinding("MF201", baseLine + lineOffset, "Unclosed '{{' in TEMPLATE.");
      break;
    }

    const inner = templateText.slice(openIdx + 2, closeIdx).replace(/^-/, "").replace(/-$/, "").trim();
    const curLine = baseLine + lineOffset;

    // Skip Go template comments /* ... */
    if (!inner.startsWith("/*")) {
      // Check nested {{ inside action (outside quoted strings)
      const strippedStrings = stripGoStrings(inner);
      if (strippedStrings.includes("{{")) {
        addFinding("MF201", curLine, "Nested '{{' detected inside TEMPLATE action.");
      }

      const firstToken = strippedStrings.split(/\s+/)[0] || "";
      if (firstToken === "if" || firstToken === "range" || firstToken === "with" || firstToken === "define" || firstToken === "block") {
        blockStack.push({ kind: firstToken, line: curLine });
      } else if (firstToken === "else") {
        if (blockStack.length === 0) {
          addFinding("MF201", curLine, "Unexpected '{{ else }}' without an open block in TEMPLATE.");
        }
      } else if (firstToken === "end") {
        if (blockStack.length === 0) {
          addFinding("MF201", curLine, "Unexpected '{{ end }}' without a matching if/range/with block in TEMPLATE.");
        } else {
          blockStack.pop();
        }
      }

      // Extract top-level dot variables like .System, .Prompt, .Messages
      const varRe = /(?:^|[\s(,])(\.[A-Za-z_][A-Za-z0-9_]*)/g;
      let m;
      while ((m = varRe.exec(strippedStrings)) !== null) {
        const varName = m[1];
        referencedVars.add(varName);
        if (!VALID_TEMPLATE_VARS.has(varName) && !unknownVarsReported.has(varName)) {
          unknownVarsReported.add(varName);
          const suggestion = suggestClosest(varName, VALID_TEMPLATE_VARS, 3);
          const hint = suggestion ? ` Did you mean '${suggestion}'?` : "";
          addFinding("MF202", curLine, `Unknown TEMPLATE variable '${varName}'.${hint}`);
        }
      }
    }

    pos = closeIdx + 2;
  }

  for (const unclosed of blockStack) {
    addFinding(
      "MF201",
      unclosed.line,
      `Unclosed '{{ ${unclosed.kind} }}' block in TEMPLATE (missing '{{ end }}').`
    );
  }

  // Check if user input (.Prompt or .Messages) is referenced
  if (!referencedVars.has(".Prompt") && !referencedVars.has(".Messages")) {
    addFinding(
      "MF204",
      baseLine,
      "Custom TEMPLATE does not reference .Prompt or .Messages; user input may be ignored."
    );
  }

  // Check stop token alignment
  for (const tok of TEMPLATE_STOP_TOKENS) {
    if (templateText.includes(tok) && !stopTokens.has(tok)) {
      addFinding(
        "MF203",
        baseLine,
        `TEMPLATE uses '${tok}' delimiter without a matching 'PARAMETER stop "${tok}"' directive.`
      );
    }
  }
}

function countNewlines(str, start, end) {
  let c = 0;
  for (let i = start; i < end; i++) {
    if (str.charCodeAt(i) === 10) c++;
  }
  return c;
}

function stripGoStrings(expr) {
  let out = "";
  let inDouble = false;
  let inBacktick = false;
  let escaped = false;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      out += " ";
    } else if (inBacktick) {
      if (ch === "`") inBacktick = false;
      out += " ";
    } else if (ch === '"') {
      inDouble = true;
      out += " ";
    } else if (ch === "`") {
      inBacktick = true;
      out += " ";
    } else {
      out += ch;
    }
  }
  return out;
}
