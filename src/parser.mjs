// Linear-time Ollama Modelfile parser preserving line numbers, quotes, and multiline blocks.

export function parseModelfile(source) {
  if (typeof source !== "string") {
    throw new TypeError("Modelfile source must be a string");
  }

  // Strip UTF-8 BOM if present, normalize CRLF to LF for deterministic line tracking.
  const normalized = source.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");

  const directives = [];
  const parseErrors = [];

  let i = 0;
  while (i < lines.length) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (trimmed === "" || trimmed.startsWith("#")) {
      i++;
      continue;
    }

    // Extract instruction keyword (first whitespace-delimited token).
    const firstSpace = findWhitespaceIndex(trimmed);
    const rawKeyword = firstSpace === -1 ? trimmed : trimmed.slice(0, firstSpace);
    const keyword = rawKeyword.toUpperCase();
    const rest = firstSpace === -1 ? "" : trimmed.slice(firstSpace).trimStart();

    // Check if value starts with triple-quote block: """..."""
    const tripleIdx = findTripleQuoteStart(keyword, rest);
    if (tripleIdx !== -1) {
      const prefix = rest.slice(0, tripleIdx).trim();
      const afterOpen = rest.slice(tripleIdx + 3);
      const closeOnSameLine = afterOpen.indexOf('"""');

      if (closeOnSameLine !== -1) {
        const content = afterOpen.slice(0, closeOnSameLine);
        const trailing = afterOpen.slice(closeOnSameLine + 3).trim();
        if (trailing && !trailing.startsWith("#")) {
          parseErrors.push({
            ruleId: "MF004",
            line: lineNo,
            message: `Unexpected trailing characters after closing '"""' on line ${lineNo}.`,
          });
        }
        directives.push({
          keyword,
          rawKeyword,
          prefix,
          value: content,
          rawValue: rest,
          quoted: "triple",
          line: lineNo,
          endLine: lineNo,
        });
        i++;
        continue;
      }

      // Multiline triple-quoted block
      const buf = [afterOpen];
      let j = i + 1;
      let closed = false;
      let endLine = lineNo;

      while (j < lines.length) {
        const cur = lines[j];
        const closePos = cur.indexOf('"""');
        if (closePos !== -1) {
          buf.push(cur.slice(0, closePos));
          const trailing = cur.slice(closePos + 3).trim();
          endLine = j + 1;
          if (trailing && !trailing.startsWith("#")) {
            parseErrors.push({
              ruleId: "MF004",
              line: endLine,
              message: `Unexpected trailing characters after closing '"""' on line ${endLine}.`,
            });
          }
          closed = true;
          j++;
          break;
        }
        buf.push(cur);
        j++;
      }

      if (!closed) {
        parseErrors.push({
          ruleId: "MF004",
          line: lineNo,
          message: `Unterminated triple-quoted block starting at line ${lineNo}.`,
        });
        endLine = lines.length;
      }

      directives.push({
        keyword,
        rawKeyword,
        prefix,
        value: buf.join("\n"),
        rawValue: buf.join("\n"),
        quoted: "triple",
        line: lineNo,
        endLine,
      });
      i = j;
      continue;
    }

    // Single-line directive: check for unbalanced quotes in value
    const { value, unclosedQuote, quoted } = parseSingleLineValue(keyword, rest);
    if (unclosedQuote) {
      parseErrors.push({
        ruleId: "MF004",
        line: lineNo,
        message: `Unterminated double quote on line ${lineNo}.`,
      });
    }

    directives.push({
      keyword,
      rawKeyword,
      prefix: "",
      value,
      rawValue: rest,
      quoted,
      line: lineNo,
      endLine: lineNo,
    });
    i++;
  }

  return { directives, parseErrors, lineCount: lines.length };
}

function findWhitespaceIndex(str) {
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch === 32 || ch === 9) return i;
  }
  return -1;
}

function findTripleQuoteStart(keyword, rest) {
  if (!rest) return -1;
  if (rest.startsWith('"""')) return 0;
  // For MESSAGE <role> """...""" or PARAMETER <name> """..."""
  if (keyword === "MESSAGE" || keyword === "PARAMETER") {
    const sp = findWhitespaceIndex(rest);
    if (sp !== -1) {
      const afterFirst = rest.slice(sp).trimStart();
      if (afterFirst.startsWith('"""')) {
        return rest.length - afterFirst.length;
      }
    }
  }
  return -1;
}

function parseSingleLineValue(keyword, rest) {
  if (!rest) return { value: "", unclosedQuote: false, quoted: "none" };

  // Strip inline comment ONLY if outside double quotes
  let inQuote = false;
  let escaped = false;
  let cleanEnd = rest.length;

  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuote) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuote = !inQuote;
      continue;
    }
    if (ch === "#" && !inQuote && (i === 0 || rest[i - 1] === " " || rest[i - 1] === "\t")) {
      // Only strip inline comments for FROM/PARAMETER/ADAPTER/REQUIRES where # is not part of prose
      if (keyword === "FROM" || keyword === "PARAMETER" || keyword === "ADAPTER" || keyword === "REQUIRES") {
        cleanEnd = i;
        break;
      }
    }
  }

  const cleaned = rest.slice(0, cleanEnd).trim();
  if (inQuote) {
    return { value: cleaned, unclosedQuote: true, quoted: "double" };
  }

  if (cleaned.startsWith('"') && cleaned.endsWith('"') && cleaned.length >= 2) {
    return {
      value: unescapeQuotedString(cleaned.slice(1, -1)),
      unclosedQuote: false,
      quoted: "double",
    };
  }

  return { value: cleaned, unclosedQuote: false, quoted: "none" };
}

export function unescapeQuotedString(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    if (str[i] === "\\" && i + 1 < str.length) {
      const next = str[i + 1];
      if (next === "n") { out += "\n"; i++; continue; }
      if (next === "r") { out += "\r"; i++; continue; }
      if (next === "t") { out += "\t"; i++; continue; }
      if (next === '"') { out += '"'; i++; continue; }
      if (next === "\\") { out += "\\"; i++; continue; }
    }
    out += str[i];
  }
  return out;
}
