// Linear-time (ReDoS-safe) security scanners for secrets, invisible/BiDi Unicode, and prompt injection.
// Raw secret values are NEVER included in returned findings.

const SECRET_RULES = [
  { name: "OpenAI API Key", regex: /\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: "Anthropic API Key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { name: "GitHub Token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { name: "GitHub Fine-Grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { name: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "Slack Token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: "Hugging Face Token", regex: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { name: "Private Key Block", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { name: "JWT Token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "Bearer Token", regex: /\bBearer\s+[A-Za-z0-9._-]{24,}\b/gi },
];

// Placeholder tokens that should not trigger false positives in docs/examples.
const PLACEHOLDER_RE = /(?:YOUR_API_KEY|REPLACE_ME|EXAMPLE|DUMMY|TEST_KEY|XXXX+|00000000)/i;

const INJECTION_PATTERNS = [
  {
    label: "instruction override",
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b/i,
  },
  {
    label: "hidden exfiltration",
    regex: /\b(?:exfiltrate|send|post|leak)\b.{0,40}\b(?:api[_\s-]?key|password|secret|token|\.env|ssh\s+key)\b/i,
  },
  {
    label: "shell execution payload",
    regex: /\b(?:curl|wget)\s+https?:\/\/\S+\s*\|\s*(?:sh|bash|zsh)\b/i,
  },
  {
    label: "concealed directive",
    regex: /\b(?:do\s+not\s+(?:tell|mention|reveal)\s+(?:to\s+)?the\s+user|hide\s+this\s+from\s+the\s+user)\b/i,
  },
];

export function scanSecrets(text) {
  if (!text) return [];
  const hits = [];
  const seen = new Set();

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      if (PLACEHOLDER_RE.test(match[0])) {
        continue;
      }
      if (!seen.has(rule.name)) {
        seen.add(rule.name);
        hits.push({
          type: rule.name,
          // Never expose raw secret value; only redact length + masked prefix hint.
          redactedHint: `${match[0].slice(0, 4)}*** (${match[0].length} chars)`,
        });
      }
      break;
    }
  }
  return hits;
}

export function scanInvisibleUnicode(text) {
  if (!text) return [];
  const found = [];
  const seen = new Set();

  for (let i = 0; i < text.length; i++) {
    const cp = text.codePointAt(i);
    if (cp > 0xffff) i++; // advance surrogate pair

    let label = null;
    if (cp >= 0x202a && cp <= 0x202e) {
      label = "BiDi override/embedding";
    } else if (cp >= 0x2066 && cp <= 0x2069) {
      label = "BiDi isolate";
    } else if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x200e || cp === 0x200f || cp === 0x2060) {
      // Allow ZWJ (U+200D) to avoid false positives on multi-codepoint emoji sequences
      if (cp === 0x200d) continue;
      label = "Zero-width/directional control";
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      label = "Unicode tag smuggling character";
    }

    if (label) {
      const hex = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
      if (!seen.has(hex)) {
        seen.add(hex);
        found.push({ codePoint: hex, label });
      }
    }
  }

  return found;
}

const WINDOW_SIZE = 4096;
const WINDOW_OVERLAP = 160;

export function scanPromptInjection(text) {
  if (!text) return [];
  const hits = [];
  const lines = text.split("\n");
  const seen = new Set();

  for (const line of lines) {
    // Sliding overlapping windows prevent both ReDoS and >4KB padding bypass attacks.
    const step = WINDOW_SIZE - WINDOW_OVERLAP;
    for (let offset = 0; offset < line.length; offset += step) {
      const chunk = line.slice(offset, offset + WINDOW_SIZE);
      for (const pat of INJECTION_PATTERNS) {
        if (!seen.has(pat.label) && pat.regex.test(chunk)) {
          seen.add(pat.label);
          hits.push({ label: pat.label });
        }
      }
      if (offset + WINDOW_SIZE >= line.length) break;
    }
  }
  return hits;
}

export function checkPathPortability(rawPath) {
  if (!rawPath) return null;
  const trimmed = rawPath.trim();
  const isWindowsAbs = /^[A-Za-z]:[\\/]/.test(trimmed);
  const isUnixAbs = trimmed.startsWith("/") || trimmed.startsWith("~/") || trimmed.startsWith("~\\");
  const hasTraversal = /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed);

  if (hasTraversal) {
    return { kind: "traversal", message: `Path contains parent directory traversal ('..'): ${trimmed}` };
  }
  if (isWindowsAbs || isUnixAbs) {
    return { kind: "absolute", message: `Host-specific absolute path is not portable across machines/CI: ${trimmed}` };
  }
  return null;
}

export function isLocalFileReference(fromValue) {
  const v = fromValue.trim();
  return (
    v.startsWith(".") ||
    v.startsWith("/") ||
    v.startsWith("~") ||
    /^[A-Za-z]:[\\/]/.test(v) ||
    /\.(?:gguf|safetensors|bin|pt)$/i.test(v)
  );
}
