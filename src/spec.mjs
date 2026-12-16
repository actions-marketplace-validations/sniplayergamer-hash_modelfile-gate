// Official Ollama Modelfile specification tables & helpers (zero dependencies).

export const VALID_INSTRUCTIONS = new Set([
  "FROM",
  "PARAMETER",
  "TEMPLATE",
  "SYSTEM",
  "ADAPTER",
  "LICENSE",
  "MESSAGE",
  "REQUIRES",
]);

export const SINGLETON_INSTRUCTIONS = new Set(["FROM", "TEMPLATE", "SYSTEM"]);

export const VALID_MESSAGE_ROLES = new Set(["system", "user", "assistant"]);

// Cross-checked against Ollama Modelfile documentation & parser.
export const PARAMETER_SPECS = Object.freeze({
  mirostat: { type: "int", min: 0, max: 2, multi: false },
  mirostat_eta: { type: "float", min: 0, max: 1, multi: false },
  mirostat_tau: { type: "float", min: 0, max: 100, multi: false },
  num_ctx: { type: "int", min: 128, max: 2097152, multi: false },
  repeat_last_n: { type: "int", min: -1, max: 2097152, multi: false },
  repeat_penalty: { type: "float", min: 0, max: 10, multi: false },
  temperature: { type: "float", min: 0, max: 5, multi: false },
  seed: { type: "int", min: -1, max: 2147483647, multi: false },
  stop: { type: "string", multi: true },
  num_predict: { type: "int", min: -2, max: 2097152, multi: false },
  top_k: { type: "int", min: 0, max: 1000, multi: false },
  top_p: { type: "float", min: 0, max: 1, multi: false },
  min_p: { type: "float", min: 0, max: 1, multi: false },
  tfs_z: { type: "float", min: 0, max: 10, multi: false },
  typical_p: { type: "float", min: 0, max: 1, multi: false },
  presence_penalty: { type: "float", min: -2, max: 2, multi: false },
  frequency_penalty: { type: "float", min: -2, max: 2, multi: false },
  num_keep: { type: "int", min: -1, max: 2097152, multi: false },
  num_batch: { type: "int", min: 1, max: 65536, multi: false },
  num_gpu: { type: "int", min: -1, max: 1024, multi: false },
  main_gpu: { type: "int", min: 0, max: 128, multi: false },
  low_vram: { type: "bool", multi: false },
  vocab_only: { type: "bool", multi: false },
  use_mmap: { type: "bool", multi: false },
  use_mlock: { type: "bool", multi: false },
  num_thread: { type: "int", min: 1, max: 1024, multi: false },
  penalize_newline: { type: "bool", multi: false },
  numa: { type: "bool", multi: false },
});

export const VALID_TEMPLATE_VARS = new Set([
  ".System",
  ".Prompt",
  ".Response",
  ".Messages",
  ".Tools",
  ".Suffix",
  ".Thinking",
  ".IsThinkSet",
  ".Think",
  ".Role",
  ".Content",
  ".ToolCalls",
  ".ToolName",
  ".Images",
  ".Function",
  ".Name",
  ".Arguments",
  ".Index",
  ".ID",
  ".Id",
  ".Type",
  ".Description",
  ".Parameters",
  ".Properties",
  ".Required",
  ".Enum",
  ".Items",
]);

// Chat delimiter tokens in TEMPLATE that typically require matching PARAMETER stop entries.
export const TEMPLATE_STOP_TOKENS = [
  "<|im_end|>",
  "<|eot_id|>",
  "<|end|>",
  "<|endoftext|>",
  "<end_of_turn>",
  "</s>",
  "<|return|>",
];

export const RULES_METADATA = Object.freeze({
  MF001: {
    id: "MF001",
    defaultSeverity: "error",
    category: "syntax",
    title: "Missing FROM instruction",
    help: "Every Ollama Modelfile must declare a base model or GGUF path with FROM.",
  },
  MF002: {
    id: "MF002",
    defaultSeverity: "error",
    category: "syntax",
    title: "Multiple FROM instructions",
    help: "Ollama Modelfiles support only one FROM instruction.",
  },
  MF003: {
    id: "MF003",
    defaultSeverity: "error",
    category: "syntax",
    title: "Unknown Modelfile instruction",
    help: "Only official Ollama instructions (FROM, PARAMETER, TEMPLATE, SYSTEM, ADAPTER, LICENSE, MESSAGE, REQUIRES) are valid.",
  },
  MF004: {
    id: "MF004",
    defaultSeverity: "error",
    category: "syntax",
    title: "Unterminated quote or multiline block",
    help: "Ensure every triple-quoted (\"\"\") block or double-quoted value is properly closed.",
  },
  MF005: {
    id: "MF005",
    defaultSeverity: "error",
    category: "syntax",
    title: "Invalid MESSAGE instruction",
    help: "MESSAGE must specify a valid role (system, user, or assistant) followed by non-empty content.",
  },
  MF006: {
    id: "MF006",
    defaultSeverity: "warning",
    category: "syntax",
    title: "Duplicate singleton instruction",
    help: "Declaring SYSTEM or TEMPLATE more than once causes Ollama to silently overwrite the earlier value.",
  },
  MF101: {
    id: "MF101",
    defaultSeverity: "error",
    category: "parameter",
    title: "Unknown PARAMETER name",
    help: "Use a supported Ollama runtime parameter name.",
  },
  MF102: {
    id: "MF102",
    defaultSeverity: "error",
    category: "parameter",
    title: "Invalid PARAMETER value type",
    help: "Provide an integer, float, boolean, or string matching the parameter specification.",
  },
  MF103: {
    id: "MF103",
    defaultSeverity: "warning",
    category: "parameter",
    title: "PARAMETER value out of recommended range",
    help: "Check parameter bounds to avoid silent clamping or unstable generation.",
  },
  MF104: {
    id: "MF104",
    defaultSeverity: "warning",
    category: "parameter",
    title: "Duplicate PARAMETER key",
    help: "Only PARAMETER stop may be specified multiple times; other duplicates silently overwrite prior values.",
  },
  MF105: {
    id: "MF105",
    defaultSeverity: "error",
    category: "policy",
    title: "Context window exceeds policy budget",
    help: "PARAMETER num_ctx exceeds the configured --max-ctx limit.",
  },
  MF201: {
    id: "MF201",
    defaultSeverity: "error",
    category: "template",
    title: "Malformed Go TEMPLATE syntax",
    help: "Fix unbalanced {{ / }} delimiters or unclosed if/range/with/define blocks.",
  },
  MF202: {
    id: "MF202",
    defaultSeverity: "warning",
    category: "template",
    title: "Unknown TEMPLATE variable",
    help: "Verify template field names against Ollama's Go template context (.System, .Prompt, .Response, .Messages, .Tools, etc.).",
  },
  MF203: {
    id: "MF203",
    defaultSeverity: "warning",
    category: "template",
    title: "Chat stop delimiter in TEMPLATE without PARAMETER stop",
    help: "Add matching PARAMETER stop entries for special end-of-turn tokens to prevent runaway generation.",
  },
  MF204: {
    id: "MF204",
    defaultSeverity: "warning",
    category: "template",
    title: "TEMPLATE omits user input variable",
    help: "Custom templates should reference .Prompt or .Messages so user input reaches the model.",
  },
  MF301: {
    id: "MF301",
    defaultSeverity: "error",
    category: "security",
    title: "Hardcoded secret or credential detected",
    help: "Remove API keys, tokens, or private keys from Modelfiles before committing.",
  },
  MF302: {
    id: "MF302",
    defaultSeverity: "error",
    category: "security",
    title: "Invisible or BiDi Unicode trojan character detected",
    help: "Remove zero-width, BiDi override, or Unicode tag characters that can hide prompt-injection payloads.",
  },
  MF303: {
    id: "MF303",
    defaultSeverity: "warning",
    category: "security",
    title: "Suspicious prompt-injection or override phrase",
    help: "Review SYSTEM/MESSAGE instructions for prompt override or exfiltration directives.",
  },
  MF304: {
    id: "MF304",
    defaultSeverity: "warning",
    category: "portability",
    title: "Non-portable or unsafe local file path",
    help: "Avoid absolute host paths or parent directory traversal (..) in FROM or ADAPTER.",
  },
  MF305: {
    id: "MF305",
    defaultSeverity: "warning",
    category: "portability",
    title: "Unpinned model tag in FROM",
    help: "Pin an explicit model tag (e.g., llama3.2:3b-instruct-q4_K_M) instead of :latest or no tag for reproducible builds.",
  },
  MF306: {
    id: "MF306",
    defaultSeverity: "error",
    category: "policy",
    title: "SYSTEM prompt exceeds token budget",
    help: "Reduce SYSTEM prompt length to stay within --max-system-tokens.",
  },
});

export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = new Array(b.length + 1);
  const curr = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

export function suggestClosest(input, candidates, maxDistance = 3) {
  const lower = input.toLowerCase();
  let best = null;
  let bestDist = maxDistance + 1;
  for (const cand of candidates) {
    const dist = levenshtein(lower, cand.toLowerCase());
    if (dist < bestDist) {
      bestDist = dist;
      best = cand;
    }
  }
  return best;
}

export function estimateTokens(text) {
  if (!text) return 0;
  // Deterministic UTF-8 byte/word hybrid estimator (no external tokenizer required).
  const bytes = Buffer.byteLength(text, "utf8");
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.ceil(Math.max(bytes / 4, words * 1.3)));
}
