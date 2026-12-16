# modelfile-gate

**Zero-dependency CLI, library, and GitHub Action to lint Ollama `Modelfile`s for syntax, parameters, Go templates, hardcoded secrets, invisible Unicode smuggling, and CI policy.**

Runs 100% offline on Node.js 18+ with zero runtime dependencies, zero API keys, and zero external tokenizers.

## Why `modelfile-gate`?

Broken `Modelfile`s fail silently or late in production: a typo in `PARAMETER` is ignored, a missing `PARAMETER stop "<|im_end|>"` causes infinite generation loops, an unclosed Go `TEMPLATE` block breaks `ollama create`, an absolute local path (`/Users/alice/model.gguf`) breaks teammates' CI, and a leaked API key or BiDi Unicode trojan inside `SYSTEM` ships straight into model configs.

`modelfile-gate` catches all 21 classes of issues locally or in Pull Requests—with native GitHub Actions annotations, SARIF 2.1.0 for GitHub Code Scanning, and structural `diff` reports.

## Quickstart

Run directly from GitHub without installing any third-party registry package (requires Node.js 18+):

```bash
npx github:sniplayergamer-hash/modelfile-gate ./Modelfile
```

Or clone and run locally:

```bash
git clone https://github.com/sniplayergamer-hash/modelfile-gate.git
cd modelfile-gate
node bin/modelfile-gate.mjs ./Modelfile
```

### Verified CLI Example

Given a flawed `Modelfile` piped via stdin:

```bash
npx github:sniplayergamer-hash/modelfile-gate - << 'EOF'
FROM qwen2.5
PARAMETER temprature 0.4
PARAMETER num_ctx 32768
SYSTEM "You are a helpful assistant. Use key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
TEMPLATE """{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}"""
EOF
```

Actual output (exit code `1`, raw secret never printed):

```text
FAIL <stdin> (3 errors, 2 warnings)
  [WARN] L1 MF305: Base model 'qwen2.5' has no explicit tag (defaults to :latest). Pin a specific tag for reproducible builds.
  [ERR ] L2 MF101: Unknown PARAMETER 'temprature'. Did you mean 'temperature'?
  [ERR ] L4 MF301: Potential OpenAI API Key detected in SYSTEM (sk-p*** (44 chars)). Remove hardcoded credentials.
  [ERR ] L5 MF201: Unclosed '{{ if }}' block in TEMPLATE (missing '{{ end }}').
  [WARN] L5 MF203: TEMPLATE uses '<|im_end|>' delimiter without a matching 'PARAMETER stop "<|im_end|>"' directive.
Summary: 1 file(s) checked, 3 error(s), 2 warning(s).
```

### Structural `diff` Between Modelfiles

Compare two revisions of a `Modelfile` in code review or CI (tracks `FROM` breaking changes, `PARAMETER` deltas, `stop` token changes, and estimated `SYSTEM` prompt token delta):

```bash
npx github:sniplayergamer-hash/modelfile-gate diff v1/Modelfile v2/Modelfile --format md
```

## GitHub Action

Drop `modelfile-gate` into any workflow as a native Node 20 Action (zero build step, zero Docker pull):

```yaml
name: Lint Ollama Modelfiles
on: [push, pull_request]

jobs:
  modelfile-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sniplayergamer-hash/modelfile-gate@main
        with:
          path: "."
          strict: "true"
          require-pinned-tag: "true"
          max-ctx: "16384"
          max-system-tokens: "2000"
          sarif-file: "modelfile-gate.sarif"
```

Outputs: `ok`, `files-checked`, `errors`, `warnings`. Automatically emits workflow-command-escaped `::error`/`::warning` annotations and writes a Markdown job summary to `GITHUB_STEP_SUMMARY`.

## CLI Reference

```text
modelfile-gate [lint] <file-or-dir...> [options]
modelfile-gate diff <old-modelfile> <new-modelfile> [--format text|json|md]
cat Modelfile | modelfile-gate -
```

| Flag | Description |
| :--- | :--- |
| `--format <fmt>` | `text` (default), `json`, `sarif` (2.1.0), `github`, or `md` |
| `--strict` | Fail (exit `1`) on warnings as well as errors |
| `--require-pinned-tag` | Elevate `MF305` (missing tag or `:latest`) to an error |
| `--max-ctx <N>` | Enforce maximum `PARAMETER num_ctx` budget (`MF105`) |
| `--max-system-tokens <N>` | Enforce maximum estimated `SYSTEM` prompt tokens (`MF306`) |
| `--ignore <IDs>` | Comma-separated rule IDs to suppress (unknown IDs exit `2`) |
| `-o, --output <path>` | Write report to a file instead of stdout |

Exit codes: `0` pass, `1` lint failure, `2` CLI/config/I/O error (binary file, >5 MiB file, unknown flag/rule).

## Rule Reference (21 Rules)

| Category | Rules | What is Checked |
| :--- | :--- | :--- |
| **Syntax** | `MF001`–`MF006` | Missing/multiple `FROM`, unknown instructions (with typo suggestion), unclosed `"` / `"""`, invalid `MESSAGE` role/empty body, duplicate `SYSTEM`/`TEMPLATE` |
| **Parameters** | `MF101`–`MF105` | Unknown `PARAMETER` (with typo suggestion), int/float/bool/string type checks, recommended bounds, duplicate non-`stop` keys, `--max-ctx` policy |
| **Go Templates** | `MF201`–`MF204` | Balanced `{{`/`}}` and `if`/`range`/`with`/`end` blocks, unknown `.Var` fields, chat delimiters (`<|im_end|>`, `<|eot_id|>`, `<end_of_turn>`, `</s>`) missing matching `PARAMETER stop`, missing `.Prompt`/`.Messages` |
| **Security & Policy** | `MF301`–`MF306` | Hardcoded secrets (redacted in all outputs), BiDi/zero-width/Unicode tag smuggling, prompt-injection/shell-pipe directives, host-absolute paths & `..` traversal, unpinned `:latest` tags, `--max-system-tokens` budget |

## Comparison With Existing Tools

| Feature | `modelfile-gate` | [ahnafnafee/modelfile-syntax](https://github.com/ahnafnafee/modelfile-syntax) | [technovangelist/OllamaModelFile-VSCodeExtension](https://github.com/technovangelist/OllamaModelFile-VSCodeExtension) |
| :--- | :---: | :---: | :---: |
| Interface | CLI + Library + GitHub Action | VSCode / VSCodium Extension | VSCode Extension |
| Zero runtime dependencies | Yes (Node 18+) | Yes (editor runtime) | Yes (editor runtime) |
| CI exit codes & SARIF 2.1.0 | Yes | No | No |
| Hardcoded secret & BiDi Unicode scan | Yes (redacted) | No | No |
| Template stop-token alignment check | Yes | No | No |
| Structural Modelfile `diff` | Yes | No | No |
| Editor syntax highlight & autocomplete | No | Yes | Yes |

## Programmatic API

```js
import { lintModelfile, diffModelfiles, formatLintResults } from "./src/index.mjs";

const report = lintModelfile("FROM llama3.2:3b\nPARAMETER temperature 0.2\n", {
  filePath: "Modelfile",
  strict: true,
});
console.log(report.ok); // true
```

## When to Use / When NOT to Use

**Use `modelfile-gate` when:**
- You store Ollama `Modelfile`s in Git and want deterministic CI checks, SARIF uploads, or PR annotations without spinning up Ollama or a GPU runner.
- You want to block hardcoded API keys, BiDi/invisible Unicode smuggling, unpinned `:latest` base models, or missing `PARAMETER stop` tokens before merge.
- You want a quick structural `diff` between two `Modelfile` versions.

**Do NOT use `modelfile-gate` when:**
- You want in-editor syntax highlighting, hover docs, and autocomplete while typing—use [ahnafnafee/modelfile-syntax](https://github.com/ahnafnafee/modelfile-syntax) in VSCode/VSCodium instead (they pair well together: editor linting locally, `modelfile-gate` in CI).
- You need to verify whether a remote Ollama registry tag actually exists on the network or benchmark live inference speed—`modelfile-gate` is intentionally 100% offline.

## License

MIT — see [LICENSE](LICENSE).
