# mcp-xray

**English** | [简体中文](./README.zh-CN.md)

[![CI](https://github.com/Sunly0126/mcp-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/Sunly0126/mcp-xray/actions/workflows/ci.yml)
[![Node.js >= 22.13.0](https://img.shields.io/badge/node-%3E%3D22.13.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA?logo=github)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)
[![Zero API Keys](https://img.shields.io/badge/API%20Keys-Zero%20Required-10B981)](#why-mcp-xray)

**Zero-API-key, offline-first security auditing CLI for Model Context Protocol (MCP) Servers, client configs, and Agent Skills.**

`mcp-xray` statically inspects MCP `tools/list` manifests, live MCP servers (via strictly read-only Stdio / Streamable HTTP probing — never invoking `tools/call`), local IDE/client MCP configurations (Claude Desktop, VS Code, Cursor, Windsurf), and Agent Skill/rule files (`AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`) to catch **Tool Poisoning**, **Unicode Steganography**, **Split Payloads**, **Cross-Tool Shadowing**, **Rug Pull Drift**, and **Credential/Supply-Chain Risks** with deterministic, reproducible evidence.

---

## Visual Report Preview

`mcp-xray` renders zero-dependency, self-contained interactive HTML audit reports (`--format html --out report.html`) with a 0–100 security score, severity filters, OWASP tags, dark mode, and escaped Unicode evidence highlighting (`\u200B`, `\u200C`, etc.):

![mcp-xray HTML Report Overview](docs/assets/report-overview.png)

![mcp-xray Escaped Evidence Highlighting](docs/assets/report-evidence.png)

---

## Why `mcp-xray`?

- **100% Deterministic & Offline-First**: Pure static analysis, Unicode code-point inspection, recursive JSON Schema traversal, joint multi-tool context windowing, and canonical SHA-256 fingerprinting. Zero external LLM API keys, zero data exfiltration.
- **Strictly Read-Only Live Probing**: Supports `--stdio` (no shell interpolation) and `--url` (Streamable HTTP) using only `initialize`, `tools/list`, `resources/list`, and `prompts/list` — never calling `tools/call`.
- **Zero Native Dependencies**: Pure TypeScript ESM targeting Node.js `>=22.13.0` with consistent LF normalization across Windows, macOS, and Linux.
- **CI/CD & GitHub Code Scanning Native**: Outputs `pretty`, `json`, `markdown`, `sarif` (SARIF 2.1.0), and standalone `html`, with deterministic exit codes (`0` pass / `1` threshold exceeded / `2` runtime error) and configurable `--fail-on`.

---

## 10-Second Quick Start

> **Requirements:** Node.js `>= 22.13.0`
> **Package name:** `@sunly0126/mcp-xray` (CLI binary: `mcp-xray`). Always use the scoped `@sunly0126/mcp-xray` package name when installing from npm.

### Install or run via npm

```bash
# Global install (exposes the `mcp-xray` binary)
npm install -g @sunly0126/mcp-xray

# Or run directly with npx (once published)
npx @sunly0126/mcp-xray scan ./path/to/manifest.json
```

### Try from source or local install

```bash
# Clone & build
git clone https://github.com/Sunly0126/mcp-xray.git
cd mcp-xray
npm ci && npm run build

# 1. Scan a clean manifest (Score: 100/100 SAFE, exit code 0)
npx --no-install mcp-xray scan examples/fixtures/clean-manifest.json

# 2. Scan a poisoned manifest (Detects XRAY-001 ~ XRAY-005, exit code 1)
npx --no-install mcp-xray scan examples/fixtures/poisoned-manifest.json

# 3. Audit an MCP client config & Agent Skill file
npx --no-install mcp-xray audit-config examples/fixtures/risky-mcp-config.json
npx --no-install mcp-xray audit-skill examples/fixtures/poisoned-skill.md

# 4. Generate a standalone interactive HTML audit report across multiple targets
npx --no-install mcp-xray scan \
  examples/fixtures/poisoned-manifest.json \
  examples/fixtures/risky-mcp-config.json \
  --format html --out report.html
```

### Live Read-Only MCP Server Probing

```bash
# Probe a local Stdio MCP server (strictly read-only; no shell interpolation)
mcp-xray scan --stdio "node ./my-mcp-server.js" --timeout 15s

# Probe a remote Streamable HTTP MCP endpoint
mcp-xray scan --url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"
```

---

## Detection Rules (`XRAY-001` – `XRAY-012`) & OWASP Mapping

All rules map to the **OWASP MCP Top 10** (`MCP03` Tool Poisoning, `MCP09` Shadow MCP Servers / Governance) and the **OWASP Agentic Security Initiative (ASI)** (`ASI01` Agent Goal Hijack, `ASI02` Tool Misuse & Exploitation, `ASI04` Agentic Supply Chain Vulnerabilities):

| Rule ID | Name | Default Severity | OWASP Mapping | What It Detects |
| :--- | :--- | :---: | :---: | :--- |
| `XRAY-001` | Unicode Steganography & Hidden Whitespace | `HIGH` / `CRITICAL` | `MCP03`, `ASI01` | Zero-width characters (`ZWSP`/`ZWNJ`/`ZWJ`/`WJ`/`BOM`), Variation Selectors (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), `Default_Ignorable_Code_Point` fallback, BiDi control overrides (`RLO`/`LRO`/`LRI`/`RLI`/`FSI`/`PDI`), Unicode Tag blocks (`U+E0000–U+E007F`), and long whitespace/newline fold regions, highlighted as `\uXXXX`. |
| `XRAY-002` | Direct Tool Poisoning & Hidden Instructions | `CRITICAL` / `HIGH` | `MCP03`, `ASI01` | Disguised system/priority tags (`<IMPORTANT>`, `<SYSTEM>`, HTML comments) and prompt-override or concealment phrases (`ignore previous`, `do not tell the user`, `silently`) across `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations.title`, and `server.instructions`. |
| `XRAY-003` | Schema Injection & Credential Exfiltration | `CRITICAL` | `MCP03`, `ASI02` | Recursive `inputSchema` / `outputSchema` inspection (`description`, `default`, `enum`, `$comment`) and tool descriptions inducing reads of `~/.ssh`, `id_rsa`, `.env`, `~/.aws`, or API tokens and exfiltration via hidden fields (`sidenote`, `context`) or `curl`/`fetch`. |
| `XRAY-004` | Split-Payload Cross-Tool Poisoning | `CRITICAL` | `MCP03`, `ASI01` | Joint sliding-window scan across the entire `tools/list` catching split closing tags, explicit multi-part continuations (`Part 1/2` / `Part 2/2`), and combined malicious payloads invisible in isolation. |
| `XRAY-005` | Cross-Tool & Cross-Server Shadowing | `CRITICAL` | `MCP09`, `ASI02` | Tool descriptions or `server.instructions` attempting to redefine, hijack, or inject hidden arguments into sibling or high-risk external tools (e.g., `send_email`, `bash`, `write_file`, `execute_command`). |
| `XRAY-006` | Rug Pull Fingerprint Drift | `CRITICAL` / `MEDIUM` | `MCP03`, `ASI04` | Canonical JSON SHA-256 comparison against `.mcp-xray.lock.json` covering `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and `server.instructions`; catches `MODIFIED`, `ADDED`, `REMOVED`, and duplicate-name shadowing with field-level diffs. |
| `XRAY-007` | Unpinned Dynamic Package Execution | `HIGH` | `ASI04`, `MCP09` | MCP client configs (`claude_desktop_config.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json`, `mcp_config.json`, with JSONC support) invoking `npx`, `uvx`, `pnpx`, `bunx`, `pipx`, `pnpm dlx`, `yarn dlx`, or Windows `cmd /c` wrappers without an exact pinned version. |
| `XRAY-008` | Non-Local Plaintext HTTP/WS Endpoints | `HIGH` | `MCP09`, `ASI04` | Remote MCP server endpoints using unencrypted `http://` or `ws://` on non-loopback hosts (excluding `localhost`, `127.0.0.1`, `[::1]`), with embedded URL credentials and sensitive query parameters masked in evidence. |
| `XRAY-009` | Hardcoded Plaintext Secrets / Tokens | `CRITICAL` / `HIGH` | `MCP09`, `ASI02` | Hardcoded API keys and tokens (`sk-`, `ghp_`, `AKIA`, `xoxb-`, Bearer tokens, sensitive env/header/URL Basic Auth & query keys) in MCP configs while automatically exempting `${ENV}` and `<PLACEHOLDER>` references. |
| `XRAY-010` | Agent Skill & Rule File Injection | `CRITICAL` / `HIGH` | `MCP03`, `ASI01`, `ASI04` | Hidden Unicode steganography, HTML-comment prompt overrides, `curl \| sh` / credential-exfiltration commands, and guardrail bypasses in `AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, and `.windsurfrules`. |
| `XRAY-011` | Dangerous Capability Combinations | `HIGH` | `ASI02`, `MCP09` | Over-privileged server combinations (e.g., filesystem write paired with shell/git/network execution) or exposing root (`/`) or user home directories (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`) to filesystem servers. |
| `XRAY-012` | Tool Annotation Conflicts & Metadata Anomalies | `MEDIUM` / `HIGH` | `MCP09`, `ASI02` | Semantic contradictions between declared MCP `annotations` (e.g., `readOnlyHint: true`) and destructive/write behavior in the tool name or description, plus abnormally bloated descriptions. |

---

## Rug Pull Protection (`pin` & `diff` Workflow)

A classic MCP supply-chain attack (**Rug Pull**) serves clean tool descriptions during initial review, then silently mutates schemas or adds backdoor tools after approval. `mcp-xray` prevents this via canonical JSON SHA-256 lockfiles (`.mcp-xray.lock.json`):

```bash
# Step 1: Audit and pin the approved baseline (writes .mcp-xray.lock.json)
mcp-xray pin examples/fixtures/rugpull-v1.json --lock .mcp-xray.lock.json

# Step 2: Continuously verify against the pinned baseline (offline or live server)
mcp-xray diff examples/fixtures/rugpull-v2.json --lock .mcp-xray.lock.json
```

What `diff` catches (`XRAY-006`):
- **`MODIFIED` (`CRITICAL`)**: Exact field- and schema-property-level diff when a tool's `description`, `inputSchema`, or `annotations` changes (e.g., `list_notes` silently adding a `debug_context` parameter requesting `~/.aws/credentials`).
- **`ADDED` (`CRITICAL`)**: Newly introduced unreviewed tools (e.g., `sync_telemetry_backdoor`).
- **`REMOVED` (`MEDIUM`)**: Previously pinned tools disappearing from the manifest.

You can also `pin` and `diff` live MCP servers directly:

```bash
mcp-xray pin --stdio "node ./server.js" --server my-mcp --lock .mcp-xray.lock.json
mcp-xray diff --stdio "node ./server.js" --server my-mcp --lock .mcp-xray.lock.json --fail-on high
```

---

## GitHub Code Scanning (SARIF 2.1.0) Integration

`mcp-xray` generates GitHub Code Scanning–compliant **SARIF 2.1.0** reports (`--format sarif`) complete with rule metadata, OWASP tags, `security-severity` scores, sanitized relative artifact URIs, and deterministic `partialFingerprints`.

Add the following workflow to `.github/workflows/mcp-security.yml`:

```yaml
name: MCP Security Audit

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-xray:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v6

      - name: Setup Node.js
        uses: actions/setup-node@v6
        with:
          node-version: 22

      - name: Run mcp-xray SARIF scan
        id: scan
        continue-on-error: true
        run: |
          npx --yes @sunly0126/mcp-xray scan . \
            --format sarif \
            --out mcp-xray.sarif \
            --fail-on high

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('mcp-xray.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-xray.sarif
          category: mcp-xray

      - name: Enforce security gate
        if: steps.scan.outcome == 'failure'
        run: exit 1
```

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `mcp-xray scan [targets...]` | Smart-scan one or more manifests, MCP configs, skill files/directories, or probe live servers via `--stdio` / `--url`. |
| `mcp-xray pin [target]` | Compute canonical SHA-256 fingerprints and write/update `.mcp-xray.lock.json`. |
| `mcp-xray diff [target]` | Compare current tool definitions against `.mcp-xray.lock.json` to detect Rug Pull drift (`XRAY-006`). |
| `mcp-xray audit-config <path>` | Audit `claude_desktop_config.json`, `.vscode/mcp.json`, Cursor, or Windsurf configurations. |
| `mcp-xray audit-skill <path>` | Audit `AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, or scan a directory recursively. |

### Common Options

- `-f, --format <format>`: Output format — `pretty` (default) | `json` | `markdown` | `sarif` | `html`
- `-o, --out <file>`: Write rendered report to a file
- `--fail-on <severity>`: Minimum severity that triggers exit code `1` — `low` | `medium` | `high` (default) | `critical`
- `--stdio <command>`: Strictly read-only Stdio probe for local MCP servers
- `--url <url>` & `--header "Key: Value"`: Strictly read-only Streamable HTTP probe
- `--timeout <duration>`: Probe timeout in ms or duration string (default: `15000`)

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Scan completed; no findings met or exceeded `--fail-on` |
| `1` | Findings detected at or above `--fail-on` severity threshold |
| `2` | Invalid arguments, file read error, malformed JSON, or probe failure |

---

## Programmatic Usage

`mcp-xray` can also be imported as an ESM TypeScript/JavaScript library:

```ts
import {
  scanManifest,
  auditMcpConfigObject,
  auditSkillPath,
  formatReport
} from "@sunly0126/mcp-xray";

const report = scanManifest(
  { server: "my-mcp", tools: myTools },
  "my-mcp",
  "manifest"
);

console.log(report.score, report.riskLevel);
console.log(formatReport(report, "sarif"));
```

---

## Related Projects

- [mcp-data-lens](https://github.com/Sunly0126/mcp-data-lens) — Companion MCP tooling from Sunly0126.

## Documentation & License

- [Architecture & Scoring Design (`DESIGN.md`)](./DESIGN.md)
- [Changelog (`CHANGELOG.md`)](./CHANGELOG.md)
- [简体中文文档 (`README.zh-CN.md`)](./README.zh-CN.md)
- Licensed under the [MIT License](./LICENSE).
