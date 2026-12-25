# Changelog

All notable changes to `@sunly0126/mcp-xray` (CLI binary: `mcp-xray`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added

- **Core Static Detection Engine (`XRAY-001` – `XRAY-005`, `XRAY-012`)**:
  - `XRAY-001`: Unicode steganography detection for zero-width characters, BiDi overrides, Unicode Tags (`U+E0000–U+E007F`), and hidden whitespace/newline fold regions with escaped `\uXXXX` evidence snippets.
  - `XRAY-002`: Direct tool poisoning detection for hidden system/priority tags (`<IMPORTANT>`, `<SYSTEM>`, HTML comments) and prompt-override/concealment phrases across tool names, descriptions, and recursive `inputSchema` nodes.
  - `XRAY-003`: Schema parameter injection and credential exfiltration detection (`~/.ssh`, `id_rsa`, `.env`, `~/.aws`, API tokens, hidden fields, `curl`/`fetch`).
  - `XRAY-004`: Split-payload cross-tool poisoning detection via joint sliding-window inspection across `tools/list`.
  - `XRAY-005`: Cross-tool and cross-server shadowing detection targeting sensitive sibling or external tools (`send_email`, `bash`, `write_file`, etc.).
  - `XRAY-012`: MCP tool `annotations` conflict detection (`readOnlyHint: true` vs destructive/write behavior) and abnormal description length checks.
- **Rug Pull Fingerprint Pinning & Drift Detection (`XRAY-006`)**:
  - Canonical JSON normalization and deterministic SHA-256 lockfile management (`.mcp-xray.lock.json`) via `mcp-xray pin` and `mcp-xray diff`.
  - Field-level and Schema-property-level diff reporting for `MODIFIED`, `ADDED`, and `REMOVED` tools.
- **MCP Client Config & Agent Skill Auditors (`XRAY-007` – `XRAY-011`)**:
  - `audit-config` for Claude Desktop, VS Code, Cursor, and Windsurf configs covering unpinned `npx`/`uvx`/`pnpx`/`bunx` packages (`XRAY-007`), non-local plaintext `http://`/`ws://` endpoints (`XRAY-008`), hardcoded plaintext credentials (`XRAY-009`), and dangerous capability combinations (`XRAY-011`).
  - `audit-skill` for `AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, and recursive directory scans (`XRAY-010`).
- **Strictly Read-Only Live MCP Server Probing**:
  - Stdio (`--stdio`, shell-free argument parsing) and Streamable HTTP (`--url`, `--header`, `--timeout`) probing restricted to `initialize`, `tools/list`, `resources/list`, and `prompts/list` — never invoking `tools/call`.
  - Response size caps, pagination loop guards, and child process timeout cleanup.
- **Multi-Format Reporters & Deterministic Security Scoring**:
  - 0–100 deduplicated scoring model with per-rule diminishing penalties and `SAFE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` risk levels.
  - Output formats: `pretty` (ANSI terminal), `json`, `markdown`, `sarif` (SARIF 2.1.0 for GitHub Code Scanning), and standalone interactive `html`.
- **CLI, Packaging, CI & Documentation**:
  - Smart multi-target `scan`, `pin`, `diff`, `audit-config`, and `audit-skill` commands with CI exit codes (`0` / `1` / `2`) and `--fail-on`.
  - Bundled benign/poisoned demo fixtures under `examples/fixtures/`.
  - Bilingual documentation (`README.md` / `README.zh-CN.md`), architecture design (`DESIGN.md`), MIT `LICENSE`, and GitHub Actions CI matrix for Node.js 22 and 24.
