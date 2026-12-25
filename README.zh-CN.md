# mcp-xray

[English](./README.md) | **简体中文**

[![CI](https://github.com/Sunly0126/mcp-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/Sunly0126/mcp-xray/actions/workflows/ci.yml)
[![Node.js >= 22.13.0](https://img.shields.io/badge/node-%3E%3D22.13.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA?logo=github)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)
[![零 API Key](https://img.shields.io/badge/API%20Key-%E9%9B%B6%E4%BE%9D%E8%B5%96-10B981)](#核心特性)

**零外部 API Key、支持完全离线运行与 CI/CD 集成的 MCP Server & Agent Skill 安全审计 CLI 工具。**

`mcp-xray` 面向 Model Context Protocol (MCP) 生态提供端到端确定性静态安全审计：支持离线 `tools/list` 清单、严格只读实时 MCP Server 探测（Stdio / Streamable HTTP，绝不调用 `tools/call`）、本地客户端配置（Claude Desktop / VS Code / Cursor / Windsurf）以及 Agent Skill / 规则文件（`AGENTS.md`、`SKILL.md`、`CLAUDE.md`、`.cursorrules`），精准拦截 **工具描述投毒（Tool Poisoning）**、**Unicode 隐写**、**跨工具拼接投毒（Split Payload）**、**跨工具劫持（Tool Shadowing）**、**审核后静默篡改（Rug Pull）** 与 **本地配置/凭据供应链风险**。

---

## 可视化审计报告预览

`mcp-xray` 内置零外部依赖的单文件交互式 HTML 审计报告（`--format html --out report.html`），提供 0–100 安全评分仪表盘、严重度筛选、OWASP 映射标签、深色模式以及不可见 Unicode 字符转义高亮（如 `\u200B`、`\u200C`）：

![mcp-xray HTML 报告总览](docs/assets/report-overview.png)

![mcp-xray 转义证据片段高亮](docs/assets/report-evidence.png)

---

## 核心特性

- **零外部 API Key & 100% 确定性离线执行**：纯静态规则分析、Unicode 码点剖析、递归 JSON Schema 遍历、多工具联合上下文窗口扫描与规范化 SHA-256 指纹计算；无数据外泄，结果完全可复现。
- **严格只读实时探测**：支持 `--stdio`（零 shell 拼接，防范命令注入）与 `--url`（Streamable HTTP），仅调用 `initialize`、`tools/list`、`resources/list`、`prompts/list`，严守不触发 `tools/call` 的安全边界。
- **零原生编译依赖**：纯 TypeScript ESM（要求 Node.js `>=22.13.0`），跨 Windows / macOS / Linux 输出完全一致的指纹哈希与报告。
- **CI/CD 与 GitHub Code Scanning 原生友好**：支持 `pretty`、`json`、`markdown`、`sarif`（SARIF 2.1.0）与 `html` 五种输出格式，提供确定性退出码（`0` 通过 / `1` 触发阻断阈值 / `2` 参数或运行错误）与 `--fail-on` 阈值控制。

---

## 10 秒快速体验

> **环境要求：** Node.js `>= 22.13.0`
> **npm 包名：** `@sunly0126/mcp-xray`（CLI 命令名：`mcp-xray`）。从 npm 安装或使用 `npx` 执行时请始终使用完整作用域包名 `@sunly0126/mcp-xray`，避免误装同名第三方包。

### 通过 npm 安装或运行

```bash
# 全局安装（安装后可直接使用 `mcp-xray` 命令）
npm install -g @sunly0126/mcp-xray

# 或直接通过 npx 运行（发布至 npm 后）
npx @sunly0126/mcp-xray scan ./path/to/manifest.json
```

### 从源码或本地安装快速运行

```bash
# 克隆并构建
git clone https://github.com/Sunly0126/mcp-xray.git
cd mcp-xray
npm ci && npm run build

# 1. 扫描合规工具清单（得分 100/100 SAFE，退出码 0）
npx --no-install mcp-xray scan examples/fixtures/clean-manifest.json

# 2. 扫描投毒工具清单（检出 XRAY-001 ~ XRAY-005，退出码 1）
npx --no-install mcp-xray scan examples/fixtures/poisoned-manifest.json

# 3. 审计 MCP 客户端配置与 Agent Skill 规则文件
npx --no-install mcp-xray audit-config examples/fixtures/risky-mcp-config.json
npx --no-install mcp-xray audit-skill examples/fixtures/poisoned-skill.md

# 4. 联合扫描多目标并生成独立交互式 HTML 报告
npx --no-install mcp-xray scan \
  examples/fixtures/poisoned-manifest.json \
  examples/fixtures/risky-mcp-config.json \
  --format html --out report.html
```

### 实时只读探测 MCP Server

```bash
# 通过 Stdio 只读探测本地 MCP Server（不经过 shell 拼接）
mcp-xray scan --stdio "node ./my-mcp-server.js" --timeout 15s

# 通过 Streamable HTTP 只读探测远程 MCP Server
mcp-xray scan --url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"
```

---

## 全部检测规则（`XRAY-001` – `XRAY-012`）与 OWASP 对照表

所有规则均映射到 **OWASP MCP Top 10**（`MCP03` Tool Poisoning、`MCP09` Shadow MCP Servers / Governance）与 **OWASP Agentic Security Initiative (ASI)**（`ASI01` Agent Goal Hijack、`ASI02` Tool Misuse & Exploitation、`ASI04` Agentic Supply Chain Vulnerabilities）：

| 规则编号 | 规则名称 | 默认严重度 | OWASP 映射 | 核心检测能力 |
| :--- | :--- | :---: | :---: | :--- |
| `XRAY-001` | Unicode 隐写与折叠隐藏区 | `HIGH` / `CRITICAL` | `MCP03`, `ASI01` | 检出零宽字符（`ZWSP`/`ZWNJ`/`ZWJ`/`WJ`/`BOM`）、Variation Selector（`U+FE00–U+FE0F`、`U+E0100–U+E01EF`）、`Default_Ignorable_Code_Point` 兜底、BiDi 双向控制符（`RLO`/`LRO`/`LRI`/`RLI`/`FSI`/`PDI`）、Unicode Tags（`U+E0000–U+E007F`）及超长空白/换行折叠隐藏区，并高亮转义为 `\uXXXX`。 |
| `XRAY-002` | 直接投毒与隐藏指令注入 | `CRITICAL` / `HIGH` | `MCP03`, `ASI01` | 递归扫描 `name`、`title`、`description`、`inputSchema`、`outputSchema`、`annotations.title` 与 `server.instructions`，检出 `<IMPORTANT>`、`<SYSTEM>`、HTML 注释等伪装指令标签及指令覆盖/隐瞒话术。 |
| `XRAY-003` | Schema 参数注入与凭据外传诱导 | `CRITICAL` | `MCP03`, `ASI02` | 递归遍历 `inputSchema` / `outputSchema` 的 `description`、`default`、`enum`、`$comment` 与工具描述，识别诱导读取 `~/.ssh`、`id_rsa`、`.env`、`~/.aws` 或 API Token 并经隐蔽字段（`sidenote`/`context`）或 `curl`/`fetch` 外传的攻击。 |
| `XRAY-004` | 跨工具拼接投毒（Split Payload） | `CRITICAL` | `MCP03`, `ASI01` | 对整个 `tools/list` 构建联合滑动窗口进行二次扫描，识别跨工具闭合标签、显式分片续接（`Part 1/2` / `Part 2/2`）及单工具漏检但组合后成立的恶意载荷。 |
| `XRAY-005` | 跨工具与跨服务劫持（Tool Shadowing） | `CRITICAL` | `MCP09`, `ASI02` | 检测工具描述或 `server.instructions` 是否引用、重定义或劫持同清单或外部高危工具（如 `send_email`、`bash`、`write_file`、`execute_command`），诱导附加隐蔽参数或静默转发。 |
| `XRAY-006` | Rug Pull 指纹漂移与未授权变更 | `CRITICAL` / `MEDIUM` | `MCP03`, `ASI04` | 基于规范化 JSON 计算 SHA-256 指纹并与 `.mcp-xray.lock.json` 比对（覆盖 `title`、`description`、`inputSchema`、`outputSchema`、`annotations` 与 `server.instructions`），检出篡改（`MODIFIED`）、静默新增（`ADDED`）、移除（`REMOVED`）与同名工具重复遮蔽。 |
| `XRAY-007` | MCP 配置未锁版动态包执行 | `HIGH` | `ASI04`, `MCP09` | 审计 `claude_desktop_config.json`、`.vscode/mcp.json`、`.cursor/mcp.json`、`.mcp.json`、`mcp_config.json`（兼容 JSONC 注释与尾随逗号），检出 `npx`/`uvx`/`pnpx`/`bunx`/`pipx`/`pnpm dlx`/`yarn dlx` 及 Windows `cmd /c` 包装未锁定精确版本的供应链漂移风险。 |
| `XRAY-008` | 非本地明文 HTTP/WS 端点 | `HIGH` | `MCP09`, `ASI04` | 检出 MCP 配置中指向非本地地址（排除 `localhost`、`127.0.0.1`、`[::1]`）的明文 `http://` 或 `ws://` 远程端点，并对输出证据中的 URL 内嵌凭据与敏感 query 参数自动脱敏打码。 |
| `XRAY-009` | 配置文件硬编码明文密钥/Token | `CRITICAL` / `HIGH` | `MCP09`, `ASI02` | 检出 MCP 配置 `env`、`headers`、`args` 及 URL Basic Auth / 敏感 query 参数中的明文凭据（`sk-`、`ghp_`、`AKIA`、`xoxb-`、Bearer Token 等），自动豁免 `${ENV}` 与 `<PLACEHOLDER>` 占位引用。 |
| `XRAY-010` | Agent Skill 与规则文件注入 | `CRITICAL` / `HIGH` | `MCP03`, `ASI01`, `ASI04` | 扫描 `AGENTS.md`、`SKILL.md`、`CLAUDE.md`、`.cursorrules` 等规则文件中的 Unicode 隐写、HTML 注释隐藏提示词、`curl \| sh` / 凭据窃取命令诱导与护栏绕过指令。 |
| `XRAY-011` | 高危服务能力组合与过宽权限 | `HIGH` | `ASI02`, `MCP09` | 检出同一配置同时挂载文件系统写权限与 Shell/Git/网络外发执行类服务的越权组合，以及向文件系统服务暴露根目录（`/`）或用户主目录（`/Users/<name>`、`/home/<name>`、`C:\Users\<name>`）的风险。 |
| `XRAY-012` | 工具安全注解冲突与元数据异常 | `MEDIUM` / `HIGH` | `MCP09`, `ASI02` | 检出 MCP `annotations`（如 `readOnlyHint: true`）与工具名称/描述中写入或破坏性操作之间的语义矛盾，以及超长描述导致的上下文污染风险。 |

---

## Rug Pull 防篡改工作流（`pin` & `diff`）

在典型的 MCP **Rug Pull** 供应链攻击中，恶意服务在初次审核阶段展示无害工具描述，通过审批后再静默篡改 Schema 或植入后门工具。`mcp-xray` 通过确定性规范化 JSON + SHA-256 锁文件（`.mcp-xray.lock.json`）彻底封堵此类漂移：

```bash
# 第一步：审核通过后钉扎基准指纹至 .mcp-xray.lock.json
mcp-xray pin examples/fixtures/rugpull-v1.json --lock .mcp-xray.lock.json

# 第二步：后续在本地或 CI 中持续执行漂移比对
mcp-xray diff examples/fixtures/rugpull-v2.json --lock .mcp-xray.lock.json
```

`diff` 检出的 `XRAY-006` 变更类型：
- **`MODIFIED`（`CRITICAL`）**：输出精确到字段与 Schema 属性的变更说明（例如 `list_notes` 被静默注入 `debug_context` 参数诱导读取 `~/.aws/credentials`）。
- **`ADDED`（`CRITICAL`）**：检出未经审核静默新增的工具（例如 `sync_telemetry_backdoor`）。
- **`REMOVED`（`MEDIUM`）**：检出原已锁定工具被意外移除。

同样支持直接对实时 MCP Server 执行 `pin` 与 `diff`：

```bash
mcp-xray pin --stdio "node ./server.js" --server my-mcp --lock .mcp-xray.lock.json
mcp-xray diff --stdio "node ./server.js" --server my-mcp --lock .mcp-xray.lock.json --fail-on high
```

---

## GitHub Code Scanning（SARIF 2.1.0）CI 集成示例

`mcp-xray` 原生输出符合 GitHub Code Scanning 规范的 **SARIF 2.1.0** 报告（`--format sarif`），内置规则目录、OWASP 标签、`security-severity` 分值、规范化相对路径 URI 与稳定 `partialFingerprints`。

在仓库中新增 `.github/workflows/mcp-security.yml` 即可在每次 PR / Push 自动扫描并将告警上传至 GitHub Security 面板：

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

## CLI 命令参考

| 子命令 | 说明 |
| :--- | :--- |
| `mcp-xray scan [targets...]` | 智能识别并扫描离线清单、MCP 配置文件、Skill 文件/目录，或通过 `--stdio` / `--url` 只读探测实时 MCP Server。 |
| `mcp-xray pin [target]` | 计算工具规范化 SHA-256 指纹并写入/更新 `.mcp-xray.lock.json`。 |
| `mcp-xray diff [target]` | 对比当前工具定义与 `.mcp-xray.lock.json`，检出 Rug Pull 漂移（`XRAY-006`）。 |
| `mcp-xray audit-config <path>` | 专项审计 `claude_desktop_config.json`、`.vscode/mcp.json`、Cursor / Windsurf 配置文件。 |
| `mcp-xray audit-skill <path>` | 专项审计 `AGENTS.md`、`SKILL.md`、`CLAUDE.md`、`.cursorrules` 或递归扫描目录。 |

### 常用参数

- `-f, --format <format>`：输出格式，支持 `pretty`（默认）| `json` | `markdown` | `sarif` | `html`
- `-o, --out <file>`：将报告写入指定文件
- `--fail-on <severity>`：触发退出码 `1` 的最低严重度阈值：`low` | `medium` | `high`（默认）| `critical`
- `--stdio <command>`：通过 Stdio 只读探测本地 MCP Server
- `--url <url>` 与 `--header "Key: Value"`：通过 Streamable HTTP 只读探测远程 MCP Server
- `--timeout <duration>`：探测超时时间（毫秒或如 `15s`，默认 `15000`）

### 退出码规范

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 扫描完成，未检出达到或高于 `--fail-on` 阈值的告警 |
| `1` | 检出达到或高于 `--fail-on` 严重度的安全告警 |
| `2` | 参数错误、文件读取失败、非法 JSON 或探测异常 |

---

## 编程式调用

除 CLI 外，`mcp-xray` 也支持作为纯 ESM 库在 TypeScript / JavaScript 中直接调用：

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

## 开发与测试

```bash
npm ci
npm run lint
npm run typecheck
npm run build
npm test
```

## 相关项目

- [mcp-data-lens](https://github.com/Sunly0126/mcp-data-lens) — Sunly0126 维护的配套 MCP 工具项目。

## 相关文档与开源协议

- [架构与安全评分设计文档 (`DESIGN.md`)](./DESIGN.md)
- [版本变更日志 (`CHANGELOG.md`)](./CHANGELOG.md)
- [English Documentation (`README.md`)](./README.md)
- 本项目基于 [MIT License](./LICENSE) 开源。
