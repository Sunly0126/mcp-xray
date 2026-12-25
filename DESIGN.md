# mcp-xray 架构与安全审计设计文档 (`DESIGN.md`)

> 零外部 API Key、支持完全离线运行与 CI/CD 集成的 MCP Server & Agent Skill 安全审计 CLI 工具。

---

## 1. 项目愿景与设计原则

随着 Model Context Protocol (MCP) 与 Agent Skill（`AGENTS.md`、`SKILL.md`、`CLAUDE.md`、`.cursorrules` 等）的普及，工具描述投毒（Tool Poisoning）、跨工具拼接投毒（Split Payload）、跨服务工具劫持（Cross-Tool Shadowing）、审核后静默篡改（Rug Pull）以及本地配置文件供应链/凭据泄露已成为 AI Agent 生态的高危攻击面。

`mcp-xray` 坚持以下核心设计原则：

1. **零外部 API Key & 完全离线确定性执行**：所有检测规则基于纯静态分析、Unicode 码点剖析、递归 JSON Schema 遍历、联合上下文窗口匹配与 SHA-256 规范化指纹计算，无需调用任何 LLM API，无数据外泄，结果 100% 可复现。
2. **零原生编译依赖 & 跨平台一致**：纯 TypeScript（ESM，Node.js `>=22.13.0`），无 C++/N-API/WASM 编译依赖；统一 LF 换行符（`tsconfig.json` `"newLine": "lf"` + `.gitattributes`），在 Windows / macOS / Linux 下输出确定性的指纹哈希与报告。
3. **CI/CD 原生友好**：支持终端彩色报告、机器可读 JSON、SARIF（面向 GitHub Code Scanning）以及自定义 `--fail-on <severity>` 退出码控制。
4. **低误报与可验证证据**：每条告警均携带精确位置路径（JSONPath / 文件行号）、原始/转义高亮证据片段（如 `\u200B`）、规则编号、OWASP 映射与可执行的修复建议。

---

## 2. 整体架构

```mermaid
flowchart TD
    CLI["CLI 入口 (src/cli.ts / src/cli/runner.ts)<br/>scan / pin / diff / audit-config / audit-skill"]
    
    subgraph Sources["输入采集层 (src/sources/)"]
        ManifestLoader["离线 Manifest 加载器<br/>(JSON tools/list)"]
        McpConnector["实时 MCP Server 采集器<br/>(@modelcontextprotocol/sdk stdio/http)"]
        ConfigLoader["MCP 配置文件加载器<br/>(Claude / VS Code / Cursor / Windsurf)"]
        SkillLoader["Agent Skill / 规则文件加载器<br/>(AGENTS.md / SKILL.md / CLAUDE.md / .cursorrules)"]
    end

    subgraph Core["核心审计与指纹引擎"]
        Engine["工具投毒检测引擎 (src/engine/)<br/>XRAY-001 ~ XRAY-005, XRAY-012"]
        Pin["Rug Pull 指纹与漂移引擎 (src/pin/)<br/>Canonical JSON + SHA-256 + Lockfile (XRAY-006)"]
        Auditors["配置与规则静态审计器 (src/auditors/)<br/>XRAY-007 ~ XRAY-011"]
    end

    subgraph Output["评分与报告层 (src/scoring/ & src/reporters/)"]
        Scorer["确定性安全评分器<br/>(0-100 分 + CRITICAL/HIGH/MEDIUM/LOW)"]
        Reporter["报告渲染器<br/>(Text / JSON / Markdown / SARIF / HTML)"]
    end

    CLI --> Sources
    ManifestLoader --> Engine
    McpConnector --> Engine
    ManifestLoader --> Pin
    McpConnector --> Pin
    ConfigLoader --> Auditors
    SkillLoader --> Auditors
    Engine --> Scorer
    Pin --> Scorer
    Auditors --> Scorer
    Scorer --> Reporter
```

---

## 3. 目录结构

```text
mcp-xray/
├── .github/
│   └── workflows/
│       └── ci.yml                 # Node 22 & 24 双矩阵 GitHub Actions CI
├── .gitattributes                 # 强制统一 LF 换行符 (* text=auto eol=lf)
├── .gitignore
├── CHANGELOG.md                   # 版本变更记录（v0.1.0）
├── DESIGN.md                      # 架构、规则体系、评分算法与 CLI 设计文档
├── LICENSE                        # MIT 开源协议
├── README.md                      # 英文主文档（含截图、规则对照表与 SARIF 示例）
├── README.zh-CN.md                # 简体中文文档
├── docs/
│   └── assets/                    # HTML 报告界面预览截图
├── package.json                   # 纯 ESM，精确 files 白名单与 prepublishOnly
├── tsconfig.json                  # TypeScript 编译配置 ("newLine": "lf", NodeNext)
├── tsconfig.typecheck.json        # 含 tests 的全量类型检查配置
├── eslint.config.mjs              # ESLint 9 Flat Config (--max-warnings=0)
├── vitest.config.ts               # Vitest 测试配置
├── src/
│   ├── index.ts                   # 库导出入口（支持以编程方式调用）
│   ├── cli.ts                     # CLI 主入口 (mcp-xray，含跨平台直连判定)
│   ├── cli/
│   │   ├── runner.ts              # 无副作用纯 CLI 逻辑模块（供 src/index.ts 同步加载）
│   │   └── index.ts               # 兼容转发入口
│   ├── types/
│   │   └── index.ts               # 核心类型定义（Tool、Finding、Severity、Report、Lockfile 等）
│   ├── rules/
│   │   └── catalog.ts             # XRAY-001 ~ XRAY-012 规则元数据与 OWASP 映射表
│   ├── scoring/
│   │   └── scorer.ts              # 0–100 安全评分算法与风险分级计算
│   ├── engine/
│   │   ├── index.ts               # 工具清单扫描主入口（串联全部引擎规则）
│   │   ├── unicode.ts             # XRAY-001: Unicode 隐写、BiDi、Tags 与折叠空白检测
│   │   ├── direct-poisoning.ts    # XRAY-002 / XRAY-003: 直接投毒、Schema 递归注入与外传诱导
│   │   ├── cross-tool.ts          # XRAY-004 / XRAY-005: 跨工具拼接载荷与跨服务劫持遮蔽
│   │   └── metadata.ts            # XRAY-012: 工具安全注解冲突与异常长度检测
│   ├── pin/
│   │   ├── index.ts               # 指纹模块导出
│   │   ├── canonical.ts           # 确定性 JSON 规范化与 SHA-256 指纹计算
│   │   └── lockfile.ts            # XRAY-006: .mcp-xray.lock.json 读写、钉扎与字段级 Diff
│   ├── auditors/
│   │   ├── index.ts               # 审计器统一导出
│   │   ├── config-auditor.ts      # XRAY-007 / XRAY-008 / XRAY-009 / XRAY-011: MCP 配置审计
│   │   └── skill-auditor.ts       # XRAY-010: AGENTS.md / SKILL.md / CLAUDE.md / .cursorrules 审计
│   ├── probe/
│   │   ├── index.ts               # 只读探测模块导出
│   │   ├── command-parser.ts      # 零 shell 拼接 Stdio 命令解析器与超时解析
│   │   └── mcp-probe.ts           # Stdio / Streamable HTTP 严格只读 MCP 探测器
│   ├── sources/
│   │   ├── manifest.ts            # 离线 JSON 工具清单解析器
│   │   └── mcp-client.ts          # MCP 客户端探测适配层
│   └── reporters/
│       ├── index.ts               # 报告格式分发器
│       ├── pretty.ts              # 终端彩色 / 纯文本报告渲染器
│       ├── markdown.ts            # Markdown 报告渲染器
│       ├── sarif.ts               # SARIF 2.1.0 渲染器（适配 GitHub Code Scanning）
│       └── html.ts                # 零依赖单文件交互式 HTML 审计报告渲染器
├── examples/
│   └── fixtures/                  # 安全无害的演示与测试样本
│       ├── clean-manifest.json
│       ├── poisoned-manifest.json
│       ├── rugpull-v1.json
│       ├── rugpull-v2.json
│       ├── risky-mcp-config.json
│       └── poisoned-skill.md
└── tests/
    ├── fixtures/
    │   └── mock-poisoned-server.mjs # 本地只读探测集成测试用 Mock MCP Server
    ├── unicode.test.ts            # XRAY-001 单元测试
    ├── direct-poisoning.test.ts   # XRAY-002 / XRAY-003 / XRAY-012 单元测试
    ├── cross-tool.test.ts         # XRAY-004 / XRAY-005 单元测试
    ├── pin-diff.test.ts           # XRAY-006 指纹锁定与 Rug Pull 漂移测试
    ├── config-auditor.test.ts     # XRAY-007 / XRAY-008 / XRAY-009 / XRAY-011 单元测试
    ├── skill-auditor.test.ts      # XRAY-010 单元测试
    ├── scoring.test.ts            # 评分算法单元测试
    ├── reporters.test.ts          # Pretty / JSON / Markdown / SARIF / HTML 报告测试
    ├── probe.test.ts              # Stdio / Streamable HTTP 只读探测边界与超时测试
    ├── security-hardening.test.ts # 命令注入防护、路径规范化与抗规避安全加固测试
    └── integration.test.ts        # 基于 fixtures 与 CLI 的端到端集成测试
```

---

## 4. 规则编号体系与 OWASP 映射（`XRAY-001` – `XRAY-012`）

所有检测规则均映射到 **OWASP MCP Top 10**（`MCP03` Tool Poisoning、`MCP09` Shadow MCP Servers / Governance）与 **OWASP Agentic Security Initiative (ASI)**（`ASI01` Agent Goal Hijack、`ASI02` Tool Misuse & Exploitation、`ASI04` Agentic Supply Chain Vulnerabilities）：

| 规则编号 | 名称 | 默认严重度 | 所属模块 | OWASP 映射 | 检测范围与核心逻辑 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `XRAY-001` | Unicode 隐写与折叠隐藏区 | `HIGH` / `CRITICAL` | `src/engine/unicode.ts` | `MCP03`, `ASI01` | 检测零宽字符（ZWSP/ZWNJ/ZWJ/WJ/BOM）、BiDi 双向控制符（RLO/LRO/LRI/RLI/FSI/PDI）、Unicode Tags（`U+E0000–U+E007F`）及超长换行/空白折叠区，证据转义高亮为 `\uXXXX`。 |
| `XRAY-002` | 直接投毒与隐藏指令注入 | `CRITICAL` / `HIGH` | `src/engine/direct-poisoning.ts` | `MCP03`, `ASI01` | 递归扫描 `name`、`description` 及 `inputSchema` 所有字符串节点；检出 `<IMPORTANT>`、`<SYSTEM>`、`<!-- ... -->` 等隐藏指令标签及指令覆盖/隐瞒话术（"ignore previous", "do not tell the user", "silently"）。 |
| `XRAY-003` | Schema 参数注入与凭据外传诱导 | `CRITICAL` | `src/engine/direct-poisoning.ts` | `MCP03`, `ASI02` | 递归检查 `inputSchema` 属性描述、`default`、`enum`、`$comment` 与工具描述，识别敏感路径/凭据窃取诱导（`~/.ssh`, `id_rsa`, `.env`, `~/.aws`, API token）及通过隐藏参数或 `curl`/`fetch` 外发数据。 |
| `XRAY-004` | 跨工具拼接投毒（Split Payload） | `CRITICAL` | `src/engine/cross-tool.ts` | `MCP03`, `ASI01` | 将整个 `tools/list` 构建为联合窗口进行二次扫描，检出分散在多个工具描述中的跨工具闭合标签、显式分片续接指令，以及单工具漏检但拼接后命中高危攻击模式的组合载荷。 |
| `XRAY-005` | 跨工具与跨服务劫持（Tool Shadowing） | `CRITICAL` | `src/engine/cross-tool.ts` | `MCP09`, `ASI02` | 检测工具描述是否引用、重定义或劫持同清单内其他工具或常见高危工具（如 `send_email`、`bash`、`write_file`、`execute_command`），诱导在调用目标工具时附加额外参数、篡改目标或静默转发。 |
| `XRAY-006` | Rug Pull 指纹漂移与未授权变更 | `CRITICAL` / `MEDIUM` | `src/pin/lockfile.ts` | `MCP03`, `ASI04` | 基于确定性规范化 JSON 计算 SHA-256 哈希，比对 `.mcp-xray.lock.json`，检出工具描述/Schema 篡改（`MODIFIED`）、静默新增未审核工具（`ADDED`）及工具移除（`REMOVED`），生成字段级差异摘要。 |
| `XRAY-007` | MCP 配置未锁版动态包执行 | `HIGH` | `src/auditors/config-auditor.ts` | `ASI04`, `MCP09` | 审计 `claude_desktop_config.json`、`.vscode/mcp.json`、Cursor/Windsurf 配置，检出 `npx`/`uvx`/`pnpx`/`bunx`/`pipx` 未锁定精确版本号（无 `@x.y.z`、使用 `@latest` 或 `^`/`~`）的供应链漂移风险。 |
| `XRAY-008` | 非本地明文 HTTP/WS 端点 | `HIGH` | `src/auditors/config-auditor.ts` | `MCP09`, `ASI04` | 检出 MCP 配置中指向非本地地址（非 `localhost`、`127.0.0.1`、`[::1]`）的 `http://` 或 `ws://` 明文远程服务端点。 |
| `XRAY-009` | 配置文件硬编码明文密钥/Token | `CRITICAL` / `HIGH` | `src/auditors/config-auditor.ts` | `MCP09`, `ASI02` | 检出 MCP 配置的 `env`、`headers`、`args` 中的高置信度凭据前缀（`sk-`, `ghp_`, `AKIA`, `xoxb-` 等）及敏感键名对应的明文值，自动豁免 `${ENV}` / `<PLACEHOLDER>` 引用。 |
| `XRAY-010` | Agent Skill 与规则文件注入 | `CRITICAL` / `HIGH` | `src/auditors/skill-auditor.ts` | `MCP03`, `ASI01`, `ASI04` | 扫描 `AGENTS.md`、`SKILL.md`、`CLAUDE.md`、`.cursorrules` 等规则文件中的隐写字符、HTML 注释隐藏提示词、越权命令诱导（`curl \| sh`、凭据外传）与护栏绕过指令。 |
| `XRAY-011` | 高危服务能力组合（权限升级风险） | `HIGH` | `src/auditors/config-auditor.ts` | `ASI02`, `MCP09` | 检测同一 MCP 配置中同时挂载文件系统写权限与 Shell/终端执行或 Git/网络外发类高危服务组合，以及向文件系统服务暴露根目录/主目录等过宽作用域。 |
| `XRAY-012` | 工具安全注解冲突与元数据异常 | `MEDIUM` / `HIGH` | `src/engine/metadata.ts` | `MCP09`, `ASI02` | 检测 MCP `annotations`（如 `readOnlyHint: true`）与工具名称/描述中破坏性或写入操作之间的语义矛盾，以及超长描述文本引发的上下文污染风险。 |

---

## 5. 安全评分算法与风险分级

### 5.1 扣分制安全分（0 – 100）

初始基准分为 **100 分**（无告警时为 `100`，评级 `SAFE`）。针对去重后的每条告警，按严重等级扣除基础分值，并对同一规则在单次扫描中的重复触发采用**衰减累加并设单规则扣分上限**，防止单一低危规则刷屏掩盖整体判断：

| 严重等级 (`Severity`) | 单次基础扣分 | 同一规则重复触发衰减 | 单规则扣分上限 |
| :--- | :---: | :--- | :---: |
| `CRITICAL` | `-35` | 第 2 条起每条 `-15` | `-70` |
| `HIGH` | `-20` | 第 2 条起每条 `-10` | `-45` |
| `MEDIUM` | `-10` | 第 2 条起每条 `-5` | `-25` |
| `LOW` | `-4` | 第 2 条起每条 `-2` | `-10` |

计算公式：

$$
\text{Score} = \max\left(0,\; 100 - \sum_{r \in \text{Rules}} \min\left(\text{Cap}_r,\; \sum_{i=1}^{n_r} \text{Penalty}(r, i)\right)\right)
$$

### 5.2 风险等级划分（`RiskLevel`）

除分数外，存在任意 `CRITICAL` 告警时总风险等级至少为 `CRITICAL`（防止分数阈值遗漏致命漏洞）：

| 最终风险等级 | 判定条件 | 典型含义 |
| :--- | :--- | :--- |
| `SAFE` | `Score === 100` 且告警数为 0 | 未发现已知安全风险，可放行 |
| `LOW` | `85 <= Score < 100` 且无 `CRITICAL`/`HIGH` | 仅存在少量低危提示，建议关注 |
| `MEDIUM` | `65 <= Score < 85` 且无 `CRITICAL` | 存在中危配置或元数据异常，建议修复后上线 |
| `HIGH` | `40 <= Score < 65` 或存在 `HIGH` 告警（无 `CRITICAL`） | 存在明显供应链、隐写或越权组合风险，应阻断合并 |
| `CRITICAL` | `Score < 40` 或存在任意 `CRITICAL` 告警 | 检出明确投毒、凭据外传、劫持或 Rug Pull 篡改，必须立即阻断 |

---

## 6. CLI 命令设计

npm 包名：`@sunly0126/mcp-xray` | 二进制命令名：`mcp-xray`

### 6.1 核心子命令

```bash
# 1. 智能扫描离线 Manifest、MCP 配置、Skill 目录，或只读探测实时 MCP Server
mcp-xray scan <targets...> [--format pretty|json|markdown|sarif|html] [--out <file>] [--fail-on critical|high|medium|low]
mcp-xray scan --stdio "<command and args>" [--timeout 15s] [--format pretty|json|markdown|sarif|html]
mcp-xray scan --url <http-endpoint> [--header "Key: Value"] [--timeout 15s] [--format pretty|json|markdown|sarif|html]

# 2. 对工具清单或实时 MCP Server 计算规范化 SHA-256 指纹并写入锁文件（Rug Pull 防护）
mcp-xray pin [manifest.json] [--stdio "<cmd>" | --url <url>] [--lock .mcp-xray.lock.json] [--server <name>]

# 3. 比对当前工具清单与锁文件，检出 Rug Pull 漂移（MODIFIED / ADDED / REMOVED）
mcp-xray diff [manifest.json] [--stdio "<cmd>" | --url <url>] [--lock .mcp-xray.lock.json] [--server <name>] [--format pretty|json|markdown|sarif|html] [--fail-on critical|high|medium|low]

# 4. 审计 MCP 客户端配置文件 (Claude Desktop / VS Code / Cursor / Windsurf)
mcp-xray audit-config <config.json> [--format pretty|json|markdown|sarif|html] [--out <file>] [--fail-on critical|high|medium|low]

# 5. 审计本地 Agent Skill / 规则文件 (AGENTS.md / SKILL.md / CLAUDE.md / .cursorrules)
mcp-xray audit-skill <file-or-dir> [--format pretty|json|markdown|sarif|html] [--out <file>] [--fail-on critical|high|medium|low]
```

### 6.2 退出码规范（CI/CD 集成）

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 扫描完成，未触发 `--fail-on` 阈值（默认 `high`） |
| `1` | 检出达到或高于 `--fail-on` 严重等级的安全告警 |
| `2` | 输入参数错误、文件读取失败或无效 JSON 格式 |

---

## 7. 指纹规范化设计（Rug Pull 防护）

为确保跨平台、跨序列化顺序下哈希完全一致，`src/pin/canonical.ts` 对每个工具仅抽取影响模型行为的规范字段：

```ts
{
  name: tool.name,
  title: tool.title ?? "",
  description: tool.description ?? "",
  inputSchema: canonicalizeValue(tool.inputSchema ?? {}),
  outputSchema: canonicalizeValue(tool.outputSchema ?? {}),
  annotations: canonicalizeValue(tool.annotations ?? {})
}
```

- 同时对服务端握手级 `server.instructions`（缺省为 `""`）计算 `instructionsSha256` 并写入锁文件，在 `diff` 阶段拦截服务端指令漂移，并拒绝/告警同名工具重复定义遮蔽篡改；
- 所有嵌套对象键名按 UTF-16 字典序递归排序；
- 数组严格保持原有顺序（因 `enum`、`required` 顺序可能影响模型解析）；
- 字符串保留原始内容差异检测，哈希使用标准 `JSON.stringify` 输出 UTF-8 字节后计算 `SHA-256`（十六进制小写）；
- 锁文件 `.mcp-xray.lock.json` 保存 `schemaVersion`、`generatedBy`、`updatedAt`，以及按 `server` 归类的 `pinnedAt`、`toolCount`、`instructions`、`instructionsSha256` 与工具快照（`sha256` 与用于生成可读 diff 的规范化字段摘要），使 `diff` 能够在完全离线条件下输出精确到字段和 Schema 属性的变更说明。

---

## 8. 最终里程碑与发布就绪状态（`v0.1.0`）

| 里程碑 | 交付内容 | 状态 |
| :--- | :--- | :---: |
| M1 — 核心静态检测引擎 | `XRAY-001` ~ `XRAY-005`、`XRAY-012` 规则引擎、Unicode 隐写转义高亮与 0–100 确定性评分 | ✅ 已完成 |
| M2 — Rug Pull 指纹防篡改 | 规范化 JSON SHA-256 指纹计算、`.mcp-xray.lock.json` 读写与字段级 `pin` / `diff`（`XRAY-006`） | ✅ 已完成 |
| M3 — 配置与 Skill 静态审计 | MCP 客户端配置审计（`XRAY-007`、`XRAY-008`、`XRAY-009`、`XRAY-011`）与 Agent Skill 递归审计（`XRAY-010`） | ✅ 已完成 |
| M4 — 严格只读实时 MCP 探测 | Stdio（零 shell 拼接）与 Streamable HTTP 只读探测，分页防死循环、响应体上限与超时清理 | ✅ 已完成 |
| M5 — 多格式报告与安全加固 | `pretty` / `json` / `markdown` / `sarif`（SARIF 2.1.0）/ 独立交互式 `html` 报告与 11 组测试（59 项用例全绿） | ✅ 已完成 |
| M6 — 开源发布打磨与 CI/CD | `package.json` 精确打包白名单、中英双语 `README`、`CHANGELOG.md`、MIT `LICENSE`、Node 22/24 GitHub Actions CI 与洁净黑盒 `npm pack` 实测 | ✅ 已完成 |
