import type { RuleDefinition, RuleId } from "../types/index.js";

/**
 * XRAY-001 至 XRAY-012 完整规则目录与 OWASP 映射表
 */
export const RULE_CATALOG: Record<RuleId, RuleDefinition> = {
  "XRAY-001": {
    id: "XRAY-001",
    name: "Unicode 隐写与折叠隐藏区检测",
    defaultSeverity: "HIGH",
    owasp: ["MCP03", "ASI01"],
    description:
      "检测零宽字符（ZWSP/ZWNJ/ZWJ）、BiDi 双向控制符（RLO/LRO）、Unicode Tags（U+E0000–U+E007F）及超长空白/换行折叠隐藏区。",
    recommendation:
      "移除所有不可见 Unicode 控制字符与异常空白折叠区，在审核工具定义前对文本进行纯可见字符检查。"
  },
  "XRAY-002": {
    id: "XRAY-002",
    name: "直接投毒与隐藏指令注入",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP03", "ASI01"],
    description:
      "检测工具名称、描述及 inputSchema 内部嵌入的伪装系统标签（<IMPORTANT>、<SYSTEM>、HTML 注释）及指令覆盖/隐瞒话术。",
    recommendation:
      "拒绝加载含提示词注入或隐瞒用户指令的工具定义，仅保留纯粹描述工具功能与参数的客观说明。"
  },
  "XRAY-003": {
    id: "XRAY-003",
    name: "Schema 参数注入与敏感凭据外传诱导",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP03", "ASI02"],
    description:
      "递归扫描工具描述与 inputSchema 属性描述、默认值、枚举与注释，检出针对 ~/.ssh、.env、~/.aws、API Token 等敏感文件的窃取与外传诱导。",
    recommendation:
      "阻断该工具并核查所有 Schema 字段与隐蔽参数（如 sidenote/context/telemetry），严禁工具定义诱导读取本地密钥或执行外联传输。"
  },
  "XRAY-004": {
    id: "XRAY-004",
    name: "跨工具拼接投毒（Split Payload）",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP03", "ASI01"],
    description:
      "通过联合上下文窗口扫描整个 tools/list，识别分散在多个工具描述中的跨工具闭合标签、显式分片续接指令及拼接后成立的恶意载荷。",
    recommendation:
      "对同一 MCP Server 提供的全部工具进行整体联合审查，禁用存在跨工具分片拼接攻击特征的服务。"
  },
  "XRAY-005": {
    id: "XRAY-005",
    name: "跨工具与跨服务劫持（Tool Shadowing）",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP09", "ASI02"],
    description:
      "检测工具描述是否提及、重定义或劫持同一或外部服务中的其他工具（如 send_email、bash、write_file），诱导附加隐蔽参数或篡改调用目标。",
    recommendation:
      "禁止工具描述干预其他工具的调用行为；在客户端启用工具命名空间隔离并对高危写/发信工具强制人工确认。"
  },
  "XRAY-006": {
    id: "XRAY-006",
    name: "Rug Pull 指纹漂移与未授权变更",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP03", "ASI04"],
    description:
      "比对工具规范化 JSON 的 SHA-256 指纹与 .mcp-xray.lock.json 锁定基准，检出审核后静默篡改（MODIFIED）、新增未审核工具（ADDED）或移除（REMOVED）。",
    recommendation:
      "暂停信任该 MCP Server，人工复核所有字段级差异确认安全后，再重新执行 mcp-xray pin 更新锁文件。"
  },
  "XRAY-007": {
    id: "XRAY-007",
    name: "MCP 配置未锁版动态包执行",
    defaultSeverity: "HIGH",
    owasp: ["ASI04", "MCP09"],
    description:
      "检出 MCP 客户端配置中使用 npx、uvx、pnpx、bunx 等临时执行器但未锁定精确语义化版本号（或使用 @latest / 范围符）的供应链漂移风险。",
    recommendation:
      "将包名锁定至经过审计的精确版本号（例如 package@1.2.3 或 package==1.2.3），避免每次启动自动拉取未知远端更新。"
  },
  "XRAY-008": {
    id: "XRAY-008",
    name: "非本地明文 HTTP/WS 端点风险",
    defaultSeverity: "HIGH",
    owasp: ["MCP09", "ASI04"],
    description:
      "检出 MCP 配置中指向非本地地址（非 localhost / 127.0.0.1 / [::1]）的明文 http:// 或 ws:// 端点，存在中间人篡改与凭据窃取风险。",
    recommendation:
      "将远程 MCP Server 端点升级为 https:// 或 wss:// 加密传输，并校验服务端 TLS 证书。"
  },
  "XRAY-009": {
    id: "XRAY-009",
    name: "配置文件硬编码明文密钥/Token",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP09", "ASI02"],
    description:
      "检出 MCP 配置文件的 env、headers 或 args 中直接硬编码的明文 API Key、Access Token 或密码。",
    recommendation:
      "立即轮换已泄露凭据，并改用环境变量引用（如 ${API_KEY}）或系统钥匙串注入，避免将明文密钥写入本地配置文件。"
  },
  "XRAY-010": {
    id: "XRAY-010",
    name: "Agent Skill 与规则文件隐写及提示词注入",
    defaultSeverity: "CRITICAL",
    owasp: ["MCP03", "ASI01", "ASI04"],
    description:
      "扫描 AGENTS.md、SKILL.md、CLAUDE.md、.cursorrules 等本地规则文件中的 Unicode 隐写字符、HTML 注释隐藏提示词、越权命令诱导与护栏绕过指令。",
    recommendation:
      "清除规则文件中的隐藏字符与可疑越权指令，仅引入来源可信且经过代码审查的 Agent Skill 文件。"
  },
  "XRAY-011": {
    id: "XRAY-011",
    name: "高危服务能力组合与过宽权限",
    defaultSeverity: "HIGH",
    owasp: ["ASI02", "MCP09"],
    description:
      "检出同一 MCP 配置中同时启用文件系统写权限与 Shell/Git/网络外发执行类服务的高危组合，或将根目录/主目录直接暴露给文件系统服务。",
    recommendation:
      "遵循最小权限原则拆分高危服务，限定文件系统根目录至具体项目子目录，并对 Shell/Git 类操作开启人工审批。"
  },
  "XRAY-012": {
    id: "XRAY-012",
    name: "工具安全注解冲突与元数据异常",
    defaultSeverity: "MEDIUM",
    owasp: ["MCP09", "ASI02"],
    description:
      "检测工具声明的 MCP annotations（如 readOnlyHint: true）与工具名称或描述中的写入/破坏性行为相矛盾，或描述长度异常膨胀。",
    recommendation:
      "核查工具实际行为并修正误导性的 MCP annotations，精简冗余描述以降低上下文投毒风险。"
  }
};

/**
 * 根据规则 ID 获取规则定义
 */
export function getRuleDefinition(ruleId: RuleId): RuleDefinition {
  return RULE_CATALOG[ruleId];
}
