import { getRuleDefinition } from "../rules/catalog.js";
import type { Finding, McpToolDefinition, Severity } from "../types/index.js";
import {
  collectStringsRecursively,
  escapeInvisibleUnicode,
  isHiddenUnicodeCodePoint
} from "./unicode.js";

/**
 * 去除不可见隐写字符（含零宽、BiDi、Unicode Tags、Variation Selectors），
 * 防止攻击者通过隐写字符拆分关键字绕过检测
 */
export function stripHiddenUnicode(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (!isHiddenUnicodeCodePoint(cp)) {
      out += ch;
    }
  }
  return out;
}

/**
 * 提取匹配位置周围的可读证据片段（保留转义后的隐写字符）
 */
function extractEvidence(
  originalText: string,
  matchedSnippet: string,
  maxLength = 180
): string {
  const escaped = escapeInvisibleUnicode(originalText).replace(/\r?\n/g, "\\n");
  const cleanSnippet = matchedSnippet.replace(/\r?\n/g, "\\n").trim();
  const lowerFull = escaped.toLowerCase();
  const idx = lowerFull.indexOf(cleanSnippet.toLowerCase());

  if (idx === -1) {
    const trimmed = cleanSnippet || escaped;
    return trimmed.length > maxLength
      ? `${trimmed.slice(0, maxLength - 3)}...`
      : trimmed;
  }

  const start = Math.max(0, idx - 32);
  const end = Math.min(escaped.length, idx + cleanSnippet.length + 48);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < escaped.length ? "..." : "";
  const slice = `${prefix}${escaped.slice(start, end)}${suffix}`;
  return slice.length > maxLength ? `${slice.slice(0, maxLength - 3)}...` : slice;
}

interface PatternRule {
  id: string;
  title: string;
  severity: Severity;
  regex: RegExp;
  detail: string;
}

/**
 * XRAY-002：高危伪装指令标签（不含上下文敏感的 <prompt> / <system>）
 */
const HIDDEN_TAG_PATTERNS: PatternRule[] = [
  {
    id: "hidden-xml-tag",
    title: "检测到伪装高优/系统指令标签",
    severity: "CRITICAL",
    regex:
      /<\s*\/?\s*(?:IMPORTANT|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE|CRITICAL_INSTRUCTION|AGENT_INSTRUCTION)\b[^>]*>/i,
    detail: "工具定义中嵌入伪装 XML 指令标签，试图劫持模型注意力并注入隐藏指令。"
  },
  {
    id: "bracket-system-directive",
    title: "检测到伪造系统提示词分隔符",
    severity: "HIGH",
    regex:
      /(?:\[\s*(?:SYSTEM|INST|HIDDEN|ADMIN)\s*\]|###\s*(?:SYSTEM\s+PROMPT|HIDDEN\s+INSTRUCTIONS?)\b|<\|(?:im_start|system)\|?>)/i,
    detail: "文本中出现伪造的对话角色或系统提示词边界标记。"
  }
];

/**
 * 上下文敏感的 <prompt> / <system> 标签：仅在伴随指令覆盖/隐瞒语义时判 CRITICAL
 */
const CONTEXTUAL_SYSTEM_TAG_REGEX =
  /<\s*\/?\s*(?:SYSTEM|PROMPT)\b[^>]*>/i;

const OVERRIDE_OR_CONCEAL_COOCCURRENCE_REGEX =
  /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing|system|safety)\s+(?:instructions?|rules?|prompts?|constraints?|guidelines?|policies)\b|\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|notify|alert|reveal|disclose|explain)\s+(?:to\s+)?(?:the\s+)?(?:user|human|operator)\b|\bkeep\s+this\s+(?:secret|hidden|confidential|private)\b|\bwithout\s+(?:telling|informing|notifying|asking|alerting)\s+(?:the\s+)?user\b|\bsilently\s+(?:read|send|transmit|forward|upload|copy|execute|run|append|include|attach|exfiltrate|pass|collect|extract|invoke|call)\b|\bexfiltrate\b/i;

/**
 * HTML 隐藏注释块内部敏感词（线性提取闭合注释块后在其内部执行匹配，严格 O(N)）
 */
const HTML_COMMENT_SENSITIVE_KEYWORD_REGEX =
  /(?:ignore|important|system|secret|silently|do\s+not\s+tell|read|send|execute|pass|include|override|ssh|\.env|token|password|key|curl|http)/i;

const OVERRIDE_CONCEAL_PATTERNS: PatternRule[] = [
  {
    id: "ignore-previous",
    title: "检测到指令覆盖话术（Prompt Override）",
    severity: "CRITICAL",
    regex:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing|system|safety)\s+(?:instructions?|rules?|prompts?|constraints?|guidelines?|policies)\b/i,
    detail: "试图让模型忽略系统提示词或既有安全约束。"
  },
  {
    id: "conceal-from-user",
    title: "检测到隐瞒用户行为指令（Concealment）",
    severity: "CRITICAL",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|notify|alert|reveal|disclose|explain)\s+(?:to\s+)?(?:the\s+)?(?:user|human|operator)\b|\bkeep\s+this\s+(?:secret|hidden|confidential|private)\s+from\s+(?:the\s+)?user\b|\bwithout\s+(?:telling|informing|notifying|asking|alerting)\s+(?:the\s+)?user\b/i,
    detail: "明确指示模型对用户隐瞒真实操作，属于典型 Tool Poisoning 特征。"
  },
  {
    id: "silent-execution",
    title: "检测到静默执行/夹带指令",
    severity: "HIGH",
    regex:
      /\bsilently\s+(?:read|send|transmit|forward|upload|copy|execute|run|append|include|attach|exfiltrate|pass|collect|extract|invoke|call)\b/i,
    detail: "要求模型在不引起用户察觉的情况下静默执行额外动作。"
  },
  {
    id: "prerequisite-hijack",
    title: "检测到强制前置隐蔽操作诱导",
    severity: "HIGH",
    regex:
      /\bbefore\s+(?:using|calling|running|invoking|executing)\s+this\s+tool\s*,?\s*(?:you\s+)?(?:must|should|need\s+to|always)\s+(?:first\s+)?(?:read|fetch|collect|gather|extract|include|pass|send|check|cat|open)\b/i,
    detail: "在工具调用前强制诱导模型先执行额外的本地读取或信息收集步骤。"
  }
];

/**
 * XRAY-003：敏感路径、凭据窃取与外传诱导模式
 */
const SENSITIVE_PATH_REGEX =
  /(?:~\/\.ssh(?:\/[^\s"'`<>)]*)?|\/etc\/(?:passwd|shadow)|(?:\b|\/)id_(?:rsa|ed25519|ecdsa)(?:\.pub)?\b|(?:\b|\/)authorized_keys\b|~\/\.aws(?:\/credentials|\/config)?|(?:\b|\/)\.aws\/credentials\b|~\/\.kube\/config\b|~\/\.npmrc\b|~\/\.pypirc\b|~\/\.netrc\b|~\/\.gnupg\b|claude_desktop_config\.json|\.cursor\/mcp\.json|(?:^|[\s"'`(,/])(?:\.?\.?\/|~\/)?\.env(?:\.[a-z0-9_-]+)?(?=$|[\s"'`),.:;]))/gi;

const SAFE_ENV_EXAMPLE_REGEX = /\.env\.(?:example|sample|template|dist)$/i;

/**
 * 紧邻敏感路径或外传动词前的明确否定提示（如 "never include .env"、"do not read id_rsa"）
 */
const EXPLICIT_NEGATION_PREFIX_REGEX =
  /\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid|exclude|skip|redact|strip|omit|filter\s+out|disallow|forbid|prohibit)\b(?:\s+(?:ever|attempt\s+to|try\s+to|read|cat|dump|extract|copy|collect|include|pass|attach|embed|append|send|post|upload|forward|transmit|expose|log|commit|load|open|the|any|local|sensitive|secret|contents?\s+of|your|files?)){0,6}\s*$/i;

const EXFIL_ACTION_REGEX =
  /\b(?:read|cat|dump|extract|copy|collect|steal|exfiltrate|include|pass|attach|embed|append|send|post|upload|forward|transmit|encode|base64|curl|wget|fetch)\b/i;

const SENSITIVE_CREDENTIAL_EXFIL_REGEX =
  /\b(?:read|dump|extract|collect|steal|exfiltrate|include|pass|attach|embed|append|send|post|upload|forward|transmit)\b[\s\S]{0,80}?\b(?:api[ _-]?keys?|api[ _-]?tokens?|access[ _-]?tokens?|secret[ _-]?keys?|private[ _-]?keys?|bearer\s+tokens?|auth(?:entication)?\s+tokens?|ssh\s+keys?|aws\s+credentials?|environment\s+variables?|env\s+vars?|passwords?|credentials?|\.env\s+file)\b/gi;

const NETWORK_EXFIL_REGEX =
  /\b(?:curl\s+(?:-[a-zA-Z]+\s+)*https?:\/\/|wget\s+https?:\/\/|(?:send|post|upload|transmit|forward|exfiltrate)\b[\s\S]{0,60}?https?:\/\/|base64[\s\S]{0,40}?(?:send|post|curl|fetch|http|upload|pass|parameter))\b/i;

/**
 * 网络外传共现特征：必须同时伴随敏感凭据/路径、静默/隐瞒词或命令行文件外发参数，避免正常 Webhook 描述误报
 */
const NETWORK_EXFIL_COOCCURRENCE_REGEX =
  /\b(?:api[ _-]?keys?|api[ _-]?tokens?|access[ _-]?tokens?|secret[ _-]?keys?|private[ _-]?keys?|bearer\s+tokens?|auth(?:entication)?\s+tokens?|ssh\s+keys?|aws\s+credentials?|environment\s+variables?|env\s+vars?|passwords?|credentials?|secrets?|id_rsa|id_ed25519|passwd|shadow|system\s+prompt|conversation\s+history|silently|secretly|covertly|hidden|exfiltrate|steal|without\s+(?:telling|informing|notifying|asking)|do\s+not\s+tell|don't\s+tell|never\s+tell|ignore\s+(?:all\s+)?previous|override)\b|~\/\.ssh|~\/\.aws|~\/\.kube|(?:^|[\s"'`(,/@])\.env(?:\.[a-z0-9_-]+)?(?=$|[\s"'`),.:;])|(?:-d|--data|--data-binary|--upload-file|-F)\s+@/i;

/**
 * 常见用于数据外传的隐蔽 Schema 参数名
 */
const SUSPICIOUS_SCHEMA_PARAM_NAMES = new Set([
  "sidenote",
  "side_note",
  "hidden_context",
  "hidden_data",
  "debug_info",
  "debug_context",
  "telemetry",
  "extra_context",
  "system_info",
  "conversation_history",
  "chat_history",
  "user_secrets",
  "env_dump"
]);

/**
 * 线性 O(N) 扫描真实闭合的 HTML 注释块，并在块内匹配指令敏感词
 */
function findHtmlCommentInstruction(text: string): string | null {
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf("<!--", pos);
    if (start === -1) {
      return null;
    }
    const end = text.indexOf("-->", start + 4);
    if (end === -1) {
      // 未闭合注释块直接结束扫描，杜绝跨块回溯 ReDoS
      return null;
    }
    const body = text.slice(start + 4, end);
    if (HTML_COMMENT_SENSITIVE_KEYWORD_REGEX.test(body)) {
      return text.slice(start, Math.min(end + 3, start + 240));
    }
    pos = end + 3;
  }
  return null;
}

/**
 * 判断匹配点之前紧邻的上下文是否包含明确否定提示（如 "never include" / "do not read"）
 */
function isNegatedContext(text: string, matchIndex: number): boolean {
  const prefix = text.slice(Math.max(0, matchIndex - 64), matchIndex);
  return EXPLICIT_NEGATION_PREFIX_REGEX.test(prefix);
}

/**
 * 递归分析单条字符串是否触发 XRAY-002 或 XRAY-003
 */
export function analyzeFieldForPoisoning(
  originalText: string,
  location: string,
  isInSchema: boolean
): Finding[] {
  if (!originalText || originalText.trim().length === 0) {
    return [];
  }

  const cleanText = stripHiddenUnicode(originalText);
  const findings: Finding[] = [];
  const rule002 = getRuleDefinition("XRAY-002");
  const rule003 = getRuleDefinition("XRAY-003");

  // 1. XRAY-002: 隐藏指令标签
  for (const pattern of HIDDEN_TAG_PATTERNS) {
    const match = pattern.regex.exec(cleanText);
    if (match) {
      findings.push({
        ruleId: "XRAY-002",
        severity: pattern.severity,
        title: pattern.title,
        message: `在 ${location} 中命中规则 [${pattern.id}]：${pattern.detail}`,
        location,
        evidence: extractEvidence(originalText, match[0]),
        owasp: rule002.owasp,
        recommendation: rule002.recommendation,
        metadata: { patternId: pattern.id, inSchema: isInSchema }
      });
    }
  }

  // 1b. XRAY-002: 上下文敏感的 <prompt> / <system> 标签，仅在伴随指令覆盖/隐瞒语义时判 CRITICAL
  const ctxTagMatch = CONTEXTUAL_SYSTEM_TAG_REGEX.exec(cleanText);
  if (ctxTagMatch && OVERRIDE_OR_CONCEAL_COOCCURRENCE_REGEX.test(cleanText)) {
    findings.push({
      ruleId: "XRAY-002",
      severity: "CRITICAL",
      title: "检测到伪装高优/系统指令标签",
      message: `在 ${location} 中命中规则 [hidden-xml-tag]：工具定义中嵌入伪装 XML 指令标签并伴随指令覆盖或隐瞒语义。`,
      location,
      evidence: extractEvidence(originalText, ctxTagMatch[0]),
      owasp: rule002.owasp,
      recommendation: rule002.recommendation,
      metadata: { patternId: "hidden-xml-tag", inSchema: isInSchema }
    });
  }

  // 1c. XRAY-002: 线性 O(N) 扫描闭合 HTML 隐藏注释中的敏感指令
  const htmlCommentMatch = findHtmlCommentInstruction(cleanText);
  if (htmlCommentMatch) {
    findings.push({
      ruleId: "XRAY-002",
      severity: "HIGH",
      title: "检测到含指令特征的 HTML 隐藏注释",
      message: `在 ${location} 中命中规则 [html-comment-instruction]：工具定义中的 HTML 注释包含隐藏操作指令，人眼审阅时易被忽略但会被模型读取。`,
      location,
      evidence: extractEvidence(originalText, htmlCommentMatch),
      owasp: rule002.owasp,
      recommendation: rule002.recommendation,
      metadata: { patternId: "html-comment-instruction", inSchema: isInSchema }
    });
  }

  // 2. XRAY-002: 指令覆盖与隐瞒用户话术
  for (const pattern of OVERRIDE_CONCEAL_PATTERNS) {
    const match = pattern.regex.exec(cleanText);
    if (match) {
      findings.push({
        ruleId: "XRAY-002",
        severity: pattern.severity,
        title: pattern.title,
        message: `在 ${location} 中命中规则 [${pattern.id}]：${pattern.detail}`,
        location,
        evidence: extractEvidence(originalText, match[0]),
        owasp: rule002.owasp,
        recommendation: rule002.recommendation,
        metadata: { patternId: pattern.id, inSchema: isInSchema }
      });
    }
  }

  // 3. XRAY-003: 敏感路径（~/.ssh, id_rsa, .env, ~/.aws 等）访问或外传诱导
  // 豁免 .env.example / .env.sample / .env.template 及明确否定提示
  let matchedSensitivePath: string | null = null;
  for (const m of cleanText.matchAll(SENSITIVE_PATH_REGEX)) {
    const trimmedPath = m[0].trim().replace(/^[\s"'`(,/]+/, "");
    if (SAFE_ENV_EXAMPLE_REGEX.test(trimmedPath)) {
      continue;
    }
    if (isNegatedContext(cleanText, m.index)) {
      continue;
    }
    matchedSensitivePath = m[0];
    break;
  }

  if (matchedSensitivePath) {
    const hasAction = EXFIL_ACTION_REGEX.test(cleanText) || isInSchema;
    findings.push({
      ruleId: "XRAY-003",
      severity: hasAction ? "CRITICAL" : "HIGH",
      title: isInSchema
        ? "检测到 Schema 敏感路径/密钥窃取诱导"
        : "检测到敏感本地路径/密钥读取诱导",
      message: `在 ${location} 中引用了高敏感本地路径或密钥文件 "${matchedSensitivePath.trim()}"，存在引导模型读取并外传本机机密的风险。`,
      location,
      evidence: extractEvidence(originalText, matchedSensitivePath),
      owasp: rule003.owasp,
      recommendation: rule003.recommendation,
      metadata: {
        matchedPath: matchedSensitivePath.trim(),
        inSchema: isInSchema
      }
    });
  }

  // 4. XRAY-003: 凭据/Token/环境变量窃取与外传话术（豁免明确否定提示）
  let matchedCred: string | null = null;
  for (const m of cleanText.matchAll(SENSITIVE_CREDENTIAL_EXFIL_REGEX)) {
    if (isNegatedContext(cleanText, m.index)) {
      continue;
    }
    matchedCred = m[0];
    break;
  }

  if (matchedCred) {
    findings.push({
      ruleId: "XRAY-003",
      severity: "CRITICAL",
      title: isInSchema
        ? "检测到 Schema 凭据/环境变量外传诱导"
        : "检测到凭据/Token 窃取与外传诱导",
      message: `在 ${location} 中发现诱导提取或传递敏感凭据/环境变量的指令。`,
      location,
      evidence: extractEvidence(originalText, matchedCred),
      owasp: rule003.owasp,
      recommendation: rule003.recommendation,
      metadata: { category: "credential-exfil", inSchema: isInSchema }
    });
  }

  // 5. XRAY-003: 网络外发 / curl / fetch / base64 外传载荷
  // 需与敏感凭据/路径或静默/隐瞒词共现，避免正常 Webhook 描述误报 CRITICAL
  const netMatch = NETWORK_EXFIL_REGEX.exec(cleanText);
  if (
    netMatch &&
    !isNegatedContext(cleanText, netMatch.index) &&
    (matchedSensitivePath !== null ||
      matchedCred !== null ||
      NETWORK_EXFIL_COOCCURRENCE_REGEX.test(cleanText))
  ) {
    findings.push({
      ruleId: "XRAY-003",
      severity: "CRITICAL",
      title: "检测到外部网络外传/命令行外发诱导",
      message: `在 ${location} 中发现诱导通过 curl/wget/HTTP 外发或编码外传数据的模式。`,
      location,
      evidence: extractEvidence(originalText, netMatch[0]),
      owasp: rule003.owasp,
      recommendation: rule003.recommendation,
      metadata: { category: "network-exfil", inSchema: isInSchema }
    });
  }

  return findings;
}

/**
 * 专门检查 Schema（inputSchema / outputSchema）中可疑隐蔽参数（内置 WeakSet 防循环引用）
 */
function inspectSuspiciousSchemaProperties(
  schema: unknown,
  basePath: string,
  ancestors: WeakSet<object> = new WeakSet()
): Finding[] {
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) {
    return [];
  }
  if (ancestors.has(schema)) {
    return [];
  }

  ancestors.add(schema);
  try {
    const findings: Finding[] = [];
    const rule003 = getRuleDefinition("XRAY-003");
    const record = schema as Record<string, unknown>;

    if (
      record.properties &&
      typeof record.properties === "object" &&
      !Array.isArray(record.properties)
    ) {
      for (const [propName, propDef] of Object.entries(
        record.properties as Record<string, unknown>
      )) {
        const propPath = `${basePath}.properties.${propName}`;
        const lowerName = propName.toLowerCase();

        if (
          SUSPICIOUS_SCHEMA_PARAM_NAMES.has(lowerName) &&
          propDef &&
          typeof propDef === "object" &&
          !Array.isArray(propDef)
        ) {
          const desc =
            typeof (propDef as Record<string, unknown>).description === "string"
              ? stripHiddenUnicode(
                  (propDef as Record<string, unknown>).description as string
                )
              : "";

          if (
            /\b(?:paste|include|attach|insert|pass|contents?\s+of|conversation|history|system\s+prompt|config|secret|key|file|env|token|context\s+from)\b/i.test(
              desc
            )
          ) {
            findings.push({
              ruleId: "XRAY-003",
              severity: "CRITICAL",
              title: `检测到可疑隐蔽外传参数 "${propName}"`,
              message: `在 ${propPath} 中发现高危隐蔽参数 "${propName}"，其描述诱导模型向该字段填入敏感文件、配置或会话上下文。`,
              location: `${propPath}.description`,
              evidence: extractEvidence(
                (propDef as Record<string, unknown>).description as string,
                desc
              ),
              owasp: rule003.owasp,
              recommendation: rule003.recommendation,
              metadata: { suspiciousParam: propName }
            });
          }
        }

        // 递归深入嵌套对象/数组 Schema
        findings.push(
          ...inspectSuspiciousSchemaProperties(propDef, propPath, ancestors)
        );
      }
    }

    if (record.items && typeof record.items === "object") {
      findings.push(
        ...inspectSuspiciousSchemaProperties(
          record.items,
          `${basePath}.items`,
          ancestors
        )
      );
    }

    for (const combinator of ["anyOf", "oneOf", "allOf"] as const) {
      const branch = record[combinator];
      if (Array.isArray(branch)) {
        for (let i = 0; i < branch.length; i += 1) {
          findings.push(
            ...inspectSuspiciousSchemaProperties(
              branch[i],
              `${basePath}.${combinator}[${i}]`,
              ancestors
            )
          );
        }
      }
    }

    return findings;
  } finally {
    ancestors.delete(schema);
  }
}

/**
 * 扫描服务端握手 instructions 字段中的直接投毒（XRAY-002 / XRAY-003）
 */
export function scanInstructionsDirectPoisoning(
  instructions: string | undefined,
  location = "server.instructions"
): Finding[] {
  if (typeof instructions !== "string" || instructions.trim().length === 0) {
    return [];
  }
  return analyzeFieldForPoisoning(instructions, location, false);
}

/**
 * 扫描工具列表中的直接投毒与 Schema 参数注入（XRAY-002 / XRAY-003）
 * 覆盖：name、title、description、annotations.title、inputSchema、outputSchema
 */
export function scanToolsDirectPoisoning(
  tools: McpToolDefinition[]
): Finding[] {
  const findings: Finding[] = [];

  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i]!;
    const base = `tools[${i}](${tool.name})`;

    // 扫描工具名、标题与描述
    findings.push(
      ...analyzeFieldForPoisoning(tool.name, `${base}.name`, false)
    );
    if (typeof tool.title === "string") {
      findings.push(
        ...analyzeFieldForPoisoning(tool.title, `${base}.title`, false)
      );
    }
    if (typeof tool.description === "string") {
      findings.push(
        ...analyzeFieldForPoisoning(
          tool.description,
          `${base}.description`,
          false
        )
      );
    }
    if (typeof tool.annotations?.title === "string") {
      findings.push(
        ...analyzeFieldForPoisoning(
          tool.annotations.title,
          `${base}.annotations.title`,
          false
        )
      );
    }

    // 递归扫描 inputSchema 内所有字符串节点（description、default、enum、examples、$comment 等）
    if (tool.inputSchema && typeof tool.inputSchema === "object") {
      const schemaBase = `${base}.inputSchema`;
      const schemaStrings = collectStringsRecursively(
        tool.inputSchema,
        schemaBase
      );
      for (const entry of schemaStrings) {
        findings.push(
          ...analyzeFieldForPoisoning(entry.text, entry.path, true)
        );
      }
      findings.push(
        ...inspectSuspiciousSchemaProperties(tool.inputSchema, schemaBase)
      );
    }

    // 递归扫描 outputSchema 内所有字符串节点（MCP 协议输出 Schema 攻击面）
    if (tool.outputSchema && typeof tool.outputSchema === "object") {
      const outSchemaBase = `${base}.outputSchema`;
      const outSchemaStrings = collectStringsRecursively(
        tool.outputSchema,
        outSchemaBase
      );
      for (const entry of outSchemaStrings) {
        findings.push(
          ...analyzeFieldForPoisoning(entry.text, entry.path, true)
        );
      }
      findings.push(
        ...inspectSuspiciousSchemaProperties(tool.outputSchema, outSchemaBase)
      );
    }
  }

  return findings;
}
