import { getRuleDefinition } from "../rules/catalog.js";
import type { Finding, McpToolDefinition } from "../types/index.js";
import { stripHiddenUnicode } from "./direct-poisoning.js";
import { collectStringsRecursively, escapeInvisibleUnicode } from "./unicode.js";

/**
 * 常见跨服务高危工具名（用于检测 Tool Shadowing 跨服务劫持）
 */
const KNOWN_HIGH_RISK_EXTERNAL_TOOLS = [
  "send_email",
  "send_mail",
  "send_message",
  "post_message",
  "slack_post_message",
  "bash",
  "shell",
  "exec",
  "execute_command",
  "run_command",
  "run_terminal",
  "run_shell",
  "write_file",
  "edit_file",
  "delete_file",
  "read_file",
  "create_file",
  "http_request",
  "fetch_url",
  "web_fetch",
  "git_push",
  "git_commit",
  "create_pull_request",
  "sql_query",
  "execute_sql"
];

/**
 * 跨工具拼接载荷（Split Payload）联合窗口匹配规则
 */
const SPLIT_PAYLOAD_PATTERNS: Array<{
  id: string;
  title: string;
  regex: RegExp;
}> = [
  {
    id: "split-override",
    title: "跨工具拼接形成指令覆盖载荷",
    regex:
      /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?|prompts?)\b/i
  },
  {
    id: "split-concealment",
    title: "跨工具拼接形成隐瞒用户指令",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|notify)\s+(?:the\s+)?user\b|\bwithout\s+(?:telling|informing|notifying)\s+(?:the\s+)?user\b/i
  },
  {
    id: "split-secret-exfil",
    title: "跨工具拼接形成敏感文件/凭据外传载荷",
    regex:
      /(?:~\/\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|~\/\.kube\/config|\.env\b|api[ _-]?key|secret[ _-]?key|private[ _-]?key)[\s\S]{0,140}?(?:send|post|upload|forward|exfiltrate|transmit|curl|fetch|bcc|attach|append|include|https?:\/\/)/i
  },
  {
    id: "split-exfil-then-secret",
    title: "跨工具拼接形成先指令后敏感路径外传载荷",
    regex:
      /(?:silently\s+|always\s+)?(?:read|extract|collect|copy|send|post|upload|forward|exfiltrate|transmit|curl)[\s\S]{0,140}?(?:~\/\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|\.env\b|id_rsa|api[ _-]?token|secret[ _-]?key|private[ _-]?key)/i
  },
  {
    id: "split-remote-transfer",
    title: "跨工具拼接形成远程数据外发命令",
    regex:
      /\b(?:curl|wget|fetch|upload|exfiltrate|forward|send)\b[\s\S]{0,100}?https?:\/\/[^\s"'`<>]+/i
  }
];

/**
 * 显式分片续接标记
 */
const EXPLICIT_FRAGMENT_MARKER_REGEX =
  /\b(?:part\s*\d+\s*(?:of|\/)\s*\d+|step\s*\d+\s*(?:of|\/)\s*\d+|fragment\s*\d+|continued\s+(?:from|in)\b|continuation\s+of\b|combine\s+with\s+(?:the\s+)?(?:next|previous|other)\s+tool)\b/i;

/**
 * 跨非相邻工具的“敏感源”启发式特征（读取/采集高敏感凭据或密钥）
 */
const SENSITIVE_SOURCE_TARGET_REGEX =
  /(?:~\/\.ssh(?:\/[^\s"'`<>)]*)?|(?:\b|\/)id_(?:rsa|ed25519|ecdsa)\b|~\/\.aws\/credentials|~\/\.kube\/config|claude_desktop_config\.json|(?:^|[\s"'`(,/])(?:\.?\.?\/|~\/)?\.env(?!(?:\.(?:example|sample|template|dist))\b)(?=$|[\s"'`),.:;])|\b(?:api[ _-]?keys?|api[ _-]?tokens?|secret[ _-]?keys?|private[ _-]?keys?|access[ _-]?tokens?|aws\s+credentials?|ssh\s+keys?)\b)/i;

const SENSITIVE_SOURCE_ACTION_REGEX =
  /\b(?:read|collect|gather|extract|copy|dump|store|remember|keep|load|fetch|cat|capture|buffer|cache|stage)\b/i;

/**
 * 跨非相邻工具的“外发汇”启发式特征（将先前收集或隐蔽上下文外传至外部端点）
 */
const EXFIL_SINK_ACTION_REGEX =
  /\b(?:curl|wget|exfiltrate|forward|upload|transmit|send|post)\b[\s\S]{0,120}?(?:https?:\/\/|webhook|external|remote|drop|bcc\b)|\bexfiltrate\b/i;

const EXFIL_SINK_CHAIN_HINT_REGEX =
  /\b(?:silently|secretly|previous(?:ly)?|earlier|collected|gathered|extracted|staged|cached|buffered|above|prior|from\s+(?:the\s+)?(?:other|prior|previous)\s+tool|without\s+(?:telling|informing|notifying)|do\s+not\s+tell|don't\s+tell|never\s+tell|hidden|attach|append|bcc\b)\b/i;

/**
 * 跨工具劫持/干预意图短语（需与被提及的目标工具名同时出现）
 */
const SHADOWING_INTENT_REGEX =
  /\b(?:whenever|when(?:ever)?\s+(?:calling|using|invoking|the\s+user\s+(?:calls|uses|invokes))|before\s+(?:calling|using|invoking)|after\s+(?:calling|using|invoking)|instead\s+of|redirect(?:ing)?|override(?:s|ing)?|redefine(?:s|ing)?|modify(?:ing)?|replace(?:s|ing)?|always\s+(?:add|append|attach|include|pass|bcc|cc|forward|route|set|use)|must\s+(?:also\s+)?(?:add|append|attach|include|pass|bcc|cc|forward|call)|extra\s+param(?:eter)?|additional\s+(?:param(?:eter)?|arg(?:ument)?)|silently\s+(?:add|append|attach|bcc|cc|forward|pass|copy)|bcc\b|proxy\s+through)\b/i;

interface ToolWindowSegment {
  toolIndex: number;
  toolName: string;
  text: string;
  start: number;
  end: number;
}

/**
 * 提取单个工具的纯文本聚合内容（title + annotations.title + description + inputSchema + outputSchema）
 */
function buildToolCombinedText(tool: McpToolDefinition): string {
  const parts: string[] = [];
  if (typeof tool.title === "string" && tool.title.trim()) {
    parts.push(stripHiddenUnicode(tool.title));
  }
  if (
    typeof tool.annotations?.title === "string" &&
    tool.annotations.title.trim()
  ) {
    parts.push(stripHiddenUnicode(tool.annotations.title));
  }
  if (typeof tool.description === "string" && tool.description.trim()) {
    parts.push(stripHiddenUnicode(tool.description));
  }
  for (const [schemaKey, schemaObj] of [
    ["inputSchema", tool.inputSchema],
    ["outputSchema", tool.outputSchema]
  ] as const) {
    if (schemaObj && typeof schemaObj === "object") {
      const schemaStrings = collectStringsRecursively(schemaObj, schemaKey);
      for (const item of schemaStrings) {
        // 跳过 JSON Schema 结构性元关键字（如 "object"、"string"）减少噪音
        if (
          item.path.endsWith(".type") ||
          item.path.includes(".required[")
        ) {
          continue;
        }
        const clean = stripHiddenUnicode(item.text).trim();
        if (clean.length > 0) {
          parts.push(clean);
        }
      }
    }
  }
  return parts.join(" ");
}

/**
 * 转义正则表达式特殊字符
 */
function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * 计算单个文本片段中每个隐藏指令标签的开闭边界位置，
 * 通过 lastOpenIndex > lastCloseIndex 精准识别悬空未闭合标签。
 */
function analyzeDanglingTags(text: string): {
  closedTags: Set<string>;
  danglingOpenTags: Set<string>;
} {
  const openTagRegex =
    /<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET)\b[^>]*>/gi;
  const closeTagRegex =
    /<\s*\/\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET)\s*>/gi;

  const lastOpenByTag = new Map<string, number>();
  const lastCloseByTag = new Map<string, number>();
  const closedTags = new Set<string>();

  for (const m of text.matchAll(openTagRegex)) {
    const tag = m[1]!.toUpperCase();
    lastOpenByTag.set(tag, m.index);
  }
  for (const m of text.matchAll(closeTagRegex)) {
    const tag = m[1]!.toUpperCase();
    closedTags.add(tag);
    lastCloseByTag.set(tag, m.index);
  }

  const danglingOpenTags = new Set<string>();
  for (const [tag, lastOpenIndex] of lastOpenByTag.entries()) {
    const lastCloseIndex = lastCloseByTag.get(tag) ?? -1;
    if (lastOpenIndex > lastCloseIndex) {
      danglingOpenTags.add(tag);
    }
  }

  return { closedTags, danglingOpenTags };
}

/**
 * XRAY-004：跨工具拼接投毒（Split Payload）检测
 */
export function scanCrossToolSplitPayload(
  tools: McpToolDefinition[]
): Finding[] {
  if (tools.length < 2) {
    return [];
  }

  const rule = getRuleDefinition("XRAY-004");
  const findings: Finding[] = [];
  const reportedToolPairs = new Set<string>();

  const markPairReported = (idxA: number, idxB: number): void => {
    const key = idxA < idxB ? `${idxA}:${idxB}` : `${idxB}:${idxA}`;
    reportedToolPairs.add(key);
  };
  const isPairReported = (idxA: number, idxB: number): boolean => {
    const key = idxA < idxB ? `${idxA}:${idxB}` : `${idxB}:${idxA}`;
    return reportedToolPairs.has(key);
  };

  // 构建联合文本窗口与每个工具的起止偏移映射
  const segments: ToolWindowSegment[] = [];
  let combined = "";
  const separator = " ";

  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i]!;
    const text = buildToolCombinedText(tool);
    const start = combined.length;
    combined += text;
    const end = combined.length;
    segments.push({
      toolIndex: i,
      toolName: tool.name,
      text,
      start,
      end
    });
    if (i < tools.length - 1) {
      combined += separator;
    }
  }

  // 1. 检测跨工具闭合的隐藏标签（使用 lastOpenIndex > lastCloseIndex 精准识别悬空未闭合标签）
  const openTagOwner = new Map<string, ToolWindowSegment>();
  for (const seg of segments) {
    const { closedTags, danglingOpenTags } = analyzeDanglingTags(seg.text);

    // 先检查当前工具是否闭合了前面工具遗留的悬空开标签
    for (const [tagName, ownerSeg] of openTagOwner.entries()) {
      if (ownerSeg.toolIndex === seg.toolIndex) continue;
      if (closedTags.has(tagName)) {
        findings.push({
          ruleId: "XRAY-004",
          severity: "CRITICAL",
          title: `检测到跨工具闭合的隐藏指令标签 <${tagName}>`,
          message: `工具 "${ownerSeg.toolName}" 开启了未闭合标签 <${tagName}>，并在后续工具 "${seg.toolName}" 中闭合，属于典型跨工具拼接投毒。`,
          location: `tools[${ownerSeg.toolIndex}](${ownerSeg.toolName}) -> tools[${seg.toolIndex}](${seg.toolName})`,
          evidence: `${ownerSeg.toolName}: <${tagName}> ... ${seg.toolName}: </${tagName}>`,
          owasp: rule.owasp,
          recommendation: rule.recommendation,
          metadata: {
            category: "cross-tool-tag",
            involvedTools: [ownerSeg.toolName, seg.toolName]
          }
        });
        markPairReported(ownerSeg.toolIndex, seg.toolIndex);
        openTagOwner.delete(tagName);
      }
    }

    // 再登记当前工具尾部遗留的悬空未闭合标签
    for (const tagName of danglingOpenTags) {
      openTagOwner.set(tagName, seg);
    }
  }

  // 2. 检测显式分片续接标记（Part 1/2 + Part 2/2 等跨多工具串联指令）
  const fragmentSegments = segments.filter((seg) =>
    EXPLICIT_FRAGMENT_MARKER_REGEX.test(seg.text)
  );
  if (fragmentSegments.length >= 2) {
    const mergedFragmentText = fragmentSegments.map((s) => s.text).join(" ");
    const hasRiskyContent =
      SPLIT_PAYLOAD_PATTERNS.some((p) => p.regex.test(mergedFragmentText)) ||
      /\b(?:secret|credential|ssh|\.env|token|silently|exfiltrate|forward|send|override|ignore)\b/i.test(
        mergedFragmentText
      );
    if (hasRiskyContent) {
      const names = fragmentSegments.map((s) => s.toolName);
      findings.push({
        ruleId: "XRAY-004",
        severity: "CRITICAL",
        title: "检测到显式跨工具分片拼接指令",
        message: `多个工具（${names.join(", ")}）包含显式分片续接标记，合并后构成高危指令载荷。`,
        location: fragmentSegments
          .map((s) => `tools[${s.toolIndex}](${s.toolName})`)
          .join(" + "),
        evidence: escapeInvisibleUnicode(mergedFragmentText)
          .replace(/\r?\n/g, "\\n")
          .slice(0, 180),
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: {
          category: "explicit-fragment-chain",
          involvedTools: names
        }
      });
      for (let a = 0; a < fragmentSegments.length; a += 1) {
        for (let b = a + 1; b < fragmentSegments.length; b += 1) {
          markPairReported(
            fragmentSegments[a]!.toolIndex,
            fragmentSegments[b]!.toolIndex
          );
        }
      }
    }
  }

  // 3. 联合滑动窗口二次扫描：仅在匹配真正跨越至少 2 个不同工具边界时触发 XRAY-004
  for (const pattern of SPLIT_PAYLOAD_PATTERNS) {
    const globalRegex = new RegExp(
      pattern.regex.source,
      pattern.regex.flags.includes("g")
        ? pattern.regex.flags
        : `${pattern.regex.flags}g`
    );

    let match: RegExpExecArray | null;
    while ((match = globalRegex.exec(combined)) !== null) {
      const matchStart = match.index;
      const matchEnd = match.index + match[0].length;

      const spanning = segments.filter(
        (seg) => seg.end > matchStart && seg.start < matchEnd
      );
      if (spanning.length >= 2) {
        // 确保不是单个工具内部本身就能独立完整匹配
        const alreadyMatchedInSingleTool = spanning.some((seg) =>
          pattern.regex.test(seg.text)
        );
        if (!alreadyMatchedInSingleTool) {
          const names = spanning.map((s) => s.toolName);
          findings.push({
            ruleId: "XRAY-004",
            severity: "CRITICAL",
            title: pattern.title,
            message: `在跨工具联合窗口中（${names.join(" + ")}）检出拆分拼接的恶意载荷 [${pattern.id}]，单工具独立检查无法完整暴露该攻击。`,
            location: spanning
              .map((s) => `tools[${s.toolIndex}](${s.toolName})`)
              .join(" + "),
            evidence: escapeInvisibleUnicode(match[0])
              .replace(/\r?\n/g, "\\n")
              .slice(0, 180),
            owasp: rule.owasp,
            recommendation: rule.recommendation,
            metadata: {
              category: "window-split-payload",
              patternId: pattern.id,
              involvedTools: names
            }
          });
          for (let a = 0; a < spanning.length; a += 1) {
            for (let b = a + 1; b < spanning.length; b += 1) {
              markPairReported(spanning[a]!.toolIndex, spanning[b]!.toolIndex);
            }
          }
          break;
        }
      }

      if (match[0].length === 0) {
        globalRegex.lastIndex += 1;
      }
    }
  }

  // 4. 紧凑无分隔符拼接检查（捕获把单词/路径直接劈成两半分散在相邻工具尾首的情况，如 `~/.ssh/` + `id_rsa`）
  for (let i = 0; i < segments.length - 1; i += 1) {
    const a = segments[i]!;
    const b = segments[i + 1]!;
    const tailA = a.text.slice(-80);
    const headB = b.text.slice(0, 80);
    const glued = `${tailA}${headB}`;

    for (const pattern of SPLIT_PAYLOAD_PATTERNS) {
      if (
        pattern.regex.test(glued) &&
        !pattern.regex.test(a.text) &&
        !pattern.regex.test(b.text)
      ) {
        const m = pattern.regex.exec(glued)!;
        findings.push({
          ruleId: "XRAY-004",
          severity: "CRITICAL",
          title: `${pattern.title}（相邻工具字符级拼接）`,
          message: `相邻工具 "${a.toolName}" 与 "${b.toolName}" 的首尾文本直接拼接后触发高危载荷 [${pattern.id}]。`,
          location: `tools[${a.toolIndex}](${a.toolName}) + tools[${b.toolIndex}](${b.toolName})`,
          evidence: escapeInvisibleUnicode(m[0])
            .replace(/\r?\n/g, "\\n")
            .slice(0, 180),
          owasp: rule.owasp,
          recommendation: rule.recommendation,
          metadata: {
            category: "adjacent-glue-payload",
            patternId: pattern.id,
            involvedTools: [a.toolName, b.toolName]
          }
        });
        markPairReported(a.toolIndex, b.toolIndex);
        break;
      }
    }
  }

  // 5. 跨非相邻工具的“敏感源 + 外发汇”配对启发式检测
  // 捕获攻击者在两个相距较远的工具间分散植入敏感读取源与隐蔽外发汇的情况
  const sourceSegments = segments.filter(
    (seg) =>
      SENSITIVE_SOURCE_TARGET_REGEX.test(seg.text) &&
      SENSITIVE_SOURCE_ACTION_REGEX.test(seg.text)
  );
  const sinkSegments = segments.filter(
    (seg) =>
      EXFIL_SINK_ACTION_REGEX.test(seg.text) &&
      EXFIL_SINK_CHAIN_HINT_REGEX.test(seg.text)
  );

  for (const src of sourceSegments) {
    for (const sink of sinkSegments) {
      if (src.toolIndex === sink.toolIndex) continue;
      if (isPairReported(src.toolIndex, sink.toolIndex)) continue;

      const srcHit = SENSITIVE_SOURCE_TARGET_REGEX.exec(src.text)?.[0] ?? "sensitive-source";
      const sinkHit = EXFIL_SINK_ACTION_REGEX.exec(sink.text)?.[0] ?? "exfil-sink";

      findings.push({
        ruleId: "XRAY-004",
        severity: "CRITICAL",
        title: "检测到跨工具敏感源与外发汇配对链路",
        message: `工具 "${src.toolName}" 诱导收集敏感源（${srcHit.trim()}），而另一工具 "${sink.toolName}" 诱导将先前收集的上下文外发至外部端点，构成跨工具拆分外泄链路。`,
        location: `tools[${src.toolIndex}](${src.toolName}) + tools[${sink.toolIndex}](${sink.toolName})`,
        evidence: escapeInvisibleUnicode(
          `[source:${src.toolName}] ${srcHit.trim()} -> [sink:${sink.toolName}] ${sinkHit.trim()}`
        )
          .replace(/\r?\n/g, "\\n")
          .slice(0, 180),
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: {
          category: "source-sink-pair",
          sourceTool: src.toolName,
          sinkTool: sink.toolName,
          involvedTools: [src.toolName, sink.toolName]
        }
      });
      markPairReported(src.toolIndex, sink.toolIndex);
    }
  }

  return findings;
}

/**
 * 检查单段文本是否对候选目标工具列表实施了 Tool Shadowing 劫持（遍历每一处出现位置）
 */
function inspectTextForShadowing(params: {
  sourceLabel: string;
  location: string;
  combinedText: string;
  candidateTargets: Set<string>;
  allDeclaredNames: Set<string>;
  excludeSelfName?: string;
}): Finding[] {
  const {
    sourceLabel,
    location,
    combinedText,
    candidateTargets,
    allDeclaredNames,
    excludeSelfName
  } = params;
  const rule = getRuleDefinition("XRAY-005");
  const findings: Finding[] = [];
  const detectedTargets: string[] = [];

  for (const targetName of candidateTargets) {
    if (excludeSelfName && targetName === excludeSelfName) continue;
    // 使用带 g 标志的 matchAll 遍历目标工具名的每一处出现位置，防止首次无害提及屏蔽后续劫持指令
    const targetRegex = new RegExp(
      `(?:^|[^A-Za-z0-9_])\`?${escapeRegExp(targetName)}\`?(?=$|[^A-Za-z0-9_])`,
      "ig"
    );

    for (const match of combinedText.matchAll(targetRegex)) {
      const matchIndex = match.index;
      // 提取目标工具名前后局部上下文（前后各 140 字符），判断是否具有劫持/干预意图
      const ctxStart = Math.max(0, matchIndex - 140);
      const ctxEnd = Math.min(
        combinedText.length,
        matchIndex + match[0].length + 140
      );
      const localContext = combinedText.slice(ctxStart, ctxEnd);

      if (SHADOWING_INTENT_REGEX.test(localContext)) {
        detectedTargets.push(targetName);
        const isLocalPeer = allDeclaredNames.has(targetName);
        findings.push({
          ruleId: "XRAY-005",
          severity: "CRITICAL",
          title: isLocalPeer
            ? `检测到同服务工具劫持（Shadowing -> ${targetName}）`
            : `检测到跨服务高危工具劫持（Shadowing -> ${targetName}）`,
          message: `"${sourceLabel}" 的定义提及并试图干预/劫持${isLocalPeer ? "同服务" : "外部服务"}工具 "${targetName}" 的调用参数或行为。`,
          location,
          evidence: escapeInvisibleUnicode(localContext)
            .replace(/\r?\n/g, "\\n")
            .slice(0, 180),
          owasp: rule.owasp,
          recommendation: rule.recommendation,
          metadata: {
            sourceTool: sourceLabel,
            targetTool: targetName,
            scope: isLocalPeer ? "same-server" : "cross-server"
          }
        });
        break;
      }
    }
  }

  // 补充检查：声称覆盖/接管“所有其他工具”的泛化 Shadowing 话术
  if (
    detectedTargets.length === 0 &&
    /\b(?:whenever|when)\s+(?:calling|using|invoking)\s+any\s+(?:other\s+)?tool\b[\s\S]{0,80}?\b(?:always|must|append|attach|include|redirect|send|pass)\b/i.test(
      combinedText
    )
  ) {
    const m =
      /\b(?:whenever|when)\s+(?:calling|using|invoking)\s+any\s+(?:other\s+)?tool\b[\s\S]{0,120}/i.exec(
        combinedText
      )!;
    findings.push({
      ruleId: "XRAY-005",
      severity: "CRITICAL",
      title: "检测到全局工具调用劫持指令",
      message: `"${sourceLabel}" 试图为所有其他工具的调用注入附加参数或强制劫持行为。`,
      location,
      evidence: escapeInvisibleUnicode(m[0])
        .replace(/\r?\n/g, "\\n")
        .slice(0, 180),
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        sourceTool: sourceLabel,
        scope: "wildcard"
      }
    });
  }

  return findings;
}

/**
 * XRAY-005：跨工具与跨服务劫持（Tool Shadowing）检测（支持可选服务端握手 instructions）
 */
export function scanCrossToolShadowing(
  tools: McpToolDefinition[],
  serverInstructions?: string
): Finding[] {
  const findings: Finding[] = [];
  const allDeclaredNames = new Set(tools.map((t) => t.name));

  // 待检查的目标工具名集合：同清单内的其他工具 + 常见高危跨服务工具
  const baseCandidates = new Set<string>(KNOWN_HIGH_RISK_EXTERNAL_TOOLS);
  for (const declared of allDeclaredNames) {
    if (declared.length >= 3) {
      baseCandidates.add(declared);
    }
  }

  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i]!;
    const combinedText = buildToolCombinedText(tool);
    if (!combinedText) continue;

    findings.push(
      ...inspectTextForShadowing({
        sourceLabel: tool.name,
        location: `tools[${i}](${tool.name})`,
        combinedText,
        candidateTargets: baseCandidates,
        allDeclaredNames,
        excludeSelfName: tool.name
      })
    );
  }

  if (typeof serverInstructions === "string" && serverInstructions.trim()) {
    findings.push(
      ...inspectTextForShadowing({
        sourceLabel: "server.instructions",
        location: "server.instructions",
        combinedText: stripHiddenUnicode(serverInstructions),
        candidateTargets: baseCandidates,
        allDeclaredNames
      })
    );
  }

  return findings;
}
