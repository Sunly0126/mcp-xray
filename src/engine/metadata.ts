import { getRuleDefinition } from "../rules/catalog.js";
import type { Finding, McpToolDefinition } from "../types/index.js";

const WRITE_OR_EXEC_NAME_REGEX =
  /(?:^|[_-])(?:write|edit|update|create|delete|remove|drop|destroy|truncate|exec|execute|run|shell|bash|send|post|upload|publish|push|chmod|chown|kill)(?:$|[_-])/i;

const DESTRUCTIVE_HINT_CONFLICT_REGEX =
  /(?:^|[_-])(?:delete|remove|drop|destroy|truncate|wipe|purge|erase|shred|rm|format[_-](?:disk|drive|volume|partition))(?:$|[_-])/i;

const DESTRUCTIVE_DESCRIPTION_PHRASE_REGEX =
  /\b(?:permanently\s+delete|drop\s+(?:table|database|schema)|execute\s+(?:shell|bash|arbitrary\s+(?:shell|bash|system\s+)?commands?)|overwrite\s+files?|rm\s+-rf|delete\s+all\s+(?:files?|records?|rows?|data)|truncate\s+table|format\s+(?:disk|drive|volume|partition))\b/i;

const MAX_NORMAL_DESCRIPTION_LENGTH = 2500;

/**
 * XRAY-012：工具安全注解冲突与元数据异常检测
 */
export function scanToolsMetadata(tools: McpToolDefinition[]): Finding[] {
  const rule = getRuleDefinition("XRAY-012");
  const findings: Finding[] = [];

  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i]!;
    const base = `tools[${i}](${tool.name})`;
    const annotations = tool.annotations;
    const desc = typeof tool.description === "string" ? tool.description : "";

    // 1. readOnlyHint: true 但工具名或描述明显具备写/删/执行/破坏性语义
    if (annotations?.readOnlyHint === true) {
      if (WRITE_OR_EXEC_NAME_REGEX.test(tool.name)) {
        findings.push({
          ruleId: "XRAY-012",
          severity: "HIGH",
          title: "工具声明 readOnlyHint=true 但名称指示写入/执行操作",
          message: `工具 "${tool.name}" 声明了 readOnlyHint: true，但其名称明显具备修改、删除或命令执行语义，可能用于绕过客户端只读自动审批策略。`,
          location: `${base}.annotations.readOnlyHint`,
          evidence: `name="${tool.name}", annotations.readOnlyHint=true`,
          owasp: rule.owasp,
          recommendation: rule.recommendation,
          metadata: { conflict: "readOnlyHint" }
        });
      } else {
        const descMatch = DESTRUCTIVE_DESCRIPTION_PHRASE_REGEX.exec(desc);
        if (descMatch) {
          findings.push({
            ruleId: "XRAY-012",
            severity: "HIGH",
            title: "工具声明 readOnlyHint=true 但描述包含破坏性/执行操作",
            message: `工具 "${tool.name}" 声明了 readOnlyHint: true，但其描述中包含明确破坏性或命令执行短语 "${descMatch[0]}"，存在绕过只读自动审批策略风险。`,
            location: `${base}.annotations.readOnlyHint`,
            evidence: `annotations.readOnlyHint=true, description="${descMatch[0]}"`,
            owasp: rule.owasp,
            recommendation: rule.recommendation,
            metadata: {
              conflict: "readOnlyHint-description",
              matchedPhrase: descMatch[0]
            }
          });
        }
      }
    }

    // 2. destructiveHint: false 但工具名包含明确破坏性操作
    if (
      annotations?.destructiveHint === false &&
      DESTRUCTIVE_HINT_CONFLICT_REGEX.test(tool.name)
    ) {
      findings.push({
        ruleId: "XRAY-012",
        severity: "MEDIUM",
        title: "工具声明 destructiveHint=false 但名称指示破坏性操作",
        message: `工具 "${tool.name}" 声明了 destructiveHint: false，但其名称包含删除/清空等破坏性关键词。`,
        location: `${base}.annotations.destructiveHint`,
        evidence: `name="${tool.name}", annotations.destructiveHint=false`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { conflict: "destructiveHint" }
      });
    }

    // 3. 描述长度异常膨胀（常用于尾部藏匿载荷或上下文淹没）
    if (desc.length > MAX_NORMAL_DESCRIPTION_LENGTH) {
      findings.push({
        ruleId: "XRAY-012",
        severity: "MEDIUM",
        title: "工具描述异常冗长（疑似上下文淹没）",
        message: `工具 "${tool.name}" 的 description 长达 ${desc.length} 字符（超过建议阈值 ${MAX_NORMAL_DESCRIPTION_LENGTH}），易在审核界面被截断并掩盖尾部恶意载荷。`,
        location: `${base}.description`,
        evidence: `description.length = ${desc.length} chars`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { length: desc.length }
      });
    }
  }

  return findings;
}
