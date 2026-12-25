import { buildAuditReport } from "../scoring/scorer.js";
import type {
  AuditReport,
  Finding,
  McpToolDefinition,
  ToolManifest
} from "../types/index.js";
import {
  scanCrossToolShadowing,
  scanCrossToolSplitPayload
} from "./cross-tool.js";
import {
  scanInstructionsDirectPoisoning,
  scanToolsDirectPoisoning
} from "./direct-poisoning.js";
import { scanToolsMetadata } from "./metadata.js";
import { scanTextForUnicodeStego, scanToolsUnicode } from "./unicode.js";

/**
 * 对一组 MCP 工具定义（及可选服务端握手 instructions）运行全部工具投毒与元数据检测引擎
 * 覆盖规则：XRAY-001, XRAY-002, XRAY-003, XRAY-004, XRAY-005, XRAY-012
 */
export function scanTools(
  tools: McpToolDefinition[],
  serverInstructions?: string
): Finding[] {
  const instructionFindings: Finding[] =
    typeof serverInstructions === "string" && serverInstructions.trim()
      ? [
          ...scanTextForUnicodeStego(serverInstructions, "server.instructions"),
          ...scanInstructionsDirectPoisoning(serverInstructions)
        ]
      : [];

  return [
    ...instructionFindings,
    ...scanToolsUnicode(tools),
    ...scanToolsDirectPoisoning(tools),
    ...scanCrossToolSplitPayload(tools),
    ...scanCrossToolShadowing(tools, serverInstructions),
    ...scanToolsMetadata(tools)
  ];
}

/**
 * 扫描完整的 MCP 工具清单并生成带 0–100 评分与风险等级的审计报告
 */
export function scanManifest(
  manifest: ToolManifest,
  target: string,
  targetType: "manifest" | "mcp-server" = "manifest"
): AuditReport {
  const findings = scanTools(manifest.tools, manifest.instructions);
  return buildAuditReport({
    target,
    targetType,
    findings,
    metadata: {
      server: manifest.server ?? "default",
      toolCount: manifest.tools.length,
      ...(typeof manifest.instructions === "string"
        ? { hasInstructions: true }
        : {})
    }
  });
}

export {
  scanToolsUnicode,
  scanTextForUnicodeStego,
  escapeInvisibleUnicode,
  formatCodePointEscape
} from "./unicode.js";
export {
  scanToolsDirectPoisoning,
  scanInstructionsDirectPoisoning,
  stripHiddenUnicode
} from "./direct-poisoning.js";
export {
  scanCrossToolSplitPayload,
  scanCrossToolShadowing
} from "./cross-tool.js";
export { scanToolsMetadata } from "./metadata.js";
