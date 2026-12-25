import type { AuditReport, Severity } from "../types/index.js";

function escapeMdCell(raw: string): string {
  return raw
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escapeInlineCode(raw: string): string {
  const safe = raw.replace(/\r?\n/g, " ");
  if (!safe.includes("`")) {
    return `\`${safe}\``;
  }
  return `\`\` ${safe} \`\``;
}

/**
 * 在 Markdown 表格单元格中的行内代码片段里将 `|` 转义为 `&#124;`，避免破坏列对齐
 */
function escapeTableInlineCode(raw: string): string {
  return escapeInlineCode(raw.replace(/\|/g, "&#124;"));
}

function severityLabel(severity: Severity): string {
  switch (severity) {
    case "CRITICAL":
      return "**CRITICAL**";
    case "HIGH":
      return "**HIGH**";
    case "MEDIUM":
      return "MEDIUM";
    case "LOW":
      return "LOW";
  }
}

/**
 * 渲染适合粘贴进 PR Review 或安全审计文档的 Markdown 表格报告
 */
export function formatMarkdownReport(report: AuditReport): string {
  const lines: string[] = [];
  lines.push(`# mcp-xray 安全审计报告`);
  lines.push("");
  lines.push("| 指标 | 结果 |");
  lines.push("| :--- | :--- |");
  lines.push(`| 审计目标 | ${escapeTableInlineCode(report.target)} |`);
  lines.push(`| 目标类型 | \`${report.targetType}\` |`);
  lines.push(`| 工具版本 | \`mcp-xray v${report.version}\` |`);
  lines.push(`| 扫描时间 | \`${report.scannedAt}\` |`);
  lines.push(`| 安全总分 | **${report.score} / 100** |`);
  lines.push(`| 风险等级 | **${report.riskLevel}** |`);
  lines.push(
    `| 告警分布 | 总计 **${report.summary.total}**（CRITICAL: ${report.summary.CRITICAL}, HIGH: ${report.summary.HIGH}, MEDIUM: ${report.summary.MEDIUM}, LOW: ${report.summary.LOW}） |`
  );
  lines.push("");

  if (report.findings.length === 0) {
    if (report.metadata?.scannedFiles === 0) {
      lines.push(
        "> ⚠️ 未在目标中发现任何可审计的规则文件或 MCP 配置文件（已扫描 0 个文件），请确认目标路径是否正确。"
      );
    } else {
      lines.push("> 未检出已知安全风险，当前目标通过静态与只读审计。");
    }
    lines.push("");
    return `${lines.join("\n")}\n`;
  }

  lines.push("## 风险概览表");
  lines.push("");
  lines.push("| # | 严重度 | 规则 ID | OWASP 映射 | 位置 | 标题 |");
  lines.push("| :---: | :---: | :---: | :--- | :--- | :--- |");

  for (let i = 0; i < report.findings.length; i += 1) {
    const f = report.findings[i]!;
    lines.push(
      `| ${i + 1} | ${severityLabel(f.severity)} | \`${f.ruleId}\` | ${f.owasp.map((o) => `\`${o}\``).join(", ")} | ${escapeTableInlineCode(f.location)} | ${escapeMdCell(f.title)} |`
    );
  }

  lines.push("");
  lines.push("## 详细证据与修复建议");
  lines.push("");

  for (let i = 0; i < report.findings.length; i += 1) {
    const f = report.findings[i]!;
    lines.push(
      `<details>`
    );
    lines.push(
      `<summary><strong>#${i + 1} [${f.severity}] ${f.ruleId}</strong> — ${escapeMdCell(f.title)} (${escapeMdCell(f.location)})</summary>`
    );
    lines.push("");
    lines.push(`- **规则编号**: \`${f.ruleId}\``);
    lines.push(`- **OWASP 映射**: ${f.owasp.map((o) => `\`${o}\``).join(", ")}`);
    lines.push(`- **位置路径**: ${escapeInlineCode(f.location)}`);
    lines.push(`- **风险说明**: ${escapeMdCell(f.message)}`);
    lines.push("- **转义证据片段**:");
    lines.push("");
    lines.push("```text");
    lines.push(f.evidence.replace(/```/g, "` ` `"));
    lines.push("```");
    lines.push("");
    lines.push(`- **修复建议**: ${escapeMdCell(f.recommendation)}`);
    lines.push("");
    lines.push("</details>");
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}
