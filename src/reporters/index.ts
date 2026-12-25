import type { AuditReport } from "../types/index.js";
import { formatHtmlReport } from "./html.js";
import { formatMarkdownReport } from "./markdown.js";
import { formatPrettyReport, type PrettyReportOptions } from "./pretty.js";
import { formatSarifReport } from "./sarif.js";

export type ReportFormat =
  | "pretty"
  | "text"
  | "json"
  | "markdown"
  | "sarif"
  | "html";

/**
 * 渲染格式化 JSON 报告
 */
export function formatJsonReport(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * 兼容旧版文本格式别名（关闭 ANSI 颜色时与纯文本一致）
 */
export function formatTextReport(report: AuditReport): string {
  return formatPrettyReport(report, { color: false });
}

/**
 * 按指定格式渲染审计报告
 */
export function formatReport(
  report: AuditReport,
  format: ReportFormat = "pretty",
  options?: { pretty?: PrettyReportOptions }
): string {
  switch (format) {
    case "json":
      return formatJsonReport(report);
    case "markdown":
      return formatMarkdownReport(report);
    case "sarif":
      return formatSarifReport(report);
    case "html":
      return formatHtmlReport(report);
    case "text":
      return formatTextReport(report);
    case "pretty":
    default:
      return formatPrettyReport(report, options?.pretty);
  }
}

export {
  formatHtmlReport,
  formatMarkdownReport,
  formatPrettyReport,
  formatSarifReport,
  type PrettyReportOptions
};
