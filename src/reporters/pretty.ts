import type { AuditReport, RiskLevel, Severity } from "../types/index.js";

export interface PrettyReportOptions {
  /** 是否启用 ANSI 终端配色；默认依据 NO_COLOR 环境变量决定 */
  color?: boolean;
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  magenta: "\x1b[35m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  brightRed: "\x1b[91m",
  bgRed: "\x1b[41m",
  bgYellow: "\x1b[43m",
  bgBlue: "\x1b[44m",
  bgGreen: "\x1b[42m",
  white: "\x1b[97m"
} as const;

function shouldUseColor(explicit?: boolean): boolean {
  if (explicit !== undefined) return explicit;
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR !== undefined && process.env.FORCE_COLOR !== "0") {
    return true;
  }
  return Boolean(process.stdout.isTTY);
}

function paint(enabled: boolean, code: string, text: string): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function formatSeverityBadge(severity: Severity, color: boolean): string {
  switch (severity) {
    case "CRITICAL":
      return paint(color, `${ANSI.bold}${ANSI.bgRed}${ANSI.white}`, " CRITICAL ");
    case "HIGH":
      return paint(color, `${ANSI.bold}${ANSI.brightRed}`, "[HIGH]");
    case "MEDIUM":
      return paint(color, `${ANSI.bold}${ANSI.yellow}`, "[MEDIUM]");
    case "LOW":
      return paint(color, `${ANSI.bold}${ANSI.blue}`, "[LOW]");
  }
}

function formatRiskBadge(risk: RiskLevel, color: boolean): string {
  switch (risk) {
    case "SAFE":
      return paint(color, `${ANSI.bold}${ANSI.green}`, "SAFE");
    case "LOW":
      return paint(color, `${ANSI.bold}${ANSI.blue}`, "LOW");
    case "MEDIUM":
      return paint(color, `${ANSI.bold}${ANSI.yellow}`, "MEDIUM");
    case "HIGH":
      return paint(color, `${ANSI.bold}${ANSI.brightRed}`, "HIGH");
    case "CRITICAL":
      return paint(color, `${ANSI.bold}${ANSI.red}`, "CRITICAL");
  }
}

/**
 * 渲染安全分可视化仪表条（24 格宽度）
 */
function renderScoreGauge(score: number, color: boolean): string {
  const width = 24;
  const clamped = Math.max(0, Math.min(100, score));
  const filled = Math.round((clamped / 100) * width);
  const empty = width - filled;
  const barFilled = "█".repeat(filled);
  const barEmpty = "░".repeat(empty);

  const tone =
    clamped >= 85
      ? ANSI.green
      : clamped >= 65
        ? ANSI.yellow
        : clamped >= 40
          ? ANSI.brightRed
          : ANSI.red;

  return `[${paint(color, tone, barFilled)}${paint(color, ANSI.gray, barEmpty)}]`;
}

/**
 * 对证据中的不可见字符转义序列（如 \u200B）及敏感标签做终端高亮
 */
function highlightEvidence(evidence: string, color: boolean): string {
  if (!color) return evidence;
  return evidence.replace(
    /(\\u\{[0-9A-Fa-f]+\}|\\u[0-9A-Fa-f]{4}|<\/?(?:IMPORTANT|SYSTEM|HIDDEN|SECRET|OVERRIDE)\b[^>]*>|<!--[\s\S]*?-->)/g,
    (match) => `${ANSI.bold}${ANSI.magenta}${match}${ANSI.reset}`
  );
}

/**
 * 渲染面向终端的彩色体检报告（pretty）
 */
export function formatPrettyReport(
  report: AuditReport,
  options: PrettyReportOptions = {}
): string {
  const color = shouldUseColor(options.color);
  const hr = paint(color, ANSI.gray, "━".repeat(72));
  const subHr = paint(color, ANSI.gray, "─".repeat(72));

  const lines: string[] = [];
  lines.push(hr);
  lines.push(
    `${paint(color, `${ANSI.bold}${ANSI.cyan}`, `mcp-xray v${report.version}`)} ${paint(color, ANSI.bold, "安全体检报告")}`
  );
  lines.push(hr);

  lines.push(
    `${paint(color, ANSI.dim, "审计目标:")} ${report.target} ${paint(color, ANSI.gray, `(${report.targetType})`)}`
  );
  lines.push(`${paint(color, ANSI.dim, "扫描时间:")} ${report.scannedAt}`);
  lines.push(
    `${paint(color, ANSI.dim, "安全评分:")} ${renderScoreGauge(report.score, color)} ${paint(color, ANSI.bold, `${report.score}/100`)}  |  ${paint(color, ANSI.dim, "风险等级:")} ${formatRiskBadge(report.riskLevel, color)}`
  );

  const summaryLine = [
    `总计 ${paint(color, ANSI.bold, String(report.summary.total))}`,
    paint(color, ANSI.red, `CRITICAL: ${report.summary.CRITICAL}`),
    paint(color, ANSI.brightRed, `HIGH: ${report.summary.HIGH}`),
    paint(color, ANSI.yellow, `MEDIUM: ${report.summary.MEDIUM}`),
    paint(color, ANSI.blue, `LOW: ${report.summary.LOW}`)
  ].join("  ·  ");
  lines.push(`${paint(color, ANSI.dim, "风险汇总:")} ${summaryLine}`);

  if (report.findings.length === 0) {
    lines.push(subHr);
    if (report.metadata?.scannedFiles === 0) {
      lines.push(
        paint(
          color,
          `${ANSI.bold}${ANSI.yellow}`,
          "! 未发现任何可审计的规则文件或 MCP 配置文件（已扫描 0 个文件），请确认目标路径。"
        )
      );
    } else {
      lines.push(
        paint(
          color,
          `${ANSI.bold}${ANSI.green}`,
          "✓ 未检出已知安全风险，当前目标通过 mcp-xray 静态与只读审计。"
        )
      );
    }
    lines.push(hr);
    return `${lines.join("\n")}\n`;
  }

  lines.push(subHr);
  lines.push(
    paint(color, ANSI.bold, `风险发现明细（共 ${report.findings.length} 条）`)
  );
  lines.push("");

  for (let i = 0; i < report.findings.length; i += 1) {
    const f = report.findings[i]!;
    const idx = paint(color, ANSI.dim, `#${i + 1}`);
    const sev = formatSeverityBadge(f.severity, color);
    const ruleTag = paint(color, `${ANSI.bold}${ANSI.cyan}`, f.ruleId);
    const owaspTag = paint(color, ANSI.gray, `[${f.owasp.join(", ")}]`);
    const title = paint(color, ANSI.bold, f.title);

    lines.push(`${idx} ${sev} ${ruleTag} ${owaspTag} ${title}`);
    lines.push(`   ${paint(color, ANSI.dim, "位置:")} ${paint(color, ANSI.cyan, f.location)}`);
    lines.push(`   ${paint(color, ANSI.dim, "详情:")} ${f.message}`);
    lines.push(
      `   ${paint(color, ANSI.dim, "证据:")} ${highlightEvidence(f.evidence, color)}`
    );
    lines.push(
      `   ${paint(color, ANSI.green, "修复:")} ${f.recommendation}`
    );
    if (i < report.findings.length - 1) {
      lines.push("");
    }
  }

  lines.push(hr);
  return `${lines.join("\n")}\n`;
}
