import type { AuditReport, Finding, RiskLevel, Severity } from "../types/index.js";

/**
 * 严格 HTML 转义，防止恶意工具描述中的 HTML/XML/JS 片段造成 XSS
 */
function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * 对已 HTML 转义的证据文本进一步高亮不可见 Unicode 转义序列与伪装指令标签
 */
function highlightEscapedEvidence(raw: string): string {
  const escaped = escapeHtml(raw);
  return escaped.replace(
    /(\\u\{[0-9A-Fa-f]+\}|\\u[0-9A-Fa-f]{4}|&lt;\/?(?:IMPORTANT|SYSTEM|HIDDEN|SECRET|OVERRIDE)\b(?:(?!&gt;|&lt;)[\s\S])*?&gt;|&lt;!--[\s\S]*?--&gt;)/g,
    '<mark class="tok-hl">$1</mark>'
  );
}

function normalizeNonNegInt(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(0, Math.floor(n)) : 0;
}

function riskToneClass(risk: RiskLevel): string {
  switch (risk) {
    case "SAFE":
      return "tone-safe";
    case "LOW":
      return "tone-low";
    case "MEDIUM":
      return "tone-medium";
    case "HIGH":
      return "tone-high";
    case "CRITICAL":
      return "tone-critical";
    default:
      return "tone-low";
  }
}

function severityToneClass(severity: Severity): string {
  switch (severity) {
    case "CRITICAL":
      return "sev-critical";
    case "HIGH":
      return "sev-high";
    case "MEDIUM":
      return "sev-medium";
    case "LOW":
      return "sev-low";
    default:
      return "sev-low";
  }
}

function renderFindingCard(finding: Finding, index: number): string {
  const safeIndex = normalizeNonNegInt(index);
  const panelId = `finding-panel-${safeIndex}`;
  const btnId = `finding-btn-${safeIndex}`;
  const safeSeverity = escapeHtml(String(finding.severity));
  const searchCorpus = [
    finding.ruleId,
    finding.severity,
    finding.title,
    finding.location,
    finding.message,
    finding.evidence,
    finding.owasp.join(" ")
  ]
    .join(" ")
    .toLowerCase();

  const owaspBadges = finding.owasp
    .map((id) => `<span class="chip chip-owasp">${escapeHtml(String(id))}</span>`)
    .join("");

  return `<article class="finding-card ${severityToneClass(finding.severity)}" data-severity="${safeSeverity}" data-search="${escapeHtml(searchCorpus)}">
      <div class="finding-head">
        <div class="finding-meta-row">
          <span class="finding-index">#${safeIndex + 1}</span>
          <span class="badge ${severityToneClass(finding.severity)}">${safeSeverity}</span>
          <span class="chip chip-rule">${escapeHtml(String(finding.ruleId))}</span>
          ${owaspBadges}
        </div>
        <h3 class="finding-title">${escapeHtml(String(finding.title))}</h3>
        <div class="finding-loc-row">
          <span class="loc-label">位置</span>
          <code class="loc-path">${escapeHtml(String(finding.location))}</code>
        </div>
        <p class="finding-summary">${escapeHtml(String(finding.message))}</p>
        <div class="finding-actions">
          <button
            type="button"
            id="${btnId}"
            class="toggle-evidence-btn"
            aria-expanded="false"
            aria-controls="${panelId}"
            data-toggle-panel="${panelId}"
          >
            <span class="btn-chevron" aria-hidden="true">▸</span>
            <span class="btn-label">展开证据与修复指南</span>
          </button>
        </div>
      </div>
      <div id="${panelId}" class="finding-details" hidden>
        <div class="detail-block">
          <div class="detail-label">转义高亮证据片段（隐藏字符以 \\uXXXX 显式标出）</div>
          <pre class="evidence-pre"><code>${highlightEscapedEvidence(String(finding.evidence))}</code></pre>
        </div>
        <div class="detail-block detail-remediation">
          <div class="detail-label">修复建议</div>
          <p class="remediation-text">${escapeHtml(String(finding.recommendation))}</p>
        </div>
      </div>
    </article>`;
}

/**
 * 渲染零外部 CDN 依赖的单文件交互式 HTML 安全审计报告
 * 纯内联 CSS + 轻量原生 JS，无任何外部 http(s):// 资源加载，在 900px–1100px 宽度下无横向溢出。
 */
export function formatHtmlReport(report: AuditReport): string {
  const numericScore = Number(report.score);
  const clampedScore = Number.isFinite(numericScore)
    ? Math.max(0, Math.min(100, Math.round(numericScore)))
    : 0;
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = (circumference * (1 - clampedScore / 100)).toFixed(2);
  const allOwasp = [
    ...new Set(report.findings.flatMap((f) => f.owasp))
  ].sort();

  const owaspSummaryHtml =
    allOwasp.length > 0
      ? allOwasp
          .map(
            (id) =>
              `<span class="chip chip-owasp">${escapeHtml(String(id))}</span>`
          )
          .join("")
      : `<span class="chip chip-clean">无风险命中</span>`;

  const isEmptyTarget = report.metadata?.scannedFiles === 0;
  const findingsHtml =
    report.findings.length > 0
      ? report.findings.map((f, idx) => renderFindingCard(f, idx)).join("\n")
      : isEmptyTarget
        ? `<div class="empty-safe">
            <div class="empty-safe-icon" aria-hidden="true">!</div>
            <h3>未发现可审计文件（已扫描 0 个文件）</h3>
            <p>目标目录中未匹配到 Agent Skill / 规则文件或 MCP 配置文件，请确认扫描路径是否正确。</p>
          </div>`
        : `<div class="empty-safe">
            <div class="empty-safe-icon" aria-hidden="true">✓</div>
            <h3>未检出已知安全风险</h3>
            <p>当前目标已通过 mcp-xray 静态与只读审计检查，安全总分 100/100。</p>
          </div>`;

  const counts = {
    CRITICAL: normalizeNonNegInt(report.summary.CRITICAL),
    HIGH: normalizeNonNegInt(report.summary.HIGH),
    MEDIUM: normalizeNonNegInt(report.summary.MEDIUM),
    LOW: normalizeNonNegInt(report.summary.LOW),
    total: normalizeNonNegInt(report.summary.total)
  };
  const safeVersion = escapeHtml(String(report.version));
  const safeTarget = escapeHtml(String(report.target));
  const safeTargetType = escapeHtml(String(report.targetType));
  const safeScannedAt = escapeHtml(String(report.scannedAt));
  const safeRiskLevel = escapeHtml(String(report.riskLevel));

  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcp-xray 安全审计报告 — ${safeTarget}</title>
  <style>
    :root {
      --bg-page: #f3f5f8;
      --bg-surface: #ffffff;
      --bg-subtle: #f8fafc;
      --bg-code: #f1f5f9;
      --border: #dde3ec;
      --border-strong: #cbd5e1;
      --text-primary: #0f172a;
      --text-secondary: #475569;
      --text-muted: #64748b;
      --accent: #2563eb;
      --accent-soft: #eff6ff;
      --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
      --shadow-md: 0 4px 12px rgba(15, 23, 42, 0.06);

      --critical-fg: #b91c1c;
      --critical-bg: #fef2f2;
      --critical-bd: #fecaca;

      --high-fg: #c2410c;
      --high-bg: #fff7ed;
      --high-bd: #fed7aa;

      --medium-fg: #a16207;
      --medium-bg: #fefce8;
      --medium-bd: #fde68a;

      --low-fg: #1d4ed8;
      --low-bg: #eff6ff;
      --low-bd: #bfdbfe;

      --safe-fg: #15803d;
      --safe-bg: #f0fdf4;
      --safe-bd: #bbf7d0;

      --hl-bg: #fef08a;
      --hl-fg: #854d0e;
      --hl-bd: #facc15;
    }

    [data-theme="dark"] {
      --bg-page: #0f172a;
      --bg-surface: #162032;
      --bg-subtle: #1e293b;
      --bg-code: #0b1220;
      --border: #2a3950;
      --border-strong: #3b4f6b;
      --text-primary: #e2e8f0;
      --text-secondary: #cbd5e1;
      --text-muted: #94a3b8;
      --accent: #60a5fa;
      --accent-soft: #172554;
      --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.28);
      --shadow-md: 0 4px 14px rgba(0, 0, 0, 0.35);

      --critical-fg: #fca5a5;
      --critical-bg: #3b171b;
      --critical-bd: #7f1d1d;

      --high-fg: #fdba74;
      --high-bg: #3b2114;
      --high-bd: #9a3412;

      --medium-fg: #fde047;
      --medium-bg: #362c12;
      --medium-bd: #854d0e;

      --low-fg: #93c5fd;
      --low-bg: #172554;
      --low-bd: #1e40af;

      --safe-fg: #86efac;
      --safe-bg: #132c1d;
      --safe-bd: #166534;

      --hl-bg: #713f12;
      --hl-fg: #fef08a;
      --hl-bd: #ca8a04;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg-page);
      color: var(--text-primary);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, sans-serif;
      font-size: 14px;
      line-height: 1.6;
      -webkit-font-smoothing: antialiased;
      overflow-x: hidden;
    }

    code, pre {
      font-family: ui-monospace, "Cascadia Code", "JetBrains Mono", Consolas, Menlo, monospace;
    }

    .page-shell {
      width: 100%;
      max-width: 1024px;
      margin: 0 auto;
      padding: 20px 18px 40px;
    }

    /* 顶部栏 */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 9px;
      background: var(--bg-surface);
      border: 1px solid var(--border);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      color: var(--accent);
      font-weight: 800;
      font-size: 15px;
      box-shadow: var(--shadow-sm);
      flex-shrink: 0;
    }

    .brand-title {
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .brand-sub {
      font-size: 12px;
      color: var(--text-muted);
    }

    .theme-btn {
      border: 1px solid var(--border);
      background: var(--bg-surface);
      color: var(--text-primary);
      border-radius: 8px;
      padding: 7px 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
    }

    .theme-btn:hover {
      background: var(--bg-subtle);
      border-color: var(--border-strong);
    }

    /* 总览卡片 */
    .overview-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      box-shadow: var(--shadow-md);
      display: grid;
      grid-template-columns: 152px minmax(0, 1fr);
      gap: 20px;
      align-items: center;
      margin-bottom: 16px;
    }

    .score-panel {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding-right: 12px;
      border-right: 1px solid var(--border);
    }

    .gauge-wrap {
      position: relative;
      width: 112px;
      height: 112px;
    }

    .gauge-svg {
      width: 112px;
      height: 112px;
      transform: rotate(-90deg);
    }

    .gauge-track {
      fill: none;
      stroke: var(--border);
      stroke-width: 9;
    }

    .gauge-arc {
      fill: none;
      stroke-width: 9;
      stroke-linecap: round;
      transition: stroke-dashoffset 0.35s ease;
    }

    .tone-safe .gauge-arc { stroke: var(--safe-fg); }
    .tone-low .gauge-arc { stroke: var(--low-fg); }
    .tone-medium .gauge-arc { stroke: var(--medium-fg); }
    .tone-high .gauge-arc { stroke: var(--high-fg); }
    .tone-critical .gauge-arc { stroke: var(--critical-fg); }

    .gauge-center {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      line-height: 1.1;
    }

    .gauge-score {
      font-size: 28px;
      font-weight: 800;
      letter-spacing: -0.02em;
    }

    .gauge-unit {
      font-size: 11px;
      color: var(--text-muted);
      margin-top: 2px;
    }

    .risk-pill {
      display: inline-flex;
      align-items: center;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.03em;
      border: 1px solid transparent;
    }

    .risk-pill.tone-safe { color: var(--safe-fg); background: var(--safe-bg); border-color: var(--safe-bd); }
    .risk-pill.tone-low { color: var(--low-fg); background: var(--low-bg); border-color: var(--low-bd); }
    .risk-pill.tone-medium { color: var(--medium-fg); background: var(--medium-bg); border-color: var(--medium-bd); }
    .risk-pill.tone-high { color: var(--high-fg); background: var(--high-bg); border-color: var(--high-bd); }
    .risk-pill.tone-critical { color: var(--critical-fg); background: var(--critical-bg); border-color: var(--critical-bd); }

    .meta-grid {
      display: flex;
      flex-direction: column;
      gap: 12px;
      min-width: 0;
    }

    .meta-dl {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 16px;
      margin: 0;
    }

    .meta-item {
      min-width: 0;
    }

    .meta-item dt {
      font-size: 11px;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-bottom: 2px;
    }

    .meta-item dd {
      margin: 0;
      font-size: 13px;
      font-weight: 600;
      color: var(--text-primary);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .owasp-row {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    .owasp-label {
      font-size: 11px;
      color: var(--text-muted);
      font-weight: 600;
      margin-right: 2px;
    }

    /* 四项统计卡 */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 16px;
    }

    .kpi-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 11px;
      padding: 12px 14px;
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      box-shadow: var(--shadow-sm);
    }

    .kpi-label {
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }

    .kpi-value {
      font-size: 22px;
      font-weight: 800;
      line-height: 1;
    }

    .kpi-critical .kpi-label, .kpi-critical .kpi-value { color: var(--critical-fg); }
    .kpi-high .kpi-label, .kpi-high .kpi-value { color: var(--high-fg); }
    .kpi-medium .kpi-label, .kpi-medium .kpi-value { color: var(--medium-fg); }
    .kpi-low .kpi-label, .kpi-low .kpi-value { color: var(--low-fg); }

    /* 筛选与搜索栏 */
    .toolbar {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px 14px;
      margin-bottom: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      box-shadow: var(--shadow-sm);
    }

    .toolbar-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }

    .filter-tabs {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    .filter-tab {
      border: 1px solid var(--border);
      background: var(--bg-subtle);
      color: var(--text-secondary);
      border-radius: 8px;
      padding: 6px 11px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: all 0.14s ease;
    }

    .filter-tab:hover {
      border-color: var(--border-strong);
      color: var(--text-primary);
    }

    .filter-tab.is-active {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }

    .filter-count {
      font-size: 11px;
      padding: 1px 6px;
      border-radius: 999px;
      background: rgba(15, 23, 42, 0.08);
    }

    .filter-tab.is-active .filter-count {
      background: rgba(255, 255, 255, 0.22);
      color: #ffffff;
    }

    .search-and-ops {
      display: flex;
      align-items: center;
      gap: 8px;
      flex: 1 1 280px;
      justify-content: flex-end;
      flex-wrap: wrap;
    }

    .search-input {
      flex: 1 1 220px;
      max-width: 340px;
      min-width: 160px;
      border: 1px solid var(--border);
      background: var(--bg-subtle);
      color: var(--text-primary);
      border-radius: 8px;
      padding: 7px 11px;
      font-size: 13px;
      outline: none;
    }

    .search-input:focus {
      border-color: var(--accent);
      background: var(--bg-surface);
    }

    .bulk-btn {
      border: 1px solid var(--border);
      background: var(--bg-subtle);
      color: var(--text-secondary);
      border-radius: 8px;
      padding: 7px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }

    .bulk-btn:hover {
      color: var(--text-primary);
      border-color: var(--border-strong);
    }

    .result-status {
      font-size: 12px;
      color: var(--text-muted);
    }

    /* 告警卡片列表 */
    .findings-list {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .finding-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-left-width: 4px;
      border-radius: 12px;
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }

    .finding-card.sev-critical { border-left-color: var(--critical-fg); }
    .finding-card.sev-high { border-left-color: var(--high-fg); }
    .finding-card.sev-medium { border-left-color: var(--medium-fg); }
    .finding-card.sev-low { border-left-color: var(--low-fg); }

    .finding-head {
      padding: 14px 16px;
    }

    .finding-meta-row {
      display: flex;
      align-items: center;
      gap: 7px;
      flex-wrap: wrap;
      margin-bottom: 6px;
    }

    .finding-index {
      font-size: 12px;
      font-weight: 700;
      color: var(--text-muted);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.03em;
      border: 1px solid transparent;
    }

    .badge.sev-critical { color: var(--critical-fg); background: var(--critical-bg); border-color: var(--critical-bd); }
    .badge.sev-high { color: var(--high-fg); background: var(--high-bg); border-color: var(--high-bd); }
    .badge.sev-medium { color: var(--medium-fg); background: var(--medium-bg); border-color: var(--medium-bd); }
    .badge.sev-low { color: var(--low-fg); background: var(--low-bg); border-color: var(--low-bd); }

    .chip {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--bg-subtle);
      color: var(--text-secondary);
    }

    .chip-rule {
      font-family: ui-monospace, Consolas, monospace;
      color: var(--text-primary);
    }

    .chip-owasp {
      color: var(--accent);
      background: var(--accent-soft);
      border-color: transparent;
    }

    .chip-clean {
      color: var(--safe-fg);
      background: var(--safe-bg);
      border-color: var(--safe-bd);
    }

    .finding-title {
      margin: 0 0 6px;
      font-size: 15px;
      font-weight: 700;
      color: var(--text-primary);
      overflow-wrap: anywhere;
    }

    .finding-loc-row {
      display: flex;
      align-items: baseline;
      gap: 8px;
      margin-bottom: 6px;
      flex-wrap: wrap;
    }

    .loc-label {
      font-size: 11px;
      color: var(--text-muted);
      font-weight: 600;
      flex-shrink: 0;
    }

    .loc-path {
      font-size: 12px;
      background: var(--bg-code);
      color: var(--text-primary);
      padding: 2px 7px;
      border-radius: 5px;
      border: 1px solid var(--border);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .finding-summary {
      margin: 0 0 10px;
      color: var(--text-secondary);
      font-size: 13px;
      overflow-wrap: anywhere;
    }

    .finding-actions {
      display: flex;
      align-items: center;
    }

    .toggle-evidence-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid var(--border-strong);
      background: var(--bg-subtle);
      color: var(--text-primary);
      border-radius: 7px;
      padding: 6px 11px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.14s ease, border-color 0.14s ease;
    }

    .toggle-evidence-btn:hover {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--accent);
    }

    .btn-chevron {
      display: inline-block;
      transition: transform 0.16s ease;
    }

    .toggle-evidence-btn[aria-expanded="true"] .btn-chevron {
      transform: rotate(90deg);
    }

    /* 展开详情区 */
    .finding-details {
      border-top: 1px solid var(--border);
      background: var(--bg-subtle);
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .finding-details[hidden] {
      display: none;
    }

    .detail-label {
      font-size: 11px;
      font-weight: 700;
      color: var(--text-muted);
      margin-bottom: 6px;
      letter-spacing: 0.02em;
    }

    .evidence-pre {
      margin: 0;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg-code);
      color: var(--text-primary);
      font-size: 12px;
      line-height: 1.55;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
      max-width: 100%;
    }

    .tok-hl {
      background: var(--hl-bg);
      color: var(--hl-fg);
      border: 1px solid var(--hl-bd);
      border-radius: 4px;
      padding: 0 3px;
      font-weight: 700;
    }

    .detail-remediation {
      background: var(--safe-bg);
      border: 1px solid var(--safe-bd);
      border-radius: 8px;
      padding: 10px 12px;
    }

    .detail-remediation .detail-label {
      color: var(--safe-fg);
      margin-bottom: 4px;
    }

    .remediation-text {
      margin: 0;
      font-size: 13px;
      color: var(--text-primary);
      overflow-wrap: anywhere;
    }

    .empty-safe, .empty-filtered {
      background: var(--bg-surface);
      border: 1px dashed var(--border-strong);
      border-radius: 12px;
      padding: 28px 18px;
      text-align: center;
      color: var(--text-secondary);
    }

    .empty-safe-icon {
      width: 40px;
      height: 40px;
      margin: 0 auto 10px;
      border-radius: 50%;
      background: var(--safe-bg);
      color: var(--safe-fg);
      border: 1px solid var(--safe-bd);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
      font-weight: 800;
    }

    .footer {
      margin-top: 22px;
      text-align: center;
      font-size: 12px;
      color: var(--text-muted);
    }

    @media (max-width: 740px) {
      .overview-card {
        grid-template-columns: 1fr;
      }
      .score-panel {
        border-right: none;
        border-bottom: 1px solid var(--border);
        padding-right: 0;
        padding-bottom: 14px;
      }
      .kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
      .meta-dl {
        grid-template-columns: 1fr;
      }
    }
  </style>
</head>
<body>
  <div class="page-shell">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">X</div>
        <div>
          <h1 class="brand-title">mcp-xray 安全审计报告</h1>
          <div class="brand-sub">离线确定性 MCP Server &amp; Agent Skill 安全体检 · v${safeVersion}</div>
        </div>
      </div>
      <button type="button" id="theme-toggle" class="theme-btn" aria-label="切换浅色或深色主题">切换深色模式</button>
    </header>

    <section class="overview-card ${riskToneClass(report.riskLevel)}" aria-label="安全评分总览">
      <div class="score-panel">
        <div class="gauge-wrap">
          <svg class="gauge-svg" viewBox="0 0 112 112" role="img" aria-label="安全评分 ${clampedScore} 分">
            <circle class="gauge-track" cx="56" cy="56" r="${radius}"></circle>
            <circle
              class="gauge-arc"
              cx="56"
              cy="56"
              r="${radius}"
              stroke-dasharray="${circumference.toFixed(2)}"
              stroke-dashoffset="${dashOffset}"
            ></circle>
          </svg>
          <div class="gauge-center">
            <span class="gauge-score">${clampedScore}</span>
            <span class="gauge-unit">/ 100 分</span>
          </div>
        </div>
        <span class="risk-pill ${riskToneClass(report.riskLevel)}">${safeRiskLevel}</span>
      </div>

      <div class="meta-grid">
        <dl class="meta-dl">
          <div class="meta-item">
            <dt>审计目标</dt>
            <dd>${safeTarget}</dd>
          </div>
          <div class="meta-item">
            <dt>目标类型</dt>
            <dd>${safeTargetType}</dd>
          </div>
          <div class="meta-item">
            <dt>扫描时间 (UTC)</dt>
            <dd>${safeScannedAt}</dd>
          </div>
          <div class="meta-item">
            <dt>告警总数</dt>
            <dd>${counts.total} 条</dd>
          </div>
        </dl>
        <div class="owasp-row">
          <span class="owasp-label">OWASP 映射:</span>
          ${owaspSummaryHtml}
        </div>
      </div>
    </section>

    <section class="kpi-grid" aria-label="风险等级汇总">
      <div class="kpi-card kpi-critical">
        <span class="kpi-label">CRITICAL</span>
        <span class="kpi-value">${counts.CRITICAL}</span>
      </div>
      <div class="kpi-card kpi-high">
        <span class="kpi-label">HIGH</span>
        <span class="kpi-value">${counts.HIGH}</span>
      </div>
      <div class="kpi-card kpi-medium">
        <span class="kpi-label">MEDIUM</span>
        <span class="kpi-value">${counts.MEDIUM}</span>
      </div>
      <div class="kpi-card kpi-low">
        <span class="kpi-label">LOW</span>
        <span class="kpi-value">${counts.LOW}</span>
      </div>
    </section>

    <section class="toolbar" aria-label="筛选与搜索">
      <div class="toolbar-row">
        <div class="filter-tabs" role="tablist" aria-label="按风险等级筛选">
          <button type="button" class="filter-tab is-active" data-filter="ALL" aria-pressed="true">全部 <span class="filter-count">${counts.total}</span></button>
          <button type="button" class="filter-tab" data-filter="CRITICAL" aria-pressed="false">CRITICAL <span class="filter-count">${counts.CRITICAL}</span></button>
          <button type="button" class="filter-tab" data-filter="HIGH" aria-pressed="false">HIGH <span class="filter-count">${counts.HIGH}</span></button>
          <button type="button" class="filter-tab" data-filter="MEDIUM" aria-pressed="false">MEDIUM <span class="filter-count">${counts.MEDIUM}</span></button>
          <button type="button" class="filter-tab" data-filter="LOW" aria-pressed="false">LOW <span class="filter-count">${counts.LOW}</span></button>
        </div>

        <div class="search-and-ops">
          <input
            type="search"
            id="finding-search"
            class="search-input"
            placeholder="搜索规则 ID、标题、位置或证据..."
            aria-label="搜索安全发现"
          />
          <button type="button" id="expand-all-btn" class="bulk-btn">全部展开</button>
          <button type="button" id="collapse-all-btn" class="bulk-btn">全部收起</button>
        </div>
      </div>
      <div id="result-status" class="result-status">显示 ${counts.total} / ${counts.total} 条安全发现</div>
    </section>

    <main id="findings-container" class="findings-list">
      ${findingsHtml}
    </main>

    <div id="empty-filtered" class="empty-filtered" hidden>
      没有匹配当前筛选条件或关键词的安全发现。
    </div>

    <footer class="footer">
      由 mcp-xray v${safeVersion} 本地静态与只读引擎离线生成 · 零外部资源依赖
    </footer>
  </div>

  <script>
    (function () {
      var root = document.documentElement;
      var themeBtn = document.getElementById("theme-toggle");
      var filterTabs = Array.prototype.slice.call(document.querySelectorAll(".filter-tab"));
      var searchInput = document.getElementById("finding-search");
      var cards = Array.prototype.slice.call(document.querySelectorAll(".finding-card"));
      var statusEl = document.getElementById("result-status");
      var emptyFilteredEl = document.getElementById("empty-filtered");
      var expandAllBtn = document.getElementById("expand-all-btn");
      var collapseAllBtn = document.getElementById("collapse-all-btn");

      var activeSeverity = "ALL";
      var totalCount = cards.length;

      function applyFilters() {
        var keyword = searchInput ? searchInput.value.trim().toLowerCase() : "";
        var visible = 0;

        for (var i = 0; i < cards.length; i += 1) {
          var card = cards[i];
          var sev = card.getAttribute("data-severity") || "";
          var hay = card.getAttribute("data-search") || "";
          var matchSev = activeSeverity === "ALL" || sev === activeSeverity;
          var matchQuery = keyword === "" || hay.indexOf(keyword) !== -1;
          var show = matchSev && matchQuery;
          card.hidden = !show;
          if (show) visible += 1;
        }

        if (statusEl) {
          statusEl.textContent = "显示 " + visible + " / " + totalCount + " 条安全发现";
        }
        if (emptyFilteredEl) {
          emptyFilteredEl.hidden = totalCount === 0 || visible > 0;
        }
      }

      for (var i = 0; i < filterTabs.length; i += 1) {
        filterTabs[i].addEventListener("click", function (ev) {
          var btn = ev.currentTarget;
          activeSeverity = btn.getAttribute("data-filter") || "ALL";
          for (var j = 0; j < filterTabs.length; j += 1) {
            var isCurrent = filterTabs[j] === btn;
            filterTabs[j].classList.toggle("is-active", isCurrent);
            filterTabs[j].setAttribute("aria-pressed", isCurrent ? "true" : "false");
          }
          applyFilters();
        });
      }

      if (searchInput) {
        searchInput.addEventListener("input", applyFilters);
      }

      function setCardExpanded(btn, expanded) {
        var panelId = btn.getAttribute("data-toggle-panel");
        var panel = panelId ? document.getElementById(panelId) : null;
        if (!panel) return;
        panel.hidden = !expanded;
        btn.setAttribute("aria-expanded", expanded ? "true" : "false");
        var label = btn.querySelector(".btn-label");
        if (label) {
          label.textContent = expanded ? "收起证据与修复指南" : "展开证据与修复指南";
        }
      }

      var toggleBtns = Array.prototype.slice.call(document.querySelectorAll(".toggle-evidence-btn"));
      for (var k = 0; k < toggleBtns.length; k += 1) {
        toggleBtns[k].addEventListener("click", function (ev) {
          var btn = ev.currentTarget;
          var isExpanded = btn.getAttribute("aria-expanded") === "true";
          setCardExpanded(btn, !isExpanded);
        });
      }

      if (expandAllBtn) {
        expandAllBtn.addEventListener("click", function () {
          for (var m = 0; m < toggleBtns.length; m += 1) {
            setCardExpanded(toggleBtns[m], true);
          }
        });
      }

      if (collapseAllBtn) {
        collapseAllBtn.addEventListener("click", function () {
          for (var n = 0; n < toggleBtns.length; n += 1) {
            setCardExpanded(toggleBtns[n], false);
          }
        });
      }

      if (themeBtn) {
        themeBtn.addEventListener("click", function () {
          var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
          root.setAttribute("data-theme", next);
          themeBtn.textContent = next === "dark" ? "切换浅色模式" : "切换深色模式";
        });
      }
    })();
  </script>
</body>
</html>
`;
}
