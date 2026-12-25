import type {
  AuditReport,
  Finding,
  RiskLevel,
  RuleId,
  Severity,
  SeveritySummary
} from "../types/index.js";

/**
 * 严重度排序权重（越大越严重）
 */
export const SEVERITY_RANK: Record<Severity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
};

/**
 * 各严重度对应的单次基础扣分、重复触发衰减扣分与单规则扣分上限
 */
const PENALTY_CONFIG: Record<
  Severity,
  { first: number; repeat: number; cap: number }
> = {
  CRITICAL: { first: 35, repeat: 15, cap: 70 },
  HIGH: { first: 20, repeat: 10, cap: 45 },
  MEDIUM: { first: 10, repeat: 5, cap: 25 },
  LOW: { first: 4, repeat: 2, cap: 10 }
};

export const TOOL_VERSION = "0.1.0";

/**
 * 汇总各严重度告警数量
 */
export function summarizeFindings(findings: Finding[]): SeveritySummary {
  const summary: SeveritySummary = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    total: findings.length
  };
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }
  return summary;
}

/**
 * 对告警按严重度降序、规则编号升序、位置升序排序并去重
 */
export function normalizeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const deduped: Finding[] = [];

  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.severity}|${finding.location}|${finding.title}|${finding.evidence}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(finding);
    }
  }

  return deduped.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.location.localeCompare(b.location);
  });
}

/**
 * 计算 0–100 安全评分（按规则分组采用衰减累加与单规则上限）
 */
export function calculateSecurityScore(findings: Finding[]): number {
  if (findings.length === 0) {
    return 100;
  }

  // 按规则分组，组内按严重度从高到低排列，确保最高严重度享受首条扣分与上限
  const grouped = new Map<RuleId, Finding[]>();
  for (const finding of findings) {
    const list = grouped.get(finding.ruleId);
    if (list) {
      list.push(finding);
    } else {
      grouped.set(finding.ruleId, [finding]);
    }
  }

  let totalPenalty = 0;
  for (const group of grouped.values()) {
    group.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    const highestSeverity = group[0]!.severity;
    const cap = PENALTY_CONFIG[highestSeverity].cap;

    let rulePenalty = 0;
    for (let i = 0; i < group.length; i += 1) {
      const sev = group[i]!.severity;
      const cfg = PENALTY_CONFIG[sev];
      rulePenalty += i === 0 ? cfg.first : cfg.repeat;
    }

    totalPenalty += Math.min(cap, rulePenalty);
  }

  return Math.max(0, 100 - totalPenalty);
}

/**
 * 根据安全分与告警严重度判定最终风险等级
 */
export function determineRiskLevel(score: number, findings: Finding[]): RiskLevel {
  if (findings.length === 0 && score === 100) {
    return "SAFE";
  }

  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");

  if (hasCritical || score < 40) {
    return "CRITICAL";
  }
  if (hasHigh || score < 65) {
    return "HIGH";
  }
  if (score < 85) {
    return "MEDIUM";
  }
  return "LOW";
}

/**
 * 判断告警列表是否命中 CI 失败阈值
 */
export function exceedsFailThreshold(
  findings: Finding[],
  failOn: Severity
): boolean {
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

/**
 * 构造标准化的完整审计报告
 */
export function buildAuditReport(params: {
  target: string;
  targetType: AuditReport["targetType"];
  findings: Finding[];
  metadata?: Record<string, unknown>;
}): AuditReport {
  const normalized = normalizeFindings(params.findings);
  const score = calculateSecurityScore(normalized);
  const riskLevel = determineRiskLevel(score, normalized);
  const summary = summarizeFindings(normalized);

  return {
    tool: "mcp-xray",
    version: TOOL_VERSION,
    target: params.target,
    targetType: params.targetType,
    scannedAt: new Date().toISOString(),
    score,
    riskLevel,
    summary,
    findings: normalized,
    ...(params.metadata ? { metadata: params.metadata } : {})
  };
}
