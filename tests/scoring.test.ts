import { describe, expect, it } from "vitest";
import { formatReport } from "../src/reporters/index.js";
import {
  buildAuditReport,
  calculateSecurityScore,
  determineRiskLevel,
  exceedsFailThreshold
} from "../src/scoring/scorer.js";
import type { Finding } from "../src/types/index.js";

function makeFinding(overrides: Partial<Finding>): Finding {
  return {
    ruleId: "XRAY-002",
    severity: "CRITICAL",
    title: "Test finding",
    message: "Test detail",
    location: "tools[0].description",
    evidence: "sample",
    owasp: ["MCP03"],
    recommendation: "Fix it",
    ...overrides
  };
}

describe("评分算法与报告渲染器", () => {
  it("零告警应得 100 分且风险等级为 SAFE", () => {
    const report = buildAuditReport({
      target: "clean.json",
      targetType: "manifest",
      findings: []
    });
    expect(report.score).toBe(100);
    expect(report.riskLevel).toBe("SAFE");
    expect(report.summary.total).toBe(0);
    expect(exceedsFailThreshold(report.findings, "LOW")).toBe(false);
  });

  it("同规则多次触发应按衰减计算且不超过单规则扣分上限", () => {
    const findings: Finding[] = [
      makeFinding({ ruleId: "XRAY-007", severity: "HIGH", location: "a" }),
      makeFinding({ ruleId: "XRAY-007", severity: "HIGH", location: "b" }),
      makeFinding({ ruleId: "XRAY-007", severity: "HIGH", location: "c" }),
      makeFinding({ ruleId: "XRAY-007", severity: "HIGH", location: "d" }),
      makeFinding({ ruleId: "XRAY-007", severity: "HIGH", location: "e" })
    ];
    // HIGH: 20 + 10 + 10 + 10 + 10 = 60，受单规则上限 45 封顶 => 100 - 45 = 55
    const score = calculateSecurityScore(findings);
    expect(score).toBe(55);
    expect(determineRiskLevel(score, findings)).toBe("HIGH");
  });

  it("应正确渲染 text、json 与 SARIF 2.1.0 报告", () => {
    const report = buildAuditReport({
      target: "sample.json",
      targetType: "manifest",
      findings: [makeFinding({ ruleId: "XRAY-001", severity: "HIGH" })]
    });

    const textOut = formatReport(report, "text");
    expect(textOut).toContain("mcp-xray");
    expect(textOut).toContain("XRAY-001");
    expect(textOut).toContain("80/100");

    const jsonOut = JSON.parse(formatReport(report, "json")) as {
      score: number;
      riskLevel: string;
    };
    expect(jsonOut.score).toBe(80);
    expect(jsonOut.riskLevel).toBe("HIGH");

    const sarifOut = JSON.parse(formatReport(report, "sarif")) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    expect(sarifOut.version).toBe("2.1.0");
    expect(sarifOut.runs[0]!.results[0]!.ruleId).toBe("XRAY-001");
  });
});
