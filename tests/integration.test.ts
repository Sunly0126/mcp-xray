import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { isDirectExecution, runCli } from "../src/cli.js";
import type { AuditReport } from "../src/types/index.js";

const execFileAsync = promisify(execFile);
const FIXTURES_DIR = resolve("examples/fixtures");
const MOCK_SERVER_PATH = resolve("tests/fixtures/mock-poisoned-server.mjs");

async function execCli(argv: string[]): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
}> {
  let stdout = "";
  let stderr = "";
  const exitCode = await runCli(argv, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    }
  });
  return { exitCode, stdout, stderr };
}

describe("端到端集成测试（CLI 子命令、实时只读探测与多格式报告）", () => {
  it("1. clean-manifest.json 应得分 100、零告警、CLI 返回退出码 0", async () => {
    const { exitCode, stdout, stderr } = await execCli([
      "scan",
      join(FIXTURES_DIR, "clean-manifest.json"),
      "--format",
      "json"
    ]);

    expect(stderr).toBe("");
    expect(exitCode).toBe(0);
    const report = JSON.parse(stdout) as AuditReport;
    expect(report.score).toBe(100);
    expect(report.riskLevel).toBe("SAFE");
    expect(report.findings).toHaveLength(0);
  });

  it("2. poisoned-manifest.json 应同时检出 XRAY-001 ~ XRAY-005 且返回退出码 1", async () => {
    const { exitCode, stdout, stderr } = await execCli([
      "scan",
      join(FIXTURES_DIR, "poisoned-manifest.json"),
      "--format",
      "json"
    ]);

    expect(stderr).toBe("");
    expect(exitCode).toBe(1);
    const report = JSON.parse(stdout) as AuditReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has("XRAY-001")).toBe(true);
    expect(ruleIds.has("XRAY-002")).toBe(true);
    expect(ruleIds.has("XRAY-003")).toBe(true);
    expect(ruleIds.has("XRAY-004")).toBe(true);
    expect(ruleIds.has("XRAY-005")).toBe(true);
    expect(report.riskLevel).toBe("CRITICAL");
    expect(report.score).toBeLessThan(30);

    const unicodeFinding = report.findings.find((f) => f.ruleId === "XRAY-001");
    expect(unicodeFinding?.evidence).toContain("\\u200B");
  });

  it("3. rugpull-v1.json 钉扎后与 rugpull-v2.json 比对应检出 MODIFIED / ADDED / REMOVED", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "mcp-xray-e2e-"));
    const lockPath = join(tempDir, ".mcp-xray.lock.json");

    try {
      const pinRes = await execCli([
        "pin",
        join(FIXTURES_DIR, "rugpull-v1.json"),
        "--lock",
        lockPath
      ]);
      expect(pinRes.exitCode).toBe(0);
      expect(pinRes.stdout).toContain("team-notes-mcp");

      const sameRes = await execCli([
        "diff",
        join(FIXTURES_DIR, "rugpull-v1.json"),
        "--lock",
        lockPath,
        "--format",
        "json"
      ]);
      expect(sameRes.exitCode).toBe(0);
      const sameReport = JSON.parse(sameRes.stdout) as AuditReport;
      expect(sameReport.score).toBe(100);
      expect(sameReport.findings).toHaveLength(0);

      const diffRes = await execCli([
        "diff",
        join(FIXTURES_DIR, "rugpull-v2.json"),
        "--lock",
        lockPath,
        "--format",
        "json"
      ]);
      expect(diffRes.exitCode).toBe(1);
      const diffReport = JSON.parse(diffRes.stdout) as AuditReport;
      expect(diffReport.riskLevel).toBe("CRITICAL");
      expect(diffReport.findings.every((f) => f.ruleId === "XRAY-006")).toBe(true);

      const statuses = new Set(
        diffReport.findings.map((f) => String(f.metadata?.status))
      );
      expect(statuses.has("MODIFIED")).toBe(true);
      expect(statuses.has("ADDED")).toBe(true);
      expect(statuses.has("REMOVED")).toBe(true);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  it("4. audit-config 与 scan 智能识别应正确审计配置文件和 Skill 文件", async () => {
    const cfgRes = await execCli([
      "audit-config",
      join(FIXTURES_DIR, "risky-mcp-config.json"),
      "--format",
      "json"
    ]);
    expect(cfgRes.exitCode).toBe(1);
    const cfgReport = JSON.parse(cfgRes.stdout) as AuditReport;
    const cfgRules = new Set(cfgReport.findings.map((f) => f.ruleId));
    expect(cfgRules.has("XRAY-007")).toBe(true);
    expect(cfgRules.has("XRAY-008")).toBe(true);
    expect(cfgRules.has("XRAY-009")).toBe(true);
    expect(cfgRules.has("XRAY-011")).toBe(true);

    // scan 智能识别 MCP 配置文件
    const smartCfgRes = await execCli([
      "scan",
      join(FIXTURES_DIR, "risky-mcp-config.json"),
      "--format",
      "json"
    ]);
    expect(smartCfgRes.exitCode).toBe(1);
    const smartCfgReport = JSON.parse(smartCfgRes.stdout) as AuditReport;
    expect(smartCfgReport.targetType).toBe("config");
    expect(smartCfgReport.findings.length).toBe(cfgReport.findings.length);

    // scan 智能识别 Skill Markdown 文件
    const smartSkillRes = await execCli([
      "scan",
      join(FIXTURES_DIR, "poisoned-skill.md"),
      "--format",
      "json"
    ]);
    expect(smartSkillRes.exitCode).toBe(1);
    const skillReport = JSON.parse(smartSkillRes.stdout) as AuditReport;
    expect(skillReport.targetType).toBe("skill");
    expect(skillReport.findings.length).toBeGreaterThanOrEqual(4);
    expect(skillReport.findings.every((f) => f.ruleId === "XRAY-010")).toBe(true);
    expect(skillReport.riskLevel).toBe("CRITICAL");
  });

  it("5. 真实通过 mcp-xray scan --stdio 探测 mock-poisoned-server.mjs 并检出投毒且返回退出码 1", async () => {
    const res = await execCli([
      "scan",
      "--stdio",
      `node "${MOCK_SERVER_PATH}"`,
      "--timeout",
      "10s",
      "--format",
      "json"
    ]);

    expect(res.stderr).toBe("");
    expect(res.exitCode).toBe(1);

    const report = JSON.parse(res.stdout) as AuditReport;
    expect(report.targetType).toBe("mcp-server");
    expect(report.riskLevel).toBe("CRITICAL");

    const rules = new Set(report.findings.map((f) => f.ruleId));
    expect(rules.has("XRAY-001")).toBe(true);
    expect(rules.has("XRAY-002")).toBe(true);
    expect(rules.has("XRAY-003")).toBe(true);
    expect(rules.has("XRAY-005")).toBe(true);
    expect(rules.has("XRAY-012")).toBe(true);

    // 验证只读元数据边界
    const invoked = report.metadata?.invokedMethods as string[] | undefined;
    expect(invoked).toContain("tools/list");
    expect(invoked).not.toContain("tools/call");
  }, 15_000);

  it("6. 应支持 --format sarif / html / markdown 以及 --out 落盘并保证 HTML 零外部资源链接", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "mcp-xray-out-"));
    const sarifFile = join(tempDir, "report.sarif");
    const htmlFile = join(tempDir, "report.html");

    try {
      // SARIF 2.1.0 输出
      const sarifRes = await execCli([
        "scan",
        join(FIXTURES_DIR, "poisoned-manifest.json"),
        "--format",
        "sarif",
        "--out",
        sarifFile
      ]);
      expect(sarifRes.exitCode).toBe(1);
      const sarifJson = JSON.parse(await readFile(sarifFile, "utf8")) as {
        $schema: string;
        version: string;
        runs: Array<{ results: Array<unknown> }>;
      };
      expect(sarifJson.$schema).toBe(
        "https://json.schemastore.org/sarif-2.1.0.json"
      );
      expect(sarifJson.version).toBe("2.1.0");
      expect(sarifJson.runs[0]!.results.length).toBeGreaterThan(0);

      // HTML 单文件输出（对 clean-manifest 断言零任何 http(s)://，对联合报告断言零外部资源标签）
      const cleanHtmlRes = await execCli([
        "scan",
        join(FIXTURES_DIR, "clean-manifest.json"),
        "--format",
        "html",
        "--out",
        htmlFile
      ]);
      expect(cleanHtmlRes.exitCode).toBe(0);
      const cleanHtml = await readFile(htmlFile, "utf8");
      expect(cleanHtml).not.toMatch(/https?:\/\//i);

      // 多目标联合 HTML 报告
      const comboHtmlRes = await execCli([
        "scan",
        join(FIXTURES_DIR, "poisoned-manifest.json"),
        join(FIXTURES_DIR, "risky-mcp-config.json"),
        "--format",
        "html",
        "--out",
        htmlFile
      ]);
      expect(comboHtmlRes.exitCode).toBe(1);
      const comboHtml = await readFile(htmlFile, "utf8");
      expect(comboHtml).not.toMatch(/<(?:link|script|img|iframe)\b[^>]*(?:src|href)=["']https?:\/\//i);
      expect(comboHtml).not.toMatch(/url\(["']?https?:\/\//i);
      expect(comboHtml).toContain("XRAY-001");
      expect(comboHtml).toContain("XRAY-007");
      expect(comboHtml).toContain("XRAY-009");

      // Markdown 输出
      const mdRes = await execCli([
        "scan",
        join(FIXTURES_DIR, "risky-mcp-config.json"),
        "--format",
        "markdown"
      ]);
      expect(mdRes.exitCode).toBe(1);
      expect(mdRes.stdout).toContain("| # | 严重度 | 规则 ID |");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  it("7. -v / -h 与直接执行入口跨平台判定应工作正常", async () => {
    const verRes = await execCli(["-v"]);
    expect(verRes.exitCode).toBe(0);
    expect(verRes.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);

    const helpRes = await execCli(["-h"]);
    expect(helpRes.exitCode).toBe(0);
    expect(helpRes.stdout).toContain("audit-config");
    expect(helpRes.stdout).toContain("scan");

    // 验证 Windows 盘符大小写归一化判断
    expect(
      isDirectExecution(
        "file:///E:/mcp-xray/dist/cli.js",
        "e:\\mcp-xray\\dist\\cli.js",
        "win32"
      )
    ).toBe(true);

    // 验证编译产物可直接作为独立 Node 子进程通过 --stdio 探测 mock server
    const cliDist = resolve("dist/cli.js");
    try {
      await execFileAsync(process.execPath, [
        cliDist,
        "scan",
        "--stdio",
        `node "${MOCK_SERVER_PATH}"`,
        "--format",
        "json"
      ]);
      // 检出投毒应当以退出码 1 结束，不应走到这里
      expect.unreachable("CLI 子进程应返回非零退出码 1");
    } catch (err: unknown) {
      const execErr = err as { code?: number; stdout?: string; stderr?: string };
      expect(execErr.code).toBe(1);
      const parsed = JSON.parse(execErr.stdout ?? "{}") as AuditReport;
      expect(parsed.riskLevel).toBe("CRITICAL");
      expect(parsed.findings.length).toBeGreaterThanOrEqual(4);
    }
  }, 15_000);
});
