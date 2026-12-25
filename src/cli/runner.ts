import { existsSync, realpathSync } from "node:fs";
import { mkdir, readdir, stat, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join, posix, resolve, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { Command } from "commander";
import { auditMcpConfigObject } from "../auditors/config-auditor.js";
import { auditSkillPath, DEFAULT_SKIP_DIRS } from "../auditors/skill-auditor.js";
import { scanManifest } from "../engine/index.js";
import {
  buildDiffAuditReport,
  DEFAULT_LOCKFILE_NAME,
  diffToolsAgainstLockfile,
  pinToolsToLockfile,
  readLockfile,
  writeLockfile
} from "../pin/lockfile.js";
import {
  DEFAULT_PROBE_TIMEOUT_MS,
  parseHeaderEntries,
  parseTimeoutMs,
  probeHttpServer,
  probeStdioCommand,
  type ProbeResult
} from "../probe/index.js";
import { formatReport, type ReportFormat } from "../reporters/index.js";
import {
  buildAuditReport,
  exceedsFailThreshold,
  TOOL_VERSION
} from "../scoring/scorer.js";
import {
  loadJsonFile,
  loadManifestFromFile,
  parseToolManifest
} from "../sources/manifest.js";
import type { AuditReport, Finding, Severity, ToolManifest } from "../types/index.js";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

interface ProbeCliOptions {
  stdio?: string;
  url?: string;
  header?: string[];
  timeout?: string;
  server?: string;
}

interface CommonReportOptions {
  format: string;
  out?: string;
  failOn: string;
}

/**
 * 判断当前模块是否作为 CLI 入口直接运行
 * 兼容 Windows 盘符大小写归一化与 macOS/Linux 下 npx 软链接路径解析
 */
export function isDirectExecution(
  metaUrl: string,
  argv1: string | undefined = process.argv[1],
  platform: NodeJS.Platform = process.platform
): boolean {
  if (!argv1) {
    return false;
  }

  const isWin = platform === "win32";
  const pathApi = isWin ? win32 : posix;

  const normalizePath = (inputPath: string): string => {
    let resolved = pathApi.resolve(inputPath);
    if (platform === process.platform) {
      try {
        resolved = realpathSync(resolved);
      } catch {
        // 路径不存在或无法解析软链接时回退至 resolve 结果
      }
    }
    return isWin ? resolved.toLowerCase() : resolved;
  };

  try {
    const entryPath = normalizePath(argv1);
    const modulePath = normalizePath(
      fileURLToPath(metaUrl, { windows: isWin })
    );
    return entryPath === modulePath;
  } catch {
    return false;
  }
}

function collectHeader(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function parseFormat(raw: string): ReportFormat {
  const normalized = raw.trim().toLowerCase();
  if (normalized === "md") {
    return "markdown";
  }
  if (
    normalized === "pretty" ||
    normalized === "text" ||
    normalized === "json" ||
    normalized === "markdown" ||
    normalized === "sarif" ||
    normalized === "html"
  ) {
    return normalized;
  }
  throw new Error(
    `不支持的输出格式 "${raw}"，可选值: pretty | json | markdown | sarif | html`
  );
}

function parseSeverity(raw: string): Severity {
  const normalized = raw.trim().toUpperCase();
  if (
    normalized === "CRITICAL" ||
    normalized === "HIGH" ||
    normalized === "MEDIUM" ||
    normalized === "LOW"
  ) {
    return normalized;
  }
  throw new Error(
    `不支持的严重度阈值 "${raw}"，可选值: low | medium | high | critical`
  );
}

function isHttpUrl(target: string): boolean {
  return /^https?:\/\//i.test(target.trim());
}

/**
 * 判断已解析的 JSON 对象更符合 MCP 配置文件特征还是工具清单特征
 */
function isMcpConfigObject(raw: unknown): boolean {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return false;
  }
  const obj = raw as Record<string, unknown>;
  if (Array.isArray(obj.tools)) {
    return false;
  }
  if (obj.mcpServers && typeof obj.mcpServers === "object" && !Array.isArray(obj.mcpServers)) {
    return true;
  }
  if (obj.servers && typeof obj.servers === "object" && !Array.isArray(obj.servers)) {
    return true;
  }
  if (
    obj.mcp &&
    typeof obj.mcp === "object" &&
    !Array.isArray(obj.mcp) &&
    (obj.mcp as Record<string, unknown>).servers &&
    typeof (obj.mcp as Record<string, unknown>).servers === "object"
  ) {
    return true;
  }
  return false;
}

/**
 * 基于只读探测结果构造 MCP Server 扫描报告
 */
function buildProbeAuditReport(probe: ProbeResult): AuditReport {
  const report = scanManifest(probe.manifest, probe.endpoint, "mcp-server");
  return {
    ...report,
    metadata: {
      ...(report.metadata ?? {}),
      transport: probe.transport,
      serverInfo: probe.serverInfo,
      resourceCount: probe.resources.length,
      promptCount: probe.prompts.length,
      invokedMethods: [...probe.invokedMethods],
      durationMs: probe.durationMs
    }
  };
}

/**
 * 按探测选项或本地路径加载 ToolManifest（供 pin / diff 共用）
 */
async function resolveManifestFromInput(
  target: string | undefined,
  opts: ProbeCliOptions
): Promise<{ manifest: ToolManifest; label: string }> {
  if (opts.stdio && opts.url) {
    throw new Error("--stdio 与 --url 不能同时使用，请二选一。");
  }

  if ((opts.stdio || opts.url) && target) {
    throw new Error(
      `不能同时指定位置目标 "${target}" 与 --stdio / --url，请二选一或分开执行。`
    );
  }

  const timeoutMs = parseTimeoutMs(opts.timeout, DEFAULT_PROBE_TIMEOUT_MS);
  const headers = parseHeaderEntries(opts.header);

  if (opts.stdio) {
    const probe = await probeStdioCommand(opts.stdio, {
      timeoutMs,
      serverName: opts.server
    });
    return { manifest: probe.manifest, label: opts.stdio };
  }

  const httpTarget = opts.url ?? (target && isHttpUrl(target) ? target : undefined);
  if (httpTarget) {
    const probe = await probeHttpServer({
      url: httpTarget,
      headers,
      timeoutMs,
      serverName: opts.server
    });
    return { manifest: probe.manifest, label: httpTarget };
  }

  if (!target) {
    throw new Error(
      "请提供本地 manifest 文件路径，或通过 --stdio / --url 指定实时 MCP Server。"
    );
  }

  const resolvedPath = resolve(target);
  const manifest = await loadManifestFromFile(resolvedPath);
  if (opts.server) {
    manifest.server = opts.server;
  }
  return { manifest, label: target };
}

/**
 * 递归发现目录内常见的 MCP 客户端配置文件：
 * .vscode/mcp.json、.cursor/mcp.json、claude_desktop_config.json、.mcp.json、mcp_config.json
 */
async function discoverMcpConfigFiles(rootDir: string): Promise<string[]> {
  const discovered: string[] = [];

  async function walk(dir: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(entry.name)) {
          await walk(fullPath);
        }
        continue;
      }

      const lowerName = entry.name.toLowerCase();
      const parentLower = basename(dir).toLowerCase();

      if (
        lowerName === "claude_desktop_config.json" ||
        lowerName === ".mcp.json" ||
        lowerName === "mcp_config.json" ||
        (lowerName === "mcp.json" &&
          (parentLower === ".vscode" || parentLower === ".cursor"))
      ) {
        discovered.push(fullPath);
      }
    }
  }

  await walk(rootDir);
  return discovered.sort();
}

/**
 * 智能识别单个 scan 目标（本地 Manifest JSON、MCP 配置文件、目录/Skill 文件或远程 HTTP URL）
 */
async function scanSmartSingleTarget(
  target: string,
  opts: ProbeCliOptions,
  onWarn?: (message: string) => void
): Promise<AuditReport> {
  const timeoutMs = parseTimeoutMs(opts.timeout, DEFAULT_PROBE_TIMEOUT_MS);
  const headers = parseHeaderEntries(opts.header);

  if (isHttpUrl(target)) {
    const probe = await probeHttpServer({
      url: target,
      headers,
      timeoutMs,
      serverName: opts.server
    });
    return buildProbeAuditReport(probe);
  }

  const resolvedPath = resolve(target);
  const info = await stat(resolvedPath);

  if (info.isDirectory()) {
    const skillReport = await auditSkillPath(resolvedPath);
    const configFiles = await discoverMcpConfigFiles(resolvedPath);

    const skillFileCount =
      typeof skillReport.metadata?.scannedFiles === "number"
        ? skillReport.metadata.scannedFiles
        : 0;

    const configReports: AuditReport[] = [];
    for (const cfgPath of configFiles) {
      try {
        const rawJson = await loadJsonFile(cfgPath);
        if (isMcpConfigObject(rawJson)) {
          configReports.push(auditMcpConfigObject(rawJson, cfgPath));
        }
      } catch (err: unknown) {
        const reason = err instanceof Error ? err.message : String(err);
        onWarn?.(`警告: 跳过无法解析的 MCP 配置文件 "${cfgPath}": ${reason}\n`);
      }
    }

    const totalScannedFiles = skillFileCount + configReports.length;

    if (configReports.length === 0) {
      return {
        ...skillReport,
        metadata: {
          ...(skillReport.metadata ?? {}),
          scannedFiles: totalScannedFiles,
          emptyTarget: totalScannedFiles === 0
        }
      };
    }

    const subReports: AuditReport[] =
      skillFileCount > 0 ? [skillReport, ...configReports] : configReports;

    if (subReports.length === 1) {
      return {
        ...subReports[0]!,
        metadata: {
          ...(subReports[0]!.metadata ?? {}),
          scannedFiles: totalScannedFiles,
          emptyTarget: false
        }
      };
    }

    const merged = mergeAuditReports(subReports);
    return {
      ...merged,
      target,
      metadata: {
        ...(merged.metadata ?? {}),
        scannedFiles: totalScannedFiles,
        emptyTarget: false,
        skillFiles: skillFileCount,
        configFiles: configReports.length
      }
    };
  }

  const ext = extname(resolvedPath).toLowerCase();
  if (ext !== ".json") {
    return auditSkillPath(resolvedPath);
  }

  const rawJson = await loadJsonFile(resolvedPath);
  if (isMcpConfigObject(rawJson)) {
    return auditMcpConfigObject(rawJson, target);
  }

  const fallbackName = basename(resolvedPath).replace(/\.json$/i, "");
  const manifest = parseToolManifest(rawJson, fallbackName);
  if (opts.server) {
    manifest.server = opts.server;
  }
  return scanManifest(manifest, target, "manifest");
}

/**
 * 将多个单目标审计报告聚合为一份综合报告（用于多文件联合体检或演示报告生成）
 */
function mergeAuditReports(reports: AuditReport[]): AuditReport {
  const combinedFindings: Finding[] = [];
  for (const rep of reports) {
    const label = basename(rep.target) || rep.target;
    for (const f of rep.findings) {
      const prefixedLocation = f.location.startsWith(label)
        ? f.location
        : `${label}::${f.location}`;
      combinedFindings.push({
        ...f,
        location: prefixedLocation,
        metadata: {
          ...(f.metadata ?? {}),
          sourceTarget: rep.target,
          sourceTargetType: rep.targetType
        }
      });
    }
  }

  return buildAuditReport({
    target: reports.map((r) => r.target).join(" + "),
    targetType: "composite",
    findings: combinedFindings,
    metadata: {
      targets: reports.map((r) => ({
        target: r.target,
        targetType: r.targetType,
        score: r.score,
        riskLevel: r.riskLevel,
        findingCount: r.findings.length
      }))
    }
  });
}

/**
 * 构建 mcp-xray CLI 程序实例（支持在自动化测试中注入 stdout / stderr）
 */
export function createCli(io?: CliIo): {
  program: Command;
  getExitCode: () => number;
} {
  const out = io ?? {
    stdout: (text: string) => process.stdout.write(text),
    stderr: (text: string) => process.stderr.write(text)
  };

  let exitCode = 0;

  const emitAndEvaluate = async (
    report: AuditReport,
    opts: CommonReportOptions
  ): Promise<void> => {
    const format = parseFormat(opts.format);
    const failOn = parseSeverity(opts.failOn);
    const rendered = formatReport(report, format);

    // 当扫描目录发现 0 个可审计文件时输出明确提示，避免静默误解为“已全面通过 100/100 SAFE”
    if (report.metadata?.scannedFiles === 0) {
      out.stderr(
        `提示: 在目标 "${report.target}" 中未发现任何可审计的 Agent Skill / 规则文件或 MCP 配置文件（scannedFiles=0），未执行实际规则检测。\n`
      );
    }

    if (opts.out) {
      const outPath = resolve(opts.out);
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, "utf8");
      out.stdout(
        `报告已写入 ${opts.out}（格式: ${format}，安全评分: ${report.score}/100，风险等级: ${report.riskLevel}，告警数: ${report.summary.total}）\n`
      );
    } else {
      out.stdout(rendered);
    }

    exitCode = exceedsFailThreshold(report.findings, failOn) ? 1 : 0;
  };

  const program = new Command();
  program
    .name("mcp-xray")
    .description(
      "零外部 API Key、支持离线与只读实时探测的 MCP Server & Agent Skill 安全审计 CLI 工具"
    )
    .version(TOOL_VERSION, "-v, --version", "显示版本号")
    .helpOption("-h, --help", "显示帮助信息")
    .configureOutput({
      writeOut: (str) => out.stdout(str),
      writeErr: (str) => out.stderr(str)
    });

  // 1. scan 子命令：智能识别文件/目录/配置或只读探测实时 MCP Server
  program
    .command("scan")
    .description(
      "智能扫描本地 Manifest JSON、MCP 配置、目录/Agent Skill，或只读探测实时 MCP Server"
    )
    .argument(
      "[targets...]",
      "待扫描的本地文件、目录路径或 Streamable HTTP URL（支持传多个目标合并生成报告）"
    )
    .option("--stdio <command>", "通过 Stdio 只读探测本地 MCP Server（不经过 shell 拼接）")
    .option("--url <url>", "通过 Streamable HTTP 只读探测 MCP Server 端点")
    .option(
      "--header <header>",
      '附带 HTTP 请求头（格式 "Key: Value"，可重复指定）',
      collectHeader,
      []
    )
    .option(
      "--timeout <duration>",
      "实时探测超时时间（毫秒或如 15s）",
      String(DEFAULT_PROBE_TIMEOUT_MS)
    )
    .option("--server <name>", "指定服务名称（用于报告标注）")
    .option(
      "-f, --format <format>",
      "报告格式: pretty | json | markdown | sarif | html",
      "pretty"
    )
    .option("-o, --out <file>", "将渲染后的报告写入指定文件路径")
    .option(
      "--fail-on <severity>",
      "触发非零退出码 1 的最低严重度: low | medium | high | critical",
      "high"
    )
    .action(
      async (
        targets: string[],
        opts: ProbeCliOptions & CommonReportOptions
      ) => {
        if (opts.stdio && opts.url) {
          throw new Error("--stdio 与 --url 不能同时指定，请二选一。");
        }

        if ((opts.stdio || opts.url) && targets.length > 0) {
          throw new Error(
            `不能同时指定位置目标（${targets.join(", ")}）与 --stdio / --url，请分开执行。`
          );
        }

        const timeoutMs = parseTimeoutMs(opts.timeout, DEFAULT_PROBE_TIMEOUT_MS);
        const headers = parseHeaderEntries(opts.header);

        if (opts.stdio) {
          const probe = await probeStdioCommand(opts.stdio, {
            timeoutMs,
            serverName: opts.server
          });
          const report = buildProbeAuditReport(probe);
          await emitAndEvaluate(report, opts);
          return;
        }

        if (opts.url) {
          const probe = await probeHttpServer({
            url: opts.url,
            headers,
            timeoutMs,
            serverName: opts.server
          });
          const report = buildProbeAuditReport(probe);
          await emitAndEvaluate(report, opts);
          return;
        }

        if (targets.length === 0) {
          throw new Error(
            "请提供至少一个扫描目标路径，或使用 --stdio / --url 探测实时 MCP Server。"
          );
        }

        if (targets.length === 1) {
          const report = await scanSmartSingleTarget(
            targets[0]!,
            opts,
            (msg) => out.stderr(msg)
          );
          await emitAndEvaluate(report, opts);
          return;
        }

        const subReports: AuditReport[] = [];
        for (const target of targets) {
          subReports.push(
            await scanSmartSingleTarget(target, opts, (msg) => out.stderr(msg))
          );
        }
        const merged = mergeAuditReports(subReports);
        await emitAndEvaluate(merged, opts);
      }
    );

  // 2. pin 子命令：生成/更新工具指纹锁定文件
  program
    .command("pin")
    .description(
      "计算工具规范化 SHA-256 指纹并写入锁定文件（Rug Pull 防护基准）"
    )
    .argument("[target]", "离线 tools/list 清单 JSON 路径或 Streamable HTTP URL")
    .option("-l, --lock <path>", "锁文件路径", DEFAULT_LOCKFILE_NAME)
    .option("--stdio <command>", "通过 Stdio 只读探测 MCP Server 并锁定指纹")
    .option("--url <url>", "通过 Streamable HTTP 只读探测 MCP Server 并锁定指纹")
    .option(
      "--header <header>",
      '附带 HTTP 请求头（格式 "Key: Value"，可重复指定）',
      collectHeader,
      []
    )
    .option(
      "--timeout <duration>",
      "实时探测超时时间（毫秒或如 15s）",
      String(DEFAULT_PROBE_TIMEOUT_MS)
    )
    .option("--server <name>", "覆写锁文件中的服务标识名")
    .action(
      async (
        target: string | undefined,
        opts: ProbeCliOptions & { lock: string }
      ) => {
        const { manifest } = await resolveManifestFromInput(target, opts);
        const resolvedLock = resolve(opts.lock);
        const serverName = opts.server ?? manifest.server ?? "default";

        const existing = existsSync(resolvedLock)
          ? await readLockfile(resolvedLock)
          : undefined;
        const nextLock = pinToolsToLockfile(
          serverName,
          manifest.tools,
          existing,
          manifest.instructions
        );
        await writeLockfile(resolvedLock, nextLock);

        out.stdout(
          `已成功钉扎服务 "${serverName}" 的 ${manifest.tools.length} 个工具指纹至 ${opts.lock}\n`
        );
        exitCode = 0;
      }
    );

  // 3. diff 子命令：对比当前工具定义与锁定文件，检出 Rug Pull 漂移
  program
    .command("diff")
    .description(
      "比对当前工具定义与锁定文件，检出 Rug Pull 篡改、静默新增与移除"
    )
    .argument("[target]", "当前 tools/list 清单 JSON 路径或 Streamable HTTP URL")
    .option("-l, --lock <path>", "锁文件路径", DEFAULT_LOCKFILE_NAME)
    .option("--stdio <command>", "通过 Stdio 只读探测实时 MCP Server 并执行漂移对比")
    .option("--url <url>", "通过 Streamable HTTP 只读探测实时 MCP Server 并执行漂移对比")
    .option(
      "--header <header>",
      '附带 HTTP 请求头（格式 "Key: Value"，可重复指定）',
      collectHeader,
      []
    )
    .option(
      "--timeout <duration>",
      "实时探测超时时间（毫秒或如 15s）",
      String(DEFAULT_PROBE_TIMEOUT_MS)
    )
    .option("--server <name>", "锁文件中的服务标识名")
    .option(
      "-f, --format <format>",
      "报告格式: pretty | json | markdown | sarif | html",
      "pretty"
    )
    .option("-o, --out <file>", "将渲染后的报告写入指定文件路径")
    .option(
      "--fail-on <severity>",
      "触发非零退出码 1 的最低严重度: low | medium | high | critical",
      "high"
    )
    .action(
      async (
        target: string | undefined,
        opts: ProbeCliOptions & CommonReportOptions & { lock: string }
      ) => {
        const { manifest, label } = await resolveManifestFromInput(target, opts);
        const resolvedLock = resolve(opts.lock);
        const lockfile = await readLockfile(resolvedLock);
        const serverName = opts.server ?? manifest.server ?? "default";

        const diffResult = diffToolsAgainstLockfile(
          serverName,
          manifest.tools,
          lockfile,
          manifest.instructions
        );
        const report = buildDiffAuditReport(diffResult, label);
        await emitAndEvaluate(report, opts);
      }
    );

  // 4. audit-config 子命令：专项体检 MCP 配置文件与危险权限组合
  program
    .command("audit-config")
    .description(
      "专项审计 claude_desktop_config.json / .vscode/mcp.json / Cursor / Windsurf 配置与高危权限组合"
    )
    .argument("<path>", "MCP 客户端 JSON 配置文件路径")
    .option(
      "-f, --format <format>",
      "报告格式: pretty | json | markdown | sarif | html",
      "pretty"
    )
    .option("-o, --out <file>", "将渲染后的报告写入指定文件路径")
    .option(
      "--fail-on <severity>",
      "触发非零退出码 1 的最低严重度: low | medium | high | critical",
      "high"
    )
    .action(async (configPath: string, opts: CommonReportOptions) => {
      const rawConfig = await loadJsonFile(resolve(configPath));
      const report = auditMcpConfigObject(rawConfig, configPath);
      await emitAndEvaluate(report, opts);
    });

  // 5. audit-skill 子命令：审计 AGENTS.md / SKILL.md / CLAUDE.md / .cursorrules
  program
    .command("audit-skill")
    .description(
      "专项审计本地 AGENTS.md、SKILL.md、CLAUDE.md、.cursorrules 等规则文件或目录"
    )
    .argument("<path>", "规则文件或目录路径")
    .option(
      "-f, --format <format>",
      "报告格式: pretty | json | markdown | sarif | html",
      "pretty"
    )
    .option("-o, --out <file>", "将渲染后的报告写入指定文件路径")
    .option(
      "--fail-on <severity>",
      "触发非零退出码 1 的最低严重度: low | medium | high | critical",
      "high"
    )
    .action(async (targetPath: string, opts: CommonReportOptions) => {
      const report = await auditSkillPath(resolve(targetPath));
      await emitAndEvaluate(report, opts);
    });

  return {
    program,
    getExitCode: () => exitCode
  };
}

/**
 * 以编程方式执行 CLI 参数并返回标准退出码（0 通过 / 1 检出高危风险 / 2 参数或运行错误）
 */
export async function runCli(argv: string[], io?: CliIo): Promise<number> {
  const { program, getExitCode } = createCli(io);
  program.exitOverride();

  try {
    await program.parseAsync(argv, { from: "user" });
    return getExitCode();
  } catch (err: unknown) {
    if (
      err &&
      typeof err === "object" &&
      "exitCode" in err &&
      (err as { exitCode: number }).exitCode === 0
    ) {
      return 0;
    }
    const message = err instanceof Error ? err.message : String(err);
    const stderr = io?.stderr ?? ((t: string) => process.stderr.write(t));
    stderr(`错误: ${message}\n`);
    return 2;
  }
}
