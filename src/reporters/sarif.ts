import { createHash } from "node:crypto";
import { basename, relative, resolve } from "node:path";
import { RULE_CATALOG } from "../rules/catalog.js";
import type { AuditReport, Finding, Severity } from "../types/index.js";

/**
 * 将 mcp-xray 严重度映射为 SARIF 2.1.0 level
 */
function severityToSarifLevel(
  severity: Severity
): "error" | "warning" | "note" {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "LOW":
      return "note";
  }
}

/**
 * 将严重度映射为 GitHub Code Scanning 识别的 security-severity (0.0-10.0)
 */
function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case "CRITICAL":
      return "9.5";
    case "HIGH":
      return "7.8";
    case "MEDIUM":
      return "5.2";
    case "LOW":
      return "2.5";
  }
}

/**
 * 将单个路径分段净化为符合 GitHub Code Scanning 要求的合法相对 URI 分段（无空格/引号/冒号）
 */
function sanitizeUriSegment(segment: string): string {
  const cleaned = segment
    .replace(/::/g, "_")
    .replace(/["'<>|?*:\s]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned || "target";
}

/**
 * 判断目标字符串是否为 HTTP/HTTPS 远程 URL
 */
function isHttpTarget(raw: string): boolean {
  return /^https?:\/\//i.test(raw.trim());
}

/**
 * 为 --stdio / --url 实时探测目标生成合法的虚拟相对 URI
 */
function buildLiveTargetUri(
  rawTarget: string,
  transportHint?: unknown
): string {
  const trimmed = rawTarget.trim();
  if (transportHint === "streamable-http" || isHttpTarget(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const sanitizedHost = parsed.host
        .replace(/:/g, "-")
        .replace(/[^A-Za-z0-9._-]/g, "_")
        .replace(/^_+|_+$/g, "");
      return `mcp-live-target/${sanitizedHost || "http"}`;
    } catch {
      return "mcp-live-target/http";
    }
  }
  return "mcp-live-target/stdio";
}

/**
 * 将本地文件路径通过 path.relative(process.cwd(), path.resolve(file)) 归一化为
 * 不带盘符、不以 `/` 开头、不含空格/引号/`::` 的正斜杠相对路径
 */
function normalizeLocalFileUri(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return "mcp-target";
  }

  let rel = relative(process.cwd(), resolve(trimmed)).replace(/\\/g, "/");

  // 跨盘符（Windows 不同盘符下 relative 会返回带盘符绝对路径）或绝对路径兜底剥离
  if (/^[A-Za-z]:\//.test(rel)) {
    rel = rel.replace(/^[A-Za-z]:\//, "");
  }
  rel = rel.replace(/^\/+/, "");

  // 剥离越出工作目录的前导 ../，防止 GitHub Code Scanning 拒绝相对路径穿越
  while (rel.startsWith("../")) {
    rel = rel.slice(3);
  }
  if (rel === "" || rel === "." || rel === "..") {
    const fallbackName = basename(resolve(trimmed));
    rel = fallbackName || "mcp-target";
  }

  const normalizedSegments = rel
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== "." && seg !== "..")
    .map((seg) => sanitizeUriSegment(seg));

  return normalizedSegments.length > 0
    ? normalizedSegments.join("/")
    : "mcp-target";
}

/**
 * 判断一个 target 是否属于实时探测目标（--stdio / --url）
 */
function isLiveTarget(
  target: string,
  targetType?: unknown,
  transportHint?: unknown
): boolean {
  if (
    targetType === "mcp-server" ||
    transportHint === "stdio" ||
    transportHint === "streamable-http"
  ) {
    return true;
  }
  if (isHttpTarget(target)) {
    return true;
  }
  return false;
}

/**
 * 将报告或单条告警的目标归一化为兼容 GitHub Code Scanning 的 artifactLocation.uri
 */
function resolveArtifactUri(
  rawTarget: string,
  targetType?: unknown,
  transportHint?: unknown
): { uri: string; liveTarget?: string } {
  if (isLiveTarget(rawTarget, targetType, transportHint)) {
    return {
      uri: buildLiveTargetUri(rawTarget, transportHint),
      liveTarget: rawTarget
    };
  }
  if (targetType === "composite" && rawTarget.includes(" + ")) {
    const firstTarget = rawTarget.split(" + ")[0]?.trim() ?? "";
    if (firstTarget) {
      return { uri: normalizeLocalFileUri(firstTarget) };
    }
    return { uri: "mcp-composite-target" };
  }
  return { uri: normalizeLocalFileUri(rawTarget) };
}

/**
 * 解析告警中的物理文件路径与行号：
 * 1. 剥离多目标聚合引入的 `label::` 分隔符；
 * 2. 若末尾带有 `:line` 行号（如 SKILL.md:14 或 C:\dir\SKILL.md:14），解析出相对 URI 与行号；
 * 3. 对无明确行号的告警默认补齐 startLine: 1，确保完全兼容 GitHub Code Scanning。
 */
function parseLocationInfo(
  finding: Finding,
  report: AuditReport,
  fallback: { uri: string; liveTarget?: string }
): {
  uri: string;
  startLine: number;
  logicalPath: string;
  liveTarget?: string;
} {
  let effectiveFallback = fallback;
  const sourceTarget =
    typeof finding.metadata?.sourceTarget === "string"
      ? finding.metadata.sourceTarget
      : undefined;
  const sourceTargetType = finding.metadata?.sourceTargetType;

  if (sourceTarget) {
    effectiveFallback = resolveArtifactUri(sourceTarget, sourceTargetType);
  }

  let innerLocation = finding.location;
  const sepIdx = finding.location.indexOf("::");
  if (sepIdx !== -1) {
    const prefix = finding.location.slice(0, sepIdx).trim();
    innerLocation = finding.location.slice(sepIdx + 2).trim();
    if (!sourceTarget && prefix) {
      effectiveFallback = resolveArtifactUri(prefix, sourceTargetType);
    }
  }

  // 解析末尾的 :line 行号（支持 Windows 盘符路径如 C:\path\SKILL.md:14）
  const lineMatch = /^(.+?):(\d+)$/.exec(innerLocation);
  if (lineMatch) {
    const candidateFile = lineMatch[1]!.trim();
    const parsedLine = Number(lineMatch[2]);
    if (
      Number.isInteger(parsedLine) &&
      parsedLine >= 1 &&
      !candidateFile.startsWith("tools[") &&
      !candidateFile.startsWith("mcpServers.")
    ) {
      const uri = isLiveTarget(candidateFile, sourceTargetType)
        ? buildLiveTargetUri(candidateFile)
        : normalizeLocalFileUri(candidateFile);
      return {
        uri,
        startLine: parsedLine,
        logicalPath: innerLocation,
        ...(effectiveFallback.liveTarget
          ? { liveTarget: effectiveFallback.liveTarget }
          : {})
      };
    }
  }

  // 检查是否整个 innerLocation 本身就是文件路径（例如规则文件 Unicode 隐写定位到文件）
  const isPureFileLocation =
    !innerLocation.startsWith("tools[") &&
    !innerLocation.startsWith("mcpServers") &&
    !innerLocation.startsWith("server.") &&
    (innerLocation.includes("/") ||
      innerLocation.includes("\\") ||
      /\.(?:md|mdc|json|txt|cursorrules|windsurfrules|clinerules)$/i.test(
        innerLocation
      ));

  if (
    isPureFileLocation &&
    !effectiveFallback.liveTarget &&
    report.targetType !== "mcp-server"
  ) {
    return {
      uri: normalizeLocalFileUri(innerLocation),
      startLine: 1,
      logicalPath: innerLocation
    };
  }

  return {
    uri: effectiveFallback.uri,
    startLine: 1,
    logicalPath: innerLocation || finding.location,
    ...(effectiveFallback.liveTarget
      ? { liveTarget: effectiveFallback.liveTarget }
      : {})
  };
}

/**
 * 计算确定性的结果指纹（用于 GitHub Code Scanning 去重与基线跟踪）
 */
function computePartialFingerprint(target: string, finding: Finding): string {
  const payload = `${target}|${finding.ruleId}|${finding.location}|${finding.title}|${finding.evidence}`;
  return createHash("sha256").update(payload, "utf8").digest("hex").slice(0, 32);
}

/**
 * 渲染严格符合 SARIF 2.1.0 Schema 的安全审计报告（可直接上传 GitHub Code Scanning）
 */
export function formatSarifReport(report: AuditReport): string {
  const usedRuleIds = [...new Set(report.findings.map((f) => f.ruleId))];
  const ruleIndexMap = new Map<string, number>();

  const rules = usedRuleIds.map((ruleId, index) => {
    ruleIndexMap.set(ruleId, index);
    const def = RULE_CATALOG[ruleId];
    return {
      id: def.id,
      name: def.id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: def.name },
      fullDescription: { text: def.description },
      help: {
        text: def.recommendation,
        markdown: `**修复建议**\n\n${def.recommendation}\n\n**OWASP 映射**: ${def.owasp.join(", ")}`
      },
      defaultConfiguration: {
        level: severityToSarifLevel(def.defaultSeverity)
      },
      properties: {
        tags: ["security", "mcp", ...def.owasp],
        precision: "high",
        "security-severity": severityToSecurityScore(def.defaultSeverity)
      }
    };
  });

  const fallback = resolveArtifactUri(
    report.target,
    report.targetType,
    report.metadata?.transport
  );

  const results = report.findings.map((f) => {
    const locInfo = parseLocationInfo(f, report, fallback);
    const physicalLocation: Record<string, unknown> = {
      artifactLocation: {
        uri: locInfo.uri
      },
      region: {
        startLine: locInfo.startLine
      }
    };

    const logicalLocations: Array<Record<string, unknown>> = [
      {
        fullyQualifiedName: locInfo.logicalPath,
        kind: "member"
      }
    ];

    if (locInfo.liveTarget) {
      logicalLocations.push({
        name: locInfo.liveTarget,
        fullyQualifiedName: locInfo.liveTarget,
        kind: "module"
      });
    }

    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
      level: severityToSarifLevel(f.severity),
      message: {
        text: `${f.title}: ${f.message} | 证据: ${f.evidence}`
      },
      locations: [
        {
          physicalLocation,
          logicalLocations
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: computePartialFingerprint(report.target, f)
      },
      properties: {
        severity: f.severity,
        owasp: f.owasp,
        recommendation: f.recommendation,
        evidence: f.evidence,
        ...(locInfo.liveTarget ? { liveTarget: locInfo.liveTarget } : {})
      }
    };
  });

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-xray",
            version: report.version,
            semanticVersion: report.version,
            informationUri: "https://github.com/Sunly0126/mcp-xray",
            rules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.scannedAt
          }
        ],
        results,
        properties: {
          target: report.target,
          targetType: report.targetType,
          score: report.score,
          riskLevel: report.riskLevel,
          summary: report.summary,
          ...(fallback.liveTarget ? { liveTarget: fallback.liveTarget } : {})
        }
      }
    ]
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
