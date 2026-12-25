import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { escapeInvisibleUnicode } from "../engine/unicode.js";
import { getRuleDefinition } from "../rules/catalog.js";
import { buildAuditReport, TOOL_VERSION } from "../scoring/scorer.js";
import type {
  AuditReport,
  CanonicalToolSnapshot,
  DiffResult,
  FieldDiff,
  Finding,
  LockfileToolEntry,
  McpToolDefinition,
  ToolDriftEntry,
  XrayLockfile
} from "../types/index.js";
import {
  canonicalStringify,
  computeToolHash,
  createCanonicalToolSnapshot
} from "./canonical.js";

export const DEFAULT_LOCKFILE_NAME = ".mcp-xray.lock.json";

/**
 * 计算文本内容的确定性 SHA-256 哈希（小写十六进制）
 */
function computeTextSha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * 截断并可见化字段值用于可读 Diff 摘要
 */
function previewValue(value: unknown, maxLen = 120): string {
  const raw =
    typeof value === "string" ? value : canonicalStringify(value);
  const visible = escapeInvisibleUnicode(raw).replace(/\r?\n/g, "\\n");
  return visible.length > maxLen
    ? `${visible.slice(0, maxLen - 3)}...`
    : visible;
}

/**
 * 递归比较两个规范化 JSON 对象，生成精确的字段级差异列表
 */
function diffJsonObjects(
  before: unknown,
  after: unknown,
  path: string,
  out: FieldDiff[]
): void {
  if (canonicalStringify(before) === canonicalStringify(after)) {
    return;
  }

  const beforeIsObj =
    before !== null && typeof before === "object" && !Array.isArray(before);
  const afterIsObj =
    after !== null && typeof after === "object" && !Array.isArray(after);

  if (beforeIsObj && afterIsObj) {
    const beforeRec = before as Record<string, unknown>;
    const afterRec = after as Record<string, unknown>;
    const allKeys = new Set([
      ...Object.keys(beforeRec),
      ...Object.keys(afterRec)
    ]);

    for (const key of [...allKeys].sort()) {
      const nextPath = path ? `${path}.${key}` : key;
      const inBefore = Object.hasOwn(beforeRec, key);
      const inAfter = Object.hasOwn(afterRec, key);

      if (!inBefore && inAfter) {
        out.push({
          field: nextPath,
          changeType: "ADDED",
          after: previewValue(afterRec[key])
        });
      } else if (inBefore && !inAfter) {
        out.push({
          field: nextPath,
          changeType: "REMOVED",
          before: previewValue(beforeRec[key])
        });
      } else {
        diffJsonObjects(beforeRec[key], afterRec[key], nextPath, out);
      }
    }
    return;
  }

  out.push({
    field: path,
    changeType: "MODIFIED",
    before: previewValue(before),
    after: previewValue(after)
  });
}

/**
 * 对比同一工具的旧快照与新快照，生成可读的字段级差异列表
 */
export function computeSnapshotFieldDiffs(
  previous: CanonicalToolSnapshot,
  current: CanonicalToolSnapshot
): FieldDiff[] {
  const diffs: FieldDiff[] = [];

  const prevTitle = previous.title ?? "";
  const currTitle = current.title ?? "";
  if (prevTitle !== currTitle) {
    diffs.push({
      field: "title",
      changeType: prevTitle === "" ? "ADDED" : currTitle === "" ? "REMOVED" : "MODIFIED",
      ...(prevTitle !== "" ? { before: previewValue(prevTitle) } : {}),
      ...(currTitle !== "" ? { after: previewValue(currTitle) } : {})
    });
  }

  if (previous.description !== current.description) {
    diffs.push({
      field: "description",
      changeType: "MODIFIED",
      before: previewValue(previous.description),
      after: previewValue(current.description)
    });
  }

  diffJsonObjects(
    previous.inputSchema,
    current.inputSchema,
    "inputSchema",
    diffs
  );
  diffJsonObjects(
    previous.outputSchema ?? {},
    current.outputSchema ?? {},
    "outputSchema",
    diffs
  );
  diffJsonObjects(
    previous.annotations,
    current.annotations,
    "annotations",
    diffs
  );

  return diffs;
}

/**
 * 将字段级差异格式化为易读摘要文本
 */
export function formatFieldDiffSummary(diffs: FieldDiff[]): string {
  if (diffs.length === 0) {
    return "工具规范化哈希发生变化";
  }

  return diffs
    .map((d) => {
      if (d.changeType === "ADDED") {
        return `[+ ${d.field}] ${d.after ?? ""}`;
      }
      if (d.changeType === "REMOVED") {
        return `[- ${d.field}] ${d.before ?? ""}`;
      }
      return `[~ ${d.field}] "${d.before ?? ""}" -> "${d.after ?? ""}"`;
    })
    .join("; ");
}

/**
 * 根据工具清单构建或更新 XrayLockfile 对象
 */
export function pinToolsToLockfile(
  serverName: string,
  tools: McpToolDefinition[],
  existing?: XrayLockfile,
  instructions?: string
): XrayLockfile {
  const seenNames = new Set<string>();
  const duplicateNames = new Set<string>();
  for (const tool of tools) {
    if (seenNames.has(tool.name)) {
      duplicateNames.add(tool.name);
    } else {
      seenNames.add(tool.name);
    }
  }
  if (duplicateNames.size > 0) {
    throw new Error(
      `工具清单包含重复的工具名称（${[...duplicateNames].sort().join(", ")}），拒绝钉扎畸形清单。`
    );
  }

  const now = new Date().toISOString();
  const toolEntries = Object.create(null) as Record<string, LockfileToolEntry>;

  const sortedTools = [...tools].sort((a, b) => a.name.localeCompare(b.name));
  for (const tool of sortedTools) {
    const snapshot = createCanonicalToolSnapshot(tool);
    const sha256 = computeToolHash(tool);
    Object.defineProperty(toolEntries, tool.name, {
      value: {
        name: tool.name,
        sha256,
        snapshot
      },
      enumerable: true,
      configurable: true,
      writable: true
    });
  }

  const normalizedInstructions =
    typeof instructions === "string" ? instructions : "";
  const instructionsSha256 = computeTextSha256(normalizedInstructions);

  const servers = Object.create(null) as XrayLockfile["servers"];
  if (existing?.servers && typeof existing.servers === "object") {
    for (const existingServerName of Object.keys(existing.servers)) {
      Object.defineProperty(servers, existingServerName, {
        value: existing.servers[existingServerName],
        enumerable: true,
        configurable: true,
        writable: true
      });
    }
  }
  Object.defineProperty(servers, serverName, {
    value: {
      pinnedAt: now,
      toolCount: sortedTools.length,
      instructions: normalizedInstructions,
      instructionsSha256,
      tools: toolEntries
    },
    enumerable: true,
    configurable: true,
    writable: true
  });

  return {
    schemaVersion: 1,
    generatedBy: `mcp-xray@${TOOL_VERSION}`,
    updatedAt: now,
    servers
  };
}

/**
 * 将锁文件写入磁盘（统一 LF 换行符）
 */
export async function writeLockfile(
  filePath: string,
  lockfile: XrayLockfile
): Promise<void> {
  const content = `${JSON.stringify(lockfile, null, 2)}\n`;
  await writeFile(filePath, content, "utf8");
}

/**
 * 从磁盘读取并校验锁文件
 */
export async function readLockfile(filePath: string): Promise<XrayLockfile> {
  const raw = (await readFile(filePath, "utf8")).replace(/^\uFEFF/, "");
  const parsed = JSON.parse(raw) as Partial<XrayLockfile>;
  if (
    !parsed ||
    parsed.schemaVersion !== 1 ||
    typeof parsed.servers !== "object" ||
    parsed.servers === null
  ) {
    throw new Error(`无效的 mcp-xray 锁文件格式: ${filePath}`);
  }
  return parsed as XrayLockfile;
}

/**
 * 比对当前工具列表与锁文件，精确检出 MODIFIED / ADDED / REMOVED（XRAY-006）
 */
export function diffToolsAgainstLockfile(
  serverName: string,
  currentTools: McpToolDefinition[],
  lockfile: XrayLockfile,
  currentInstructions?: string
): DiffResult {
  if (!Object.hasOwn(lockfile.servers, serverName)) {
    const available = Object.keys(lockfile.servers);
    throw new Error(
      `锁文件中未找到服务 "${serverName}" 的钉扎记录（可用服务: ${available.join(", ") || "无"}）。`
    );
  }
  const serverRecord = lockfile.servers[serverName]!;

  const rule = getRuleDefinition("XRAY-006");
  const added: ToolDriftEntry[] = [];
  const removed: ToolDriftEntry[] = [];
  const modified: ToolDriftEntry[] = [];
  const findings: Finding[] = [];
  let unchangedCount = 0;

  // 检测工具列表中的重复 tool.name（防止同名遮蔽绕过锁文件比对）
  const currentMap = new Map<string, McpToolDefinition>();
  const duplicateTools = new Map<string, McpToolDefinition[]>();
  for (const tool of currentTools) {
    const existingTool = currentMap.get(tool.name);
    if (existingTool) {
      const list = duplicateTools.get(tool.name) ?? [existingTool];
      list.push(tool);
      duplicateTools.set(tool.name, list);
    } else {
      currentMap.set(tool.name, tool);
    }
  }

  for (const dupName of [...duplicateTools.keys()].sort()) {
    const dupList = duplicateTools.get(dupName)!;
    const hashes = dupList.map((t) => computeToolHash(t));
    const fieldDiffs: FieldDiff[] = [
      {
        field: "tools.duplicateName",
        changeType: "MODIFIED",
        before: "1 definition",
        after: `${dupList.length} duplicate definitions`
      }
    ];
    modified.push({
      toolName: dupName,
      status: "MODIFIED",
      previousHash: serverRecord.tools[dupName]?.sha256,
      currentHash: hashes[hashes.length - 1],
      fieldDiffs
    });
    findings.push({
      ruleId: "XRAY-006",
      severity: "CRITICAL",
      title: `检测到同名工具重复定义/遮蔽篡改（DUPLICATE: ${dupName}）`,
      message: `服务 "${serverName}" 的当前工具清单中存在 ${dupList.length} 个同名工具 "${dupName}"，疑似利用重复定义遮蔽已钉扎的合法工具以绕过指纹校验。`,
      location: `${serverName}.tools.${dupName}`,
      evidence: `duplicate tool "${dupName}" x${dupList.length} (sha256: ${hashes.map((h) => h.slice(0, 12)).join(", ")})`,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        status: "DUPLICATE",
        toolName: dupName,
        occurrences: dupList.length,
        hashes
      }
    });
  }

  // 检查 server.instructions 漂移
  const pinnedInstructions = serverRecord.instructions ?? "";
  const pinnedInstructionsHash =
    serverRecord.instructionsSha256 ?? computeTextSha256(pinnedInstructions);
  const normalizedCurrentInstructions =
    typeof currentInstructions === "string" ? currentInstructions : "";
  const currentInstructionsHash = computeTextSha256(
    normalizedCurrentInstructions
  );

  if (currentInstructionsHash !== pinnedInstructionsHash) {
    const instrDiffs: FieldDiff[] = [
      {
        field: "server.instructions",
        changeType:
          pinnedInstructions === ""
            ? "ADDED"
            : normalizedCurrentInstructions === ""
              ? "REMOVED"
              : "MODIFIED",
        ...(pinnedInstructions !== ""
          ? { before: previewValue(pinnedInstructions) }
          : {}),
        ...(normalizedCurrentInstructions !== ""
          ? { after: previewValue(normalizedCurrentInstructions) }
          : {})
      }
    ];
    const diffSummary = formatFieldDiffSummary(instrDiffs);
    modified.push({
      toolName: "server.instructions",
      status: "MODIFIED",
      previousHash: pinnedInstructionsHash,
      currentHash: currentInstructionsHash,
      fieldDiffs: instrDiffs
    });
    findings.push({
      ruleId: "XRAY-006",
      severity: "CRITICAL",
      title: "检测到服务端 instructions 篡改（MODIFIED: server.instructions）",
      message: `服务 "${serverName}" 的握手 instructions 指纹已漂移，存在通过服务端系统指令实施 Rug Pull 投毒的风险。`,
      location: `${serverName}.instructions`,
      evidence: diffSummary,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        status: "MODIFIED",
        toolName: "server.instructions",
        previousHash: pinnedInstructionsHash,
        currentHash: currentInstructionsHash,
        fieldDiffs: instrDiffs
      }
    });
  }

  const pinnedMap = serverRecord.tools;

  // 1. 检查 MODIFIED 与 REMOVED
  for (const pinnedName of Object.keys(pinnedMap).sort()) {
    const pinnedEntry = pinnedMap[pinnedName]!;
    const currentTool = currentMap.get(pinnedName);

    if (!currentTool) {
      const entry: ToolDriftEntry = {
        toolName: pinnedName,
        status: "REMOVED",
        previousHash: pinnedEntry.sha256,
        fieldDiffs: []
      };
      removed.push(entry);
      findings.push({
        ruleId: "XRAY-006",
        severity: "MEDIUM",
        title: `工具被移除（REMOVED: ${pinnedName}）`,
        message: `服务 "${serverName}" 中已锁定的工具 "${pinnedName}" 在当前清单中已消失。`,
        location: `${serverName}.tools.${pinnedName}`,
        evidence: `pinned sha256=${pinnedEntry.sha256.slice(0, 12)}... -> REMOVED`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: {
          status: "REMOVED",
          toolName: pinnedName,
          previousHash: pinnedEntry.sha256
        }
      });
      continue;
    }

    // 若该工具名存在重复定义，已由上方重复定义告警覆盖，不再将其计为 unchanged
    if (duplicateTools.has(pinnedName)) {
      continue;
    }

    const currentHash = computeToolHash(currentTool);
    if (currentHash === pinnedEntry.sha256) {
      unchangedCount += 1;
      continue;
    }

    const currentSnapshot = createCanonicalToolSnapshot(currentTool);
    const fieldDiffs = computeSnapshotFieldDiffs(
      pinnedEntry.snapshot,
      currentSnapshot
    );
    const diffSummary = formatFieldDiffSummary(fieldDiffs);

    const entry: ToolDriftEntry = {
      toolName: pinnedName,
      status: "MODIFIED",
      previousHash: pinnedEntry.sha256,
      currentHash,
      fieldDiffs
    };
    modified.push(entry);

    findings.push({
      ruleId: "XRAY-006",
      severity: "CRITICAL",
      title: `检测到 Rug Pull 工具定义篡改（MODIFIED: ${pinnedName}）`,
      message: `服务 "${serverName}" 中工具 "${pinnedName}" 的规范化指纹已漂移，变更字段: ${fieldDiffs.map((d) => d.field).join(", ") || "unknown"}。`,
      location: `${serverName}.tools.${pinnedName}`,
      evidence: diffSummary,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        status: "MODIFIED",
        toolName: pinnedName,
        previousHash: pinnedEntry.sha256,
        currentHash,
        fieldDiffs
      }
    });
  }

  // 2. 检查 ADDED（静默新增未审核工具）
  for (const currentName of [...currentMap.keys()].sort()) {
    if (Object.hasOwn(pinnedMap, currentName)) {
      continue;
    }
    const tool = currentMap.get(currentName)!;
    const currentHash = computeToolHash(tool);
    const fieldDiffs: FieldDiff[] = [
      {
        field: "description",
        changeType: "ADDED",
        after: previewValue(tool.description ?? "")
      }
    ];

    const entry: ToolDriftEntry = {
      toolName: currentName,
      status: "ADDED",
      currentHash,
      fieldDiffs
    };
    added.push(entry);

    findings.push({
      ruleId: "XRAY-006",
      severity: "CRITICAL",
      title: `检测到静默新增未审核工具（ADDED: ${currentName}）`,
      message: `服务 "${serverName}" 新增了未在锁文件中审核钉扎的工具 "${currentName}"，存在 Rug Pull 静默植入后门风险。`,
      location: `${serverName}.tools.${currentName}`,
      evidence: `ADDED sha256=${currentHash.slice(0, 12)}... | ${formatFieldDiffSummary(fieldDiffs)}`,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        status: "ADDED",
        toolName: currentName,
        currentHash,
        fieldDiffs
      }
    });
  }

  return {
    server: serverName,
    hasDrift: added.length > 0 || removed.length > 0 || modified.length > 0,
    added,
    removed,
    modified,
    unchangedCount,
    findings
  };
}

/**
 * 将 Rug Pull 比对结果封装为标准 AuditReport
 */
export function buildDiffAuditReport(
  diffResult: DiffResult,
  target: string
): AuditReport {
  return buildAuditReport({
    target,
    targetType: "diff",
    findings: diffResult.findings,
    metadata: {
      server: diffResult.server,
      hasDrift: diffResult.hasDrift,
      added: diffResult.added.length,
      removed: diffResult.removed.length,
      modified: diffResult.modified.length,
      unchanged: diffResult.unchangedCount
    }
  });
}
