/**
 * mcp-xray 核心类型定义
 */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type RiskLevel = "SAFE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type RuleId =
  | "XRAY-001"
  | "XRAY-002"
  | "XRAY-003"
  | "XRAY-004"
  | "XRAY-005"
  | "XRAY-006"
  | "XRAY-007"
  | "XRAY-008"
  | "XRAY-009"
  | "XRAY-010"
  | "XRAY-011"
  | "XRAY-012";

export type OwaspId = "MCP03" | "MCP09" | "ASI01" | "ASI02" | "ASI04";

/**
 * 规则目录元数据
 */
export interface RuleDefinition {
  id: RuleId;
  name: string;
  defaultSeverity: Severity;
  owasp: OwaspId[];
  description: string;
  recommendation: string;
}

/**
 * MCP 工具注解（符合 MCP 规范）
 */
export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

/**
 * 单个 MCP 工具定义（与 tools/list 返回结构一致）
 */
export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  [key: string]: unknown;
}

/**
 * 离线工具清单格式（兼容直接传入 tools/list 响应或带 server 元信息的清单）
 */
export interface ToolManifest {
  server?: string;
  version?: string;
  instructions?: string;
  tools: McpToolDefinition[];
}

/**
 * 单条安全审计告警
 */
export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  title: string;
  message: string;
  /** 命中的精确路径，例如 tools[0].description 或 mcpServers.fs.env.API_KEY 或 SKILL.md:14 */
  location: string;
  /** 可见化处理后的证据片段（不可见字符会以 \uXXXX 形式展示） */
  evidence: string;
  owasp: OwaspId[];
  recommendation: string;
  /** 可选扩展元数据（如关联的工具名、漂移字段等） */
  metadata?: Record<string, unknown>;
}

/**
 * 严重度统计计数
 */
export interface SeveritySummary {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  total: number;
}

/**
 * 完整审计报告结构
 */
export interface AuditReport {
  tool: "mcp-xray";
  version: string;
  target: string;
  targetType: "manifest" | "mcp-server" | "config" | "skill" | "diff" | "composite";
  scannedAt: string;
  score: number;
  riskLevel: RiskLevel;
  summary: SeveritySummary;
  findings: Finding[];
  metadata?: Record<string, unknown>;
}

/**
 * 规范化后的单个工具结构（用于确定性 SHA-256 指纹计算）
 */
export interface CanonicalToolSnapshot {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations: Record<string, unknown>;
}

/**
 * 锁文件中单个工具的条目
 */
export interface LockfileToolEntry {
  name: string;
  sha256: string;
  snapshot: CanonicalToolSnapshot;
}

/**
 * 锁文件中单个 Server 的记录
 */
export interface LockfileServerRecord {
  pinnedAt: string;
  toolCount: number;
  instructions?: string;
  instructionsSha256?: string;
  tools: Record<string, LockfileToolEntry>;
}

/**
 * .mcp-xray.lock.json 锁文件结构
 */
export interface XrayLockfile {
  schemaVersion: 1;
  generatedBy: string;
  updatedAt: string;
  servers: Record<string, LockfileServerRecord>;
}

/**
 * 单个字段级别的漂移差异
 */
export interface FieldDiff {
  field: string;
  changeType: "ADDED" | "REMOVED" | "MODIFIED";
  before?: string;
  after?: string;
}

/**
 * 单个工具的 Rug Pull 漂移项
 */
export interface ToolDriftEntry {
  toolName: string;
  status: "ADDED" | "REMOVED" | "MODIFIED";
  previousHash?: string;
  currentHash?: string;
  fieldDiffs: FieldDiff[];
}

/**
 * 指纹比对结果
 */
export interface DiffResult {
  server: string;
  hasDrift: boolean;
  added: ToolDriftEntry[];
  removed: ToolDriftEntry[];
  modified: ToolDriftEntry[];
  unchangedCount: number;
  findings: Finding[];
}

/**
 * MCP 客户端配置文件解析后的服务项
 */
export interface McpServerConfigEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  serverUrl?: string;
  endpoint?: string;
  headers?: Record<string, string>;
  type?: string;
  transport?: string;
  disabled?: boolean;
  [key: string]: unknown;
}
