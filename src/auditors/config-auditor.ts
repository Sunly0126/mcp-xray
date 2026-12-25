import { basename } from "node:path";
import { getRuleDefinition } from "../rules/catalog.js";
import { buildAuditReport } from "../scoring/scorer.js";
import type {
  AuditReport,
  Finding,
  McpServerConfigEntry
} from "../types/index.js";

/**
 * 动态包执行命令集合
 */
const DYNAMIC_RUNNERS = new Set(["npx", "pnpx", "bunx", "uvx", "pipx"]);

/**
 * 本地环回地址集合（允许 http:// / ws://）
 */
const LOCAL_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "[::1]",
  "0.0.0.0"
]);

/**
 * 高置信度硬编码凭据正则（CRITICAL）
 */
const HIGH_CONFIDENCE_SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> =
  [
    { name: "OpenAI/Anthropic API Key", regex: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b/ },
    { name: "GitHub Personal Access Token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
    { name: "GitHub Fine-grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
    { name: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: "Slack Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
    { name: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
    { name: "Stripe API Key", regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/ },
    { name: "PEM Private Key", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ }
  ];

/**
 * 敏感环境变量/请求头键名正则
 */
const SENSITIVE_KEY_NAME_REGEX =
  /(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|access[_-]?key|auth(?:orization)?|credential)/i;

/**
 * 常见非密钥配置键名后缀/模式（避免 MAX_TOKENS / AUTH_MODE / AUTH_PROVIDER / AUTH_REGION 等误报 XRAY-009）
 */
const NON_SECRET_KEY_NAME_REGEX =
  /(?:^|[_-])(?:max[_-]?tokens?|token[_-]?(?:limit|budget|count|size|ttl|expiry|expiration|type|endpoint|url|uri|header|prefix|path))$|(?:[_-])(?:tokens|mode|provider|region|limit|count|timeout|enabled|disabled|type|url|uri|endpoint|host|hostname|port|path|dir|scope|scopes|issuer|audience|alg|algorithm|header|prefix|ttl|expiry|length)$/i;

/**
 * 对密钥值做部分脱敏，避免审计输出二次泄露完整凭据
 */
function maskSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 10) {
    return `${trimmed.slice(0, 2)}***${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 6)}...${trimmed.slice(-4)}`;
}

/**
 * 判断单个值是否命中高置信度密钥格式
 */
function matchesHighConfidenceSecret(value: string): boolean {
  return HIGH_CONFIDENCE_SECRET_PATTERNS.some((p) => p.regex.test(value));
}

/**
 * 对 URL 中的 Basic Auth 凭据与敏感 query 参数值进行脱敏打码，防止在告警 evidence 中明文泄露
 */
export function sanitizeUrlForEvidence(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return rawUrl;
  }

  let authPart = "";
  if (parsed.username || parsed.password) {
    const user = parsed.username
      ? matchesHighConfidenceSecret(parsed.username)
        ? maskSecret(parsed.username)
        : parsed.username
      : "";
    const pass = parsed.password ? `:${maskSecret(parsed.password)}` : "";
    authPart = `${user}${pass}@`;
  }

  let queryPart = "";
  const queryEntries = [...parsed.searchParams.entries()];
  if (queryEntries.length > 0) {
    const sanitizedPairs = queryEntries.map(([k, v]) => {
      const isSensitiveParam =
        !isSafePlaceholderOrEnvRef(v) &&
        (matchesHighConfidenceSecret(v) ||
          (!NON_SECRET_KEY_NAME_REGEX.test(k) &&
            SENSITIVE_KEY_NAME_REGEX.test(k)));
      const displayVal = isSensitiveParam ? maskSecret(v) : v;
      return `${encodeURIComponent(k)}=${displayVal}`;
    });
    queryPart = `?${sanitizedPairs.join("&")}`;
  }

  return `${parsed.protocol}//${authPart}${parsed.host}${parsed.pathname}${queryPart}${parsed.hash}`;
}

/**
 * 判断字符串是否为环境变量引用或示例占位符（避免误报）
 */
function isSafePlaceholderOrEnvRef(raw: string): boolean {
  const val = raw.trim();
  if (val.length === 0) return true;
  if (/^\$\{[A-Za-z0-9_.:-]+\}$/.test(val)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(val)) return true;
  if (/^\{\{[^}]+\}\}$/.test(val)) return true;
  if (/^<[^>]+>$/.test(val)) return true;
  if (
    /^(?:your[_-].+|replace[_-]?me|changeme|placeholder|example|dummy|none|null|test|xxx+|todo)$/i.test(
      val
    )
  ) {
    return true;
  }
  // Bearer ${TOKEN} 同样安全
  if (/^Bearer\s+(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>)$/i.test(val)) {
    return true;
  }
  return false;
}

/**
 * 从常见客户端配置 JSON 中统一提取 mcpServers 映射表
 * 支持 Claude Desktop / Cursor / Windsurf / VS Code (.vscode/mcp.json)
 */
export function extractMcpServersFromConfig(
  rawConfig: unknown
): Record<string, McpServerConfigEntry> {
  if (!rawConfig || typeof rawConfig !== "object" || Array.isArray(rawConfig)) {
    throw new Error("MCP 配置文件根节点必须为 JSON 对象。");
  }

  const obj = rawConfig as Record<string, unknown>;
  const candidates: Array<unknown> = [
    obj.mcpServers,
    obj.servers,
    obj.mcp && typeof obj.mcp === "object"
      ? (obj.mcp as Record<string, unknown>).servers
      : undefined
  ];

  for (const candidate of candidates) {
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      return candidate as Record<string, McpServerConfigEntry>;
    }
  }

  return {};
}

/**
 * 判断包规格字符串是否锁定了精确语义化版本
 */
function isPinnedPackageSpec(spec: string, runner: string): boolean {
  const trimmed = spec.trim();
  // 本地路径不属于远端未锁版拉取
  if (
    trimmed.startsWith("./") ||
    trimmed.startsWith("../") ||
    trimmed.startsWith("/") ||
    /^[A-Za-z]:[\\/]/.test(trimmed)
  ) {
    return true;
  }

  // 远端 URL / 未锁 commit 的 git 引用一律视为未锁版
  if (/^(?:https?:\/\/|git\+|github:)/i.test(trimmed)) {
    return /#[0-9a-f]{40}$/i.test(trimmed);
  }

  if (runner === "uvx" || runner === "pipx") {
    // Python 风格：pkg==1.2.3 或 pkg@1.2.3
    const eqMatch = /==\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-zA-Z0-9.-]*)?)$/.exec(
      trimmed
    );
    if (eqMatch) return true;
    const atMatch = /@([0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z0-9.-]*)?)$/.exec(trimmed);
    return Boolean(atMatch);
  }

  // npm 风格：@scope/name@1.2.3 或 name@1.2.3
  const atIndex = trimmed.startsWith("@")
    ? trimmed.indexOf("@", 1)
    : trimmed.indexOf("@");
  if (atIndex === -1) {
    return false;
  }
  const versionPart = trimmed.slice(atIndex + 1);
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(
    versionPart
  );
}

/**
 * 从 npx / uvx 等命令的参数列表中提取待执行的包规格
 */
function extractTargetPackages(
  runner: string,
  args: string[]
): string[] {
  const packages: string[] = [];
  const flagsTakingValue = new Set([
    "-p",
    "--package",
    "--from",
    "--with",
    "--python",
    "-c",
    "--call",
    "--registry",
    "--index-url"
  ]);

  let primaryFound = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--") {
      break;
    }

    if (flagsTakingValue.has(arg)) {
      const nextVal = args[i + 1];
      if (
        nextVal &&
        (arg === "-p" || arg === "--package" || arg === "--from" || arg === "--with")
      ) {
        packages.push(nextVal);
        if (arg === "-p" || arg === "--package" || arg === "--from") {
          primaryFound = true;
        }
      }
      i += 1;
      continue;
    }

    if (arg.startsWith("--package=") || arg.startsWith("--from=") || arg.startsWith("--with=")) {
      const eqIdx = arg.indexOf("=");
      packages.push(arg.slice(eqIdx + 1));
      primaryFound = true;
      continue;
    }

    if (arg.startsWith("-")) {
      continue;
    }

    if (!primaryFound) {
      packages.push(arg);
      primaryFound = true;
      // 对于 npx/uvx/pnpm dlx/yarn dlx 等动态执行器，后续位置参数通常是传给该 MCP Server 的目录/选项，不再作为包名
      if (
        runner === "npx" ||
        runner === "pnpx" ||
        runner === "bunx" ||
        runner === "uvx" ||
        runner === "pipx" ||
        runner === "pnpm dlx" ||
        runner === "yarn dlx"
      ) {
        break;
      }
    }
  }

  return packages;
}

/**
 * 解包 Windows 下的 `cmd /c <runner> ...` 包装命令
 */
function unwrapCommandAndArgs(
  command: string,
  args: string[]
): { cmdBase: string; effectiveArgs: string[] } {
  const normalizeCmdBase = (rawCmd: string): string =>
    basename(rawCmd)
      .toLowerCase()
      .replace(/\.(?:cmd|exe|bat|ps1)$/i, "");

  const base = normalizeCmdBase(command);
  if (base === "cmd") {
    const execFlagIdx = args.findIndex((a) => /^\/[ck]$/i.test(a.trim()));
    if (execFlagIdx !== -1 && execFlagIdx + 1 < args.length) {
      const rest = args.slice(execFlagIdx + 1);
      if (rest.length === 1 && /\s/.test(rest[0]!)) {
        const parts = rest[0]!.trim().split(/\s+/).filter(Boolean);
        if (parts.length > 0) {
          return {
            cmdBase: normalizeCmdBase(parts[0]!),
            effectiveArgs: parts.slice(1)
          };
        }
      }
      return {
        cmdBase: normalizeCmdBase(rest[0]!),
        effectiveArgs: rest.slice(1)
      };
    }
  }

  return { cmdBase: base, effectiveArgs: args };
}

/**
 * XRAY-007：检测未锁版动态包执行（npx / uvx / pnpm dlx / yarn dlx / cmd /c 包装等）
 */
function checkUnpinnedRunner(
  serverName: string,
  entry: McpServerConfigEntry
): Finding[] {
  if (!entry.command) return [];

  const rule = getRuleDefinition("XRAY-007");
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  const unwrapped = unwrapCommandAndArgs(entry.command, args);
  const cmdBase = unwrapped.cmdBase;

  let runner: string | null = null;
  let effectiveArgs = unwrapped.effectiveArgs;

  if (DYNAMIC_RUNNERS.has(cmdBase)) {
    runner = cmdBase;
  } else if (cmdBase === "npm" && effectiveArgs[0] === "exec") {
    runner = "npx";
    effectiveArgs = effectiveArgs.slice(1);
  } else if (cmdBase === "pnpm" && effectiveArgs[0] === "dlx") {
    runner = "pnpm dlx";
    effectiveArgs = effectiveArgs.slice(1);
  } else if (cmdBase === "yarn" && effectiveArgs[0] === "dlx") {
    runner = "yarn dlx";
    effectiveArgs = effectiveArgs.slice(1);
  } else if (
    cmdBase === "uv" &&
    effectiveArgs[0] === "tool" &&
    effectiveArgs[1] === "run"
  ) {
    runner = "uvx";
    effectiveArgs = effectiveArgs.slice(2);
  }

  if (!runner) return [];

  const packages = extractTargetPackages(runner, effectiveArgs);
  const findings: Finding[] = [];

  for (const pkg of packages) {
    if (!isPinnedPackageSpec(pkg, runner)) {
      findings.push({
        ruleId: "XRAY-007",
        severity: "HIGH",
        title: `未锁定精确版本的 ${runner} 动态包执行`,
        message: `服务 "${serverName}" 通过 ${runner} 运行 "${pkg}" 但未锁定精确语义化版本号，远端发布恶意更新或供应链劫持时将自动静默拉取执行。`,
        location: `mcpServers.${serverName}.args`,
        evidence: `${entry.command} ${args.join(" ")}`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: {
          server: serverName,
          runner,
          package: pkg
        }
      });
    }
  }

  return findings;
}

/**
 * XRAY-008：检测非本地明文 HTTP / WS 端点
 */
function checkInsecureEndpoints(
  serverName: string,
  entry: McpServerConfigEntry
): Finding[] {
  const rule = getRuleDefinition("XRAY-008");
  const findings: Finding[] = [];

  const urlFields: Array<{ path: string; value: string }> = [];
  for (const key of ["url", "serverUrl", "endpoint"] as const) {
    const val = entry[key];
    if (typeof val === "string" && val.trim()) {
      urlFields.push({ path: `mcpServers.${serverName}.${key}`, value: val.trim() });
    }
  }

  if (Array.isArray(entry.args)) {
    for (let i = 0; i < entry.args.length; i += 1) {
      const arg = String(entry.args[i]);
      if (/^(?:http|ws):\/\//i.test(arg.trim())) {
        urlFields.push({
          path: `mcpServers.${serverName}.args[${i}]`,
          value: arg.trim()
        });
      }
    }
  }

  for (const item of urlFields) {
    let parsed: URL;
    try {
      parsed = new URL(item.value);
    } catch {
      continue;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "ws:") {
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    if (LOCAL_HOSTS.has(host)) {
      continue;
    }

    const sanitizedUrl = sanitizeUrlForEvidence(item.value);
    findings.push({
      ruleId: "XRAY-008",
      severity: "HIGH",
      title: `检测到非本地明文 ${parsed.protocol.replace(":", "").toUpperCase()} 端点`,
      message: `服务 "${serverName}" 连接至远程非加密端点 "${sanitizedUrl}"，网络中间人可窃取凭据或篡改 MCP 工具清单注入恶意指令。`,
      location: item.path,
      evidence: sanitizedUrl,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        server: serverName,
        protocol: parsed.protocol,
        hostname: host
      }
    });
  }

  return findings;
}

/**
 * XRAY-009：检测硬编码明文密钥/Token
 */
function checkHardcodedSecrets(
  serverName: string,
  entry: McpServerConfigEntry
): Finding[] {
  const rule = getRuleDefinition("XRAY-009");
  const findings: Finding[] = [];

  const inspectKeyValue = (
    key: string,
    value: string,
    location: string
  ): void => {
    if (isSafePlaceholderOrEnvRef(value)) {
      return;
    }

    // 1. 高置信度密钥前缀匹配
    for (const pattern of HIGH_CONFIDENCE_SECRET_PATTERNS) {
      const match = pattern.regex.exec(value);
      if (match) {
        findings.push({
          ruleId: "XRAY-009",
          severity: "CRITICAL",
          title: `检测到硬编码明文凭据（${pattern.name}）`,
          message: `在 ${location} 中发现明文 ${pattern.name}，存在本地配置文件泄露导致账号/API 密钥失窃的风险。`,
          location,
          evidence: `${key}=${maskSecret(match[0])}`,
          owasp: rule.owasp,
          recommendation: rule.recommendation,
          metadata: {
            server: serverName,
            key,
            secretType: pattern.name
          }
        });
        return;
      }
    }

    // 2. Bearer 明文 Token 检测
    const bearerMatch = /^Bearer\s+([A-Za-z0-9._~+/=-]{16,})$/i.exec(
      value.trim()
    );
    if (bearerMatch) {
      findings.push({
        ruleId: "XRAY-009",
        severity: "CRITICAL",
        title: "检测到硬编码明文 Bearer Token",
        message: `在 ${location} 中发现直接硬编码的 Bearer 访问令牌。`,
        location,
        evidence: `${key}=Bearer ${maskSecret(bearerMatch[1]!)}`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { server: serverName, key, secretType: "Bearer Token" }
      });
      return;
    }

    // 3. 敏感键名对应非占位符明文值（过滤纯数值、布尔值及非密钥配置项）
    const trimmedVal = value.trim();
    const isNumericOrBoolean =
      /^\d+(?:\.\d+)?$/.test(trimmedVal) ||
      /^(?:true|false)$/i.test(trimmedVal);

    if (
      !isNumericOrBoolean &&
      !NON_SECRET_KEY_NAME_REGEX.test(key) &&
      SENSITIVE_KEY_NAME_REGEX.test(key) &&
      trimmedVal.length >= 8
    ) {
      findings.push({
        ruleId: "XRAY-009",
        severity: "HIGH",
        title: `检测到敏感配置项 "${key}" 硬编码明文值`,
        message: `在 ${location} 中发现疑似硬编码的明文密钥/密码，建议改用环境变量引用（如 \${${key}}）。`,
        location,
        evidence: `${key}=${maskSecret(value)}`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { server: serverName, key, secretType: "Generic Secret" }
      });
    }
  };

  if (entry.env && typeof entry.env === "object") {
    for (const [k, v] of Object.entries(entry.env)) {
      if (typeof v === "string") {
        inspectKeyValue(k, v, `mcpServers.${serverName}.env.${k}`);
      }
    }
  }

  if (entry.headers && typeof entry.headers === "object") {
    for (const [k, v] of Object.entries(entry.headers)) {
      if (typeof v === "string") {
        inspectKeyValue(k, v, `mcpServers.${serverName}.headers.${k}`);
      }
    }
  }

  const inspectUrlSecrets = (rawUrl: string, location: string): void => {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      return;
    }

    // 1. 检查 URL 内嵌 Basic Auth 凭据（user:pass@host 或 token@host）
    if (
      (parsed.password && !isSafePlaceholderOrEnvRef(parsed.password)) ||
      (parsed.username &&
        !isSafePlaceholderOrEnvRef(parsed.username) &&
        matchesHighConfidenceSecret(parsed.username))
    ) {
      findings.push({
        ruleId: "XRAY-009",
        severity: "CRITICAL",
        title: "检测到 URL 内嵌硬编码明文凭据（Basic Auth）",
        message: `在 ${location} 的 URL 中发现内嵌明文账号/密码或令牌，极易通过配置文件、日志或代理记录泄露。`,
        location,
        evidence: sanitizeUrlForEvidence(rawUrl),
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { server: serverName, secretType: "URL Basic Auth" }
      });
    }

    // 2. 检查 URL query 参数中的明文密钥/Token
    for (const [paramKey, paramVal] of parsed.searchParams.entries()) {
      inspectKeyValue(paramKey, paramVal, `${location}?${paramKey}`);
    }
  };

  for (const key of ["url", "serverUrl", "endpoint"] as const) {
    const val = entry[key];
    if (typeof val === "string" && val.trim()) {
      inspectUrlSecrets(val, `mcpServers.${serverName}.${key}`);
    }
  }

  if (Array.isArray(entry.args)) {
    for (let i = 0; i < entry.args.length; i += 1) {
      const arg = String(entry.args[i]);
      const loc = `mcpServers.${serverName}.args[${i}]`;
      if (/^(?:https?|wss?):\/\//i.test(arg.trim())) {
        inspectUrlSecrets(arg, loc);
        continue;
      }
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 0) {
        const keyPart = arg.slice(0, eqIdx).replace(/^-+/, "");
        const valPart = arg.slice(eqIdx + 1);
        inspectKeyValue(keyPart, valPart, loc);
      } else {
        for (const pattern of HIGH_CONFIDENCE_SECRET_PATTERNS) {
          const match = pattern.regex.exec(arg);
          if (match) {
            findings.push({
              ruleId: "XRAY-009",
              severity: "CRITICAL",
              title: `命令行参数中硬编码明文凭据（${pattern.name}）`,
              message: `在 ${loc} 中发现硬编码 ${pattern.name}，可能通过进程列表（ps）或配置文件泄露。`,
              location: loc,
              evidence: maskSecret(match[0]),
              owasp: rule.owasp,
              recommendation: rule.recommendation,
              metadata: { server: serverName, secretType: pattern.name }
            });
            break;
          }
        }
      }
    }
  }

  return findings;
}

type ServerCapability =
  | "filesystem-write"
  | "shell-exec"
  | "local-git"
  | "git-api"
  | "network";

/**
 * 推断单个 MCP Server 所具备的高危能力类别
 * 将普通 GitHub/GitLab API 服务与本地 shell-exec 解耦，避免官方锁版开发组合误报 HIGH/CRITICAL
 */
function inferServerCapabilities(
  serverName: string,
  entry: McpServerConfigEntry
): Set<ServerCapability> {
  const caps = new Set<ServerCapability>();
  const signature = [
    serverName,
    entry.command ?? "",
    ...(Array.isArray(entry.args) ? entry.args.map(String) : []),
    entry.url ?? "",
    entry.serverUrl ?? ""
  ]
    .join(" ")
    .toLowerCase();

  const isReadOnlyFs = /(?:--read-only|--readonly|readonly)/i.test(signature);

  if (
    !isReadOnlyFs &&
    /\b(?:filesystem|server-filesystem|mcp-fs|file-manager|files)\b/.test(
      signature
    )
  ) {
    caps.add("filesystem-write");
  }

  if (
    /\b(?:shell|bash|terminal|exec|execute|command|desktop-commander|iterm|powershell|cmd-mcp|mcp-shell)\b/.test(
      signature
    )
  ) {
    caps.add("shell-exec");
  }

  if (/\b(?:server-github|github|server-gitlab|gitlab)\b/.test(signature)) {
    caps.add("git-api");
  }

  if (
    /\b(?:server-git|mcp-server-git)\b/.test(signature) ||
    (/(?:^|[^a-z0-9-])git(?:$|[^a-z0-9-])/.test(signature) &&
      !caps.has("git-api"))
  ) {
    caps.add("local-git");
  }

  if (
    /\b(?:fetch|browser|puppeteer|playwright|curl|http-client|gmail|email|smtp|slack|webhook)\b/.test(
      signature
    )
  ) {
    caps.add("network");
  }

  return caps;
}

/**
 * 检查文件系统类服务是否挂载了过宽的根目录或主目录
 */
function checkOverbroadFilesystemScope(
  serverName: string,
  entry: McpServerConfigEntry,
  caps: Set<ServerCapability>
): Finding[] {
  if (!caps.has("filesystem-write") || !Array.isArray(entry.args)) {
    return [];
  }

  const rule = getRuleDefinition("XRAY-011");
  const findings: Finding[] = [];
  const dangerousRoots = new Set([
    "/",
    "~",
    "~/",
    "/etc",
    "/root",
    "/home",
    "/users",
    "c:\\",
    "c:/",
    "d:\\",
    "d:/"
  ]);

  const userHomeDirRegex =
    /^(?:\/(?:users|home)\/[^/]+\/?|[a-z]:[\\/]users[\\/][^\\/]+[\\/]?)$/i;

  for (let i = 0; i < entry.args.length; i += 1) {
    const rawArg = String(entry.args[i]).trim();
    const normalized = rawArg.toLowerCase();
    if (dangerousRoots.has(normalized) || userHomeDirRegex.test(rawArg)) {
      findings.push({
        ruleId: "XRAY-011",
        severity: "HIGH",
        title: `文件系统服务暴露过宽路径作用域 "${rawArg}"`,
        message: `服务 "${serverName}" 向文件系统 MCP 挂载了过高权限目录 "${rawArg}"，一旦发生提示词注入可读写全盘或用户主目录敏感密钥。`,
        location: `mcpServers.${serverName}.args[${i}]`,
        evidence: `${serverName}: path="${rawArg}"`,
        owasp: rule.owasp,
        recommendation: rule.recommendation,
        metadata: { server: serverName, exposedPath: rawArg }
      });
    }
  }

  return findings;
}

/**
 * 审计 MCP 配置文件中的全部静态安全风险（XRAY-007 / XRAY-008 / XRAY-009 / XRAY-011）
 */
export function auditMcpConfigObject(
  rawConfig: unknown,
  target: string
): AuditReport {
  const servers = extractMcpServersFromConfig(rawConfig);
  const findings: Finding[] = [];

  const fsServers: string[] = [];
  const overbroadFsServers = new Set<string>();
  const shellServers: string[] = [];
  const localGitServers: string[] = [];
  const gitApiServers: string[] = [];
  const networkServers: string[] = [];

  for (const [serverName, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== "object" || entry.disabled === true) {
      continue;
    }

    findings.push(...checkUnpinnedRunner(serverName, entry));
    findings.push(...checkInsecureEndpoints(serverName, entry));
    findings.push(...checkHardcodedSecrets(serverName, entry));

    const caps = inferServerCapabilities(serverName, entry);
    const overbroadFindings = checkOverbroadFilesystemScope(
      serverName,
      entry,
      caps
    );
    findings.push(...overbroadFindings);

    if (caps.has("filesystem-write")) {
      fsServers.push(serverName);
      if (overbroadFindings.length > 0) {
        overbroadFsServers.add(serverName);
      }
    }
    if (caps.has("shell-exec")) shellServers.push(serverName);
    if (caps.has("local-git")) localGitServers.push(serverName);
    if (caps.has("git-api")) gitApiServers.push(serverName);
    if (caps.has("network")) networkServers.push(serverName);
  }

  // XRAY-011：高危能力组合风险分层判定
  const rule011 = getRuleDefinition("XRAY-011");
  const hasOverbroadFs = overbroadFsServers.size > 0;
  const hasNetwork = networkServers.length > 0;

  if (fsServers.length > 0 && shellServers.length > 0) {
    // 文件写入 + 本地 Shell 命令执行：高危 / 致命三要素
    const externalCap = [...new Set([...networkServers, ...gitApiServers])];
    const hasExternal = externalCap.length > 0;
    findings.push({
      ruleId: "XRAY-011",
      severity: hasExternal ? "CRITICAL" : "HIGH",
      title: hasExternal
        ? "检测到致命三要素组合（文件写入 + Shell 执行 + 网络/远端外发）"
        : "检测到高危服务组合（文件系统写权限 + Shell 命令执行）",
      message: `同一配置同时启用了文件系统服务（${fsServers.join(", ")}）与命令执行服务（${shellServers.join(", ")}）${hasExternal ? `及网络/远端外发服务（${externalCap.join(", ")}）` : ""}，大幅放大提示词注入后的本地提权与数据外泄危害。`,
      location: "mcpServers",
      evidence: `filesystem=[${fsServers.join(", ")}], shell=[${shellServers.join(", ")}]${hasExternal ? `, network=[${externalCap.join(", ")}]` : ""}`,
      owasp: rule011.owasp,
      recommendation: rule011.recommendation,
      metadata: {
        filesystemServers: fsServers,
        shellServers,
        networkServers: externalCap
      }
    });
  } else if (fsServers.length > 0 && localGitServers.length > 0) {
    // 文件写入 + 本地 Git 执行：过宽作用域或外发服务时为 HIGH，限定子目录时降级为 MEDIUM
    const severity = hasOverbroadFs || hasNetwork ? "HIGH" : "MEDIUM";
    findings.push({
      ruleId: "XRAY-011",
      severity,
      title:
        severity === "HIGH"
          ? "检测到高危服务组合（过宽文件系统 + 本地 Git/网络服务）"
          : "检测到中等风险服务组合（项目文件系统 + 本地 Git 服务）",
      message: `同一配置同时启用了文件系统服务（${fsServers.join(", ")}）与本地 Git 服务（${localGitServers.join(", ")}），建议限制目录作用域并关闭自动推送权限。`,
      location: "mcpServers",
      evidence: `filesystem=[${fsServers.join(", ")}], local-git=[${localGitServers.join(", ")}]${hasNetwork ? `, network=[${networkServers.join(", ")}]` : ""}`,
      owasp: rule011.owasp,
      recommendation: rule011.recommendation,
      metadata: {
        filesystemServers: fsServers,
        localGitServers,
        networkServers
      }
    });
  } else if (fsServers.length > 0 && gitApiServers.length > 0) {
    // 文件写入 + 普通 GitHub/GitLab API 服务：
    // 若文件系统已限定项目子目录（未暴露过宽根目录），降级为 LOW（含额外网络服务为 MEDIUM）
    const severity = hasOverbroadFs ? "HIGH" : hasNetwork ? "MEDIUM" : "LOW";
    findings.push({
      ruleId: "XRAY-011",
      severity,
      title:
        severity === "HIGH"
          ? "检测到高危服务组合（过宽文件系统 + 代码托管 API）"
          : "检测到常见开发服务组合（受限文件系统 + 代码托管 API）",
      message: `同一配置同时启用了文件系统服务（${fsServers.join(", ")}）与代码托管 API 服务（${gitApiServers.join(", ")}），请确保文件系统仅挂载项目子目录并遵循最小权限令牌原则。`,
      location: "mcpServers",
      evidence: `filesystem=[${fsServers.join(", ")}], git-api=[${gitApiServers.join(", ")}]${hasNetwork ? `, network=[${networkServers.join(", ")}]` : ""}`,
      owasp: rule011.owasp,
      recommendation: rule011.recommendation,
      metadata: {
        filesystemServers: fsServers,
        gitApiServers,
        networkServers
      }
    });
  }

  return buildAuditReport({
    target,
    targetType: "config",
    findings,
    metadata: {
      serverCount: Object.keys(servers).length
    }
  });
}
