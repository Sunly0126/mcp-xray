import { spawnSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { TOOL_VERSION } from "../scoring/scorer.js";
import type { McpToolDefinition, ToolManifest } from "../types/index.js";
import {
  DEFAULT_PROBE_TIMEOUT_MS,
  parseStdioCommand
} from "./command-parser.js";

/** 最大分页页数，防止恶意 MCP Server 返回无限循环游标导致挂起 */
const MAX_PAGINATION_PAGES = 50;

/** Streamable HTTP 单次响应体上限（10 MB），防止恶意端点返回超大响应耗尽内存 */
export const MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024;

export interface McpResourceSummary {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface McpPromptSummary {
  name: string;
  description?: string;
  arguments?: Array<{
    name: string;
    description?: string;
    required?: boolean;
  }>;
}

export interface ProbeCommonOptions {
  /** 指定服务标识名（用于报告展示） */
  serverName?: string;
  /** 总超时时间（毫秒），默认 15000ms */
  timeoutMs?: number;
  /** 是否在服务端支持时顺带拉取只读 resources/list，默认 true */
  includeResources?: boolean;
  /** 是否在服务端支持时顺带拉取只读 prompts/list，默认 true */
  includePrompts?: boolean;
}

export interface ProbeStdioOptions extends ProbeCommonOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
}

export interface ProbeHttpOptions extends ProbeCommonOptions {
  url: string;
  headers?: Record<string, string>;
}

export interface ProbeResult {
  transport: "stdio" | "streamable-http";
  endpoint: string;
  serverInfo?: {
    name?: string;
    version?: string;
  };
  instructions?: string;
  manifest: ToolManifest;
  resources: McpResourceSummary[];
  prompts: McpPromptSummary[];
  /** 记录本次探测实际调用过的 MCP 方法，用于审计只读边界 */
  invokedMethods: ReadonlyArray<
    "initialize" | "tools/list" | "resources/list" | "prompts/list"
  >;
  durationMs: number;
}

/**
 * 带超时保护执行异步任务
 */
async function raceWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  onTimeout: () => void,
  label: string
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          onTimeout();
          reject(new Error(`MCP 只读探测超时（>${timeoutMs}ms）：${label}`));
        }, timeoutMs);
      })
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

/**
 * 检查进程是否仍然存活并兜底强杀，避免 stdio 子进程及后代进程残留挂起
 */
function ensureProcessTerminated(pid: number | null): void {
  if (pid === null || pid <= 0) return;
  try {
    // 信号 0 仅探测进程是否存在
    process.kill(pid, 0);
  } catch {
    return;
  }

  // Windows 下优先使用 taskkill /T /F 递归终止整个子进程树；
  // 若 taskkill 不可用或受限未能终止，则回退至 process.kill(pid, "SIGKILL") 兜底强杀
  if (process.platform === "win32") {
    try {
      spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true
      });
    } catch {
      // 忽略 taskkill 不可用导致的错误，继续走兜底检查
    }
    try {
      process.kill(pid, 0);
      process.kill(pid, "SIGKILL");
    } catch {
      // 进程已退出
    }
    return;
  }

  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }

  // 若仍存活，尝试强制终止
  try {
    process.kill(pid, 0);
    process.kill(pid, "SIGKILL");
  } catch {
    // 进程已退出
  }
}

/**
 * 构建带响应体字节数上限的自定义 fetch（默认 10 MB），
 * 防止恶意 Streamable HTTP 服务端返回超大响应体或无限流导致 OOM
 */
export function createBoundedFetch(
  maxBytes: number = MAX_HTTP_RESPONSE_BYTES,
  baseFetch: FetchLike = fetch
): FetchLike {
  return async (url, init) => {
    const response = await baseFetch(url, init);
    const contentLengthHeader = response.headers.get("content-length");
    if (contentLengthHeader !== null) {
      const declaredLength = Number(contentLengthHeader);
      if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
        await response.body?.cancel().catch(() => undefined);
        throw new Error(
          `MCP HTTP 响应体超过上限（${declaredLength} bytes > ${maxBytes} bytes）`
        );
      }
    }

    if (!response.body) {
      return response;
    }

    const reader = response.body.getReader();
    let totalBytes = 0;

    const boundedStream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();
          if (done) {
            controller.close();
            return;
          }
          if (value) {
            totalBytes += value.byteLength;
            if (totalBytes > maxBytes) {
              await reader.cancel().catch(() => undefined);
              controller.error(
                new Error(
                  `MCP HTTP 响应体超过上限（>${maxBytes} bytes），已中止读取`
                )
              );
              return;
            }
            controller.enqueue(value);
          }
        } catch (err) {
          controller.error(err);
        }
      },
      async cancel(reason) {
        await reader.cancel(reason).catch(() => undefined);
      }
    });

    return new Response(boundedStream, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers
    });
  };
}

/**
 * 严格只读会话执行器：仅执行握手、tools/list 以及可选 resources/list、prompts/list。
 * 绝对禁止调用 tools/call（代码中无任何 callTool 调用）。
 */
async function executeReadOnlySession(params: {
  transport: StdioClientTransport | StreamableHTTPClientTransport;
  transportType: "stdio" | "streamable-http";
  endpoint: string;
  fallbackServerName: string;
  options: ProbeCommonOptions;
  getStderrSnippet?: () => string;
}): Promise<ProbeResult> {
  const timeoutMs = params.options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const includeResources = params.options.includeResources ?? true;
  const includePrompts = params.options.includePrompts ?? true;
  const startedAt = Date.now();

  const abortController = new AbortController();
  const invokedMethods: Array<
    "initialize" | "tools/list" | "resources/list" | "prompts/list"
  > = [];

  const client = new Client(
    {
      name: "mcp-xray",
      version: TOOL_VERSION
    },
    {
      capabilities: {}
    }
  );

  const remainingMs = (): number => {
    const left = timeoutMs - (Date.now() - startedAt);
    if (left <= 0) {
      throw new Error(`MCP 只读探测超时（>${timeoutMs}ms）：${params.endpoint}`);
    }
    return left;
  };

  let spawnedPid: number | null = null;

  if (params.transport instanceof StdioClientTransport) {
    const stdioTransport = params.transport;
    const rawStart = stdioTransport.start.bind(stdioTransport);
    stdioTransport.start = async () => {
      await rawStart();
      spawnedPid = stdioTransport.pid;
    };
  }

  const cleanup = async (): Promise<void> => {
    abortController.abort();

    // 在调用 client.close() / transport.close() 之前先捕获 PID，
    // 消除握手超时期间 transport.close() 清空子进程引用导致的 PID 捕获盲区
    const pid =
      params.transport instanceof StdioClientTransport
        ? (spawnedPid ?? params.transport.pid)
        : null;

    if (params.transport instanceof StreamableHTTPClientTransport) {
      if (params.transport.sessionId) {
        await Promise.race([
          params.transport.terminateSession().catch(() => undefined),
          new Promise<void>((resolve) => setTimeout(resolve, 1_000))
        ]);
      }
    }

    await Promise.race([
      client.close().catch(() => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, 1_500))
    ]);

    await Promise.race([
      params.transport.close().catch(() => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, 1_000))
    ]);

    if (pid !== null) {
      ensureProcessTerminated(pid);
    }
  };

  try {
    const runProbe = async (): Promise<ProbeResult> => {
      // 1. 仅执行 MCP 握手初始化
      invokedMethods.push("initialize");
      await client.connect(params.transport, {
        timeout: remainingMs(),
        signal: abortController.signal
      });

      if (params.transport instanceof StdioClientTransport) {
        spawnedPid = params.transport.pid;
      }

      const serverVersion = client.getServerVersion();
      const serverCaps = client.getServerCapabilities();
      const instructions = client.getInstructions();

      // 2. 分页拉取全部 tools/list（只读）
      const tools: McpToolDefinition[] = [];
      let toolsCursor: string | undefined;
      for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
        if (page === 0) {
          invokedMethods.push("tools/list");
        }
        const response = await client.listTools(
          toolsCursor ? { cursor: toolsCursor } : undefined,
          {
            timeout: remainingMs(),
            signal: abortController.signal
          }
        );

        for (const t of response.tools) {
          const rawTool = t as Record<string, unknown>;
          const outputSchema =
            rawTool.outputSchema &&
            typeof rawTool.outputSchema === "object" &&
            !Array.isArray(rawTool.outputSchema)
              ? (rawTool.outputSchema as Record<string, unknown>)
              : undefined;

          tools.push({
            name: t.name,
            ...(typeof rawTool.title === "string"
              ? { title: rawTool.title }
              : {}),
            ...(t.description !== undefined
              ? { description: t.description }
              : {}),
            ...(t.inputSchema
              ? { inputSchema: t.inputSchema as Record<string, unknown> }
              : {}),
            ...(outputSchema ? { outputSchema } : {}),
            ...(t.annotations
              ? {
                  annotations:
                    t.annotations as McpToolDefinition["annotations"]
                }
              : {})
          });
        }

        if (!response.nextCursor || response.nextCursor === toolsCursor) {
          break;
        }
        toolsCursor = response.nextCursor;
      }

      // 3. 可选拉取 resources/list（仅当服务端声明支持且允许时）
      const resources: McpResourceSummary[] = [];
      if (includeResources && serverCaps?.resources) {
        try {
          invokedMethods.push("resources/list");
          let cursor: string | undefined;
          for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
            const res = await client.listResources(
              cursor ? { cursor } : undefined,
              {
                timeout: remainingMs(),
                signal: abortController.signal
              }
            );
            for (const r of res.resources) {
              resources.push({
                uri: r.uri,
                name: r.name,
                ...(r.description !== undefined
                  ? { description: r.description }
                  : {}),
                ...(r.mimeType !== undefined ? { mimeType: r.mimeType } : {})
              });
            }
            if (!res.nextCursor || res.nextCursor === cursor) {
              break;
            }
            cursor = res.nextCursor;
          }
        } catch {
          // 某些服务端声明能力但未实现分页/列表，降级跳过不影响核心工具审计
        }
      }

      // 4. 可选拉取 prompts/list（仅当服务端声明支持且允许时）
      const prompts: McpPromptSummary[] = [];
      if (includePrompts && serverCaps?.prompts) {
        try {
          invokedMethods.push("prompts/list");
          let cursor: string | undefined;
          for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
            const res = await client.listPrompts(
              cursor ? { cursor } : undefined,
              {
                timeout: remainingMs(),
                signal: abortController.signal
              }
            );
            for (const p of res.prompts) {
              prompts.push({
                name: p.name,
                ...(p.description !== undefined
                  ? { description: p.description }
                  : {}),
                ...(p.arguments ? { arguments: p.arguments } : {})
              });
            }
            if (!res.nextCursor || res.nextCursor === cursor) {
              break;
            }
            cursor = res.nextCursor;
          }
        } catch {
          // 同上，静默降级跳过
        }
      }

      const resolvedServerName =
        params.options.serverName ??
        serverVersion?.name ??
        params.fallbackServerName;

      return {
        transport: params.transportType,
        endpoint: params.endpoint,
        ...(serverVersion
          ? {
              serverInfo: {
                name: serverVersion.name,
                version: serverVersion.version
              }
            }
          : {}),
        ...(instructions !== undefined ? { instructions } : {}),
        manifest: {
          server: resolvedServerName,
          ...(serverVersion?.version ? { version: serverVersion.version } : {}),
          ...(instructions !== undefined ? { instructions } : {}),
          tools
        },
        resources,
        prompts,
        invokedMethods,
        durationMs: Date.now() - startedAt
      };
    };

    return await raceWithTimeout(
      runProbe(),
      timeoutMs,
      () => {
        abortController.abort();
      },
      params.endpoint
    );
  } catch (err: unknown) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const isTimeoutError =
      /MCP 只读探测超时/.test(rawMsg) ||
      /Request timed out|\b-32001\b/i.test(rawMsg);
    const baseMsg = isTimeoutError
      ? `MCP 只读探测超时（>${timeoutMs}ms）：${params.endpoint}`
      : rawMsg;
    const stderrHint = params.getStderrSnippet?.().trim();
    if (stderrHint) {
      throw new Error(`${baseMsg}\n子进程 stderr 输出:\n${stderrHint}`);
    }
    if (isTimeoutError && baseMsg !== rawMsg) {
      throw new Error(baseMsg);
    }
    throw err;
  } finally {
    await cleanup();
  }
}

/**
 * 通过 Stdio 传输只读探测本地 MCP Server
 */
export async function probeStdioServer(
  options: ProbeStdioOptions
): Promise<ProbeResult> {
  const args = options.args ?? [];
  const transport = new StdioClientTransport({
    command: options.command,
    args,
    stderr: "pipe",
    ...(options.env ? { env: options.env } : {}),
    ...(options.cwd ? { cwd: options.cwd } : {})
  });

  // 收集有限长度的子进程 stderr，方便连接失败时排查，同时防止污染主进程输出
  const stderrChunks: string[] = [];
  let stderrBytes = 0;
  const maxStderrBytes = 4096;
  const stderrStream = transport.stderr;
  if (stderrStream) {
    stderrStream.on("data", (chunk: Buffer | string) => {
      if (stderrBytes >= maxStderrBytes) return;
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      stderrChunks.push(text);
      stderrBytes += text.length;
    });
  }

  const endpoint =
    args.length > 0 ? `${options.command} ${args.join(" ")}` : options.command;

  return executeReadOnlySession({
    transport,
    transportType: "stdio",
    endpoint,
    fallbackServerName: options.command,
    options,
    getStderrSnippet: () => stderrChunks.join("").slice(0, maxStderrBytes)
  });
}

/**
 * 通过命令行字符串便捷启动 Stdio 只读探测（内部安全拆分参数，不经过 shell）
 */
export async function probeStdioCommand(
  commandLine: string,
  options: ProbeCommonOptions & {
    env?: Record<string, string>;
    cwd?: string;
  } = {}
): Promise<ProbeResult> {
  const parsed = parseStdioCommand(commandLine);
  return probeStdioServer({
    ...options,
    command: parsed.command,
    args: parsed.args
  });
}

/**
 * 通过 Streamable HTTP 传输只读探测本地或远程 MCP Server 端点
 */
export async function probeHttpServer(
  options: ProbeHttpOptions
): Promise<ProbeResult> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(options.url);
  } catch {
    throw new Error(`无效的 Streamable HTTP URL: "${options.url}"`);
  }

  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(
      `Streamable HTTP 仅支持 http:// 或 https:// 协议，收到: "${parsedUrl.protocol}"`
    );
  }

  const transport = new StreamableHTTPClientTransport(parsedUrl, {
    fetch: createBoundedFetch(MAX_HTTP_RESPONSE_BYTES),
    ...(options.headers && Object.keys(options.headers).length > 0
      ? {
          requestInit: {
            headers: options.headers
          }
        }
      : {}),
    reconnectionOptions: {
      initialReconnectionDelay: 250,
      maxReconnectionDelay: 1_000,
      reconnectionDelayGrowFactor: 1.5,
      maxRetries: 0
    }
  });

  return executeReadOnlySession({
    transport,
    transportType: "streamable-http",
    endpoint: parsedUrl.href,
    fallbackServerName: parsedUrl.host,
    options
  });
}
