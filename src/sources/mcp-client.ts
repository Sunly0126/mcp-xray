import {
  parseStdioCommand,
  probeStdioServer
} from "../probe/index.js";
import type { ToolManifest } from "../types/index.js";

export interface StdioConnectOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  serverName?: string;
  timeoutMs?: number;
}

/**
 * 兼容旧入口：通过官方 @modelcontextprotocol/sdk 只读连接 stdio MCP Server 并拉取 tools/list
 */
export async function fetchToolsFromStdioServer(
  options: StdioConnectOptions
): Promise<ToolManifest> {
  const result = await probeStdioServer(options);
  return result.manifest;
}

/**
 * 兼容旧入口：将命令行字符串安全拆分为 command 与 args
 */
export const splitCommandLine = parseStdioCommand;
