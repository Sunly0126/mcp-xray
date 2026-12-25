import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import type { McpToolDefinition, ToolManifest } from "../types/index.js";

/**
 * 读取并解析本地 JSON 文件
 */
export async function loadJsonFile(filePath: string): Promise<unknown> {
  const raw = await readFile(filePath, "utf8");
  try {
    return JSON.parse(raw) as unknown;
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`无法解析 JSON 文件 "${filePath}": ${reason}`);
  }
}

/**
 * 将原始 JSON 规范化为 ToolManifest 结构
 * 兼容：{ tools: [...] }、JSON-RPC 响应 { result: { tools: [...] } }、或纯工具数组 [...]
 */
export function parseToolManifest(
  raw: unknown,
  fallbackServerName = "default"
): ToolManifest {
  if (Array.isArray(raw)) {
    return {
      server: fallbackServerName,
      tools: validateToolsArray(raw)
    };
  }

  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;

    if (Array.isArray(obj.tools)) {
      return {
        server:
          typeof obj.server === "string" && obj.server.trim()
            ? obj.server.trim()
            : fallbackServerName,
        ...(typeof obj.version === "string" ? { version: obj.version } : {}),
        ...(typeof obj.instructions === "string"
          ? { instructions: obj.instructions }
          : {}),
        tools: validateToolsArray(obj.tools)
      };
    }

    if (
      obj.result &&
      typeof obj.result === "object" &&
      Array.isArray((obj.result as Record<string, unknown>).tools)
    ) {
      const resultObj = obj.result as Record<string, unknown>;
      return {
        server: fallbackServerName,
        ...(typeof resultObj.instructions === "string"
          ? { instructions: resultObj.instructions }
          : {}),
        tools: validateToolsArray(resultObj.tools as unknown[])
      };
    }
  }

  throw new Error(
    '无效的工具清单格式：需要包含 "tools" 数组，或直接为工具定义数组。'
  );
}

function validateToolsArray(items: unknown[]): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (
      !item ||
      typeof item !== "object" ||
      typeof (item as Record<string, unknown>).name !== "string"
    ) {
      throw new Error(`tools[${i}] 缺少有效的字符串字段 "name"。`);
    }
    tools.push(item as McpToolDefinition);
  }
  return tools;
}

/**
 * 从磁盘加载离线 MCP 工具清单
 */
export async function loadManifestFromFile(
  filePath: string
): Promise<ToolManifest> {
  const raw = await loadJsonFile(filePath);
  const fallbackName = basename(filePath).replace(/\.json$/i, "");
  return parseToolManifest(raw, fallbackName);
}
