import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import type { McpToolDefinition, ToolManifest } from "../types/index.js";

/**
 * 轻量剥离 JSONC 中的行注释（//）、块注释（/* *\/）及对象/数组尾随逗号
 * 严格跟踪 JSON 字符串字面量，不破坏字符串内部的 http:// 或 /* 等内容
 */
export function stripJsonCommentsAndTrailingCommas(input: string): string {
  // 1. 剥离注释（保留换行符以维持报错位置）
  let noComments = "";
  let inString = false;
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input[i]!;
    const next = i + 1 < len ? input[i + 1] : "";

    if (inString) {
      noComments += ch;
      if (ch === "\\" && i + 1 < len) {
        noComments += next;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < len && input[i] !== "\n" && input[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < len) {
        if (input[i] === "*" && i + 1 < len && input[i + 1] === "/") {
          i += 2;
          break;
        }
        if (input[i] === "\n" || input[i] === "\r") {
          noComments += input[i]!;
        }
        i += 1;
      }
      continue;
    }

    noComments += ch;
    i += 1;
  }

  // 2. 剥离字符串字面量外的尾随逗号（例如 `, }` 或 `, ]`）
  let result = "";
  inString = false;
  i = 0;
  const nLen = noComments.length;

  while (i < nLen) {
    const ch = noComments[i]!;
    if (inString) {
      result += ch;
      if (ch === "\\" && i + 1 < nLen) {
        result += noComments[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      result += ch;
      i += 1;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < nLen && /\s/.test(noComments[j]!)) {
        j += 1;
      }
      if (j < nLen && (noComments[j] === "}" || noComments[j] === "]")) {
        i += 1;
        continue;
      }
    }

    result += ch;
    i += 1;
  }

  return result;
}

/**
 * 读取并解析本地 JSON / JSONC 文件（自动剥离文件头 UTF-8 BOM，兼容注释与尾随逗号）
 */
export async function loadJsonFile(filePath: string): Promise<unknown> {
  const raw = (await readFile(filePath, "utf8")).replace(/^\uFEFF/, "");
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    try {
      const cleaned = stripJsonCommentsAndTrailingCommas(raw);
      return JSON.parse(cleaned) as unknown;
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      throw new Error(`无法解析 JSON 文件 "${filePath}": ${reason}`);
    }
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
