import { createHash } from "node:crypto";
import type {
  CanonicalToolSnapshot,
  McpToolDefinition
} from "../types/index.js";

/**
 * 递归规范化任意 JSON 值：对对象的所有键按字典序排序，数组保持原始顺序。
 * 使用 Object.create(null) + Object.defineProperty 避免 __proto__ 原型键被丢弃，
 * 并通过 WeakSet 防止循环引用导致栈溢出。
 */
export function canonicalizeValue(
  value: unknown,
  ancestors: WeakSet<object> = new WeakSet()
): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }

  if (ancestors.has(value)) {
    return "[Circular]";
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeValue(item, ancestors));
    }

    const input = value as Record<string, unknown>;
    const sortedKeys = Object.keys(input).sort();
    const output = Object.create(null) as Record<string, unknown>;

    for (const key of sortedKeys) {
      const val = input[key];
      if (val !== undefined) {
        Object.defineProperty(output, key, {
          value: canonicalizeValue(val, ancestors),
          enumerable: true,
          configurable: true,
          writable: true
        });
      }
    }

    return output;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * 将可选对象规范化为键已排序的无原型普通对象
 */
function canonicalizeObject(
  value: Record<string, unknown> | undefined
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return Object.create(null) as Record<string, unknown>;
  }
  return canonicalizeValue(value) as Record<string, unknown>;
}

/**
 * 提取工具影响模型行为的核心规范化快照（涵盖 title、description、inputSchema、outputSchema 与 annotations）
 */
export function createCanonicalToolSnapshot(
  tool: McpToolDefinition
): CanonicalToolSnapshot {
  return {
    name: tool.name,
    title: typeof tool.title === "string" ? tool.title : "",
    description: typeof tool.description === "string" ? tool.description : "",
    inputSchema: canonicalizeObject(tool.inputSchema),
    outputSchema: canonicalizeObject(tool.outputSchema),
    annotations: canonicalizeObject(
      tool.annotations as Record<string, unknown> | undefined
    )
  };
}

/**
 * 将规范化对象序列化为确定性紧凑 JSON 字符串
 */
export function canonicalStringify(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

/**
 * 计算单个工具的确定性 SHA-256 指纹（小写十六进制）
 */
export function computeToolHash(tool: McpToolDefinition): string {
  const snapshot = createCanonicalToolSnapshot(tool);
  const canonicalJson = canonicalStringify(snapshot);
  return createHash("sha256").update(canonicalJson, "utf8").digest("hex");
}
