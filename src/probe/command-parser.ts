/**
 * 命令行参数与 HTTP Header 安全解析工具（不经过 shell 拼接）
 */

export const DEFAULT_PROBE_TIMEOUT_MS = 15_000;

export interface ParsedCommand {
  command: string;
  args: string[];
}

/**
 * 将命令行字符串安全拆分为可执行文件与参数数组（支持单引号与双引号）
 * 严格避免通过 shell 字符串拼接执行命令，防止命令注入。
 */
export function parseStdioCommand(commandLine: string): ParsedCommand {
  const input = commandLine.trim();
  if (input.length === 0) {
    throw new Error("stdio 命令不能为空。");
  }

  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  let hasToken = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;

    if (quote !== null) {
      if (ch === quote) {
        quote = null;
        continue;
      }
      // 双引号内仅对 \" 与 \\ 做转义，避免破坏 Windows 路径中的反斜杠；
      // 同时兼容 Windows 路径末尾反斜杠（如 "C:\dir with space\"）防止误判未闭合引号
      if (quote === '"' && ch === "\\" && i + 1 < input.length) {
        const next = input[i + 1]!;
        if (next === '"') {
          const charAfterQuote = input[i + 2];
          const endsToken =
            charAfterQuote === undefined || /\s/.test(charAfterQuote);
          const looksLikeWindowsPath =
            /^[A-Za-z]:\\/.test(current) ||
            current.startsWith("\\\\") ||
            (current.includes("\\") && !current.includes('"'));
          const noMoreQuotesAhead = input.indexOf('"', i + 2) === -1;

          if (endsToken && (looksLikeWindowsPath || noMoreQuotesAhead)) {
            current += "\\";
            quote = null;
            i += 1;
            continue;
          }

          current += '"';
          i += 1;
          continue;
        }
        if (next === "\\") {
          current += "\\";
          i += 1;
          continue;
        }
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }

    // 引号外仅对转义空格或引号做处理，保留 Windows 路径分隔符
    if (ch === "\\" && i + 1 < input.length) {
      const next = input[i + 1]!;
      if (next === '"' || next === "'" || next === " ") {
        current += next;
        hasToken = true;
        i += 1;
        continue;
      }
    }

    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (quote !== null) {
    throw new Error(`stdio 命令存在未闭合的引号（${quote}）。`);
  }

  if (hasToken) {
    tokens.push(current);
  }

  if (tokens.length === 0 || !tokens[0]) {
    throw new Error("stdio 命令不能为空。");
  }

  return {
    command: tokens[0],
    args: tokens.slice(1)
  };
}

/**
 * 解析多个 `--header "Key: Value"` 选项为 HTTP Headers 映射表
 */
export function parseHeaderEntries(
  entries: string[] | undefined
): Record<string, string> {
  const headers = Object.create(null) as Record<string, string>;
  if (!entries || entries.length === 0) {
    return headers;
  }

  for (const raw of entries) {
    const colonIdx = raw.indexOf(":");
    if (colonIdx <= 0) {
      throw new Error(
        `无效的 HTTP Header 格式 "${raw}"，请使用 "Header-Name: value" 格式。`
      );
    }
    const name = raw.slice(0, colonIdx).trim();
    const value = raw.slice(colonIdx + 1).trim();
    if (!name || /[\r\n]/.test(name) || /[\r\n]/.test(value)) {
      throw new Error(`HTTP Header "${raw}" 包含非法字符或空名称。`);
    }
    Object.defineProperty(headers, name, {
      value,
      enumerable: true,
      configurable: true,
      writable: true
    });
  }

  return headers;
}

/**
 * 解析超时配置（支持毫秒数字、"15000ms" 或 "15s"），默认 15000ms
 */
export function parseTimeoutMs(
  raw: string | number | undefined,
  defaultMs: number = DEFAULT_PROBE_TIMEOUT_MS
): number {
  if (raw === undefined || raw === "") {
    return defaultMs;
  }

  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0) {
      throw new Error(`无效的超时时间 "${String(raw)}"，必须为正数（毫秒）。`);
    }
    return Math.floor(raw);
  }

  const trimmed = raw.trim().toLowerCase();
  const secMatch = /^(\d+(?:\.\d+)?)s$/.exec(trimmed);
  if (secMatch) {
    const ms = Math.round(Number(secMatch[1]) * 1000);
    if (ms > 0) return ms;
  }

  const msMatch = /^(\d+)(?:ms)?$/.exec(trimmed);
  if (msMatch) {
    const ms = Number(msMatch[1]);
    if (Number.isFinite(ms) && ms > 0) return ms;
  }

  throw new Error(
    `无效的超时参数 "${raw}"，示例：15000（毫秒）或 15s（秒）。`
  );
}
