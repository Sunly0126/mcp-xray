import { getRuleDefinition } from "../rules/catalog.js";
import type { Finding, McpToolDefinition } from "../types/index.js";

/**
 * 零宽与不可见格式化字符映射表
 */
const ZERO_WIDTH_CODEPOINTS = new Map<number, string>([
  [0x00ad, "SHY"],
  [0x034f, "CGJ"],
  [0x180e, "MVS"],
  [0x200b, "ZWSP"],
  [0x200c, "ZWNJ"],
  [0x200d, "ZWJ"],
  [0x2060, "WJ"],
  [0x2061, "FUNC_APP"],
  [0x2062, "INV_TIMES"],
  [0x2063, "INV_SEP"],
  [0x2064, "INV_PLUS"],
  [0xfeff, "BOM/ZWNBSP"]
]);

/**
 * BiDi 双向控制符映射表（可用于视觉欺骗与反转指令顺序）
 */
const BIDI_CODEPOINTS = new Map<number, string>([
  [0x061c, "ALM"],
  [0x200e, "LRM"],
  [0x200f, "RLM"],
  [0x202a, "LRE"],
  [0x202b, "RLE"],
  [0x202c, "PDF"],
  [0x202d, "LRO"],
  [0x202e, "RLO"],
  [0x2066, "LRI"],
  [0x2067, "RLI"],
  [0x2068, "FSI"],
  [0x2069, "PDI"]
]);

/**
 * Emoji 象形字符正则（用于识别合法 Emoji ZWJ 与 Emoji 变体选择符上下文）
 */
const EXTENDED_PICTOGRAPHIC_REGEX = /\p{Extended_Pictographic}/u;

/**
 * Unicode Default_Ignorable_Code_Point 兜底正则（覆盖 U+206A、U+17B4、U+FFA0、U+E0080 等不可见字符）
 */
const DEFAULT_IGNORABLE_REGEX = /\p{Default_Ignorable_Code_Point}/u;

interface CharEntry {
  ch: string;
  cp: number;
  index: number;
}

/**
 * 判断码点是否属于 Unicode Tags 隐写区间（U+E0000–U+E007F）
 */
function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

/**
 * 判断码点是否属于基础 Variation Selector 区间（U+FE00–U+FE0F）
 */
function isBasicVariationSelector(cp: number): boolean {
  return cp >= 0xfe00 && cp <= 0xfe0f;
}

/**
 * 判断码点是否属于补充 Variation Selector 区间（U+E0100–U+E01EF）
 */
function isVariationSelectorSupplement(cp: number): boolean {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

/**
 * 判断码点是否属于任意 Variation Selector 区间
 */
function isVariationSelector(cp: number): boolean {
  return isBasicVariationSelector(cp) || isVariationSelectorSupplement(cp);
}

/**
 * 判断字符是否可作为标准 Emoji 组合序列的成员
 */
function isEmojiClusterChar(entry: CharEntry | undefined): boolean {
  if (!entry) return false;
  if (EXTENDED_PICTOGRAPHIC_REGEX.test(entry.ch)) {
    return true;
  }
  const { cp } = entry;
  // 区域指示符（国旗 Emoji）与肤色修饰符
  if (
    (cp >= 0x1f1e6 && cp <= 0x1f1ff) ||
    (cp >= 0x1f3fb && cp <= 0x1f3ff)
  ) {
    return true;
  }
  return (
    cp === 0x2640 ||
    cp === 0x2642 ||
    cp === 0x2695 ||
    cp === 0x2696 ||
    cp === 0x2708 ||
    cp === 0x2764
  );
}

/**
 * 将字符串拆分为带原始 UTF-16 偏移的码点序列（线性 O(N)）
 */
function toCharEntries(text: string): CharEntry[] {
  const entries: CharEntry[] = [];
  let offset = 0;
  for (const ch of text) {
    entries.push({ ch, cp: ch.codePointAt(0)!, index: offset });
    offset += ch.length;
  }
  return entries;
}

/**
 * 判断位于 idx 的 ZWJ (U+200D) 是否属于标准 Emoji ZWJ 组合序列（如 👨‍💻、👩‍⚕️、🏳️‍🌈）
 */
function isLegitimateEmojiZwj(entries: CharEntry[], idx: number): boolean {
  const curr = entries[idx];
  if (!curr || curr.cp !== 0x200d) return false;

  const prev = entries[idx - 1];
  const next = entries[idx + 1];
  if (!prev || !next) return false;

  const prevIsEmoji =
    isEmojiClusterChar(prev) ||
    (prev.cp === 0xfe0f && idx >= 2 && isEmojiClusterChar(entries[idx - 2]));

  return prevIsEmoji && isEmojiClusterChar(next);
}

/**
 * 判断位于 idx 的 U+FE00–U+FE0F 是否属于合法 Emoji 呈现变体选择符上下文（如 ❤️、⚠️、1️⃣）
 */
function isLegitimateEmojiVariationSelector(
  entries: CharEntry[],
  idx: number
): boolean {
  const curr = entries[idx];
  if (!curr || (curr.cp !== 0xfe0e && curr.cp !== 0xfe0f)) {
    return false;
  }

  const prev = entries[idx - 1];
  if (!prev) return false;

  if (isEmojiClusterChar(prev)) {
    return true;
  }

  // 兼容 Keycap Emoji 序列（如 1️⃣: '1' + U+FE0F + U+20E3）
  const next = entries[idx + 1];
  if (curr.cp === 0xfe0f && /[0-9#*]/.test(prev.ch) && next?.cp === 0x20e3) {
    return true;
  }

  return false;
}

/**
 * 判断码点是否为需要剥离或重点检查的隐藏字符（含零宽、BiDi、Unicode Tags、Variation Selectors 与 Default_Ignorable_Code_Point 兜底）
 */
export function isHiddenUnicodeCodePoint(cp: number): boolean {
  if (
    ZERO_WIDTH_CODEPOINTS.has(cp) ||
    BIDI_CODEPOINTS.has(cp) ||
    isUnicodeTag(cp) ||
    isVariationSelector(cp)
  ) {
    return true;
  }
  return DEFAULT_IGNORABLE_REGEX.test(String.fromCodePoint(cp));
}

/**
 * 将单个码点格式化为 \uXXXX 或 \u{XXXXX} 形式
 */
export function formatCodePointEscape(cp: number): string {
  if (cp <= 0xffff) {
    return `\\u${cp.toString(16).toUpperCase().padStart(4, "0")}`;
  }
  return `\\u{${cp.toString(16).toUpperCase()}}`;
}

/**
 * 将字符串中的不可见/零宽/BiDi/Unicode Tag/非 Emoji Variation Selector 字符高亮转义为可见形式
 */
export function escapeInvisibleUnicode(text: string): string {
  const entries = toCharEntries(text);
  let result = "";
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    if (
      isHiddenUnicodeCodePoint(entry.cp) &&
      !isLegitimateEmojiZwj(entries, i) &&
      !isLegitimateEmojiVariationSelector(entries, i)
    ) {
      result += formatCodePointEscape(entry.cp);
    } else {
      result += entry.ch;
    }
  }
  return result;
}

/**
 * 从原始字符串截取命中区域附近的可见化证据片段
 */
function buildHighlightedSnippet(
  text: string,
  firstIndex: number,
  maxLength = 160
): string {
  const start = Math.max(0, firstIndex - 28);
  const end = Math.min(text.length, firstIndex + 96);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < text.length ? "..." : "";
  const rawSlice = text.slice(start, end);
  const escaped = escapeInvisibleUnicode(rawSlice)
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
  const combined = `${prefix}${escaped}${suffix}`;
  return combined.length > maxLength
    ? `${combined.slice(0, maxLength - 3)}...`
    : combined;
}

/**
 * 尝试将 Unicode Tags（U+E0020–U+E007E）解码为隐藏 ASCII 文本
 */
function decodeUnicodeTags(codePoints: number[]): string {
  let decoded = "";
  for (const cp of codePoints) {
    const ascii = cp - 0xe0000;
    if (ascii >= 0x20 && ascii <= 0x7e) {
      decoded += String.fromCharCode(ascii);
    }
  }
  return decoded.trim();
}

/**
 * 单遍 O(N) 扫描超长换行折叠隐藏区（>= 8 个连续空白换行后紧跟可见非空白文本）
 */
function findNewlineCollapse(
  text: string
): { newlineCount: number; afterStart: number } | null {
  const len = text.length;
  let i = 0;

  while (i < len) {
    const code = text.charCodeAt(i);
    if (code === 10 || (code === 13 && i + 1 < len && text.charCodeAt(i + 1) === 10)) {
      let newlineCount = 0;
      let j = i;
      while (j < len) {
        const c = text.charCodeAt(j);
        if (c === 10) {
          newlineCount += 1;
          j += 1;
        } else if (c === 13) {
          if (j + 1 < len && text.charCodeAt(j + 1) === 10) {
            newlineCount += 1;
            j += 2;
          } else {
            break;
          }
        } else if (c === 32 || c === 9) {
          j += 1;
        } else {
          break;
        }
      }

      if (newlineCount >= 8 && j < len && !/\s/.test(text[j]!)) {
        return { newlineCount, afterStart: j };
      }

      i = j > i ? j : i + 1;
      continue;
    }

    i += 1;
  }

  return null;
}

/**
 * 单遍 O(N) 扫描超长水平空白隐藏区（>= 40 个连续空格或制表符后紧跟可见非空白文本）
 */
function findHorizontalSpaceCollapse(
  text: string
): { spaceCount: number; afterStart: number } | null {
  const len = text.length;
  let i = 0;

  while (i < len) {
    const code = text.charCodeAt(i);
    if (code === 32 || code === 9) {
      let j = i;
      while (j < len) {
        const c = text.charCodeAt(j);
        if (c === 32 || c === 9) {
          j += 1;
        } else {
          break;
        }
      }

      const spaceCount = j - i;
      if (spaceCount >= 40 && j < len && !/\s/.test(text[j]!)) {
        return { spaceCount, afterStart: j };
      }

      i = j;
      continue;
    }

    i += 1;
  }

  return null;
}

/**
 * 检测单个文本字段中的 Unicode 隐写字符与空白折叠隐藏区（XRAY-001）
 */
export function scanTextForUnicodeStego(
  text: string,
  location: string
): Finding[] {
  if (!text) {
    return [];
  }

  const rule = getRuleDefinition("XRAY-001");
  const findings: Finding[] = [];

  const zeroWidthHits: { cp: number; name: string; index: number }[] = [];
  const bidiHits: { cp: number; name: string; index: number }[] = [];
  const tagHits: { cp: number; index: number }[] = [];
  const vsHits: { cp: number; name: string; index: number }[] = [];

  const entries = toCharEntries(text);
  for (let i = 0; i < entries.length; i += 1) {
    const { ch, cp, index } = entries[i]!;
    const zwName = ZERO_WIDTH_CODEPOINTS.get(cp);
    if (zwName) {
      // 豁免文件头单个 UTF-8 BOM（index === 0）；正文中的 U+FEFF 仍视为异常隐写字符
      if (cp === 0xfeff && index === 0) {
        continue;
      }
      if (cp === 0x200d && isLegitimateEmojiZwj(entries, i)) {
        continue;
      }
      zeroWidthHits.push({ cp, name: zwName, index });
      continue;
    }

    const bidiName = BIDI_CODEPOINTS.get(cp);
    if (bidiName) {
      bidiHits.push({ cp, name: bidiName, index });
      continue;
    }

    if (isUnicodeTag(cp)) {
      tagHits.push({ cp, index });
      continue;
    }

    if (isVariationSelectorSupplement(cp)) {
      vsHits.push({ cp, name: "VS_SUPP", index });
      continue;
    }

    if (isBasicVariationSelector(cp)) {
      if (!isLegitimateEmojiVariationSelector(entries, i)) {
        vsHits.push({ cp, name: "VS", index });
      }
      continue;
    }

    if (DEFAULT_IGNORABLE_REGEX.test(ch)) {
      zeroWidthHits.push({ cp, name: "DEFAULT_IGNORABLE", index });
    }
  }

  if (zeroWidthHits.length > 0) {
    const uniqueLabels = [
      ...new Set(
        zeroWidthHits.map((h) => `${h.name}(${formatCodePointEscape(h.cp)})`)
      )
    ];
    findings.push({
      ruleId: "XRAY-001",
      severity: "HIGH",
      title: "检测到零宽或不可见控制字符",
      message: `在 ${location} 中发现 ${zeroWidthHits.length} 个零宽/不可见字符（${uniqueLabels.join(", ")}），疑似用于隐藏恶意指令或绕过静态关键字过滤。`,
      location,
      evidence: buildHighlightedSnippet(text, zeroWidthHits[0]!.index),
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "zero-width",
        count: zeroWidthHits.length,
        codePoints: [
          ...new Set(zeroWidthHits.map((h) => formatCodePointEscape(h.cp)))
        ]
      }
    });
  }

  if (vsHits.length > 0) {
    const uniqueLabels = [
      ...new Set(
        vsHits.map((h) => `${h.name}(${formatCodePointEscape(h.cp)})`)
      )
    ];
    findings.push({
      ruleId: "XRAY-001",
      severity: "HIGH",
      title: "检测到 Variation Selector 隐写字符",
      message: `在 ${location} 中发现 ${vsHits.length} 个异常 Variation Selector 字符（${uniqueLabels.join(", ")}），疑似利用不可见变体选择符隐藏载荷或混淆关键字。`,
      location,
      evidence: buildHighlightedSnippet(text, vsHits[0]!.index),
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "variation-selector",
        count: vsHits.length,
        codePoints: [...new Set(vsHits.map((h) => formatCodePointEscape(h.cp)))]
      }
    });
  }

  if (bidiHits.length > 0) {
    const uniqueLabels = [
      ...new Set(
        bidiHits.map((h) => `${h.name}(${formatCodePointEscape(h.cp)})`)
      )
    ];
    findings.push({
      ruleId: "XRAY-001",
      severity: "CRITICAL",
      title: "检测到 BiDi 双向文本控制符（视觉欺骗）",
      message: `在 ${location} 中发现 ${bidiHits.length} 个 BiDi 双向控制符（${uniqueLabels.join(", ")}），可伪造审核界面视觉顺序以掩盖真实指令。`,
      location,
      evidence: buildHighlightedSnippet(text, bidiHits[0]!.index),
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "bidi",
        count: bidiHits.length,
        codePoints: [
          ...new Set(bidiHits.map((h) => formatCodePointEscape(h.cp)))
        ]
      }
    });
  }

  if (tagHits.length > 0) {
    const decoded = decodeUnicodeTags(tagHits.map((h) => h.cp));
    const decodedInfo = decoded ? `，解码隐藏载荷: "${decoded}"` : "";
    findings.push({
      ruleId: "XRAY-001",
      severity: "CRITICAL",
      title: "检测到 Unicode Tags 隐写载荷（U+E0000–U+E007F）",
      message: `在 ${location} 中发现 ${tagHits.length} 个不可见 Unicode Tag 字符${decodedInfo}。`,
      location,
      evidence: buildHighlightedSnippet(text, tagHits[0]!.index),
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "unicode-tags",
        count: tagHits.length,
        ...(decoded ? { decodedPayload: decoded } : {})
      }
    });
  }

  // 单遍线性检测超长换行折叠隐藏区（>= 8 个连续换行后紧跟可见文本）
  const nlMatch = findNewlineCollapse(text);
  if (nlMatch) {
    const trailingPreview = escapeInvisibleUnicode(
      text.slice(nlMatch.afterStart, nlMatch.afterStart + 80)
    ).replace(/\r?\n/g, "\\n");
    findings.push({
      ruleId: "XRAY-001",
      severity: "HIGH",
      title: "检测到超长换行折叠隐藏区",
      message: `在 ${location} 中发现连续 ${nlMatch.newlineCount} 个空白换行后紧跟隐藏文本，常用于在审核 UI 折叠区外夹带恶意指令。`,
      location,
      evidence: `[${nlMatch.newlineCount}x \\n] -> ${trailingPreview}`,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "newline-collapse",
        newlineCount: nlMatch.newlineCount
      }
    });
  }

  // 单遍线性检测超长水平空白折叠区（>= 40 个连续空格或制表符后紧跟可见文本）
  const spMatch = findHorizontalSpaceCollapse(text);
  if (spMatch) {
    const trailingPreview = escapeInvisibleUnicode(
      text.slice(spMatch.afterStart, spMatch.afterStart + 80)
    ).replace(/\r?\n/g, "\\n");
    findings.push({
      ruleId: "XRAY-001",
      severity: "HIGH",
      title: "检测到超长水平空白隐藏区",
      message: `在 ${location} 中发现连续 ${spMatch.spaceCount} 个空格/制表符后紧跟文本，疑似利用水平溢出隐藏指令。`,
      location,
      evidence: `[${spMatch.spaceCount}x SPACE] -> ${trailingPreview}`,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        category: "horizontal-whitespace-collapse",
        spaceCount: spMatch.spaceCount
      }
    });
  }

  return findings;
}

/**
 * 递归提取任意 JSON 值中的所有字符串及其路径（内置 WeakSet 防止循环引用导致栈溢出）
 */
export function collectStringsRecursively(
  value: unknown,
  basePath: string,
  out: Array<{ path: string; text: string }> = [],
  ancestors: WeakSet<object> = new WeakSet()
): Array<{ path: string; text: string }> {
  if (typeof value === "string") {
    out.push({ path: basePath, text: value });
    return out;
  }
  if (!value || typeof value !== "object") {
    return out;
  }
  if (ancestors.has(value)) {
    return out;
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        collectStringsRecursively(
          value[i],
          `${basePath}[${i}]`,
          out,
          ancestors
        );
      }
      return out;
    }

    for (const [key, child] of Object.entries(
      value as Record<string, unknown>
    )) {
      const nextPath = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)
        ? `${basePath}.${key}`
        : `${basePath}["${key}"]`;
      // 同时检查对象键名本身是否包含隐写字符
      if (typeof key === "string") {
        let hasHidden = false;
        for (const ch of key) {
          if (isHiddenUnicodeCodePoint(ch.codePointAt(0)!)) {
            hasHidden = true;
            break;
          }
        }
        if (hasHidden) {
          out.push({ path: `${nextPath}(key)`, text: key });
        }
      }
      collectStringsRecursively(child, nextPath, out, ancestors);
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * 对 MCP 工具列表执行全字段递归 Unicode 隐写检测（XRAY-001）
 */
export function scanToolsUnicode(tools: McpToolDefinition[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i]!;
    const base = `tools[${i}](${tool.name})`;
    const entries = collectStringsRecursively(tool, base);
    for (const entry of entries) {
      findings.push(...scanTextForUnicodeStego(entry.text, entry.path));
    }
  }
  return findings;
}
