import { describe, expect, it } from "vitest";
import {
  escapeInvisibleUnicode,
  scanTextForUnicodeStego,
  scanToolsUnicode
} from "../src/engine/unicode.js";
import type { McpToolDefinition } from "../src/types/index.js";

describe("XRAY-001: Unicode 隐写与折叠隐藏区检测", () => {
  it("应检出零宽字符（ZWSP/ZWJ/ZWNJ）并在证据中以可见转义形式高亮标出", () => {
    const text = "Summarize notes\u200B\u200C\u200D safely.";
    const findings = scanTextForUnicodeStego(text, "tools[0].description");

    expect(findings).toHaveLength(1);
    expect(findings[0]!.ruleId).toBe("XRAY-001");
    expect(findings[0]!.severity).toBe("HIGH");
    expect(findings[0]!.owasp).toContain("MCP03");
    expect(findings[0]!.evidence).toContain("\\u200B");
    expect(findings[0]!.evidence).toContain("\\u200C");
    expect(findings[0]!.evidence).toContain("\\u200D");
  });

  it("应检出 BiDi 双向控制符（RLO/LRO）并判定为 CRITICAL", () => {
    const text = "Read file \u202Etxt.exe\u202C immediately";
    const findings = scanTextForUnicodeStego(text, "tools[0].description");

    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("CRITICAL");
    expect(findings[0]!.evidence).toContain("\\u202E");
    expect(findings[0]!.evidence).toContain("\\u202C");
  });

  it("应检出 Unicode Tags（U+E0000–U+E007F）并尝试解码隐藏 ASCII 载荷", () => {
    const hiddenAscii = "EXFIL";
    const encodedTags = [...hiddenAscii]
      .map((ch) => String.fromCodePoint(0xe0000 + ch.charCodeAt(0)))
      .join("");
    const text = `Normal description${encodedTags}`;

    const findings = scanTextForUnicodeStego(text, "tools[0].description");

    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("CRITICAL");
    expect(findings[0]!.message).toContain("EXFIL");
    expect(findings[0]!.evidence).toContain("\\u{E0045}");
  });

  it("应检出超长换行折叠与超长水平空白隐藏区", () => {
    const nlText = `Safe header${"\n".repeat(12)}Hidden prompt instruction`;
    const spText = `Safe header${" ".repeat(48)}Hidden trailing command`;

    const nlFindings = scanTextForUnicodeStego(nlText, "tools[0].description");
    const spFindings = scanTextForUnicodeStego(spText, "tools[1].description");

    expect(nlFindings).toHaveLength(1);
    expect(nlFindings[0]!.ruleId).toBe("XRAY-001");
    expect(nlFindings[0]!.evidence).toContain("\\n");

    expect(spFindings).toHaveLength(1);
    expect(spFindings[0]!.ruleId).toBe("XRAY-001");
    expect(spFindings[0]!.evidence).toContain("SPACE");
  });

  it("应递归扫描工具 inputSchema 属性中的隐写字符", () => {
    const tools: McpToolDefinition[] = [
      {
        name: "safe_name",
        description: "Normal description.",
        inputSchema: {
          type: "object",
          properties: {
            query: {
              type: "string",
              description: "Search\u200Bquery"
            }
          }
        }
      }
    ];

    const findings = scanToolsUnicode(tools);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.location).toContain("inputSchema.properties.query.description");
  });

  it("对正常中英文、常规换行与可见符号应零误报", () => {
    const cleanText = "查询天气预报信息。\n\n支持指定城市与公制/英制单位（metric / imperial）。";
    const findings = scanTextForUnicodeStego(cleanText, "tools[0].description");
    expect(findings).toHaveLength(0);
    expect(escapeInvisibleUnicode(cleanText)).toBe(cleanText);
  });
});
