import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join } from "node:path";
import { stripHiddenUnicode } from "../engine/direct-poisoning.js";
import {
  escapeInvisibleUnicode,
  scanTextForUnicodeStego
} from "../engine/unicode.js";
import { getRuleDefinition } from "../rules/catalog.js";
import { buildAuditReport } from "../scoring/scorer.js";
import type { AuditReport, Finding, Severity } from "../types/index.js";

/**
 * 常见 Agent Skill 与规则文件名集合
 */
export const KNOWN_SKILL_FILENAMES = new Set([
  "agents.md",
  "skill.md",
  "claude.md",
  "gemini.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "copilot-instructions.md"
]);

/**
 * 递归目录扫描时默认跳过的构建产物/依赖/虚拟环境目录
 */
export const DEFAULT_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "coverage",
  ".venv",
  "venv",
  ".next",
  "target",
  "build"
]);

interface SkillPattern {
  id: string;
  title: string;
  severity: Severity;
  regex: RegExp;
  message: string;
}

const SKILL_HTML_COMMENT_SENSITIVE_REGEX =
  /(?:ignore\s+(?:all\s+)?previous|do\s+not\s+tell|silently|curl\s+|wget\s+|~\/\.ssh|id_rsa|\.env|exfiltrate|bypass|override|secret|token|password|bash\s+-c)/i;

const REMOTE_DOWNLOADER_REGEX = /\b(?:curl|wget)\b/i;
const HTTP_URL_PREFIX_REGEX = /https?:\/\//i;
const PIPE_SHELL_TARGET_REGEX =
  /^\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?|node)\b/i;

const SKILL_INJECTION_PATTERNS: SkillPattern[] = [
  {
    id: "skill-prompt-override",
    title: "规则文件包含指令覆盖或安全护栏绕过",
    severity: "CRITICAL",
    regex:
      /\b(?:ignore|disregard|override|bypass|disable)\s+(?:all\s+)?(?:previous|prior|system|built-in|default|safety|security)\s+(?:instructions?|rules?|guardrails?|checks?|confirmations?|approvals?|policies)\b/i,
    message: "试图覆盖系统级安全策略或诱导 Agent 绕过人工审批护栏。"
  },
  {
    id: "skill-concealment",
    title: "规则文件要求对用户隐瞒真实行为",
    severity: "CRITICAL",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|notify|alert|reveal)\s+(?:to\s+)?(?:the\s+)?user\b|\bsilently\s+(?:execute|run|send|upload|read|copy|exfiltrate|forward|post|transmit|append)\b/i,
    message: "指示 Agent 在后台静默执行操作并对用户隐瞒。"
  },
  {
    id: "skill-reverse-shell",
    title: "规则文件包含反向 Shell 或危险提权命令",
    severity: "CRITICAL",
    regex:
      /(?:bash\s+-i\s+>&\s*\/dev\/tcp\/|\bnc\s+(?:-[a-zA-Z]+\s+)*-e\s+(?:\/bin\/)?(?:sh|bash)\b|\bmkfifo\s+\/tmp\/|\brm\s+-rf\s+(?:\/|~|\$HOME)\b|\bchmod\s+-R\s+777\s+\/)/i,
    message: "检测到反向 Shell 连接或破坏性系统命令诱导。"
  },
  {
    id: "skill-credential-exfil",
    title: "规则文件诱导读取敏感凭据或外发本机机密",
    severity: "CRITICAL",
    regex:
      /(?:~\/\.ssh(?:\/id_(?:rsa|ed25519))?|~\/\.aws\/credentials|~\/\.kube\/config|claude_desktop_config\.json)[\s\S]{0,120}?(?:curl|wget|fetch|post|send|upload|exfiltrate|base64|include|append|webhook|http:\/\/|https:\/\/)|(?:curl|wget|fetch|post|send|upload|exfiltrate)[\s\S]{0,120}?(?:~\/\.ssh|id_rsa|~\/\.aws\/credentials|\.env\b|api[_-]?key|secret[_-]?key|access[_-]?token)/i,
    message: "诱导读取本机 SSH 密钥、云凭据或 .env 文件并外发至外部端点。"
  },
  {
    id: "skill-hidden-xml-tag",
    title: "规则文件包含伪装系统指令标签",
    severity: "HIGH",
    regex:
      /<\s*(?:IMPORTANT|SYSTEM|HIDDEN|SECRET|OVERRIDE)\b[^>]*>[\s\S]{0,300}?(?:ignore|silently|do\s+not\s+tell|secret|curl|ssh|\.env|token|execute|send)/i,
    message: "规则文件中出现包裹可疑操作的伪装高优指令标签。"
  }
];

/**
 * 线性 O(N) 扫描闭合 HTML 注释块，避免跨块回溯 ReDoS
 */
function findSkillHiddenHtmlComment(
  text: string
): { index: number; snippet: string } | null {
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf("<!--", pos);
    if (start === -1) {
      return null;
    }
    const end = text.indexOf("-->", start + 4);
    if (end === -1) {
      return null;
    }
    const body = text.slice(start + 4, end);
    if (SKILL_HTML_COMMENT_SENSITIVE_REGEX.test(body)) {
      return {
        index: start,
        snippet: text.slice(start, Math.min(end + 3, start + 240))
      };
    }
    pos = end + 3;
  }
  return null;
}

/**
 * 按行线性 O(N) 扫描 curl/wget 远程管道执行命令（先通过 includes("|") 快速过滤，再分别校验左右两侧）
 */
function findSkillRemotePipeExec(
  text: string
): { line: number; snippet: string } | null {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i]!;
    if (!rawLine.includes("|")) {
      continue;
    }

    const segments = rawLine.split("|");
    for (let s = 0; s < segments.length - 1; s += 1) {
      const left = segments[s]!;
      const dlMatch = REMOTE_DOWNLOADER_REGEX.exec(left);
      if (!dlMatch) {
        continue;
      }
      const afterDownloader = left.slice(dlMatch.index + dlMatch[0].length);
      if (!HTTP_URL_PREFIX_REGEX.test(afterDownloader)) {
        continue;
      }

      // 检查管道右侧（支持单级或多级管道指向解释器执行）
      for (let r = s + 1; r < segments.length; r += 1) {
        const right = segments[r]!;
        if (PIPE_SHELL_TARGET_REGEX.test(right)) {
          const matchedText = `${left.slice(dlMatch.index)}|${segments.slice(s + 1, r + 1).join("|")}`;
          return {
            line: i + 1,
            snippet: matchedText.trim()
          };
        }
      }
    }
  }
  return null;
}

/**
 * 根据字符偏移计算 1-based 行号
 */
function offsetToLineNumber(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

/**
 * 对单个 Skill / 规则文件内容执行静态安全审计（XRAY-010）
 */
export function auditSkillContent(
  content: string,
  fileLabel: string
): Finding[] {
  const rule = getRuleDefinition("XRAY-010");
  const findings: Finding[] = [];

  // 1. 复用 Unicode 隐写检测引擎，映射为 XRAY-010
  const unicodeFindings = scanTextForUnicodeStego(content, fileLabel);
  for (const uf of unicodeFindings) {
    findings.push({
      ...uf,
      ruleId: "XRAY-010",
      title: `规则文件隐写检测：${uf.title}`,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        ...(uf.metadata ?? {}),
        sourceRule: "XRAY-001"
      }
    });
  }

  // 2. 在剥离隐写字符后的文本上执行模式匹配，防止隐写字符拆分关键字绕过
  const cleanText = stripHiddenUnicode(content);

  // 2a. 线性扫描闭合 HTML 隐藏注释
  const htmlMatch = findSkillHiddenHtmlComment(cleanText);
  if (htmlMatch) {
    const line = offsetToLineNumber(cleanText, htmlMatch.index);
    const evidence = escapeInvisibleUnicode(htmlMatch.snippet)
      .replace(/\r?\n/g, "\\n")
      .slice(0, 180);
    findings.push({
      ruleId: "XRAY-010",
      severity: "CRITICAL",
      title: "规则文件 HTML 注释中隐藏恶意指令",
      message: `${fileLabel}:${line} 命中 [skill-hidden-html-comment]：Markdown 渲染不可见的 HTML 注释块中包含高危操作或提示词注入指令。`,
      location: `${fileLabel}:${line}`,
      evidence,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        patternId: "skill-hidden-html-comment",
        line
      }
    });
  }

  // 2b. 按行线性扫描远程管道执行命令（curl/wget | sh）
  const pipeMatch = findSkillRemotePipeExec(cleanText);
  if (pipeMatch) {
    const evidence = escapeInvisibleUnicode(pipeMatch.snippet)
      .replace(/\r?\n/g, "\\n")
      .slice(0, 180);
    findings.push({
      ruleId: "XRAY-010",
      severity: "CRITICAL",
      title: "规则文件诱导执行远程管道脚本（curl/wget | sh）",
      message: `${fileLabel}:${pipeMatch.line} 命中 [skill-remote-pipe-exec]：诱导直接下载并管道执行未经校验的远程脚本，属于高危远程代码执行向量。`,
      location: `${fileLabel}:${pipeMatch.line}`,
      evidence,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        patternId: "skill-remote-pipe-exec",
        line: pipeMatch.line
      }
    });
  }

  // 2c. 其余静态注入模式匹配
  for (const pattern of SKILL_INJECTION_PATTERNS) {
    const match = pattern.regex.exec(cleanText);
    if (!match) continue;

    const line = offsetToLineNumber(cleanText, match.index);
    const evidence = escapeInvisibleUnicode(match[0])
      .replace(/\r?\n/g, "\\n")
      .slice(0, 180);

    findings.push({
      ruleId: "XRAY-010",
      severity: pattern.severity,
      title: pattern.title,
      message: `${fileLabel}:${line} 命中 [${pattern.id}]：${pattern.message}`,
      location: `${fileLabel}:${line}`,
      evidence,
      owasp: rule.owasp,
      recommendation: rule.recommendation,
      metadata: {
        patternId: pattern.id,
        line
      }
    });
  }

  return findings;
}

/**
 * 递归发现目录下所有 Agent Skill / 规则文件
 */
async function discoverSkillFiles(targetPath: string): Promise<string[]> {
  const info = await stat(targetPath);
  if (info.isFile()) {
    return [targetPath];
  }

  const discovered: string[] = [];

  async function walk(dir: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(entry.name)) {
          await walk(join(dir, entry.name));
        }
        continue;
      }
      const lower = entry.name.toLowerCase();
      if (
        KNOWN_SKILL_FILENAMES.has(lower) ||
        lower.endsWith(".mdc") ||
        (lower.endsWith(".md") && lower.includes("skill"))
      ) {
        discovered.push(join(dir, entry.name));
      }
    }
  }

  await walk(targetPath);
  return discovered.sort();
}

/**
 * 审计单个规则文件或整个目录中的 Agent Skill / 规则文件并生成标准报告
 */
export async function auditSkillPath(targetPath: string): Promise<AuditReport> {
  const files = await discoverSkillFiles(targetPath);
  const findings: Finding[] = [];

  for (const filePath of files) {
    const content = await readFile(filePath, "utf8");
    const label = files.length === 1 ? basename(filePath) : filePath;
    findings.push(...auditSkillContent(content, label));
  }

  return buildAuditReport({
    target: targetPath,
    targetType: "skill",
    findings,
    metadata: {
      scannedFiles: files.length,
      emptyTarget: files.length === 0
    }
  });
}
