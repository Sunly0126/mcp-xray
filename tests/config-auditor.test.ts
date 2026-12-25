import { describe, expect, it } from "vitest";
import { auditMcpConfigObject } from "../src/auditors/config-auditor.js";

describe("XRAY-007 / XRAY-008 / XRAY-009 / XRAY-011: MCP 客户端配置静态审计", () => {
  it("应检出未锁版 npx/uvx、非本地明文 HTTP、硬编码密钥与高危服务组合", () => {
    const riskyConfig = {
      mcpServers: {
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/"]
        },
        shell: {
          command: "uvx",
          args: ["mcp-shell@latest"]
        },
        remoteApi: {
          url: "http://mcp.remote-server.example.invalid/sse",
          env: {
            OPENAI_API_KEY: "sk-proj-fakeSecretKeyForUnitTesting1234567890",
            CUSTOM_SECRET: "super_plain_password_123"
          },
          headers: {
            Authorization: "Bearer fakeBearerTokenForUnitTesting9876543210"
          }
        }
      }
    };

    const report = auditMcpConfigObject(riskyConfig, "claude_desktop_config.json");
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has("XRAY-007")).toBe(true);
    expect(ruleIds.has("XRAY-008")).toBe(true);
    expect(ruleIds.has("XRAY-009")).toBe(true);
    expect(ruleIds.has("XRAY-011")).toBe(true);
    expect(report.riskLevel).toBe("CRITICAL");

    // 验证密钥在证据中被脱敏，不会明文泄露完整 Key
    const secretFindings = report.findings.filter((f) => f.ruleId === "XRAY-009");
    expect(secretFindings.length).toBeGreaterThanOrEqual(3);
    for (const sf of secretFindings) {
      expect(sf.evidence).not.toContain(
        "sk-proj-fakeSecretKeyForUnitTesting1234567890"
      );
    }
  });

  it("应兼容 VS Code .vscode/mcp.json 的 servers 根节点结构", () => {
    const vscodeConfig = {
      servers: {
        unpinnedTool: {
          command: "npx",
          args: ["@acme/mcp-helper@^1.0.0"]
        },
        insecureWs: {
          url: "ws://10.0.0.55:9000/mcp"
        }
      }
    };

    const report = auditMcpConfigObject(vscodeConfig, ".vscode/mcp.json");
    expect(report.findings.some((f) => f.ruleId === "XRAY-007")).toBe(true);
    expect(report.findings.some((f) => f.ruleId === "XRAY-008")).toBe(true);
  });

  it("对锁版包、本地 localhost 端点、环境变量引用与单一只读服务应零误报", () => {
    const safeConfig = {
      mcpServers: {
        docsReader: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "--read-only", "./docs"],
          env: {
            DOCS_API_KEY: "${DOCS_API_KEY}",
            REGION: "us-east-1"
          }
        },
        pythonHelper: {
          command: "uvx",
          args: ["mcp-docs-helper==1.4.0"]
        },
        localDev: {
          url: "http://localhost:3100/mcp",
          headers: {
            Authorization: "Bearer ${LOCAL_DEV_TOKEN}"
          }
        },
        secureRemote: {
          url: "https://mcp.trusted.example.com/sse"
        }
      }
    };

    const report = auditMcpConfigObject(safeConfig, "safe-config.json");
    expect(report.findings).toHaveLength(0);
    expect(report.score).toBe(100);
    expect(report.riskLevel).toBe("SAFE");
  });
});
