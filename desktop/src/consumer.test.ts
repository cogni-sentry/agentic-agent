import { describe, expect, it } from "vitest";
import {
  aiNetworkEvents,
  aiDomainsForAsset,
  aiProcesses,
  aiTrafficSummary,
  aiTrafficTargets,
  assetInventoryComplete,
  assetInventoryScanSettled,
  browserAIUsage,
  consumerApps,
  consumerProtectionState,
  groupAINetworkEvents,
  recommendedProtection,
  runningProtectedConsumerApps,
  skillNeedsAttention,
  skillScanStatusLabel,
  usedConsumerApps,
} from "./consumer";
import { proxyReadiness } from "./lib";
import type { Asset, Snapshot } from "./types";

function app(overrides: Partial<Asset> = {}): Asset {
  return {
    id: "asset-claude",
    name: "claude",
    display_name: "Claude",
    confidence: "confirmed",
    asset_type: "process",
    category: "ai_application",
    asset_class: "agent",
    process_name: "Claude",
    identity: "com.anthropic.claude",
    observed_domains: ["api.anthropic.com"],
    skill_count: 0,
    running: true,
    proxy_manageable: true,
    policy_id: "app-claude",
    proxy_enabled: false,
    status: "unproxied",
    last_seen: "2026-12-18T08:00:00Z",
    ...overrides,
  };
}

function snapshot(overrides: Record<string, unknown> = {}): Snapshot {
  return {
    guard: { proxy_enabled: true, ready: true },
    gateway: { configured: true },
    heartbeat: { healthy: true },
    network_intercept: { configured: true, enabled: true, ready: true, state: "ready" },
    processes: [
      { name: "Codex", policy_id: "app-codex", proxy_enabled: true, running: true, observed: true },
      { name: "Claude", policy_id: "app-claude", proxy_enabled: false, running: true, observed: true },
    ],
    domains: [
      { pattern: "api.openai.com", proxy_enabled: true },
      { pattern: "*.anthropic.com", proxy_enabled: false },
    ],
    assets: [
      app({ id: "asset-codex", name: "codex", display_name: "Codex", process_name: "Codex", identity: "com.openai.codex", policy_id: "app-codex", proxy_enabled: true, observed_domains: ["api.openai.com"] }),
      app(),
    ],
    sessions: [],
    skill_scan: { pending: 0, errors: 0 },
    asset_scan: { review_queue: [] },
    analytics: { traffic: { ai_sessions: 0 } },
    ...overrides,
  } as unknown as Snapshot;
}

describe("consumer protection model", () => {
  it("does not present an unfinished inventory as a confirmed empty result", () => {
    expect(assetInventoryComplete(snapshot({ asset_scan: { coverage: { complete: false } } }))).toBe(false);
    expect(assetInventoryComplete(snapshot({ asset_scan: { coverage: {} } }))).toBe(false);
    expect(assetInventoryComplete(snapshot({ asset_scan: { coverage: { complete: true } } }))).toBe(true);
    expect(assetInventoryComplete(snapshot({
      asset_scan: { coverage: { complete: true }, error: "scan failed" },
    }))).toBe(false);
  });

  it("settles a submitted bounded scan without claiming complete coverage", () => {
    const partialScan = snapshot({
      asset_scan: {
        last_scan: "2026-12-31T08:05:46Z",
        coverage: {
          complete: false,
          issues: [{ status: "partial", reason: "file-count budget" }],
        },
      },
    });

    expect(assetInventoryScanSettled(partialScan)).toBe(true);
    expect(assetInventoryComplete(partialScan)).toBe(false);
    expect(assetInventoryScanSettled(snapshot({
      asset_scan: { last_scan: "2026-12-31T08:05:46Z", sync_error: "sync failed" },
    }))).toBe(false);
    expect(assetInventoryScanSettled(snapshot({ asset_scan: { coverage: {} } }))).toBe(false);
  });

  it("recommends only a running app that was explicitly stopped", () => {
    const gaps = recommendedProtection(snapshot());
    expect(gaps.apps.map(item => item.policy_id)).toEqual(["app-claude"]);
    expect(gaps.domains).toEqual([]);
    expect(consumerProtectionState(snapshot())).toMatchObject({ kind: "recommend", label: "可以更完整" });
  });

  it("counts bundled policies as one user-facing protected application", () => {
    const value = snapshot({
      assets: [
        app({
          id: "codex-desktop",
          name: "Codex",
          display_name: "ChatGPT Desktop",
          executable: "C:/Program Files/WindowsApps/OpenAI.Codex_1.2.3.0_x64__example/app/ChatGPT.exe",
          policy_id: "app-codex-desktop",
          proxy_enabled: true,
          running: true,
        }),
        app({
          id: "codex-embedded",
          name: "codex",
          display_name: "OpenAI Codex CLI",
          executable: "C:/Users/example/AppData/Local/OpenAI/Codex/bin/1.2.3/codex.exe",
          policy_id: "app-codex-embedded",
          proxy_enabled: true,
          running: true,
        }),
      ],
      processes: [
        { name: "ChatGPT", policy_id: "app-codex-desktop", proxy_enabled: true, running: true, observed: true },
        { name: "codex", policy_id: "app-codex-embedded", proxy_enabled: true, running: true, observed: true },
      ],
    });
    expect(proxyReadiness(value).appCount).toBe(2);
    expect(runningProtectedConsumerApps(value)).toHaveLength(1);
  });

  it("does not invent a website gap when a recognized AI app is protected", () => {
    const value = snapshot({
      assets: [app({ proxy_enabled: true })],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
    });
    expect(recommendedProtection(value)).toMatchObject({ apps: [], domains: [] });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "good",
      label: "正在保护",
    });
  });

  it("does not claim protection when the local service is not ready", () => {
    const value = snapshot({ guard: { proxy_enabled: true, ready: false } });
    expect(consumerProtectionState(value)).toMatchObject({ kind: "unavailable", label: "状态待确认" });
  });

  it("shows protection as ready when no AI application is currently running", () => {
    const value = snapshot({
      processes: [],
      assets: [],
      domains: [],
    });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "good",
      label: "防护已就绪",
      title: "AI 应用开始使用后会立即接受保护",
    });
  });

  it("distinguishes a paused global protection switch", () => {
    const value = snapshot({ guard: { proxy_enabled: false, ready: true } });
    expect(consumerProtectionState(value)).toMatchObject({ kind: "paused", label: "保护已暂停" });
  });

  it("prompts clearly and does not claim protection when Guard cannot trust its MITM root", () => {
    const value = snapshot({
      local_mitm: {
        supported: true,
        ready: false,
        certificate_trusted: false,
        state: "untrusted",
        message: "终端 MITM 根证书未受系统信任",
      },
    });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "incomplete",
      label: "MITM 证书异常",
      title: "终端证书未能通过系统信任检查",
    });
  });

  it("keeps local protection running when the management platform is unavailable", () => {
    const value = snapshot({ heartbeat: { healthy: false } });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "incomplete",
      label: "本地保护中",
      title: "本机保护持续运行",
    });
    expect(consumerProtectionState(value).detail).toContain("本地 TCP 接管");
  });

  it("does not call saved app and domain rules protected when transparent network capture is not configured", () => {
    const value = snapshot({
      network_intercept: { configured: false, enabled: false, ready: false },
    });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "incomplete",
      label: "检查未开启",
      title: "AI 自动检查暂时没开启",
    });
  });

  it("does not hide a network-capture rollback behind standalone mode", () => {
    const value = snapshot({
      gateway: { configured: false, error: "management credentials are unavailable" },
      heartbeat: { healthy: false, latency_ms: 0, consecutive_failures: 0 },
      network_intercept: { configured: false, enabled: false, ready: false },
    });
    expect(consumerProtectionState(value)).toMatchObject({
      kind: "incomplete",
      label: "检查未开启",
      title: "AI 自动检查暂时没开启",
    });
    expect(consumerProtectionState(value).detail).toContain("没有覆盖这些连接");
  });

  it("uses a calm protected state once active apps and sites are covered", () => {
    const value = snapshot({
      processes: [
        { name: "Codex", policy_id: "app-codex", proxy_enabled: true, running: true, observed: true },
        { name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true },
      ],
      domains: [
        { pattern: "api.openai.com", proxy_enabled: true },
        { pattern: "*.anthropic.com", proxy_enabled: true },
      ],
      assets: [
        app({ id: "asset-codex", display_name: "Codex", proxy_enabled: true, policy_id: "app-codex", observed_domains: ["api.openai.com"] }),
        app({ proxy_enabled: true }),
      ],
    });
    expect(consumerProtectionState(value)).toMatchObject({ kind: "good", label: "正在保护", title: "正在保护你的 AI 应用" });
  });
});

describe("consumer app projection", () => {
  it("keeps recognizable apps, their websites, and their skills together", () => {
    const value = snapshot({
      assets: [
        app({
          proxy_enabled: true,
          skills: [{ name: "review", tools: ["shell"], file_path: "~/.claude/skills/review/SKILL.md" }],
        }),
      ],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [{
        id: "s1",
        process: { name: "Claude", app_id: "com.anthropic.claude" },
        host: "api.anthropic.com",
        traffic_class: "ai",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });
    const [claude] = consumerApps(value);
    expect(claude).toMatchObject({ name: "Claude", protected: true, running: true, networkRequests: 1 });
    expect(claude.domains).toEqual([{ host: "api.anthropic.com", service: "Claude", protected: true, rule: "*.anthropic.com" }]);
    expect(claude.skills).toEqual([{ name: "review", tools: ["shell"], path: "~/.claude/skills/review/SKILL.md" }]);
  });

  it("projects installed application metadata without copying history into the asset view model", () => {
    const value = snapshot({
      assets: [
        app({
          id: "deepseek-harness",
          name: "deepseek-harness",
          display_name: "DeepSeek Harness",
          identity: "deepseek-harness",
          running: false,
          proxy_enabled: false,
          local_sessions: [{
            id: "session-offline",
            title: "Analyze local policy",
            source: "deepseek-harness-local",
            workspace: "/Users/example/workspace",
            created_at: "2026-12-18T07:00:00Z",
            updated_at: "2026-12-18T08:00:00Z",
            turns: 2,
            user_messages: 3,
            assistant_messages: 2,
            tool_calls: 1,
            capture_source: "local-app-data",
            content: {
              format: "doubao-indexeddb",
              messages: [
                { role: "user", content: "本地问题" },
                { role: "assistant", content: "本地回答" },
              ],
            },
            truncated: false,
          }],
          details: {
            profile_bundles: "@deepseek-ai/dsh-base, @deepseek-ai/dsh-web-app",
          },
        }),
      ],
      processes: [],
    });
    const [deepseek] = consumerApps(value);
    expect(deepseek).toMatchObject({
      name: "DeepSeek Harness",
      running: false,
      localComponents: ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app"],
    });
    expect("localSessions" in deepseek).toBe(false);
  });

  it("keeps hosted IDE extensions and their same-named CLI assets off the VS Code policy identity", () => {
    const vscExecutable = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron";
    const value = snapshot({
      assets: [
        app({
          id: "vscode-host", name: "Visual Studio Code", display_name: "Visual Studio Code",
          process_name: "Visual Studio Code", identity: "vscode", app_id: "com.microsoft.VSCode",
          executable: vscExecutable, policy_id: "vscode-policy", proxy_manageable: true,
        }),
        app({
          id: "vscode-codex-audio", name: "Codex Audio", display_name: "Codex Audio",
          confidence: "possible", asset_type: "ide_extension", category: "ide_extension",
          asset_class: "editor_extension", app_id: "com.microsoft.VSCode",
          executable: vscExecutable, policy_id: "vscode-policy", proxy_manageable: true,
        }),
        app({
          id: "vscode-mermaid", name: "Mermaid", display_name: "Mermaid",
          confidence: "possible", asset_type: "ide_extension", category: "ide_extension",
          asset_class: "editor_extension", app_id: "com.microsoft.VSCode",
          executable: vscExecutable, policy_id: "vscode-policy", proxy_manageable: true,
        }),
        app({
          id: "codex-cli-plugin", name: "codex-plugin", display_name: "Codex Plugin",
          confidence: "confirmed", asset_type: "package", category: "ai_plugin",
          asset_class: "plugin", install_path: "~/.codex/plugins/review",
          details: { client: "codex" }, proxy_manageable: false, policy_id: "",
          executable: "", running: false, identity: "codex-plugin",
        }),
      ],
      processes: [{
        name: "Visual Studio Code", app_id: "com.microsoft.VSCode", executable: vscExecutable,
        policy_id: "vscode-policy", proxy_enabled: true, running: true, observed: true,
      }],
      sessions: [],
    });

    const apps = consumerApps(value);
    expect(apps.map(item => item.name)).toEqual(["Visual Studio Code"]);
    expect(apps[0].policyId).toBe("vscode-policy");
    expect(apps[0].plugins).toEqual([]);
  });

  it("unifies application configuration and database inventory under the owning app", () => {
    const value = snapshot({
      assets: [
        app({
          id: "asset-codex",
          name: "codex",
          display_name: "Codex",
          process_name: "Codex",
          identity: "com.openai.codex",
          app_id: "com.openai.codex",
          policy_id: "app-codex",
          proxy_enabled: true,
        }),
        app({
          id: "config-codex",
          name: "config:configuration:codex",
          display_name: "config.toml",
          asset_type: "config",
          category: "ai_configuration",
          asset_class: "",
          confidence: "confirmed",
          install_path: "/Users/example/.codex/config.toml",
          details: { artifact_kind: "configuration", client: "Codex" },
          running: false,
          proxy_manageable: false,
          policy_id: undefined,
          proxy_enabled: false,
        }),
        app({
          id: "database-codex",
          name: "database:database:codex",
          display_name: "sessions",
          asset_type: "database",
          category: "ai_conversation_store",
          asset_class: "",
          confidence: "confirmed",
          install_path: "/Users/example/.codex/sessions",
          details: { artifact_kind: "conversation_store", client: "Codex" },
          running: false,
          proxy_manageable: false,
          policy_id: undefined,
          proxy_enabled: false,
        }),
        app({
          id: "config-workbuddy",
          name: "config:configuration:workbuddy",
          display_name: "settings.json",
          asset_type: "config",
          category: "ai_configuration",
          asset_class: "",
          confidence: "confirmed",
          install_path: "/Users/example/.workbuddy/settings.json",
          details: { artifact_kind: "configuration", client: "WorkBuddy" },
          running: false,
          proxy_manageable: false,
          policy_id: undefined,
          proxy_enabled: false,
        }),
      ],
      processes: [
        { name: "Codex", policy_id: "app-codex", proxy_enabled: true, running: true, observed: true },
      ],
    });
    const [codex] = consumerApps(value);
    expect(codex.storage).toEqual([
      {
        name: "config.toml",
        path: "/Users/example/.codex/config.toml",
        kind: "configuration",
        category: "ai_configuration",
        assetType: "config",
        client: "Codex",
      },
      {
        name: "sessions",
        path: "/Users/example/.codex/sessions",
        kind: "conversation_store",
        category: "ai_conversation_store",
        assetType: "database",
        client: "Codex",
      },
    ]);
  });

  it("merges child-agent skills under the managed app and excludes non-AI gateway traffic", () => {
    const value = snapshot({
      assets: [
        app({
          id: "chatgpt-desktop",
          name: "ChatGPT",
          display_name: "ChatGPT Desktop",
          asset_class: "ai_application",
          process_name: "ChatGPT",
          identity: "com.openai.chatgpt",
          executable: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
          observed_domains: ["www.apple.com", "a.nel.cloudflare.com"],
          skills: [],
        }),
        app({
          id: "codex-cli",
          name: "codex",
          display_name: "OpenAI Codex CLI",
          asset_class: "agent",
          process_name: "codex",
          identity: "com.openai.codex",
          executable: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
          skills: [{
            name: "ui-design",
            tools: ["shell"],
            file_path: "~/.codex/skills/ui-design/SKILL.md",
          }],
        }),
        app({
          id: "plugin-documents",
          name: "artifact:plugin:documents",
          display_name: "documents",
          confidence: "confirmed",
          asset_type: "artifact",
          category: "ai_plugin",
          asset_class: "ai_artifact",
          identity: "artifact|plugin|codex-documents",
          install_path: "~/.codex/plugins/cache/openai-primary-runtime/documents/26.1119.11507",
          details: { artifact_kind: "plugin", client: "Codex" },
          proxy_manageable: false,
          proxy_enabled: false,
        }),
        app({
          id: "plugin-claude",
          name: "artifact:plugin:claude",
          display_name: "claude-tools",
          confidence: "confirmed",
          asset_type: "artifact",
          category: "ai_plugin",
          asset_class: "ai_artifact",
          identity: "artifact|plugin|claude-tools",
          install_path: "~/.claude/plugins/claude-tools",
          details: { artifact_kind: "plugin", client: "Claude Code" },
          proxy_manageable: false,
          proxy_enabled: false,
        }),
      ],
      processes: [{
        name: "ChatGPT",
        policy_id: "app-chatgpt",
        proxy_enabled: true,
        running: true,
        observed: true,
      }],
      domains: [{ pattern: "api.deepseek.com", proxy_enabled: true }],
      sessions: [
        {
          id: "confirmed-ai",
          route: "local_ai_gateway",
          state: "closed",
          traffic_class: "ai",
          process: { name: "codex", app_id: "com.openai.codex" },
          host: "api.deepseek.com",
          updated_at: "2026-12-18T08:00:00Z",
        },
        {
          id: "updater",
          route: "gateway",
          state: "closed",
          traffic_class: "non_ai",
          process: { name: "ChatGPT", app_id: "com.openai.chatgpt" },
          host: "www.apple.com",
          updated_at: "2026-12-18T08:01:00Z",
        },
      ],
    });
    const apps = consumerApps(value);
    expect(apps).toHaveLength(1);
    expect(apps[0]).toMatchObject({ name: "ChatGPT Desktop", networkRequests: 1, protected: true });
    expect(apps[0].domains.map(domain => domain.host)).toEqual(["api.deepseek.com"]);
    expect(apps[0].skills).toEqual([{
      name: "ui-design",
      tools: ["shell"],
      path: "~/.codex/skills/ui-design/SKILL.md",
    }]);
    expect(apps[0].plugins).toEqual([{
      name: "documents",
      path: "~/.codex/plugins/cache/openai-primary-runtime/documents/26.1119.11507",
      client: "Codex",
    }]);
  });

  it("groups the Windows Codex runtime with the ChatGPT desktop host that launched it", () => {
    const value = snapshot({
      assets: [
        app({
          id: "chatgpt-desktop",
          name: "chatgpt-desktop",
          display_name: "ChatGPT Desktop",
          asset_type: "process",
          asset_class: "ai_application",
          process_name: "ChatGPT",
          executable: "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe",
          policy_id: "policy-chatgpt-desktop",
          proxy_enabled: true,
          running: true,
        }),
        app({
          id: "codex-cli",
          name: "codex-cli",
          display_name: "OpenAI Codex CLI",
          asset_type: "file",
          category: "cli_agent",
          asset_class: "agent",
          process_name: "codex",
          executable: "D:\\Users\\example\\AppData\\Local\\OpenAI\\Codex\\bin\\05cc0fd428644ef6\\codex.exe",
          policy_id: "policy-codex-cli",
          proxy_enabled: true,
          running: true,
        }),
      ],
      processes: [{
        name: "codex.exe",
        policy_id: "policy-codex-cli",
        proxy_enabled: true,
        running: true,
        observed: true,
      }],
      sessions: [{
        id: "codex-windows-session",
        route: "local_ai_fallback",
        state: "closed",
        traffic_class: "ai",
        process: {
          name: "codex",
          executable: "D:\\Users\\example\\AppData\\Local\\OpenAI\\Codex\\bin\\05cc0fd428644ef6\\codex.exe",
          app_id: "agenticguard.network-all",
        },
        host: "api.deepseek.com",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });

    const apps = consumerApps(value);
    expect(apps).toHaveLength(1);
    expect(apps[0]).toMatchObject({
      name: "ChatGPT Desktop",
      networkRequests: 1,
      protected: true,
    });
    expect(apps[0].domains.map(domain => domain.host)).toEqual(["api.deepseek.com"]);
    expect(apps[0].historyFilters.processNames).toContain("codex");
    expect(apps[0].historyFilters.processExecutables).toContain(
      "d:\\users\\example\\appdata\\local\\openai\\codex\\bin\\05cc0fd428644ef6\\codex.exe",
    );
  });

  it("shows synchronized skill-scan inventory before the next full asset scan", () => {
    const value = snapshot({
      assets: [
        app({
          id: "chatgpt-desktop",
          name: "ChatGPT",
          display_name: "ChatGPT Desktop",
          asset_class: "ai_application",
          process_name: "ChatGPT",
          identity: "com.openai.chatgpt",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
        }),
        app({
          id: "codex-cli",
          name: "codex",
          display_name: "OpenAI Codex CLI",
          asset_class: "agent",
          process_name: "codex",
          identity: "com.openai.codex",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
        }),
      ],
      processes: [{
        name: "ChatGPT",
        policy_id: "app-chatgpt",
        proxy_enabled: true,
        running: true,
        observed: true,
      }],
      skill_scan: {
        pending: 2,
        errors: 0,
        items: [
          {
            skill_id: "skill-ui",
            path: "/Users/test/.codex/skills/ui-design/SKILL.md",
            status: "unscanned",
            risk_score: 0,
            updated_at: "2026-12-18T08:00:00Z",
          },
          {
            skill_id: "skill-plugin",
            path: "/Users/test/.codex/plugins/cache/openai-bundled/visualize/1.0.109/skills/visualize/SKILL.md",
            status: "unscanned",
            risk_score: 0,
            updated_at: "2026-12-18T08:00:00Z",
          },
        ],
      },
    });
    const apps = consumerApps(value);
    expect(apps).toHaveLength(1);
    expect(apps[0].skills.map(skill => skill.name)).toEqual(["ui-design", "visualize"]);
    expect(apps[0].plugins).toMatchObject([{
      name: "visualize",
      path: "/Users/test/.codex/plugins/cache/openai-bundled/visualize/1.0.109",
      client: "Codex",
      skillCount: 1,
      scannedCount: 0,
      pendingCount: 1,
      riskCount: 0,
    }]);
  });

  it("merges completed skill risks into the owning app and plugin", () => {
    const value = snapshot({
      assets: [
        app({
          id: "chatgpt-desktop",
          name: "ChatGPT",
          display_name: "ChatGPT Desktop",
          asset_class: "ai_application",
          process_name: "ChatGPT",
          identity: "com.openai.chatgpt",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
        }),
        app({
          id: "codex-cli",
          name: "codex",
          display_name: "OpenAI Codex CLI",
          asset_class: "agent",
          process_name: "codex",
          identity: "com.openai.codex",
          policy_id: "app-chatgpt",
          proxy_enabled: true,
          skills: [{
            name: "deploy-helper",
            tools: ["shell"],
            file_path: "/Users/test/.codex/plugins/cache/openai-primary-runtime/deploy/1.0.0/skills/deploy-helper/SKILL.md",
          }],
        }),
      ],
      processes: [{ name: "ChatGPT", policy_id: "app-chatgpt", proxy_enabled: true, running: true, observed: true }],
      skill_scan: {
        pending: 0,
        errors: 0,
        items: [{
          skill_id: "deploy-helper",
          path: "/Users/test/.codex/plugins/cache/openai-primary-runtime/deploy/1.0.0/skills/deploy-helper/SKILL.md",
          status: "completed",
          risk_level: "high",
          risk_score: 88,
          summary: "技能可执行本机命令并读取配置文件，需要确认来源和用途。",
          scanned_at: "2026-12-18T08:05:00Z",
          updated_at: "2026-12-18T08:05:00Z",
        }],
      },
    });
    const [chatgpt] = consumerApps(value);
    expect(chatgpt.skills[0]).toMatchObject({
      name: "deploy-helper",
      scanStatus: "completed",
      riskLevel: "high",
      riskScore: 88,
    });
    expect(skillNeedsAttention(chatgpt.skills[0])).toBe(true);
    expect(skillScanStatusLabel(chatgpt.skills[0].scanStatus)).toBe("已检查");
    expect(chatgpt.plugins).toMatchObject([{
      name: "deploy",
      skillCount: 1,
      scannedCount: 1,
      pendingCount: 0,
      riskCount: 1,
      riskLevel: "high",
      riskScore: 88,
    }]);
  });

  it("includes a managed app proven by an AI session even when the asset list has not caught up", () => {
    const value = snapshot({
      assets: [],
      processes: [
        { pid: 702, name: "Cursor", policy_id: "app-cursor", proxy_enabled: true, running: true, observed: true },
      ],
      domains: [{ pattern: "*.anthropic.com", proxy_enabled: true }],
      sessions: [{
        id: "cursor-ai",
        route: "gateway",
        state: "closed",
        traffic_class: "ai",
        process: { pid: 702, name: "Cursor" },
        host: "api.anthropic.com",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });
    const apps = consumerApps(value);
    expect(apps).toHaveLength(1);
    expect(apps[0]).toMatchObject({ name: "Cursor", protected: true, manageable: true, policyId: "app-cursor" });
    expect(apps[0].domains).toEqual([{ host: "api.anthropic.com", service: "Claude", protected: true, rule: "*.anthropic.com" }]);
  });

  it("shows an installed non-running agent when it has a concrete identity and manageable policy", () => {
    const value = snapshot({
      assets: [
        app({
          id: "deepseek-harness",
          name: "deepseek-harness",
          display_name: "DeepSeek Harness",
          confidence: "possible",
          asset_type: "file",
          process_name: "DeepSeek Harness",
          identity: "deepseek-harness",
          app_id: "com.deepseek.dsh",
          executable: "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
          running: false,
          proxy_manageable: true,
          proxy_enabled: true,
          policy_id: "app-deepseek-harness",
          observed_domains: [],
        }),
        app({
          id: "cursor-directory-only",
          name: "cursor",
          display_name: "Cursor",
          confidence: "possible",
          asset_type: "file",
          process_name: undefined,
          identity: "cursor",
          executable: undefined,
          running: false,
          proxy_manageable: false,
          proxy_enabled: false,
          policy_id: undefined,
          observed_domains: [],
        }),
      ],
      processes: [],
    });

    const apps = consumerApps(value);
    expect(apps).toHaveLength(1);
    expect(apps[0]).toMatchObject({
      name: "DeepSeek Harness",
      running: false,
      manageable: true,
      protected: true,
      policyId: "app-deepseek-harness",
    });
  });

  it("does not present non-AI network helpers as AI applications just because a process policy exists", () => {
    const value = snapshot({
      assets: [],
      processes: [
        { name: "com.apple.WebKit.Networking", policy_id: "webkit", proxy_enabled: true, running: true, observed: true },
        { name: "curl", policy_id: "curl", proxy_enabled: true, running: true, observed: true },
      ],
      sessions: [],
    });
    expect(consumerApps(value)).toEqual([]);
  });

  it("does not share AI evidence through the network-wide capture placeholder", () => {
    const value = snapshot({
      assets: [],
      processes: [
        {
          name: "pwsh.exe",
          app_id: "agenticguard.network-all",
          policy_id: "policy-pwsh",
          proxy_enabled: false,
          running: true,
          observed: true,
        },
        {
          name: "verge-mihomo.exe",
          app_id: "agenticguard.network-all",
          policy_id: "policy-proxy",
          proxy_enabled: false,
          running: true,
          observed: true,
        },
      ],
      sessions: [{
        id: "codex-ai",
        route: "local_ai_fallback",
        state: "closed",
        traffic_class: "ai",
        process: {
          name: "codex",
          app_id: "agenticguard.network-all",
        },
        host: "api.deepseek.com",
        updated_at: "2026-12-25T08:00:00Z",
      }],
    });

    expect(consumerApps(value)).toEqual([]);
  });

  it("promotes a helper-backed Doubao process and links its MITM conversation", () => {
    const helperAppID = "com.bot.pc.doubao.browser.helper";
    const helperExecutable = "/Applications/Doubao.app/Contents/Helpers/Doubao Browser.app/Contents/Frameworks/Doubao Browser Framework.framework/Versions/147.0.7727.149/Helpers/Doubao Browser Helper.app/Contents/MacOS/Doubao Browser Helper";
    const database = app({
      id: "database|conversation_store|doubao",
      name: "database:conversation-store:doubao",
      display_name: "chrome_doubao-chat_0.indexeddb.leveldb",
      asset_type: "database",
      category: "ai_conversation_store",
      asset_class: "other",
      install_path: "/Users/test/Library/Application Support/Doubao/Default/IndexedDB/chrome_doubao-chat_0.indexeddb.leveldb",
      confidence: "ghost",
      running: false,
      proxy_manageable: false,
      proxy_enabled: false,
      policy_id: undefined,
      details: { artifact_kind: "conversation_store", client: "Doubao" },
    });
    const value = snapshot({
      assets: [database],
      processes: [{
        name: "Doubao", app_id: helperAppID, executable: helperExecutable,
        policy_id: "doubao-policy", proxy_enabled: true, running: null,
        observed: true, status: "proxied",
      }],
      sessions: [{
        id: "doubao-chat",
        mode: "local_mitm",
        route: "local_ai_gateway",
        protocol: "https",
        state: "closed",
        source: "127.0.0.1:50000",
        destination: "www.doubao.com:443",
        host: "www.doubao.com",
        path: "/chat/completion",
        traffic_class: "ai",
        process: {
          name: "Doubao Browser Helper",
          app_id: helperAppID,
          executable: helperExecutable,
        },
      }],
    });

    const [doubao] = consumerApps(value);
    expect(doubao).toMatchObject({
      name: "豆包",
      id: "process-doubao-policy",
      services: ["豆包"],
      historyFilters: {
        appIds: ["com.bot.neotix.doubao", helperAppID],
      },
    });
    expect(doubao.historyFilters.processNames).toEqual(
      expect.arrayContaining(["doubao", "豆包"]),
    );
    expect(doubao.historyFilters.processExecutables).toContain(helperExecutable.toLowerCase());
    expect(doubao.storage.map(item => item.client)).toEqual(["Doubao"]);
  });

  it("links a Qianwen Helper MITM conversation to the canonical desktop application", () => {
    const mainAppID = "com.alibaba.tongyi";
    const helperAppID = "com.alibaba.tongyi.helper";
    const helperExecutable = "/Applications/Qianwen.app/Contents/Frameworks/Qianwen Framework.framework/Versions/5.3.0.311/Helpers/Qianwen Helper.app/Contents/MacOS/Qianwen Helper";
    const value = snapshot({
      assets: [
        app({
          id: "application:macos_application|com.alibaba.tongyi",
          name: "qianwen-desktop",
          display_name: "通义千问",
          asset_type: "application",
          category: "desktop_assistant",
          asset_class: "agent",
          process_name: "Qianwen",
          executable: "/Applications/Qianwen.app/Contents/MacOS/Qianwen",
          identity: "application:macos_application|com.alibaba.tongyi",
          app_id: mainAppID,
          policy_id: "qianwen-policy",
          proxy_enabled: true,
          running: true,
        }),
        app({
          id: "/opt/homebrew/bin/qwen",
          name: "qwen-code",
          display_name: "Qwen Code",
          asset_type: "package",
          category: "cli_agent",
          asset_class: "agent",
          process_name: "qwen",
          executable: "/opt/homebrew/bin/qwen",
          identity: "/opt/homebrew/bin/qwen",
          app_id: undefined,
          policy_id: "qwen-code-policy",
          proxy_enabled: true,
          running: false,
        }),
      ],
      processes: [{
        name: "Qianwen",
        app_id: mainAppID,
        executable: helperExecutable,
        policy_id: "qianwen-policy",
        proxy_enabled: true,
        running: true,
        observed: true,
        status: "proxied",
      }],
      sessions: [{
        id: "qianwen-chat",
        mode: "local_mitm",
        route: "local_direct",
        protocol: "https",
        state: "closed",
        source: "127.0.0.1:50000",
        destination: "chat2.qianwen.com:443",
        host: "chat2.qianwen.com",
        path: "/api/v2/chat",
        traffic_class: "ai",
        process: {
          name: "Qianwen Helper",
          app_id: helperAppID,
          executable: helperExecutable,
        },
      }],
    });

    const apps = consumerApps(value);
    const qianwen = apps.find(item => item.name === "通义千问");
    const qwenCode = apps.find(item => item.name === "Qwen Code");
    expect(qianwen).toMatchObject({
      name: "通义千问",
      networkRequests: 1,
      services: ["千问"],
    });
    expect(qianwen?.historyFilters.appIds).toEqual(
      expect.arrayContaining([mainAppID, helperAppID]),
    );
    expect(qianwen?.historyFilters.processNames).toEqual(
      expect.arrayContaining(["qianwen", "qianwen helper", "通义千问"]),
    );
    expect(qianwen?.historyFilters.processExecutables).toContain(helperExecutable.toLowerCase());
    expect(qianwen?.domains.map(domain => domain.host)).toContain("chat2.qianwen.com");
    expect(qwenCode?.historyFilters.appIds).not.toContain(helperAppID);
  });

  it("uses the live process state instead of stale asset liveness", () => {
    const value = snapshot({
      assets: [app({ running: true })],
      processes: [{ name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: false, observed: true }],
    });
    expect(consumerApps(value)[0].running).toBe(false);
  });

  it("shows browser-based DeepSeek use only after exact-host content classification", () => {
    const safari = app({
      id: "safari",
      name: "apple-safari",
      display_name: "Safari",
      asset_type: "process",
      category: "browser",
      asset_class: "software",
      process_name: "Safari",
      identity: "com.apple.Safari",
      observed_domains: ["fe-static.deepseek.com"],
      domain_observations: [{
        host: "fe-static.deepseek.com",
        request_count: 6,
        last_seen: "2026-12-18T01:15:29Z",
      }],
      network_requests: 6,
      proxy_enabled: true,
      policy_id: "safari-policy",
    });
    const deepseekService = app({
      id: "network-ai:fe-static.deepseek.com",
      name: "fe-static.deepseek.com",
      display_name: "fe-static.deepseek.com",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      identity: "network-ai|fe-static.deepseek.com",
      observed_domains: ["fe-static.deepseek.com"],
      details: { discovery_method: "local_mitm_ai_session" },
      evidence_details: [{
        channel: "network",
        source: "local_mitm_ai_session",
        proof: "LLM conversation message schema; messages+role",
        confidence: "confirmed",
      }],
      proxy_manageable: false,
      proxy_enabled: false,
      running: false,
      policy_id: undefined,
    });
    const value = snapshot({
      assets: [safari, deepseekService],
      processes: [{ name: "Safari", policy_id: "safari-policy", proxy_enabled: true, running: true, observed: true }],
      domains: [{ pattern: "fe-static.deepseek.com", proxy_enabled: true }],
      sessions: [],
    });
    expect(browserAIUsage(value)).toEqual([{
      id: "safari\u0000DeepSeek",
      browserAssetId: "safari",
      browserName: "Safari",
      serviceName: "DeepSeek",
      hosts: ["fe-static.deepseek.com"],
      requestCount: 6,
      lastSeen: "2026-12-18T01:15:29Z",
    }]);
    const [browser] = consumerApps(value);
    expect(browser).toMatchObject({
      name: "Safari",
      isBrowser: true,
      services: ["DeepSeek"],
      description: "在 Safari 中确认使用了 DeepSeek",
    });
    expect(browser.domains).toEqual([{
      host: "fe-static.deepseek.com",
      service: "DeepSeek",
      protected: true,
      rule: "fe-static.deepseek.com",
    }]);
  });

  it("attributes confirmed DeepSeek use from a Chrome helper bundle to Google Chrome", () => {
    const now = new Date().toISOString();
    const chrome = app({
      id: "google-chrome",
      name: "google-chrome",
      display_name: "Google Chrome",
      asset_type: "process",
      category: "browser",
      asset_class: "software",
      process_name: "Google Chrome",
      app_id: "com.google.Chrome",
      executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      identity: "/applications/google chrome.app/contents/macos/google chrome",
      observed_domains: ["platform.deepseek.com", "static.deepseek.com"],
      network_requests: 12,
      proxy_enabled: true,
      proxy_manageable: true,
      policy_id: "chrome-policy",
      running: true,
      last_seen: now,
    });
    const deepseekService = app({
      id: "network-ai:chat.deepseek.com",
      name: "chat.deepseek.com",
      display_name: "chat.deepseek.com",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      process_name: "Google Chrome Helper (Aperitif)",
      app_id: "com.google.Chrome.helper",
      policy_id: "chrome-policy",
      identity: "network-ai|chat.deepseek.com",
      observed_domains: ["chat.deepseek.com"],
      network_requests: 3,
      last_network_at: now,
      proxy_manageable: true,
      proxy_enabled: true,
      running: false,
      details: { discovery_method: "local_mitm_ai_session" },
      evidence_details: [{
        channel: "network",
        source: "local_mitm_ai_session",
        proof: "registered AI provider browser conversation endpoint; provider=deepseek operation=generation",
        confidence: "confirmed",
      }],
    });
    const value = snapshot({
      assets: [chrome, deepseekService],
      processes: [{
        name: "Google Chrome",
        app_id: "com.google.Chrome.helper",
        policy_id: "chrome-policy",
        proxy_enabled: true,
        running: true,
        observed: true,
        total_flows: 3,
      }],
      domains: [],
      sessions: [],
    });

    expect(browserAIUsage(value)).toEqual([{
      id: "google-chrome\u0000DeepSeek",
      browserAssetId: "google-chrome",
      browserName: "Google Chrome",
      serviceName: "DeepSeek",
      hosts: ["chat.deepseek.com"],
      requestCount: 3,
      lastSeen: now,
    }]);
    expect(consumerApps(value)).toEqual([expect.objectContaining({
      name: "Google Chrome",
      isBrowser: true,
      services: ["DeepSeek"],
      description: "在 Google Chrome 中确认使用了 DeepSeek",
      historyFilters: expect.objectContaining({
        appIds: expect.arrayContaining(["com.google.chrome", "com.google.chrome.helper"]),
      }),
    })]);
  });

  it("attributes confirmed browser AI traffic when the installed browser asset is only possible", () => {
    const now = new Date().toISOString();
    const safari = app({
      id: "application:macos_application|com.apple.safari",
      name: "apple-safari",
      display_name: "Safari",
      confidence: "possible",
      asset_type: "application",
      category: "browser",
      asset_class: "software",
      process_name: "Safari",
      app_id: "com.apple.Safari",
      executable: "/Applications/Safari.app/Contents/MacOS/Safari",
      install_path: "/Applications/Safari.app",
      identity: "application:macos_application|com.apple.safari",
      observed_domains: ["fe-static.deepseek.com", "gator.volces.com"],
      domain_observations: [
        { host: "fe-static.deepseek.com", request_count: 10, last_seen: now },
        { host: "gator.volces.com", request_count: 57, last_seen: now },
      ],
      network_requests: 69,
      proxy_manageable: true,
      proxy_enabled: true,
      policy_id: "safari-policy",
      running: false,
      last_seen: now,
    });
    const chrome = app({
      id: "google-chrome",
      name: "google-chrome",
      display_name: "Google Chrome",
      confidence: "possible",
      asset_type: "application",
      category: "browser",
      asset_class: "software",
      process_name: "Google Chrome",
      app_id: "com.google.Chrome",
      executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      identity: "com.google.Chrome",
      proxy_manageable: true,
      proxy_enabled: true,
      policy_id: "chrome-policy",
      running: false,
      observed_domains: ["chat.deepseek.com"],
    });
    const confirmedDeepSeek = app({
      id: "network-ai:chat.deepseek.com",
      name: "chat.deepseek.com",
      display_name: "chat.deepseek.com",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      process_name: "Safari",
      executable: "/Applications/Safari.app/Contents/MacOS/Safari",
      app_id: "com.apple.Safari",
      identity: "network-ai|chat.deepseek.com",
      observed_domains: ["chat.deepseek.com"],
      domain_observations: [{ host: "chat.deepseek.com", request_count: 32, last_seen: now }],
      last_network_at: now,
      network_requests: 2,
      proxy_manageable: true,
      proxy_enabled: true,
      policy_id: "safari-policy",
      running: false,
      details: { discovery_method: "local_mitm_ai_session", observed_process: "/Applications/Safari.app/Contents/MacOS/Safari" },
      evidence_details: [{
        channel: "network",
        source: "local_mitm_ai_session",
        proof: "registered AI provider browser conversation endpoint; provider=deepseek operation=generation",
        confidence: "confirmed",
      }],
    });
    const value = snapshot({
      assets: [safari, chrome, confirmedDeepSeek],
      processes: [{ name: "Safari", policy_id: "safari-policy", proxy_enabled: true, running: false, observed: true }],
      domains: [],
      sessions: [],
    });

    expect(browserAIUsage(value)).toEqual([{
      id: "application:macos_application|com.apple.safari\u0000DeepSeek",
      browserAssetId: "application:macos_application|com.apple.safari",
      browserName: "Safari",
      serviceName: "DeepSeek",
      hosts: ["chat.deepseek.com"],
      requestCount: 2,
      lastSeen: now,
    }]);
    const [browser] = consumerApps(value);
    expect(browser).toMatchObject({
      name: "Safari",
      running: true,
      protected: true,
      services: ["DeepSeek"],
    });
    expect(browser.domains).toEqual([{
      host: "chat.deepseek.com",
      service: "DeepSeek",
      protected: true,
    }]);
  });

  it("never classifies browser activity from a known AI domain alone", () => {
    const safari = app({
      id: "asset-safari",
      name: "apple-safari",
      display_name: "Safari",
      asset_type: "process",
      category: "browser",
      asset_class: "software",
      process_name: "Safari",
      identity: "com.apple.Safari",
      observed_domains: ["chat.openai.com", "claude.ai"],
      domain_observations: [
        { host: "chat.openai.com", request_count: 4 },
        { host: "claude.ai", request_count: 2 },
      ],
      network_requests: 6,
      proxy_enabled: true,
      policy_id: "safari-policy",
    });
    const value = snapshot({
      assets: [safari],
      processes: [{ name: "Safari", policy_id: "safari-policy", proxy_enabled: true, running: true, observed: true }],
      sessions: [],
    });
    expect(browserAIUsage(value)).toEqual([]);
    expect(consumerApps(value)).toEqual([]);
  });

  it("does not map unrelated sibling domains to a confirmed AI service on the same company domain", () => {
    const chrome = app({
      id: "google-chrome",
      name: "google-chrome",
      display_name: "Google Chrome",
      asset_type: "process",
      category: "browser",
      asset_class: "software",
      process_name: "Google Chrome",
      identity: "google-chrome",
      policy_id: "chrome",
      observed_domains: [
        "monitor.internal.example",
        "otwebcollector.skyeye.internal.example",
        "skillscansrv.internal.example",
      ],
      domain_observations: [
        { host: "monitor.internal.example", request_count: 1 },
        { host: "otwebcollector.skyeye.internal.example", request_count: 24 },
        { host: "skillscansrv.internal.example", request_count: 8 },
      ],
      network_requests: 33,
      proxy_enabled: true,
    });
    const confirmedAI = app({
      id: "network-ai:ai.internal.example",
      name: "ai.internal.example",
      display_name: "ai.internal.example",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      identity: "network-ai|ai.internal.example",
      observed_domains: ["ai.internal.example"],
      proxy_manageable: false,
      proxy_enabled: false,
      details: { discovery_method: "local_mitm_ai_session" },
      evidence_details: [{
        channel: "network",
        source: "local_mitm_ai_session",
        proof: "LLM conversation message schema; messages+role",
        confidence: "confirmed",
      }],
    });
    const value = snapshot({
      assets: [chrome, confirmedAI],
      processes: [
        { name: "Google Chrome", policy_id: "chrome", proxy_enabled: true, running: true, observed: true },
      ],
      sessions: [],
    });
    expect(browserAIUsage(value)).toEqual([]);
    expect(consumerApps(value)).toEqual([]);
  });

  it("keeps an explicitly confirmed AI browser target when that exact host was observed", () => {
    const chrome = app({
      id: "google-chrome",
      name: "google-chrome",
      display_name: "Google Chrome",
      asset_type: "process",
      category: "browser",
      asset_class: "software",
      process_name: "Google Chrome",
      identity: "google-chrome",
      policy_id: "chrome",
      observed_domains: ["ai.internal.example", "monitor.internal.example"],
      domain_observations: [
        { host: "ai.internal.example", request_count: 2 },
        { host: "monitor.internal.example", request_count: 1 },
      ],
      network_requests: 3,
      proxy_enabled: true,
    });
    const confirmedAI = app({
      id: "network-ai:ai.internal.example",
      name: "ai.internal.example",
      display_name: "ai.internal.example",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      identity: "network-ai|ai.internal.example",
      observed_domains: ["ai.internal.example"],
      proxy_manageable: false,
      proxy_enabled: false,
      details: { discovery_method: "local_mitm_ai_session" },
    });
    const value = snapshot({
      assets: [chrome, confirmedAI],
      processes: [
        { name: "Google Chrome", policy_id: "chrome", proxy_enabled: true, running: true, observed: true },
      ],
      sessions: [],
      domains: [{ pattern: "ai.internal.example", proxy_enabled: true }],
    });
    expect(browserAIUsage(value)).toEqual([{
      id: "google-chrome\u0000ai.internal.example",
      browserAssetId: "google-chrome",
      browserName: "Google Chrome",
      serviceName: "ai.internal.example",
      hosts: ["ai.internal.example"],
      requestCount: 2,
      lastSeen: "2026-12-18T08:00:00Z",
    }]);
    expect(consumerApps(value)[0].domains).toEqual([{
      host: "ai.internal.example",
      service: "ai.internal.example",
      protected: true,
      rule: "ai.internal.example",
    }]);
  });
});

describe("shared AI scope", () => {
  it("keeps AI processes and excludes unrelated processes even when a proxy policy exists", () => {
    const value = snapshot({
      assets: [app()],
      processes: [
        { name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true },
        { name: "System Updater", policy_id: "updater", proxy_enabled: true, running: true, observed: true },
        { name: "Chat Helper", policy_id: "chat-helper", proxy_enabled: false, running: true, observed: true },
      ],
      sessions: [{
        id: "chat-ai",
        route: "gateway",
        state: "closed",
        traffic_class: "ai",
        process: { name: "Chat Helper" },
        host: "api.example-ai.test",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });
    expect(aiProcesses(value).map(process => process.name)).toEqual(["Claude", "Chat Helper"]);
  });

  it("uses one traffic summary for the concise home and advanced network page", () => {
    const value = snapshot({
      sessions: [{
        id: "ai-active",
        route: "gateway",
        state: "active",
        traffic_class: "ai",
        process: { name: "Claude" },
        host: "api.anthropic.com",
        request_bytes: 100,
        response_bytes: 200,
        updated_at: "2026-12-18T08:00:00Z",
      }],
      analytics: {
        window_hours: 24,
        traffic: { ai_sessions: 8, retained_ai_sessions: 7, ai_bytes: 4096 },
      },
    });
    expect(aiTrafficSummary(value)).toEqual({
      windowHours: 24,
      sessions: 8,
      retainedSessions: 7,
      activeSessions: 1,
      bytes: 4096,
      apps: ["Claude"],
    });
  });

  it("ranks AI targets from the same 24-hour window and excludes local history", () => {
    const value = snapshot({
      analytics: {
        window_hours: 24,
        traffic: {
          ai_sessions: 4,
          retained_ai_sessions: 4,
          ai_bytes: 1000,
          flows: [
            { app: "Codex", route: "local_ai_fallback", target: "api.deepseek.com", sessions: 2, bytes: 600, traffic_class: "ai" },
            { app: "unknown", route: "local_ai_fallback", target: "api.deepseek.com", sessions: 1, bytes: 300, traffic_class: "ai" },
            { app: "Codex", route: "local_history", target: "codex-local-session.local", sessions: 9, bytes: 9000, traffic_class: "ai" },
            { app: "Claude", route: "local_ai_gateway", target: "api.anthropic.com", sessions: 1, bytes: 100, traffic_class: "ai" },
          ],
        },
      },
    });
    expect(aiTrafficTargets(value)).toEqual([
      { target: "api.deepseek.com", requests: 3, bytes: 900 },
      { target: "api.anthropic.com", requests: 1, bytes: 100 },
    ]);
  });

  it("uses flow facts for active AI sessions when the snapshot session list is bounded", () => {
    const value = snapshot({
      sessions: [],
      analytics: {
        window_hours: 24,
        traffic: {
          ai_sessions: 9,
          retained_ai_sessions: 9,
          ai_bytes: 500,
          flows: [
            { app: "Codex", route: "local_ai_gateway", target: "api.deepseek.com", sessions: 7, active_sessions: 2, bytes: 400, traffic_class: "ai" },
            { app: "Chrome", route: "local_direct", target: "example.test", sessions: 30, active_sessions: 9, bytes: 900, traffic_class: "non_ai" },
          ],
        },
      },
    });
    expect(aiTrafficSummary(value).activeSessions).toBe(2);
  });

  it("excludes placeholder targets, folds default ports, and preserves IPv6 in traffic rankings", () => {
    const value = snapshot({
      analytics: {
        window_hours: 24,
        traffic: {
          ai_sessions: 5,
          retained_ai_sessions: 5,
          ai_bytes: 1000,
          flows: [
            { app: "unknown", route: "local_ai_fallback", target: "未知目标", sessions: 99, bytes: 9999, traffic_class: "ai" },
            { app: "Codex", route: "local_ai_fallback", target: "api.deepseek.com", sessions: 2, bytes: 600, traffic_class: "ai" },
            { app: "Codex", route: "local_ai_gateway", target: "API.DeepSeek.COM.:443", sessions: 1, bytes: 300, traffic_class: "ai" },
            { app: "Codex", route: "local_direct", target: "[2001:db8::10]:443", sessions: 2, bytes: 100, traffic_class: "ai" },
          ],
        },
      },
    });
    expect(aiTrafficTargets(value)).toEqual([
      { target: "api.deepseek.com", requests: 3, bytes: 900 },
      { target: "[2001:db8::10]:443", requests: 2, bytes: 100 },
    ]);
  });

  it("uses one observed-app list across home, apps and activity", () => {
    const used = app({
      id: "asset-safari",
      name: "apple-safari",
      display_name: "Safari",
      category: "browser",
      asset_class: "software",
      process_name: "Safari",
      identity: "com.apple.Safari",
      observed_domains: ["chat.deepseek.com"],
      domain_observations: [{ host: "chat.deepseek.com", request_count: 2 }],
      network_requests: 2,
      policy_id: "safari",
    });
    const confirmedAI = app({
      id: "network-ai:chat.deepseek.com",
      name: "chat.deepseek.com",
      display_name: "chat.deepseek.com",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      identity: "network-ai|chat.deepseek.com",
      observed_domains: ["chat.deepseek.com"],
      details: { discovery_method: "local_mitm_ai_session" },
    });
    const value = snapshot({
      assets: [app(), used, confirmedAI],
      processes: [
        { name: "Claude", policy_id: "app-claude", proxy_enabled: true, running: true, observed: true },
        { name: "Safari", policy_id: "safari", proxy_enabled: true, running: true, observed: true },
      ],
      sessions: [{
        id: "claude-ai",
        route: "gateway",
        state: "closed",
        traffic_class: "ai",
        process: { name: "Claude", app_id: "com.anthropic.claude" },
        host: "api.anthropic.com",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });
    expect(usedConsumerApps(value).map(item => item.name)).toEqual(["Safari", "Claude"]);
  });

  it("derives the asset AI-domain column only from exact content-confirmed evidence", () => {
    const browser = app({
      id: "chrome",
      display_name: "Google Chrome",
      name: "google-chrome",
      category: "browser",
      asset_class: "software",
      process_name: "Google Chrome",
      observed_domains: ["clients4.google.com", "monitor.internal.example"],
      domain_observations: [
        { host: "clients4.google.com", request_count: 2 },
        { host: "monitor.internal.example", request_count: 1 },
      ],
    });
    const service = app({
      id: "network-ai:ai.internal.example",
      display_name: "ai.internal.example",
      name: "ai.internal.example",
      confidence: "confirmed",
      asset_type: "network_session",
      category: "ai_service",
      asset_class: "network_service",
      identity: "network-ai|ai.internal.example",
      observed_domains: ["ai.internal.example"],
      details: { discovery_method: "local_mitm_ai_session" },
    });
    const codex = app({
      id: "codex",
      display_name: "Codex",
      process_name: "Codex",
      policy_id: "app-codex",
      observed_domains: ["clients4.google.com", "api.deepseek.com"],
    });
    const value = snapshot({
      assets: [browser, service, codex],
      processes: [{ name: "Codex", policy_id: "app-codex", proxy_enabled: true, running: true, observed: true }],
      sessions: [{
        id: "codex-ai",
        route: "local_ai_gateway",
        state: "closed",
        traffic_class: "ai",
        process: { name: "Codex" },
        host: "api.deepseek.com",
        updated_at: "2026-12-18T08:00:00Z",
      }],
    });
    expect(aiDomainsForAsset(value, browser)).toEqual([]);
    expect(aiDomainsForAsset(value, service)).toEqual(["ai.internal.example"]);
    expect(aiDomainsForAsset(value, codex)).toEqual(["api.deepseek.com"]);
  });
});

describe("consumer activity language", () => {
  it("describes only outcomes Guard can verify", () => {
    const value = snapshot({
      sessions: [
        { id: "protected", route: "gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.openai.com", updated_at: "2026-12-18T08:03:00Z" },
        { id: "local-history", route: "local_history", state: "closed", traffic_class: "ai", process: { name: "ChatGPT Desktop" }, host: "codex-local-session.local", updated_at: "2026-12-18T08:02:30Z" },
        { id: "fallback", route: "local_ai_fallback", state: "closed", traffic_class: "ai", process: { name: "Claude" }, host: "api.anthropic.com", updated_at: "2026-12-18T08:02:00Z" },
        { id: "blocked", route: "blocked", state: "closed", traffic_class: "ai", process: { name: "Claude" }, host: "upload.example", updated_at: "2026-12-18T08:01:00Z" },
      ],
    });
    const events = aiNetworkEvents(value);
    expect(events.map(event => event.outcome)).toEqual(["protected", "protected", "protected", "blocked"]);
    expect(events.map(event => event.headline)).toEqual([
      "Codex的连接已经过检查",
      "ChatGPT Desktop的本机会话已纳入本地安全检查",
      "Claude 已完成本地识别与安全检查",
      "Claude的连接已被停止",
    ]);
    expect(events.find(event => event.id === "local-history")?.detail).toContain("不是网络连接");
    expect(events.find(event => event.id === "local-history")?.detail).not.toContain("保护被主动停止");
    expect(events.find(event => event.id === "fallback")?.detail).toContain("管理平台不可达");
    expect(events.find(event => event.id === "fallback")?.detail).toContain("不表示没有进行识别");
    expect(events.find(event => event.id === "blocked")?.detail).toContain("不能据此判断内容是否已经离开本机");
  });

  it("groups routine checked connections by day, app, target, outcome, and route", () => {
    const sameDay = (minute: number) => new Date(2026, 11, 18, 8, minute, 0).toISOString();
    const nextDay = new Date(2026, 11, 19, 9, 0, 0).toISOString();
    const value = snapshot({
      sessions: [
        { id: "protected-newest", route: "local_ai_gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(3) },
        { id: "protected-middle", route: "local_ai_gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(2) },
        { id: "protected-oldest", route: "local_ai_gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(1) },
        { id: "different-route", route: "gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(4) },
        { id: "still-active", route: "local_ai_gateway", state: "active", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(5) },
        { id: "blocked", route: "blocked", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: sameDay(6) },
        { id: "next-day", route: "local_ai_gateway", state: "closed", traffic_class: "ai", process: { name: "Codex" }, host: "api.deepseek.com", updated_at: nextDay },
      ],
    });

    const groups = groupAINetworkEvents(aiNetworkEvents(value));
    const repeated = groups.find(group => group.outcome === "protected" && group.count === 3);
    expect(repeated?.events.map(event => event.id)).toEqual(["protected-newest", "protected-middle", "protected-oldest"]);
    expect(repeated?.headline).toBe("Codex 到 api.deepseek.com 的 3 次连接均已检查");
    expect(repeated?.firstTimestamp).toBe(sameDay(1));
    expect(repeated?.lastTimestamp).toBe(sameDay(3));
    expect(groups.find(group => group.outcome === "protected" && group.events.some(event => event.id === "different-route"))?.count).toBe(1);
    expect(groups.find(group => group.outcome === "protected" && group.events.some(event => event.id === "next-day"))?.count).toBe(1);
    expect(groups.find(group => group.outcome === "active")?.count).toBe(1);
    expect(groups.find(group => group.outcome === "blocked")?.count).toBe(1);
  });
});
