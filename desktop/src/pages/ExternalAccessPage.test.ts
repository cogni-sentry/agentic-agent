import { describe, expect, it } from "vitest";
import {
  externalAgentGroups,
  externalAgentProfile,
  externalPolicyPayload,
  filterExternalNetworks,
  hasAccessRule,
  hasAgentBlock,
  type ExternalNetwork,
} from "./ExternalAccessPage";
import type { ConsumerApp } from "../consumer";
import type { Snapshot } from "../types";

type ExternalPolicy = NonNullable<Snapshot["external_access"]>;

describe("externalPolicyPayload", () => {
  it("sends only writable fields accepted by the local control API", () => {
    const snapshot = {
      enabled: true,
      default_action: "allow",
      policy_source: "platform",
      generated_at: "2026-12-28T00:00:00Z",
      observations: [{ host: "api.example.test" }],
      rules: [{
        id: "allow-api",
        agent_id: "app:example",
        host: "api.example.test",
        method: "POST",
        api_path: "/v1/chat/completions",
        action: "allow",
        enabled: true,
        source: "read-only",
      }],
    } as unknown as ExternalPolicy;

    const payload = externalPolicyPayload(snapshot);

    expect(payload).toEqual({
      enabled: true,
      default_action: "allow",
      force_override: false,
      rules: [{
        id: "allow-api",
        agent_id: "app:example",
        host: "api.example.test",
        method: "POST",
        api_path: "/v1/chat/completions",
        action: "allow",
        enabled: true,
      }],
    });
    expect(payload).not.toHaveProperty("policy_source");
    expect(payload).not.toHaveProperty("observations");
    expect(payload.rules[0]).not.toHaveProperty("source");
  });
});

describe("external access agent presentation", () => {
  const codex = {
    id: "asset-codex",
    name: "Codex",
    description: "用来编写和理解代码的本机 AI 应用",
    historyFilters: {
      appIds: ["com.openai.codex.helper"],
      browserFamilies: [],
      processNames: ["codex"],
      processExecutables: ["/usr/local/bin/codex"],
    },
  } as unknown as ConsumerApp;

  it("uses the friendly agent name and description from the application pages", () => {
    const profile = externalAgentProfile({
      id: "external:codex-helper",
      agent_id: "app:com.openai.codex.helper",
      agent_name: "Codex (Aperitif)",
      host: "api.example.test",
      method: "POST",
      api_path: "/responses",
      action: "observe",
      decision_source: "disabled",
      request_count: 1,
      request_bytes: 10,
      last_seen: "2026-12-28T00:00:00Z",
    }, [codex]);

    expect(profile).toMatchObject({
      key: "asset-codex",
      name: "Codex",
      description: "用来编写和理解代码的本机 AI 应用",
      identity: "应用标识 · com.openai.codex.helper",
    });
  });

  it("groups helper identities into one agent and one focused network", () => {
    const base = {
      host: "api.example.test",
      method: "POST",
      api_path: "/responses",
      request_bytes: 10,
      last_seen: "2026-12-28T00:00:00Z",
    };
    const groups = externalAgentGroups([
      {
        ...base,
        id: "external:helper",
        agent_id: "app:com.openai.codex.helper",
        agent_name: "Codex (Aperitif)",
        action: "allow",
        decision_source: "platform:external-access-default",
        request_count: 2,
      },
      {
        ...base,
        id: "external:cli",
        agent_id: "name:codex",
        agent_name: "codex",
        action: "block",
        decision_source: "platform:external-access-api",
        request_count: 3,
      },
    ], [codex]);

    expect(groups).toHaveLength(1);
    expect(groups[0].profile.name).toBe("Codex");
    expect(groups[0].agentIDs).toEqual(["app:com.openai.codex.helper", "name:codex"]);
    expect(groups[0].networks).toHaveLength(1);
    expect(groups[0].networks[0]).toMatchObject({
      action: "mixed",
      requestCount: 5,
      agentIDs: ["app:com.openai.codex.helper", "name:codex"],
    });
  });

  it("formats unknown command line programs without joining their identity to the name", () => {
    const profile = externalAgentProfile({
      id: "external:curl",
      agent_id: "path:/usr/bin/curl",
      agent_name: "curl",
      host: "api.example.test",
      method: "POST",
      api_path: "/upload",
      action: "observe",
      decision_source: "disabled",
      request_count: 1,
      request_bytes: 10,
      last_seen: "2026-12-28T00:00:00Z",
    }, [codex]);

    expect(profile.name).toBe("curl");
    expect(profile.description).toBe("本机程序发起的外联连接");
    expect(profile.identity).toBe("程序路径 · /usr/bin/curl");
    expect(`${profile.name}${profile.identity}`).not.toContain("curlpath:");
  });
});

describe("external network search and filters", () => {
  const networks: ExternalNetwork[] = [
    {
      id: "chat-init",
      agentIDs: ["app:com.example.agent"],
      host: "api.example.test",
      method: "POST",
      apiPath: "/v1/initialize",
      action: "observe",
      decisionSource: "disabled",
      requestCount: 3,
      requestBytes: 30,
      lastSeen: "2026-12-28T00:00:00Z",
    },
    {
      id: "chat-session",
      agentIDs: ["app:com.example.agent"],
      host: "chat.example.test",
      method: "GET",
      apiPath: "/api/auth/session",
      action: "allow",
      decisionSource: "local:external-access-api",
      requestCount: 2,
      requestBytes: 20,
      lastSeen: "2026-12-28T00:01:00Z",
    },
    {
      id: "telemetry",
      agentIDs: ["app:com.example.agent"],
      host: "telemetry.example.test",
      method: "CONNECT",
      apiPath: "",
      action: "block",
      decisionSource: "local:external-access-domain",
      requestCount: 1,
      requestBytes: 10,
      lastSeen: "2026-12-28T00:02:00Z",
    },
  ];
  const ids = (items: ExternalNetwork[]) => items.map(item => item.id);

  it("searches domain, HTTP method and API path without case sensitivity", () => {
    expect(ids(filterExternalNetworks(networks, "AUTH/SESSION", "all", "all"))).toEqual(["chat-session"]);
    expect(ids(filterExternalNetworks(networks, "post", "all", "all"))).toEqual(["chat-init"]);
    expect(ids(filterExternalNetworks(networks, "TELEMETRY", "all", "all"))).toEqual(["telemetry"]);
  });

  it("combines decision and exact API versus domain-only filters", () => {
    expect(ids(filterExternalNetworks(networks, "", "observe", "api"))).toEqual(["chat-init"]);
    expect(ids(filterExternalNetworks(networks, "", "block", "domain"))).toEqual(["telemetry"]);
    expect(filterExternalNetworks(networks, "", "allow", "domain")).toEqual([]);
  });

  it("separates a domain-wide block from an exact URL rule", () => {
    const domainBlock = [{
      id: "block-domain",
      agent_id: "app:com.example.agent",
      host: "chat.example.test",
      method: "",
      api_path: "",
      action: "block" as const,
      enabled: true,
    }];
    expect(hasAccessRule(networks[1], "domain", "block", domainBlock)).toBe(true);
    expect(hasAccessRule(networks[1], "url", "block", domainBlock)).toBe(false);

    const urlBlock = [{
      id: "block-url",
      agent_id: "app:com.example.agent",
      host: "chat.example.test",
      method: "GET",
      api_path: "/api/auth/session",
      action: "block" as const,
      enabled: true,
    }];
    expect(hasAccessRule(networks[1], "domain", "block", urlBlock)).toBe(false);
    expect(hasAccessRule(networks[1], "url", "block", urlBlock)).toBe(true);
  });
});

describe("agent-wide block presentation", () => {
  it("matches a persisted wildcard block for any process identity in the agent group", () => {
    const rules = [{
      id: "block-agent",
      agent_id: "app:com.example.agent",
      host: "*",
      method: "",
      api_path: "",
      action: "block" as const,
      enabled: true,
    }];
    expect(hasAgentBlock(["app:com.example.agent"], rules)).toBe(true);
    expect(hasAgentBlock(["name:different"], rules)).toBe(false);
    expect(hasAgentBlock(["app:com.example.agent"], [{ ...rules[0], enabled: false }])).toBe(false);
  });
});
