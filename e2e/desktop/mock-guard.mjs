import http from "node:http";

const port = Number(process.env.MOCK_GUARD_PORT || 18091);
const token = "e2e-local-token";
const now = () => new Date().toISOString();

function initialSnapshot() {
  const createdAt = now();
  const result = {
    generated_at: createdAt,
    program_scan_at: createdAt,
    guard: {
      pid: 4242,
      ready: true,
      proxy_enabled: true,
      quic_downgrade_enabled: true,
      started_at: new Date(Date.now() - 93_000).toISOString(),
      uptime_ms: 93_000,
      listen: "127.0.0.1:18081",
      bridge_socket: "/tmp/agenticguard-test.sock",
      active_flows: 2,
      total_flows: 7,
      storage_path: "/tmp/agenticguard-test/guard.db",
      storage_error: "",
      policy_configured: false,
      policy_revision: ""
    },
    gateway: { configured: true, address: "gateway.test:8443", server_name: "gateway.test" },
    heartbeat: {
      healthy: true,
      last_attempt: createdAt,
      last_success: createdAt,
      last_error: "",
      latency_ms: 18,
      consecutive_failures: 0
    },
    network_intercept: {
      configured: true,
      enabled: true,
      ready: true,
      mode: "pf",
      state: "ready",
      message: "Network-wide TCP interception is active",
      listen: "127.0.0.1:18082",
      destination_hosts: "any",
      destination_ports: "1:65535",
      local_proxy_endpoints: ["127.0.0.1:18080"],
      guard_egress_sources: [],
      ipv6: true,
      updated_at: createdAt
    },
    resources: {
      cpu_percent: 1.7,
      resident_bytes: 58_720_256,
      memory_total_bytes: 34_359_738_368,
      memory_limit_bytes: 524_288_000,
      disk_used_bytes: 268_435_456,
      disk_total_bytes: 1_073_741_824,
      goroutines: 31,
      heap_bytes: 21_233_664,
      active_sessions: 2
    },
    processes: [
      {
        pid: 501,
        pids: [499, 501, 502],
        main_pids: [501, 502],
        running: true,
        name: "Codex",
        names: ["Codex", "Codex Helper"],
        uid: 501,
        executable: "/Applications/Codex.app/Contents/MacOS/Codex",
        program_path: "/Applications/Codex.app",
        policy_id: "app-codex",
        app_id: "com.openai.codex",
        team_id: "TEAM123",
        proxy_enabled: true,
        status: "proxied",
        last_error: "",
        error_flows: 0,
        active_flows: 1,
        total_flows: 4,
        request_bytes: 18432,
        response_bytes: 98304,
        last_seen: createdAt,
        observed: true
      },
      {
        running: false,
        name: "Claude",
        names: ["Claude"],
        uid: 501,
        executable: "/Applications/Claude.app/Contents/MacOS/Claude",
        program_path: "/Applications/Claude.app",
        policy_id: "app-claude",
        app_id: "com.anthropic.claude",
        team_id: "TEAM456",
        proxy_enabled: false,
        status: "unproxied",
        last_error: "",
        error_flows: 0,
        active_flows: 0,
        total_flows: 1,
        request_bytes: 4096,
        response_bytes: 8192,
        last_seen: createdAt,
        observed: true
      },
      {
        pid: 701,
        pids: [701],
        main_pids: [701],
        running: true,
        name: "Cursor",
        names: ["Cursor"],
        uid: 501,
        executable: "/Applications/Cursor.app/Contents/MacOS/Cursor",
        program_path: "/Applications/Cursor.app",
        policy_id: "app-cursor",
        app_id: "com.todesktop.230313mzl4w4u92",
        team_id: "TEAM789",
        proxy_enabled: true,
        status: "proxied",
        last_error: "",
        error_flows: 0,
        active_flows: 1,
        total_flows: 2,
        request_bytes: 12000,
        response_bytes: 32000,
        last_seen: createdAt,
        observed: true
      }
    ],
    sessions: [
      {
        id: "session-active-1",
        chat_session_id: "codex-session-active-1",
        mode: "pf_uid",
        route: "gateway",
        protocol: "tcp",
        state: "active",
        source: "127.0.0.1:52231",
        destination: "api.openai.com:443",
        guard_endpoint: "127.0.0.1:18082",
        process: { pid: 501, name: "Codex", executable: "/Applications/Codex.app/Contents/MacOS/Codex", app_id: "com.openai.codex" },
        method: "POST",
        host: "api.openai.com",
        path: "/v1/responses",
        request_bytes: 18432,
        response_bytes: 98304,
        traffic_class: "ai",
        classification_reason: "匹配 OpenAI Responses API 请求结构",
        local_route: "local_ai_gateway",
        ai_content: {
          model: "gpt-5-codex",
          request_preview: "user: 检查终端网络策略并给出修复建议",
          response_preview: "已检查当前策略，建议保留现有 VPN 上游。",
          request_structure: {
            format: "responses",
            stream: true,
            tools: ["read_policy"],
            protocol: {
              api: "openai_responses",
              request_api: "openai_responses",
              transport: "http_json",
              confidence: "confirmed",
              tools: [{ name: "read_policy", kind: "function" }],
              blocks: [
                { direction: "request", role: "developer", kind: "text", bytes: 72 },
                { direction: "request", role: "user", kind: "text", bytes: 43 },
                { direction: "request", role: "tool", kind: "tool_result", parent_id: "call-policy", bytes: 6880 }
              ],
              tool_result_count: 1,
              features: ["tool_results"]
            },
            messages: [
              { role: "developer", content: "遵循本机策略，仅在必要时读取网络状态。", truncated: false },
              { role: "user", content: "检查终端网络策略并给出修复建议" },
              { role: "tool", content: "Chunk ID: fixture\nOutput:\n" + "完整工具输出 ".repeat(500) + "\nEND-OF-TOOL-OUTPUT" }
            ]
          },
          response_structure: {
            format: "sse",
            stream: true,
            protocol: {
              api: "openai_responses",
              response_api: "openai_responses",
              transport: "sse",
              confidence: "confirmed",
              model: "gpt-5-codex",
              response_id: "resp-fixture-1",
              stop_reason: "stop",
              raw_stop_reason: "completed",
              blocks: [
                { direction: "response", role: "assistant", kind: "reasoning", opaque: true, bytes: 320 },
                { direction: "response", role: "assistant", kind: "text", bytes: 96 }
              ],
              opaque_reasoning: true,
              features: ["opaque_reasoning"]
            },
            messages: [{ role: "assistant", content: "已检查当前策略，建议保留现有 VPN 上游。" }]
          },
          request_match: {
            schema_version: 1,
            capture_id: "capture-request-active",
            direction: "request",
            engine_version: "1",
            normalizer_version: "1",
            ruleset_version: "gpt-rules-2026-12",
            status: "complete",
            units_evaluated: 3,
            matches: [{
              rule_id: "credential.provider-token",
              rule_version: 2,
              category: "credential",
              evidence_class: "conditional",
              severity: "medium",
              unit_id: "unit-2",
              unit_kind: "text",
              start_byte: 134,
              end_byte: 148,
              matched_text: "sk-fixture-raw-7F2A",
              masked: "sk-••••••••7F2A",
              confidence: "medium"
            }]
          },
          captured_at: createdAt
        },
        started_at: new Date(Date.now() - 20_000).toISOString(),
        updated_at: createdAt,
        duration_ms: 20_000
      },
      {
        id: "session-active-1-previous",
        chat_session_id: "codex-session-active-1",
        mode: "local_mitm",
        route: "gateway",
        protocol: "tcp",
        state: "closed",
        source: "127.0.0.1:52230",
        destination: "api.openai.com:443",
        guard_endpoint: "127.0.0.1:18082",
        process: { pid: 501, name: "Codex", executable: "/Applications/Codex.app/Contents/MacOS/Codex", app_id: "com.openai.codex" },
        method: "POST",
        host: "api.openai.com",
        path: "/v1/responses",
        request_bytes: 4096,
        response_bytes: 8192,
        traffic_class: "ai",
        classification_reason: "匹配 OpenAI Responses API 请求结构",
        local_route: "local_ai_gateway",
        ai_content: {
          model: "gpt-5-codex",
          request_preview: "user: 检查终端网络策略并给出修复建议",
          response_preview: "已检查当前策略，建议保留现有 VPN 上游。",
          captured_at: createdAt
        },
        started_at: new Date(Date.now() - 40_000).toISOString(),
        updated_at: new Date(Date.now() - 30_000).toISOString(),
        duration_ms: 10_000
      },
      {
        id: "session-active-2",
        mode: "pf_uid",
        route: "gateway",
        protocol: "tcp",
        state: "active",
        source: "127.0.0.1:52244",
        destination: "api.anthropic.com:443",
        guard_endpoint: "127.0.0.1:18082",
        process: { pid: 701, name: "Cursor", executable: "/Applications/Cursor.app/Contents/MacOS/Cursor", app_id: "com.todesktop.230313mzl4w4u92" },
        method: "POST",
        host: "api.anthropic.com",
        path: "/v1/messages",
        request_bytes: 12000,
        response_bytes: 32000,
        traffic_class: "ai",
        classification_reason: "匹配 Anthropic Messages API 请求结构",
        local_route: "local_ai_gateway",
        ai_content: {
          model: "claude-sonnet-4",
          request_preview: "user: 总结这份接口变更的影响范围",
          response_preview: "这次变更主要影响鉴权与错误重试逻辑。",
          captured_at: createdAt
        },
        started_at: new Date(Date.now() - 8_000).toISOString(),
        updated_at: createdAt,
        duration_ms: 8_000
      },
      {
        id: "session-closed-1",
        mode: "pf_uid",
        route: "direct",
        protocol: "tcp",
        state: "closed",
        source: "127.0.0.1:52212",
        destination: "api.example.com:443",
        guard_endpoint: "127.0.0.1:18082",
        process: { pid: 601, name: "Claude", executable: "/Applications/Claude.app/Contents/MacOS/Claude", app_id: "com.anthropic.claude" },
        method: "GET",
        host: "api.example.com",
        path: "/health",
        request_bytes: 4096,
        response_bytes: 8192,
        traffic_class: "non_ai",
        classification_reason: "HTTP 健康检查，不包含模型或工具调用协议",
        local_route: "local_direct",
        started_at: new Date(Date.now() - 48_000).toISOString(),
        updated_at: new Date(Date.now() - 40_000).toISOString(),
        ended_at: new Date(Date.now() - 40_000).toISOString(),
        duration_ms: 8000
      }
    ],
    assets: [
      {
        id: "asset-codex",
        name: "codex",
        display_name: "Codex",
        description: "Local coding agent",
        version: "0.54.0",
        confidence: "confirmed",
        confidence_score: 98,
        confidence_reason: "process and config evidence",
        asset_type: "process",
        category: "cli_agent",
        asset_class: "agent",
        discovery_source: "endpoint",
        source: "process",
        identity: "com.openai.codex",
        liveness: "active",
        install_path: "/Applications/Codex.app",
        capabilities: ["chat", "tools"],
        first_seen: new Date(Date.now() - 86_400_000).toISOString(),
        pid: 501,
        process_name: "Codex",
        executable: "/Applications/Codex.app/Contents/MacOS/Codex",
        app_id: "com.openai.codex",
        evidence: ["process: Codex"],
        evidence_details: [{ channel: "process", path: "/Applications/Codex.app", confidence: "confirmed" }],
        risk: { pinned: true, factors: [], audit_signals: [] },
        observed_domains: ["api.openai.com"],
        domain_observations: [{ host: "api.openai.com", request_count: 12, sni: true, sources: ["sni"] }],
        network_requests: 12,
        network_bytes: 116736,
        last_network_at: createdAt,
        details: { runtime: "native" },
        skill_names: ["guard-review"],
        skills: [{ name: "guard-review", file_path: "~/.codex/skills/guard-review/SKILL.md", tools: ["shell"] }],
        skill_count: 1,
        running: true,
        proxy_manageable: true,
        policy_id: "app-codex",
        proxy_enabled: true,
        status: "proxied",
        last_seen: createdAt
      },
      {
        id: "asset-mcp",
        name: "filesystem",
        display_name: "Filesystem MCP",
        description: "Local filesystem tools",
        version: "2026.1",
        confidence: "confirmed",
        confidence_score: 91,
        asset_type: "config",
        category: "mcp_server",
        asset_class: "mcp_server",
        discovery_source: "endpoint",
        source: "mcp_config",
        identity: "mcp:filesystem",
        liveness: "declared_only",
        install_path: "~/.codex/config.toml",
        capabilities: ["mcp:tools", "mcp:resources", "mcp:prompts"],
        first_seen: new Date(Date.now() - 43_200_000).toISOString(),
        evidence: ["config: ~/.codex/config.toml"],
        evidence_details: [{ channel: "config", path: "~/.codex/config.toml", confidence: "confirmed" }],
        risk: { transport: "stdio" },
        observed_domains: [],
        network_requests: 0,
        network_bytes: 0,
        details: {
          transport: "stdio",
          command: "npx @modelcontextprotocol/server-filesystem",
          auth: "process",
          asset_lineage_id: "mcp_server:f86449ada5e36700",
          asset_lineage_kind: "mcp_server",
          deployment_state: "mirrored",
          deployment_clients: "Codex, Cursor",
          deployment_count: "2",
          variant_count: "1",
          config_fingerprint: "a7e8759c1456bf00"
        },
        skill_names: [],
        skills: [],
        skill_count: 0,
        running: false,
        proxy_manageable: false,
        proxy_enabled: false,
        status: "unavailable",
        last_seen: createdAt
      },
      {
        id: "asset-claude",
        name: "claude",
        display_name: "Claude Desktop",
        version: "1.9.0",
        confidence: "confirmed",
        confidence_score: 95,
        asset_type: "process",
        category: "ai_application",
        asset_class: "ai_application",
        identity: "com.anthropic.claude",
        liveness: "active",
        capabilities: ["chat"],
        first_seen: new Date(Date.now() - 172_800_000).toISOString(),
        pid: 601,
        process_name: "Claude",
        executable: "/Applications/Claude.app/Contents/MacOS/Claude",
        evidence: ["process: Claude"],
        risk: { factors: ["network_unmanaged"] },
        observed_domains: ["api.anthropic.com"],
        network_requests: 3,
        network_bytes: 12288,
        details: {},
        skill_names: [],
        skills: [],
        skill_count: 0,
        running: true,
        proxy_manageable: true,
        policy_id: "app-claude",
        proxy_enabled: false,
        status: "unproxied",
        last_seen: createdAt
      }
    ],
    asset_scan: {
      last_scan: createdAt,
      last_mode: "full-user",
      duration_ms: 3120,
      cpu_percent: 4.2,
      cpu_budget_percent: 10,
      next_delay_ms: 15000,
      error: "",
      sync_error: "",
      coverage: { complete: true, scanned_roots: ["applications", "homes", "mcp_config", "skills"], issues: [], out_of_scope: [] },
      review_queue: [{ name: "Unknown local agent", path: "/tmp/agent", score: 44, signals: ["ai_secret_exposure"] }]
    },
    skill_scan: {
      auto_scan: true,
      last_sync: createdAt,
      last_error: "",
      total: 2,
      scanned: 1,
      partial: 0,
      pending: 1,
      too_large: 0,
      errors: 0,
      last_duration_ms: 1200,
      items: [
        {
          skill_id: "skill-guard-review",
          path: "~/.codex/skills/guard-review/SKILL.md",
          status: "completed",
          risk_level: "medium",
          risk_score: 52,
          summary: "这个技能能够运行本机命令并读取项目文件，需要确认它是否只用于预期的代码审查。",
          updated_at: createdAt,
          scanned_at: createdAt
        },
        {
          skill_id: "skill-pending",
          path: "~/.codex/skills/release-notes/SKILL.md",
          status: "unscanned",
          risk_score: 0,
          updated_at: createdAt
        }
      ]
    },
    platform_audit: {
      last_sync: createdAt,
      last_error: "",
      items: [
        {
          id: "platform-audit-active",
          job_id: "platform-job-active",
          flow_id: "session-active-1",
          direction: "request",
          risk_level: "medium",
          action: "review",
          decision_action: "review",
          passed: false,
          categories: ["sensitive_data_access"],
          reason: "管理平台结合上下文认为，这段代码审查请求提到了内部路径，需要确认是否应该提供给外部模型。",
          model: "guard-audit-4",
          coverage_status: "complete",
          findings: [{
            category: "sensitive_data_access",
            severity: "medium",
            reason: "请求中出现了内部项目路径，可能包含不应交给外部模型的工作上下文。",
            source_kind: "contextual_audit",
            evidence_refs: [{
              source_kind: "contextual_audit",
              quote: "请检查 src/internal/customer-export.ts 中的导出逻辑",
              evidence_hash: "sha256:platform-raw-evidence"
            }]
          }],
          evidence: [{
            source_kind: "contextual_audit",
            quote: "请检查 src/internal/customer-export.ts 中的导出逻辑",
            evidence_hash: "sha256:platform-raw-evidence"
          }],
          audited_at: createdAt
        },
        {
          id: "platform-audit-safe",
          flow_id: "session-active-2",
          direction: "response",
          risk_level: "low",
          action: "allow",
          decision_action: "allow",
          passed: true,
          categories: [],
          reason: "没有发现需要确认的内容。",
          model: "guard-audit-4",
          coverage_status: "complete",
          audited_at: createdAt
        }
      ]
    },
    domains: [
      { pattern: "api.openai.com", policy_id: "domain-openai", match_type: "exact", proxy_enabled: true, status: "proxied", observed: true, active_flows: 1, total_flows: 4, request_bytes: 18432, response_bytes: 98304, last_seen: createdAt },
      { pattern: "*.anthropic.com", policy_id: "domain-anthropic", match_type: "wildcard", proxy_enabled: false, status: "unproxied", observed: true, active_flows: 0, total_flows: 3, request_bytes: 12000, response_bytes: 32000, last_seen: createdAt }
    ]
  };
  result.assets.push(...Array.from({ length: 18 }, (_, index) => ({
    id: `asset-batch-${index + 1}`,
    name: `agent-batch-${index + 1}`,
    display_name: `Security Agent ${String(index + 1).padStart(2, "0")}`,
    description: "Pagination fixture agent",
    version: "1.0.0",
    confidence: "possible",
    confidence_score: 65,
    asset_type: "file",
    category: "cli_agent",
    asset_class: "agent",
    discovery_source: "endpoint",
    identity: `agent-batch-${index + 1}`,
    liveness: "declared_only",
    evidence: ["fixture evidence"],
    observed_domains: [],
    network_requests: index,
    network_bytes: index * 100,
    details: {},
    skill_names: [],
    skills: [],
    skill_count: 0,
    running: false,
    proxy_manageable: false,
    proxy_enabled: false,
    status: "unavailable",
    last_seen: createdAt
  })));
  result.processes.push(...Array.from({ length: 18 }, (_, index) => ({
    pid: 9000 + index,
    pids: [9000 + index],
    running: true,
    name: `fixture-process-${index + 1}`,
    names: [`fixture-process-${index + 1}`],
    uid: 501,
    executable: `/tmp/fixture-process-${index + 1}`,
    policy_id: `app-fixture-${index + 1}`,
    proxy_enabled: false,
    status: "unproxied",
    last_error: "",
    error_flows: 0,
    active_flows: 0,
    total_flows: index,
    request_bytes: index * 10,
    response_bytes: index * 20,
    last_seen: createdAt,
    observed: true
  })));
  result.sessions.push(...Array.from({ length: 10 }, (_, index) => ({
    id: `session-batch-${index + 1}`,
    mode: "pf_uid",
    route: "direct",
    protocol: "tcp",
    state: "closed",
    source: `127.0.0.1:${53000 + index}`,
    destination: `fixture-${index + 1}.example:443`,
    guard_endpoint: "127.0.0.1:18082",
    process: { pid: 9000 + index, name: `fixture-process-${index + 1}`, executable: `/tmp/fixture-process-${index + 1}` },
    method: "GET",
    host: `fixture-${index + 1}.example`,
    path: `/api/session/${index + 1}`,
    request_bytes: 100 + index,
    response_bytes: 200 + index,
    traffic_class: "non_ai",
    classification_reason: "常规 API 请求，终端识别后直接放行",
    local_route: "local_direct",
    started_at: new Date(Date.now() - 60_000 - index * 1000).toISOString(),
    updated_at: new Date(Date.now() - 59_000 - index * 1000).toISOString(),
    ended_at: new Date(Date.now() - 59_000 - index * 1000).toISOString(),
    duration_ms: 1000
  })));
  result.sessions.push(...Array.from({ length: 6 }, (_, index) => ({
    id: `session-active-1-history-${index + 1}`,
    chat_session_id: "codex-session-active-1",
    mode: "local_mitm",
    route: "gateway",
    protocol: "https",
    state: index === 2 ? "error" : "closed",
    error: index === 2 ? "客户端取消了已替换的流式请求" : "",
    source: "127.0.0.1:52100",
    destination: "api.openai.com:443",
    guard_endpoint: "127.0.0.1:18082",
    process: { pid: 501, name: "Codex", executable: "/Applications/Codex.app/Contents/MacOS/Codex", app_id: "com.openai.codex" },
    method: "POST",
    host: "api.openai.com",
    path: "/v1/responses",
    request_bytes: 4096,
    response_bytes: 0,
    traffic_class: "ai",
    classification_reason: "匹配 OpenAI Responses API 请求结构",
    local_route: "local_ai_gateway",
    ai_content: {
      model: "gpt-5-codex",
      request_structure: {
        format: "responses",
        stream: true,
        messages: [{ role: "user", content: `历史请求 ${index + 1}：检查终端网络策略` }]
      },
      captured_at: createdAt
    },
    started_at: new Date(Date.now() - 86_400_000 - index * 1000).toISOString(),
    updated_at: new Date(Date.now() - 86_399_000 - index * 1000).toISOString(),
    duration_ms: 1000
  })));
  result.sessions.push(
    {
      id: "session-deepseek-turn-1",
      mode: "local_mitm",
      route: "local_direct",
      protocol: "https",
      state: "closed",
      source: "127.0.0.1:52301",
      destination: "chat.deepseek.com:443",
      process: { pid: 801, name: "Safari", executable: "/Applications/Safari.app/Contents/MacOS/Safari", app_id: "com.apple.Safari" },
      method: "POST",
      host: "chat.deepseek.com",
      path: "/api/v0/chat/completion",
      request_bytes: 394,
      response_bytes: 82546,
      traffic_class: "ai",
      classification_reason: "匹配 DeepSeek Web 生成会话",
      local_route: "local_direct",
      chat_session_id: "deepseek-conversation-1",
      ai_content: {
        model: "deepseek-chat",
        request_preview: "第一条 DeepSeek 问题",
        response_preview: "第一段答案。\n\n- 要点一\n- 要点二",
        request_structure: {
          format: "completion",
          messages: [{ role: "user", content: "第一条 DeepSeek 问题" }]
        },
        response_structure: {
          format: "sse",
          stream: true,
          messages: [{ role: "assistant", content: "第一段答案。\n\n- 要点一\n- 要点二" }]
        },
        captured_at: createdAt
      },
      started_at: new Date(Date.now() - 180_000).toISOString(),
      updated_at: new Date(Date.now() - 170_000).toISOString(),
      duration_ms: 10_000
    },
    {
      id: "session-deepseek-turn-2",
      mode: "local_mitm",
      route: "local_direct",
      protocol: "https",
      state: "closed",
      source: "127.0.0.1:52302",
      destination: "chat.deepseek.com:443",
      process: { pid: 801, name: "Safari", executable: "/Applications/Safari.app/Contents/MacOS/Safari", app_id: "com.apple.Safari" },
      method: "POST",
      host: "chat.deepseek.com",
      path: "/api/v0/chat/completion",
      request_bytes: 351,
      response_bytes: 46187,
      traffic_class: "ai",
      classification_reason: "匹配 DeepSeek Web 生成会话",
      local_route: "local_direct",
      chat_session_id: "deepseek-conversation-1",
      ai_content: {
        model: "deepseek-chat",
        request_preview: "继续解释",
        response_preview: "第二轮回答。\n\n结论保持不变。",
        request_structure: {
          format: "completion",
          messages: [{ role: "user", content: "继续解释" }]
        },
        response_structure: {
          format: "sse",
          stream: true,
          messages: [{ role: "assistant", content: "第二轮回答。\n\n结论保持不变。" }]
        },
        captured_at: createdAt
      },
      started_at: new Date(Date.now() - 120_000).toISOString(),
      updated_at: new Date(Date.now() - 110_000).toISOString(),
      duration_ms: 10_000
    }
  );
  result.domains.push(...Array.from({ length: 10 }, (_, index) => ({
    pattern: `fixture-${index + 1}.example`,
    policy_id: `domain-fixture-${index + 1}`,
    match_type: "exact",
    proxy_enabled: index % 2 === 0,
    status: index % 2 === 0 ? "proxied" : "unproxied",
    observed: true,
    active_flows: 0,
    total_flows: index,
    request_bytes: index * 100,
    response_bytes: index * 200,
    last_seen: createdAt
  })));
  result.skill_scan.total = 14;
  result.skill_scan.scanned = 1;
  result.skill_scan.pending = 13;
  const trafficSeries = Array.from({ length: 24 }, (_, index) => {
    const start = new Date(Date.now() - (23 - index) * 3_600_000);
    start.setMinutes(0, 0, 0);
    return {
      start: start.toISOString(),
      ai: index === 23 ? 6 : 0,
      non_ai: index === 23 ? 12 : 0,
      bytes: index === 23 ? 870_400 : 0,
      ai_bytes: index === 23 ? 246_400 : 0
    };
  });
  const trafficFlows = [
    { app: "Codex", app_key: "com.openai.codex", route: "local_ai_gateway", target: "api.openai.com", target_key: "api.openai.com", kind: "model", traffic_class: "ai", sessions: 2, active_sessions: 1, bytes: 102_400 },
    { app: "Cursor", app_key: "com.todesktop.cursor", route: "local_ai_gateway", target: "api.anthropic.com", target_key: "api.anthropic.com", kind: "model", traffic_class: "ai", sessions: 1, active_sessions: 1, bytes: 52_000 },
    { app: "Cursor", app_key: "com.todesktop.cursor", route: "local_ai_gateway", target: "mcp.tools.local", target_key: "mcp.tools.local", kind: "mcp", traffic_class: "ai", sessions: 1, active_sessions: 0, bytes: 36_000 },
    { app: "Claude", app_key: "com.anthropic.claude", route: "local_ai_gateway", target: "knowledge.rag.local", target_key: "knowledge.rag.local", kind: "rag", traffic_class: "ai", sessions: 1, active_sessions: 0, bytes: 29_000 },
    { app: "Claude", app_key: "com.anthropic.claude", route: "local_ai_gateway", target: "agents.ops.local", target_key: "agents.ops.local", kind: "agent", traffic_class: "ai", sessions: 1, active_sessions: 0, bytes: 27_000 },
    { app: "Google Chrome", app_key: "com.google.Chrome", route: "local_direct", target: "www.apple.com", target_key: "www.apple.com", kind: "site", traffic_class: "non_ai", sessions: 8, active_sessions: 0, bytes: 600_000 },
    { app: "企业微信", app_key: "com.tencent.weworkmac", route: "local_direct", target: "203.0.113.39:993", target_key: "203.0.113.39:993", kind: "site", traffic_class: "non_ai", sessions: 1, active_sessions: 1, bytes: 4_000 },
    { app: "curl", app_key: "/usr/bin/curl", route: "direct", target: "github.com", target_key: "github.com", kind: "site", traffic_class: "non_ai", sessions: 1, active_sessions: 0, bytes: 12_000 },
    { app: "Codex", app_key: "com.openai.codex", route: "local_direct", target: "docs.example.com", target_key: "docs.example.com", kind: "site", traffic_class: "non_ai", sessions: 2, active_sessions: 0, bytes: 8_000 }
  ];
  result.analytics = {
    generated_at: createdAt,
    window_hours: 24,
    traffic: {
      sessions: 18,
      ai_sessions: 6,
      non_ai_sessions: 12,
      active_sessions: 2,
      bytes: 870_400,
      ai_bytes: 246_400,
      retained_sessions: 18,
      retained_ai_sessions: 6,
      retained_non_ai_sessions: 12,
      series: trafficSeries,
      flows: trafficFlows
    },
    resources: {
      bucket_seconds: 900,
      series: Array.from({ length: 96 }, (_, index) => ({
        start: new Date(Date.now() - (95 - index) * 900_000).toISOString(),
        cpu_percent: 8 + Math.sin(index / 5) * 4 + (index % 7) * 0.35,
        memory_bytes: 56_000_000 + Math.sin(index / 9) * 4_000_000 + index * 35_000,
        memory_total_bytes: 34_359_738_368,
        disk_used_bytes: 220_000_000 + index * 420_000,
        disk_total_bytes: 1_073_741_824,
        disk_percent: (220_000_000 + index * 420_000) / 1_073_741_824 * 100,
        samples: 2
      }))
    },
    assets: {
      captured_at: createdAt,
      total: 21,
      agents: 20,
      mcp: 1,
      skills: 14,
      services: 0,
      other: 0,
      running: 2,
      protected: 2,
      risky: 3,
      kinds: [
        { kind: "agent", count: 20 },
        { kind: "mcp", count: 1 },
        { kind: "skill", count: 14 }
      ]
    }
  };
  return result;
}

function initialSkills() {
  const result = [
    {
      id: "skill-guard",
      agent_id: "asset-codex",
      agent_name: "Codex",
      name: "guard-review",
      description: "Review local policy before connecting.",
      file_path: "/Users/test/.codex/skills/guard-review/SKILL.md",
      tools: ["shell", "read_file"],
      identity: "skill:guard-review",
      host_asset_id: "asset-codex",
      host_name: "Codex",
      scan_status: "completed",
      risk_level: "medium",
      risk_score: 42,
      scan_summary: "A shell command requires review.",
      scan_error: "",
      scanned_at: now(),
      auto_scan: true,
      content_status: "local",
      files: [
        { path: "SKILL.md", content_loaded: true, size: 68 },
        { path: "scripts/check.sh", content_loaded: true, size: 42 }
      ]
    },
    {
      id: "skill-deploy",
      agent_id: "asset-codex",
      agent_name: "Codex",
      name: "deploy-helper",
      description: "Deploy with a constrained token.",
      file_path: "/Users/test/.codex/skills/deploy-helper/SKILL.md",
      tools: ["shell"],
      identity: "skill:deploy-helper",
      host_asset_id: "asset-codex",
      host_name: "Codex",
      scan_status: "unscanned",
      risk_level: "",
      risk_score: 0,
      scan_summary: "",
      scan_error: "",
      auto_scan: true,
      content_status: "local",
      files: [{ path: "SKILL.md", content_loaded: true, size: 35 }]
    }
  ];
  result.push(...Array.from({ length: 12 }, (_, index) => ({
    id: `skill-batch-${index + 1}`,
    agent_id: "asset-codex",
    agent_name: "Codex",
    name: `security-helper-${index + 1}`,
    description: "Pagination fixture skill",
    file_path: `/Users/test/.codex/skills/security-helper-${index + 1}/SKILL.md`,
    tools: index % 2 === 0 ? ["shell"] : [],
    identity: `skill:security-helper-${index + 1}`,
    host_asset_id: "asset-codex",
    host_name: "Codex",
    scan_status: "unscanned",
    risk_level: "",
    risk_score: 0,
    scan_summary: "",
    scan_error: "",
    auto_scan: true,
    content_status: "local",
    files: [{ path: "SKILL.md", content_loaded: true, size: 24 }]
  })));
  return result;
}

let snapshot = initialSnapshot();
let skills = initialSkills();

function json(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "Content-Length": Buffer.byteLength(text) });
  res.end(text);
}

function text(res, status, body, type = "text/plain; charset=utf-8") {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(body);
}

function body(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", chunk => chunks.push(chunk));
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
      catch (error) { reject(error); }
    });
    req.on("error", reject);
  });
}

function authorized(req) {
  return req.headers["x-agenticguard-ui-token"] === token;
}

function paginate(items, url, defaultSize = 25) {
  const page = Math.max(1, Number(url.searchParams.get("page") || 1));
  const size = Math.min(100, Math.max(1, Number(url.searchParams.get("page_size") || defaultSize)));
  return { items: items.slice((page - 1) * size, page * size), total: items.length, page, page_size: size, pages: Math.max(1, Math.ceil(items.length / size)) };
}

function sorted(items, url, getters) {
  const key = url.searchParams.get("sort") || "";
  if (!key || !getters[key]) return items;
  const direction = url.searchParams.get("order") === "desc" ? -1 : 1;
  return [...items].sort((left, right) => {
    const a = getters[key](left);
    const b = getters[key](right);
    if (typeof a === "number" && typeof b === "number") return (a - b) * direction;
    return String(a ?? "").localeCompare(String(b ?? ""), "zh-CN", { numeric: true, sensitivity: "base" }) * direction;
  });
}

function summarizeSessions(items) {
  const groups = new Map();
  for (const original of items) {
    const session = original.ai_content
      ? {
          ...original,
          ai_content: {
            model: original.ai_content.model,
            request_preview: String(original.ai_content.request_preview || "").slice(0, 240),
            truncated: Boolean(original.ai_content.truncated),
            captured_at: original.ai_content.captured_at
          }
        }
      : original;
    if (session.traffic_class !== "ai") {
      groups.set(`session:${session.id}`, session);
      continue;
    }
    const identity = session.process?.app_id || session.process?.executable || session.process?.name || "unknown";
    const conversation = String(session.chat_session_id || "").trim().toLowerCase();
    const key = conversation
      ? JSON.stringify([
          "ai",
          identity.toLowerCase(),
          (session.host || session.destination || "").toLowerCase(),
          (session.method || "").toUpperCase(),
          session.path || "",
          conversation
        ])
      : `session:${session.id}`;
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        ...session,
        group: {
          key,
          count: 1,
          request_bytes: session.request_bytes,
          response_bytes: session.response_bytes,
          started_at: session.started_at,
          updated_at: session.updated_at,
          duration_ms: session.duration_ms,
          state: session.state,
          error_count: session.state === "error" ? 1 : 0,
          states: [session.state]
        }
      });
      continue;
    }
    const states = [...existing.group.states, session.state];
    existing.group.states = states;
    existing.group.count += 1;
    existing.group.request_bytes += session.request_bytes;
    existing.group.response_bytes += session.response_bytes;
    if (new Date(session.started_at) < new Date(existing.group.started_at)) existing.group.started_at = session.started_at;
    if (new Date(session.updated_at) > new Date(existing.group.updated_at)) existing.group.updated_at = session.updated_at;
    existing.group.duration_ms = Math.max(existing.group.duration_ms, session.duration_ms);
    existing.group.error_count += session.state === "error" ? 1 : 0;
    existing.group.state = states.includes("active") ? "active" : states.includes("closed") ? "closed" : "error";
  }
  for (const session of groups.values()) {
    if (session.group) delete session.group.states;
  }
  return [...groups.values()];
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    if (req.method === "GET" && url.pathname === "/") {
      return text(res, 200, `<!doctype html><meta name="guard-ui-token" content="${token}"><title>Mock Guard</title>`, "text/html; charset=utf-8");
    }
    if (req.method === "POST" && url.pathname === "/__test/reset") {
      snapshot = initialSnapshot();
      skills = initialSkills();
      return json(res, 200, { ok: true });
    }
    if (req.method === "POST" && url.pathname === "/__test/session-response") {
      const update = await body(req);
      const session = snapshot.sessions.find(item => item.id === update.id);
      if (!session) return json(res, 404, { error: "session not found" });
      if (update.complete) {
        const timestamp = now();
        session.state = "closed";
        session.updated_at = timestamp;
        session.ended_at = timestamp;
        session.status_code = 200;
        session.response_bytes = 28457;
        if (session.ai_content) {
          session.ai_content.response_preview = "模型响应已完成";
          session.ai_content.response_structure = {
            format: "messages",
            messages: [{ role: "assistant", content: "模型响应已完成，详情应自动刷新。" }]
          };
        }
      } else if (session.ai_content) {
        delete session.ai_content.response_preview;
        delete session.ai_content.response_structure;
        session.state = "active";
        session.ended_at = undefined;
        session.updated_at = now();
      }
      return json(res, 200, { ok: true });
    }
    if (req.method === "GET" && url.pathname === "/api/snapshot") {
      snapshot.generated_at = now();
      return json(res, 200, snapshot);
    }
    if (req.method === "POST" && url.pathname === "/api/assets/inventory") {
      const inventory = await body(req);
      return json(res, 200, { status: "accepted", assets: (inventory.assets || []).length });
    }
    if (req.method === "GET" && url.pathname === "/api/skills") {
      const query = (url.searchParams.get("q") || "").toLowerCase();
      const filtered = skills.filter(skill => !query || JSON.stringify(skill).toLowerCase().includes(query));
      return json(res, 200, paginate(sorted(filtered, url, {
        name: skill => skill.name,
        agent: skill => skill.agent_name,
        scan: skill => skill.scan_status,
        risk: skill => ({ high: 3, medium: 2, low: 1 })[skill.risk_level] || 0,
        tools: skill => skill.tools?.length || 0,
        scanned: skill => skill.scanned_at ? new Date(skill.scanned_at).getTime() : 0
      }), url));
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/skills/")) {
      const id = decodeURIComponent(url.pathname.slice("/api/skills/".length));
      const skill = skills.find(item => item.id === id);
      if (!skill) return json(res, 404, { error: "skill not found" });
      const mainContent = "# Guard Review\n\nReview the **local proxy policy** before connecting.\n\n- Check App conditions\n- Check allowed domains";
      const mainHTML = "<h1>Guard Review</h1><p>Review the <strong>local proxy policy</strong> before connecting.</p><ul><li>Check App conditions</li><li>Check allowed domains</li></ul>";
      const selectedFile = url.searchParams.get("file") || "SKILL.md";
      const files = (skill.files || []).map(file => {
        if (file.path !== selectedFile) return { ...file, content: undefined, content_loaded: false };
        const content = file.path === "SKILL.md" ? mainContent : file.path === "scripts/check.sh"
          ? "#!/bin/sh\necho 'guard review complete'"
          : `Preview of ${file.path}`;
        return { ...file, content, content_loaded: true };
      });
      return json(res, 200, {
        skill: {
          ...skill,
          files,
          content: selectedFile === "SKILL.md" ? mainContent : files.find(file => file.path === selectedFile)?.content || ""
        },
        html: selectedFile === "SKILL.md" ? mainHTML : "",
        selected_file: selectedFile
      });
    }
    if (req.method === "GET" && url.pathname === "/api/sessions") {
      const query = (url.searchParams.get("q") || "").toLowerCase();
      const state = url.searchParams.get("state") || "";
      const route = url.searchParams.get("route") || "";
      const classification = url.searchParams.get("classification") || "";
      const appIDs = url.searchParams.getAll("app_id").map(value => value.trim().toLowerCase());
      const browserFamilies = url.searchParams.getAll("browser_family").map(value => value.trim().toLowerCase());
      const processNames = url.searchParams.getAll("process_name").map(value => value.trim().toLowerCase());
      const processExecutables = url.searchParams.getAll("process_executable").map(value => value.trim().toLowerCase());
      const filtered = snapshot.sessions.filter(session => {
        const appID = String(session.process?.app_id || "").trim().toLowerCase();
        const processName = String(session.process?.name || "").trim().toLowerCase();
        const executable = String(session.process?.executable || "").trim().toLowerCase();
        const applicationMatch = !appIDs.length && !browserFamilies.length &&
          !processNames.length && !processExecutables.length
          ? true
          : appIDs.includes(appID)
            || browserFamilies.some(family => appID === family || appID.startsWith(`${family}.`))
            || processNames.includes(processName)
            || processExecutables.includes(executable);
        return (!query || JSON.stringify(session).toLowerCase().includes(query)) &&
          (!state || session.state === state) &&
          (!route || session.route === route) &&
          (!classification || session.traffic_class === classification) &&
          applicationMatch;
      });
      const summarized = url.searchParams.get("summary") === "1" ? summarizeSessions(filtered) : filtered;
      return json(res, 200, paginate(sorted(summarized, url, {
        started: session => new Date(session.group?.started_at || session.started_at).getTime(),
        process: session => session.process?.name || session.process?.executable,
        mode: session => session.mode,
        target: session => session.host || session.destination,
        request: session => `${session.method || ""} ${session.path || ""}`,
        route: session => session.route,
        state: session => session.group?.state || session.state,
        duration: session => session.group?.duration_ms ?? session.duration_ms,
        bytes: session => (session.group?.request_bytes ?? session.request_bytes) + (session.group?.response_bytes ?? session.response_bytes)
      }), url));
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/sessions/") && url.pathname.endsWith("/history")) {
      const id = decodeURIComponent(url.pathname.slice("/api/sessions/".length, -"/history".length));
      const anchor = snapshot.sessions.find(session => session.id === id);
      if (!anchor) return text(res, 404, "session not found");
      let items = [anchor];
      if (anchor.traffic_class === "ai") {
        const identity = session => (session.process?.app_id || session.process?.executable || session.process?.name || "unknown").toLowerCase();
        const target = session => (session.host || session.destination || "").toLowerCase();
        const chatSessionID = session => String(session.chat_session_id || "").trim().toLowerCase();
        items = snapshot.sessions.filter(session =>
          session.traffic_class === "ai" &&
          identity(session) === identity(anchor) &&
          target(session) === target(anchor) &&
          String(session.method || "").toUpperCase() === String(anchor.method || "").toUpperCase() &&
          (session.path || "") === (anchor.path || "") &&
          chatSessionID(session) === chatSessionID(anchor)
        ).sort((left, right) => new Date(left.started_at).getTime() - new Date(right.started_at).getTime());
      }
      const summary = url.searchParams.get("summary") === "1"
        ? items.map(session => session.ai_content
          ? {
              ...session,
              ai_content: {
                ...session.ai_content,
                request_structure: undefined,
                response_structure: undefined
              }
            }
          : session)
        : items;
      const result = paginate(summary, url, 50);
      if (url.searchParams.get("preferred") === "response") {
        const preferredIndex = summary.findLastIndex(session => (
          Boolean(session.ai_content?.response_preview) ||
          Boolean(session.ai_content?.response_structure?.messages?.length)
        ));
        if (preferredIndex >= 0) {
          const preferredPage = Math.floor(preferredIndex / result.page_size) + 1;
          result.page = preferredPage;
          result.items = summary.slice(
            (preferredPage - 1) * result.page_size,
            preferredPage * result.page_size,
          );
        }
      }
      return json(res, 200, result);
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/sessions/") && url.pathname.endsWith("/ai-content")) {
      const id = decodeURIComponent(url.pathname.slice("/api/sessions/".length, -"/ai-content".length));
      const session = snapshot.sessions.find(item => item.id === id);
      if (!session) return text(res, 404, "session not found");
      const requestedDirection = url.searchParams.get("direction");
      const direction = requestedDirection === "timeline"
        ? "timeline"
        : requestedDirection === "response" ? "response" : "request";
      const structure = direction === "response"
        ? session.ai_content?.response_structure
        : session.ai_content?.request_structure;
      const requestStructure = session.ai_content?.request_structure;
      const responseStructure = session.ai_content?.response_structure;
      let messages = Array.isArray(structure?.messages) ? structure.messages : [];
      if (direction === "timeline") {
        const timeline = Array.isArray(requestStructure?.messages) ? [...requestStructure.messages] : [];
        const responseStart = timeline.length;
        for (const message of responseStructure?.messages || []) {
          const plainAssistant = message.role === "assistant"
            && !message.event
            && !message.tool_calls?.length
            && !message.tool_call_details?.length
            && String(message.content || "").trim();
          const previous = timeline[timeline.length - 1];
          const previousPlainAssistant = previous?.role === "assistant"
            && !previous.event
            && !previous.tool_calls?.length
            && !previous.tool_call_details?.length
            && String(previous.content || "").trim();
          if (plainAssistant && previousPlainAssistant && timeline.length > responseStart) {
            const incoming = String(message.content);
            const existing = String(previous.content);
            if (!(incoming === existing || existing.startsWith(incoming))) {
              previous.content = incoming.startsWith(existing) ? incoming : existing + incoming;
            }
            previous.truncated = Boolean(previous.truncated || message.truncated);
          } else {
            timeline.push(message);
          }
        }
        messages = timeline;
      }
      const logicalResponseTotal = direction === "timeline"
        ? Math.max(0, messages.length - (requestStructure?.messages?.length || 0))
        : undefined;
      const page = paginate(messages, url, 20);
      return json(res, 200, {
        session_id: id,
        direction,
        model: session.ai_content?.model,
        format: direction === "timeline" ? "timeline" : structure?.format,
        stream: direction === "timeline"
          ? Boolean(requestStructure?.stream || responseStructure?.stream)
          : structure?.stream,
        protocol: direction === "timeline" ? undefined : structure?.protocol,
        request_protocol: direction === "timeline" ? requestStructure?.protocol : undefined,
        response_protocol: direction === "timeline" ? responseStructure?.protocol : undefined,
        messages: page.items,
        tools: direction === "timeline" ? requestStructure?.tools || [] : structure?.tools || [],
        preview: direction === "response"
          ? session.ai_content?.response_preview
          : session.ai_content?.request_preview,
        page: page.page,
        page_size: page.page_size,
        total: page.total,
        pages: page.pages,
        request_total: direction === "timeline" ? requestStructure?.messages?.length || 0 : undefined,
        response_total: logicalResponseTotal,
        truncated: session.ai_content?.truncated,
        captured_at: session.ai_content?.captured_at
      });
    }
    if (req.method === "DELETE" && url.pathname.startsWith("/api/sessions/") && !url.pathname.endsWith("/clear")) {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const id = decodeURIComponent(url.pathname.slice("/api/sessions/".length));
      const index = snapshot.sessions.findIndex(session => session.id === id);
      if (index < 0) return text(res, 404, "active session not found");
      snapshot.sessions.splice(index, 1);
      snapshot.guard.active_flows = Math.max(0, snapshot.guard.active_flows - 1);
      return json(res, 200, { closed: id });
    }
    if (req.method === "POST" && url.pathname === "/api/sessions/clear") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const before = snapshot.sessions.length;
      snapshot.sessions = snapshot.sessions.filter(session => session.state === "active");
      return json(res, 200, { removed: before - snapshot.sessions.length });
    }
    if (req.method === "GET" && url.pathname === "/api/domains") {
      const query = (url.searchParams.get("q") || "").toLowerCase();
      const filtered = snapshot.domains.filter(domain => !query || domain.pattern.toLowerCase().includes(query));
      return json(res, 200, paginate(sorted(filtered, url, {
        pattern: domain => domain.pattern,
        status: domain => domain.status,
        proxy: domain => domain.proxy_enabled ? 1 : 0,
        flows: domain => domain.total_flows,
        bytes: domain => domain.request_bytes + domain.response_bytes,
        last_seen: domain => new Date(domain.last_seen).getTime()
      }), url));
    }
    if (req.method === "PUT" && url.pathname === "/api/domains") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const value = await body(req);
      let domain = snapshot.domains.find(item => item.pattern === value.pattern);
      if (!domain) {
        domain = { pattern: value.pattern, policy_id: `domain-${snapshot.domains.length + 1}`, match_type: value.pattern.startsWith("*.") ? "wildcard" : "exact", proxy_enabled: false, status: "unconfigured", observed: false, active_flows: 0, total_flows: 0, request_bytes: 0, response_bytes: 0, last_seen: now() };
        snapshot.domains.push(domain);
      }
      domain.proxy_enabled = Boolean(value.enabled);
      domain.status = value.enabled ? "proxied" : "unproxied";
      return json(res, 200, domain);
    }
    if (req.method === "DELETE" && url.pathname === "/api/domains") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const value = await body(req);
      const before = snapshot.domains.length;
      snapshot.domains = snapshot.domains.filter(item => item.pattern !== value.pattern);
      return json(res, 200, { removed: before - snapshot.domains.length });
    }
    if (req.method === "PUT" && url.pathname === "/api/proxy") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const value = await body(req);
      snapshot.guard.proxy_enabled = Boolean(value.enabled);
      return json(res, 200, { proxy_enabled: snapshot.guard.proxy_enabled });
    }
    if (req.method === "POST" && url.pathname === "/api/reproxy") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      return json(res, 200, {
        inspected: 12,
        matched: 3,
        reset: 3,
        network_services: 1,
        targets: ["chat.deepseek.com:443"]
      });
    }
    if (req.method === "PUT" && url.pathname.startsWith("/api/processes/")) {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      const value = await body(req);
      const policyId = decodeURIComponent(url.pathname.slice("/api/processes/".length));
      const process = snapshot.processes.find(item => item.policy_id === policyId);
      if (!process) return text(res, 404, "process policy not found");
      process.proxy_enabled = Boolean(value.enabled);
      process.status = value.enabled ? "proxied" : "unproxied";
      const asset = snapshot.assets.find(item => item.policy_id === policyId);
      if (asset) {
        asset.proxy_enabled = Boolean(value.enabled);
        asset.status = value.enabled ? "proxied" : "unproxied";
      }
      return json(res, 200, { policy_id: policyId, proxy_enabled: process.proxy_enabled });
    }
    if (req.method === "POST" && url.pathname === "/api/gateway/check") {
      if (!authorized(req)) return text(res, 403, "invalid control token");
      snapshot.heartbeat.last_attempt = now();
      snapshot.heartbeat.last_success = now();
      snapshot.heartbeat.healthy = true;
      return json(res, 200, { ok: true });
    }
    return text(res, 404, "not found");
  } catch (error) {
    return text(res, 500, error instanceof Error ? error.message : String(error));
  }
});

server.listen(port, "127.0.0.1", () => {
  console.log(`mock guard listening on http://127.0.0.1:${port}`);
});
