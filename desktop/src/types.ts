export type PageResult<T> = {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
};

export type ReproxyResult = {
  inspected: number;
  matched: number;
  reset: number;
  unsupported?: number;
  network_services: number;
  targets?: string[];
  errors?: string[];
};

export type ProcessInfo = {
  pid?: number;
  name?: string;
  uid?: number;
  executable?: string;
  app_id?: string;
  team_id?: string;
};

export type Session = {
  id: string;
  mode: string;
  route?: string;
  protocol: string;
  state: string;
  source: string;
  destination: string;
  guard_endpoint?: string;
  process: ProcessInfo;
  method?: string;
  host?: string;
  path?: string;
  status_code?: number;
  request_bytes: number;
  response_bytes: number;
  traffic_class?: "ai" | "non_ai";
  classification_confidence?: string;
  classification_reason?: string;
  classification_evidence?: string[];
  local_route?: string;
  chat_session_id?: string;
  capture_source?: "mitm" | "local_history" | string;
  source_session_id?: string;
  conversation_title?: string;
  workspace?: string;
  ai_content?: {
    model?: string;
    request_preview?: string;
    response_preview?: string;
    request_structure?: AIContentStructure;
    response_structure?: AIContentStructure;
    request_match?: AIRegexMatchResult;
    response_match?: AIRegexMatchResult;
    truncated?: boolean;
    captured_at?: string;
  };
  latency_ms: number;
  started_at: string;
  updated_at: string;
  ended_at?: string;
  duration_ms: number;
  error?: string;
  group?: {
    key: string;
    count: number;
    request_bytes: number;
    response_bytes: number;
    started_at: string;
    updated_at: string;
    duration_ms: number;
    state: string;
    error_count: number;
  };
};

export type AIMessagePreview = {
  role: string;
  event?: "message" | "reasoning" | "tool_use" | "tool_result" | string;
  content?: string;
  tool_name?: string;
  tool_use_id?: string;
  is_error?: boolean;
  tool_calls?: string[];
  tool_call_details?: Array<{
    id?: string;
    name?: string;
    arguments?: string;
    truncated?: boolean;
  }>;
  truncated?: boolean;
};

export type AIContentStructure = {
  format?: string;
  stream?: boolean;
  messages?: AIMessagePreview[];
  tools?: string[];
  protocol?: AIProtocolAnalysis;
};

export type AIProtocolAnalysis = {
  api: string;
  request_api?: string;
  response_api?: string;
  transport?: string;
  confidence?: string;
  evidence?: string[];
  model?: string;
  tools?: Array<{
    namespace?: string;
    name: string;
    kind?: string;
  }>;
  blocks?: Array<{
    direction: string;
    role?: string;
    kind: string;
    name?: string;
    id?: string;
    parent_id?: string;
    is_error?: boolean;
    opaque?: boolean;
    bytes?: number;
  }>;
  stop_reason?: string;
  raw_stop_reason?: string;
  request_id?: string;
  response_id?: string;
  error?: {
    code?: string;
    type?: string;
    status?: number;
    message_length?: number;
  };
  features?: string[];
  opaque_reasoning?: boolean;
  tool_call_count?: number;
  tool_result_count?: number;
  server_tool_count?: number;
  truncated?: boolean;
};

export type AIRegexMatch = {
  rule_id: string;
  rule_version: number;
  category: string;
  evidence_class: "deterministic" | "conditional" | "candidate";
  severity: "low" | "medium" | "high";
  owasp_llm?: string[];
  owasp_asi?: string[];
  unit_id: string;
  unit_kind: "text" | "reasoning" | "tool_arguments" | "tool_result";
  start_byte: number;
  end_byte: number;
  matched_text?: string;
  masked: string;
  confidence: string;
};

export type AIRegexMatchResult = {
  schema_version: number;
  capture_id: string;
  direction: "request" | "response";
  protocol?: string;
  content_version?: string;
  engine_version: string;
  normalizer_version: string;
  ruleset_version: string;
  ruleset_fingerprint?: string;
  status: "complete" | "incomplete" | "unavailable";
  reason?: string;
  units_evaluated: number;
  matches?: AIRegexMatch[];
};

export type AIContentPage = {
  session_id: string;
  direction: "request" | "response" | "timeline";
  model?: string;
  format?: string;
  stream?: boolean;
  protocol?: AIProtocolAnalysis;
  request_protocol?: AIProtocolAnalysis;
  response_protocol?: AIProtocolAnalysis;
  messages: AIMessagePreview[];
  tools?: string[];
  preview?: string;
  page: number;
  page_size: number;
  total: number;
  pages: number;
  request_total?: number;
  response_total?: number;
  truncated?: boolean;
  captured_at?: string;
};

export type AssetEvidence = {
  channel: string;
  source?: string;
  path?: string;
  proof?: string;
  confidence?: string;
};

export type AssetSkill = {
  name: string;
  description?: string;
  file_path: string;
  tools?: string[];
  content_hash?: string;
  content_status?: string;
  identity?: string;
  host_asset_id?: string;
  host_name?: string;
  files?: AssetSkillFile[];
};

export type AssetSkillFile = {
  path: string;
  content?: string;
  size?: number;
  content_loaded?: boolean;
  truncated?: boolean;
  unavailable_reason?: string;
};

export type AssetLocalSession = {
  id: string;
  title?: string;
  source?: string;
  capture_source?: string;
  workspace?: string;
  model?: string;
  created_at?: string;
  updated_at?: string;
  turns?: number;
  user_messages?: number;
  assistant_messages?: number;
  tool_calls?: number;
  content?: AIContentStructure;
  truncated?: boolean;
};

export type Asset = {
  id: string;
  name: string;
  display_name: string;
  description?: string;
  version?: string;
  confidence: string;
  confidence_score?: number;
  confidence_reason?: string;
  asset_type: string;
  category?: string;
  asset_class?: string;
  discovery_source?: string;
  source?: string;
  identity?: string;
  liveness?: string;
  install_path?: string;
  capabilities?: string[];
  first_seen?: string;
  pid?: number;
  process_name?: string;
  executable?: string;
  binary_path?: string;
  app_id?: string;
  team_id?: string;
  extension_id?: string;
  ide_path?: string;
  evidence?: string[];
  evidence_details?: AssetEvidence[];
  risk?: {
    pinned?: boolean;
    factors?: string[];
    env_names?: string[];
    header_names?: string[];
    transport?: string;
    audit_signals?: string[];
  };
  observed_domains?: string[];
  domain_observations?: Array<{
    host: string;
    first_seen?: string;
    last_seen?: string;
    request_count?: number;
    sni?: boolean;
    sources?: string[];
  }>;
  network_requests?: number;
  network_bytes?: number;
  last_network_at?: string;
  details?: Record<string, string>;
  skill_names?: string[];
  skills?: AssetSkill[];
  local_sessions?: AssetLocalSession[];
  skill_count: number;
  running: boolean;
  proxy_manageable: boolean;
  policy_id?: string;
  proxy_enabled: boolean;
  status: string;
  last_seen: string;
};

export type ProcessSummary = {
  running?: boolean | null;
  pid?: number;
  pids?: number[];
  main_pids?: number[];
  name?: string;
  names?: string[];
  uid?: number;
  executable?: string;
  program_path?: string;
  policy_id?: string;
  app_id?: string;
  team_id?: string;
  proxy_enabled: boolean;
  status: string;
  last_error?: string;
  error_flows: number;
  interrupted_flows: number;
  active_flows: number;
  total_flows: number;
  request_bytes: number;
  response_bytes: number;
  last_seen?: string;
  observed: boolean;
};

export type NetworkInterceptStatus = {
  configured: boolean;
  enabled: boolean;
  ready: boolean;
  mode?: string;
  state?: string;
  message?: string;
  listen?: string;
  destination_hosts?: string;
  destination_ports?: string;
  local_proxy_endpoints?: string[];
  guard_egress_sources?: string[];
  ipv6: boolean;
  updated_at?: string;
};

export type LocalMITMHealthStatus = {
  supported: boolean;
  ready: boolean;
  certificate_trusted: boolean;
  state?: "ready" | "not_installed" | "untrusted" | "unavailable" | "unsupported" | string;
  message?: string;
  fingerprint_sha256?: string;
  last_error?: string;
  checked_at?: string;
};

export type RuntimeCaptureStatus = {
  collector: "adr" | "sysmon" | "unavailable";
  platform: string;
  collector_version?: string;
  enabled: boolean;
  local_enabled: boolean;
  gateway_policy_enabled: boolean;
  gateway_policy_required: boolean;
  running: boolean;
  state: string;
  batch_duration_ms: number;
  batches: number;
  uploaded_batches: number;
  empty_batches: number;
  last_event_count: number;
  last_compressed_bytes: number;
  last_uncompressed_bytes: number;
  last_batch_at?: string;
  last_upload_at?: string;
  next_batch_at?: string;
  last_error?: string;
  collector_binary_available: boolean;
  collector_config_available: boolean;
  selected_processes: number;
  selected_pids?: number[];
  backend_state?: string;
  service_name?: string;
  service_path?: string;
  service_installed?: boolean;
  service_running?: boolean;
  service_managed?: boolean;
  config_path?: string;
  operating_system_version?: string;
  compatibility?: string;
  event_record_id?: number;
};

export type ADRStatus = RuntimeCaptureStatus;

export type DomainSummary = {
  pattern: string;
  policy_id: string;
  match_type: string;
  proxy_enabled: boolean;
  status: string;
  observed: boolean;
  active_flows: number;
  total_flows: number;
  request_bytes: number;
  response_bytes: number;
  last_seen: string;
};

export type SkillSummary = {
  id: string;
  agent_id: string;
  agent_name: string;
  name: string;
  description?: string;
  file_path: string;
  tools?: string[];
  identity?: string;
  host_asset_id?: string;
  host_name?: string;
  files?: AssetSkillFile[];
  scan_status: string;
  risk_level?: string;
  risk_score: number;
  scan_summary?: string;
  scan_error?: string;
  scan_message?: string;
  scan_description?: string;
  scanned_at?: string;
  auto_scan: boolean;
  engine?: string;
  scan_id?: string;
  branch_id?: string;
  source?: string;
  cache_hit?: boolean;
  primary_confidence?: number;
  alerts?: SkillScanAlert[];
  stats?: SkillScanStats;
};

export type SkillPreview = {
  skill: SkillSummary & { content?: string };
  html: string;
  selected_file?: string;
};

export type SkillScanItem = {
  skill_id: string;
  path: string;
  digest?: string;
  status: string;
  risk_level?: string;
  risk_score: number;
  summary?: string;
  unit_description?: string;
  error?: string;
  message?: string;
  engine?: string;
  scan_id?: string;
  branch_id?: string;
  source?: string;
  cache_hit?: boolean;
  primary_confidence?: number;
  alerts?: SkillScanAlert[];
  stats?: SkillScanStats;
  updated_at: string;
  scanned_at?: string;
};

export type SkillScanAlert = {
  id?: string;
  severity: string;
  category?: string;
  stage?: string;
  file?: string;
  line?: number;
  column?: number;
  description: string;
  evidence?: string;
  recommendation?: string;
  confidence?: number;
};

export type SkillScanStats = {
  discovered_units?: number;
  scanned_units?: number;
  risk_units?: number;
  files?: number;
  bytes?: number;
  iocs?: number;
  llm_requests?: number;
  segments?: number;
};

export type SkillScanEngine = {
  management_configured: boolean;
  configured: boolean;
  endpoint?: string;
  rate_limited: boolean;
  manual_scan_pending?: boolean;
  retry_at?: string;
  message?: string;
  last_error?: string;
};

export type PlatformAuditEvidence = {
  message_id?: string;
  tool_use_id?: string;
  source_kind?: string;
  role?: string;
  event?: string;
  tool_name?: string;
  rule_id?: string;
  evidence_start?: number;
  evidence_end?: number;
  quote?: string;
  evidence_hash?: string;
  quote_hash?: string;
  truncated?: boolean;
};

export type PlatformAuditFinding = {
  category: string;
  severity: string;
  confidence?: number;
  reason?: string;
  message_id?: string;
  tool_use_id?: string;
  source_kind?: string;
  evidence_start?: number;
  evidence_end?: number;
  evidence_hash?: string;
  evidence_refs?: PlatformAuditEvidence[];
};

export type PlatformAuditResult = {
  id: string;
  job_id?: string;
  flow_id?: string;
  process_name?: string;
  target?: string;
  direction?: string;
  risk_level?: string;
  action?: string;
  decision_action?: string;
  passed: boolean;
  categories?: string[];
  reason?: string;
  model?: string;
  coverage_status?: string;
  coverage_reasons?: string[];
  error?: string;
  findings?: PlatformAuditFinding[];
  evidence?: PlatformAuditEvidence[];
  audited_at: string;
};

export type Snapshot = {
  program_scan_at?: string;
  generated_at: string;
  /** Client-side overlay for alerts the user removed or marked as a false positive. */
  suppressed_security_finding_ids?: string[];
  suppressed_security_finding_keys?: string[];
  ai_regex?: {
    engine_version: string;
    normalizer_version: string;
    ruleset_version: string;
    ruleset_fingerprint: string;
  };
  guard: {
    pid: number;
    ready: boolean;
    proxy_enabled: boolean;
    quic_downgrade_enabled?: boolean;
    started_at: string;
    uptime_ms: number;
    listen?: string;
    bridge_socket?: string;
    active_flows: number;
    total_flows: number;
    storage_path?: string;
    storage_error?: string;
    policy_configured: boolean;
    policy_revision?: string;
  };
  gateway: {
    configured?: boolean;
    address?: string;
    server_name?: string;
    error?: string;
  };
  heartbeat: {
    healthy: boolean;
    last_attempt?: string;
    last_success?: string;
    last_error?: string;
    latency_ms: number;
    consecutive_failures: number;
  };
  network_intercept?: NetworkInterceptStatus;
  local_mitm?: LocalMITMHealthStatus;
  adr?: RuntimeCaptureStatus;
  runtime_capture?: RuntimeCaptureStatus;
  resources: {
    cpu_percent: number;
    resident_bytes: number;
    memory_total_bytes: number;
    memory_limit_bytes?: number;
    disk_used_bytes: number;
    disk_total_bytes: number;
    goroutines: number;
    heap_bytes: number;
    active_sessions: number;
  };
  processes: ProcessSummary[];
  sessions: Session[];
  assets: Asset[];
  asset_scan: {
    last_scan?: string;
    last_mode?: string;
    duration_ms: number;
    cpu_percent?: number;
    cpu_budget_percent?: number;
    next_delay_ms?: number;
    error?: string;
    sync_error?: string;
    coverage?: {
      complete?: boolean;
      scanned_roots?: string[];
      issues?: Array<{ surface: string; path?: string; status: string; reason?: string }>;
      out_of_scope?: string[];
    };
    review_queue?: Array<{ name: string; path?: string; score: number; signals?: string[] }>;
  };
  skill_scan: {
    auto_scan: boolean;
    last_sync?: string;
    last_error?: string;
    total: number;
    scanned: number;
    partial: number;
    pending: number;
    too_large: number;
    errors: number;
    last_duration_ms: number;
    items?: SkillScanItem[];
    engine?: SkillScanEngine;
  };
  platform_audit?: {
    last_sync?: string;
    last_error?: string;
    items?: PlatformAuditResult[];
  };
  domains: DomainSummary[];
  external_access?: {
    enabled: boolean;
    default_action: "allow" | "block";
    force_override?: boolean;
    policy_source: string;
    rules: Array<{
      id: string;
      agent_id: string;
      host: string;
      method?: string;
      api_path?: string;
      action: "allow" | "block";
      enabled: boolean;
    }>;
    observations: Array<{
      id: string;
      agent_id: string;
      agent_name: string;
      host: string;
      method: string;
      api_path: string;
      action: "allow" | "block" | "observe";
      decision_source: string;
      request_count: number;
      request_bytes: number;
      last_seen: string;
    }>;
  };
  analytics?: {
    generated_at: string;
    window_hours: number;
    traffic: {
      sessions: number;
      ai_sessions: number;
      non_ai_sessions: number;
      active_sessions: number;
      bytes: number;
      ai_bytes: number;
      retained_sessions: number;
      retained_ai_sessions: number;
      retained_non_ai_sessions: number;
      series: Array<{
        start: string;
        ai: number;
        non_ai: number;
        bytes: number;
        ai_bytes: number;
      }>;
      flows?: Array<{
        app: string;
        app_key: string;
        route: string;
        target: string;
        target_key: string;
        kind: string;
        traffic_class: string;
        sessions: number;
        active_sessions: number;
        bytes: number;
      }>;
    };
    resources: {
      bucket_seconds: number;
      series: Array<{
        start: string;
        cpu_percent: number;
        memory_bytes: number;
        memory_total_bytes: number;
        disk_used_bytes: number;
        disk_total_bytes: number;
        disk_percent: number;
        samples: number;
      }>;
    };
    assets: {
      captured_at?: string;
      total: number;
      agents: number;
      mcp: number;
      skills: number;
      services: number;
      other: number;
      running: number;
      protected: number;
      risky: number;
      kinds: Array<{ kind: string; count: number }>;
    };
  };
};

export type PageKind = "overview" | "assets" | "runtime" | "policy" | "diagnostics";
export type AssetKind = "agent" | "skill" | "mcp" | "service" | "other";
