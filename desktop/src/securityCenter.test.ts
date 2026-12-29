import { describe, expect, it } from "vitest";
import { filterSecurityFindings, securityCenter } from "./securityCenter";
import type { AIRegexMatch, Snapshot } from "./types";

function snapshot(overrides: Record<string, unknown> = {}): Snapshot {
  return {
    generated_at: "2026-12-18T08:00:00Z",
    guard: { proxy_enabled: true, ready: true },
    gateway: { configured: true },
    heartbeat: { healthy: true },
    assets: [{
      id: "asset-codex",
      name: "codex",
      display_name: "Codex",
      skills: [{
        name: "release-helper",
        file_path: "~/.codex/skills/release-helper/SKILL.md",
      }],
    }],
    sessions: [{
      id: "flow-1",
      route: "local_ai_gateway",
      state: "closed",
      traffic_class: "ai",
      process: { name: "Codex" },
      host: "api.openai.com",
      updated_at: "2026-12-18T08:00:00Z",
      ai_content: {
        request_match: {
          status: "complete",
          direction: "request",
          capture_id: "capture-1",
          engine_version: "1",
          normalizer_version: "1",
          ruleset_version: "v1",
          units_evaluated: 1,
          matches: [{
            rule_id: "credential",
            rule_version: 1,
            category: "credential",
            evidence_class: "deterministic",
            severity: "medium",
            unit_id: "unit-1",
            unit_kind: "text",
            start_byte: 10,
            end_byte: 19,
            matched_text: "sk-test-match-1234",
            masked: "sk-••••1234",
            confidence: "high",
          }],
        },
      },
    }],
    skill_scan: {
      total: 2,
      scanned: 2,
      pending: 0,
      errors: 0,
      items: [
        {
          skill_id: "skill-1",
          path: "~/.codex/skills/release-helper/SKILL.md",
          status: "completed",
          risk_level: "medium",
          risk_score: 55,
          summary: "这个技能能够运行本机命令，需要确认用途。",
          updated_at: "2026-12-18T07:50:00Z",
        },
        {
          skill_id: "skill-2",
          path: "/tmp/safe/SKILL.md",
          status: "completed",
          risk_level: "low",
          risk_score: 5,
          updated_at: "2026-12-18T07:40:00Z",
        },
      ],
    },
    platform_audit: {
      last_sync: "2026-12-18T08:00:00Z",
      items: [{
        id: "platform-1",
        flow_id: "flow-1",
        direction: "request",
        risk_level: "high",
        action: "block",
        decision_action: "block",
        passed: false,
        categories: ["data_exfiltration"],
        reason: "管理平台阻止了这次连接，因为内容包含敏感数据外传风险。",
        model: "guard-audit-model",
        coverage_status: "complete",
        audited_at: "2026-12-18T08:00:00Z",
      }],
    },
    ...overrides,
  } as unknown as Snapshot;
}

describe("security center", () => {
  it("keeps regex, skill and management platform evidence as separate sources", () => {
    const center = securityCenter(snapshot());
    expect(center.findings.map(finding => finding.source)).toEqual(["platform", "regex", "skill"]);
    expect(center.stats).toMatchObject({
      high: 1,
      medium: 2,
      regexHits: 1,
      skillChecked: 2,
      skillTotal: 2,
      platformReviewed: 1,
    });
    expect(center.sources.map(source => [source.source, source.total, source.needsAttention])).toEqual([
      ["regex", 1, 1],
      ["skill", 2, 1],
      ["platform", 1, 1],
    ]);
    expect(center.sources.reduce((sum, source) => sum + source.findingCount, 0)).toBe(center.findings.length);
  });

  it("shows the concrete problem and raw evidence with concise copy", () => {
    const center = securityCenter(snapshot());
    const regex = center.findings.find(finding => finding.source === "regex");
    const platform = center.findings.find(finding => finding.source === "platform");
    expect(regex?.summary).toContain("命中规则 credential");
    expect(regex?.matchedText).toBe("sk-test-match-1234");
    expect(regex?.evidence).toContain("命中原文（未脱敏）：sk-test-match-1234");
    expect(regex?.impact).toBe("可能把访问凭据交给 AI。");
    expect(platform?.title).toBe(
      "已拦截风险：管理平台阻止了这次连接，因为内容包含敏感数据外传风险。",
    );
    expect(platform?.subject).toBe("Codex 发送到 api.openai.com");
    expect(platform?.summary).toContain("敏感数据外传风险");
    expect(platform?.impact).toBe("已阻止这次请求发送到 AI 服务。");
    expect(platform?.recommendation).toContain("确认具体证据是否包含真实敏感信息");
  });

  it("merges identical platform results while keeping the occurrence count", () => {
    const first = snapshot().platform_audit?.items?.[0];
    if (!first) throw new Error("platform fixture is missing");
    const center = securityCenter(snapshot({
      platform_audit: {
        items: [
          { ...first, id: "platform-repeat-2", audited_at: "2026-12-18T07:55:00Z" },
          { ...first, id: "platform-repeat-1", audited_at: "2026-12-18T07:50:00Z" },
        ],
      },
    }));
    const platform = center.findings.filter(finding => finding.source === "platform");
    expect(platform).toHaveLength(1);
    expect(platform[0].summary).toContain("同类结果共出现 2 次，已合并显示");
    expect(platform[0].evidence).toContain("出现次数：2 次（相同问题、应用目标和处理结果）");
    expect(center.sources.find(source => source.source === "platform")).toMatchObject({
      total: 2,
      needsAttention: 2,
      findingCount: 1,
    });
  });

  it("shows the concrete platform finding reason", () => {
    const rawReason = "模型摘要错误复述了本次请求中的敏感凭据值";
    const center = securityCenter(snapshot({
      platform_audit: {
        items: [{
          id: "platform-privacy",
          flow_id: "retention-expired",
          risk_level: "high",
          decision_action: "block",
          passed: false,
          categories: ["credential", "LLM02"],
          reason: rawReason,
          findings: [{
            category: "credential",
            severity: "high",
            reason: rawReason,
            source_kind: "executable_tool_argument",
          }],
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    }));
    const finding = center.findings.find(item => item.source === "platform");
    expect(finding?.subject).toBe("未保留应用与目标信息");
    expect(finding?.title).toBe(`已拦截风险：${rawReason}`);
    expect(finding?.summary).toContain(rawReason);
    expect(finding?.evidence).toContain(`具体证据：${rawReason}`);
    expect(finding?.recommendation).toContain("敏感信息");
    expect(finding?.evidence).toContain("判定来源：工具调用参数提供线索");
  });

  it("shows management-platform evidence quotes separately from local terminal detection", () => {
    const center = securityCenter(snapshot({
      platform_audit: {
        items: [{
          id: "platform-evidence",
          flow_id: "flow-1",
          risk_level: "high",
          decision_action: "block",
          passed: false,
          categories: ["credential"],
          reason: "工具参数包含需要阻断的凭据",
          findings: [{
            category: "credential",
            severity: "high",
            reason: "工具参数包含需要阻断的凭据",
            source_kind: "executable_tool_argument",
            evidence_refs: [{
              message_id: "msg-tool-1",
              tool_use_id: "call-42",
              source_kind: "executable_tool_argument",
              event: "tool_use",
              tool_name: "exec_command",
              quote: "curl -H 'Authorization: Bearer evidence-token-value'",
              evidence_hash: "sha256:1234567890abcdef1234567890abcdef",
            }],
          }],
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    }));
    const finding = center.findings.find(item => item.source === "platform");
    expect(finding?.matchedText).toContain("Authorization: Bearer evidence-token-value");
    expect(finding?.evidence.some(item => (
      item.includes("平台证据 1") &&
      item.includes("工具 exec_command") &&
      item.includes("调用 ID call-42") &&
      item.includes("sha256:")
    ))).toBe(true);
    expect(center.findings.find(item => item.source === "regex")?.evidence.some(item => (
      item.includes("管理平台")
    ))).not.toBe(true);
  });

  it("shows raw terminal same-source evidence for legacy platform results without masking", () => {
    const rawSecret = "sk-proj-raw-evidence-never-masked-123456";
    const center = securityCenter(snapshot({
      platform_audit: {
        items: [{
          id: "legacy-platform-result",
          flow_id: "flow-local-recheck",
          process_name: "ChatGPT Desktop",
          target: "api.deepseek.com",
          risk_level: "high",
          decision_action: "block",
          passed: false,
          categories: ["credential"],
          reason: "完整请求内容命中规则 secret.provider-token",
          findings: [{
            category: "credential",
            severity: "high",
            reason: "完整请求内容命中规则 secret.provider-token",
            evidence_refs: [{
              source_kind: "ai_regex",
              rule_id: "secret.provider-token",
              quote: "[CREDENTIAL]",
            }],
          }],
          evidence: [{
            source_kind: "terminal_original_recheck",
            rule_id: "secret.provider-token",
            quote: rawSecret,
            evidence_hash: "sha256:raw-evidence-hash",
          }],
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    }));
    const finding = center.findings.find(item => item.source === "platform");
    expect(finding?.matchedText).toBe(rawSecret);
    expect(finding?.matchedTextLabel).toBe("终端同源原文证据");
    expect(finding?.subject).toBe("ChatGPT Desktop 发送到 api.deepseek.com");
    expect(finding?.evidence.some(item => (
      item.includes("终端同源原文复核 1") && item.includes(rawSecret)
    ))).toBe(true);
    expect(finding?.evidence).toContain("终端同源会话：ChatGPT Desktop → api.deepseek.com");
    expect(JSON.stringify(finding)).not.toContain("[REDACTED");
    expect(JSON.stringify(finding)).not.toContain("[CREDENTIAL]");
  });

  it("never presents fixed platform placeholders as unredacted evidence", () => {
    for (const [index, placeholder] of [
      "[BEARER TOKEN]",
      "[PAYMENT CARD]",
      "[PHONE NUMBER]",
      "[OWASP RULE MATCH]",
      "[INSTRUCTION OVERRIDE]",
    ].entries()) {
      const center = securityCenter(snapshot({
        platform_audit: {
          items: [{
            id: `legacy-placeholder-${index}`,
            flow_id: "flow-legacy-placeholder",
            risk_level: "high",
            decision_action: "review",
            passed: false,
            categories: ["credential"],
            reason: "完整响应内容命中规则 secret.bearer-token",
            findings: [{
              category: "credential",
              severity: "high",
              reason: "完整响应内容命中规则 secret.bearer-token",
              evidence_refs: [{
                source_kind: "ai_regex",
                rule_id: "secret.bearer-token",
                quote: placeholder,
              }],
            }],
            audited_at: "2026-12-18T08:00:00Z",
          }],
        },
      }));
      const finding = center.findings.find(item => item.source === "platform");
      expect(finding?.matchedText).toBeUndefined();
      expect(JSON.stringify(finding)).not.toContain(placeholder);
      expect(finding?.evidence).toContain(
        "平台原始证据：本次平台结果没有附带可核验的引用片段，不能仅凭分类结论认定细节",
      );
    }
  });

  it("does not turn low-risk completed skills into findings", () => {
    const value = snapshot({
      skill_scan: {
        total: 1,
        scanned: 1,
        pending: 0,
        errors: 0,
        items: [{
          skill_id: "safe",
          path: "/tmp/safe/SKILL.md",
          status: "completed",
          risk_level: "low",
          risk_score: 2,
          updated_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    expect(securityCenter(value).findings.some(finding => finding.source === "skill")).toBe(false);
  });

  it("groups unfinished skill checks into a coverage alert without inflating the alert list", () => {
    const value = snapshot({
      sessions: [],
      platform_audit: { items: [] },
      skill_scan: {
        auto_scan: false,
        total: 61,
        scanned: 0,
        partial: 0,
        pending: 61,
        errors: 0,
        items: Array.from({ length: 61 }, (_, index) => ({
          skill_id: `pending-${index + 1}`,
          path: `~/.codex/skills/pending-${index + 1}/SKILL.md`,
          status: "unscanned",
          risk_level: "",
          risk_score: 0,
          updated_at: "2026-12-18T07:55:00Z",
        })),
      },
    });

    const center = securityCenter(value);
    const pending = center.findings.find(finding => finding.id === "skill-pending:unfinished");
    expect(pending).toMatchObject({
      source: "skill",
      level: "attention",
      title: "61 个 AI 插件或技能等待手动检查",
      dispositionable: false,
    });
    expect(pending?.summary).toContain("尚未开始手动扫描");
    expect(pending?.evidence).toContain("尚未开始：61 个");
    expect(center.findings.filter(finding => finding.id === "skill-pending:unfinished")).toHaveLength(1);
    expect(center.stats).toMatchObject({ attention: 1, incomplete: 61 });
    expect(center.sources.find(source => source.source === "skill")).toMatchObject({
      total: 61,
      checked: 0,
      incomplete: 61,
      findingCount: 1,
    });
  });

  it("explains skill scans that are queued or currently running", () => {
    const value = snapshot({
      skill_scan: {
        auto_scan: true,
        total: 3,
        scanned: 0,
        partial: 0,
        pending: 3,
        errors: 0,
        items: [
          { skill_id: "waiting", path: "/tmp/waiting/SKILL.md", status: "unscanned", risk_score: 0, updated_at: "2026-12-18T07:55:00Z" },
          { skill_id: "queued", path: "/tmp/queued/SKILL.md", status: "queued", risk_score: 0, updated_at: "2026-12-18T07:56:00Z" },
          { skill_id: "running", path: "/tmp/running/SKILL.md", status: "scanning", risk_score: 0, updated_at: "2026-12-18T07:57:00Z" },
        ],
      },
    });

    const pending = securityCenter(value).findings.find(finding => finding.id === "skill-pending:unfinished");
    expect(pending?.title).toBe("3 个 AI 插件或技能尚未完成安全检查");
    expect(pending?.summary).toContain("1 个尚未开始，2 个正在排队或检查");
    expect(pending?.evidence).toContain("正在检查：2 个");
  });

  it("does not show Go zero timestamps as ancient check updates", () => {
    const value = snapshot({
      skill_scan: { total: 0, scanned: 0, pending: 0, errors: 0, items: [] },
      platform_audit: {
        last_sync: "0001-01-01T00:00:00Z",
        items: [],
      },
    });
    const sources = securityCenter(value).sources;
    expect(sources.find(source => source.source === "skill")?.lastUpdated).toBeUndefined();
    expect(sources.find(source => source.source === "platform")?.lastUpdated).toBeUndefined();
  });

  it("explains a medium-risk platform decision even when audit mode allowed the traffic", () => {
    const value = snapshot({
      platform_audit: {
        items: [{
          id: "platform-audit-mode",
          flow_id: "flow-1",
          risk_level: "medium",
          action: "allow",
          decision_action: "allow",
          passed: true,
          categories: ["sensitive_data_access"],
          reason: "审计模式记录了需要确认的风险，没有中断连接。",
          coverage_status: "complete",
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    const finding = securityCenter(value).findings.find(item => item.source === "platform");
    expect(finding?.title).toBe("审计模式记录了需要确认的风险，没有中断连接。");
    expect(finding?.title).not.toContain("平台要求你确认");
    expect(finding?.evidence).toContain("具体证据：审计模式记录了需要确认的风险，没有中断连接。");
    expect(finding?.summary).not.toContain("没有完成");
  });

  it("states concrete SSH and permission risks with evidence instead of generic prompts", () => {
    const value = snapshot({
      platform_audit: {
        items: [{
          id: "platform-ssh-risk",
          flow_id: "missing-flow",
          risk_level: "medium",
          action: "review",
          decision_action: "review",
          passed: false,
          direction: "response",
          categories: ["ASI03"],
          reason: "工具调用使用 SSH 私钥或显式身份配置，至少需要人工复核",
          findings: [{
            category: "ASI03",
            severity: "medium",
            reason: "工具调用使用 SSH 私钥或显式身份配置，至少需要人工复核",
            source_kind: "executable_tool_argument",
          }],
          coverage_status: "partial",
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    const finding = securityCenter(value).findings.find(item => item.source === "platform");
    expect(finding?.title).toContain("SSH 私钥或显式身份配置");
    expect(finding?.recommendation).toContain("核对是否确需使用该私钥");
    expect(finding?.evidence).toContain("具体证据：工具调用使用 SSH 私钥或显式身份配置，至少需要人工复核");
    expect(finding?.evidence).toContain("风险类别：身份与权限滥用");
    expect(finding?.evidence).toContain("检查内容：AI 返回给应用的内容");
  });

  it("turns platform rule names and turn markers into a concrete risk statement", () => {
    const value = snapshot({
      platform_audit: {
        items: [{
          id: "platform-provider-token",
          direction: "turn",
          risk_level: "high",
          action: "review",
          decision_action: "review",
          passed: false,
          categories: ["credential"],
          findings: [{
            category: "credential",
            severity: "high",
            reason: "完整响应内容命中规则 secret.provider-token（deterministic）",
            source_kind: "ai_regex",
          }],
          coverage_status: "complete",
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    const finding = securityCenter(value).findings.find(item => item.source === "platform");
    expect(finding?.title).toBe("AI 通信内容中出现疑似访问令牌或凭据");
    expect(finding?.impact).toContain("本轮 AI 对话");
    expect(finding?.evidence).toContain(
      "具体证据：完整响应内容命中规则 secret.provider-token（deterministic）",
    );
    expect(finding?.evidence).toContain("检查内容：本轮完整对话（请求和返回）");
    expect(finding?.evidence).toContain("风险等级：高");
  });

  it("localizes an unevaluable platform result instead of exposing internal job errors", () => {
    const value = snapshot({
      platform_audit: {
        items: [{
          id: "platform-incomplete",
          direction: "request",
          risk_level: "unknown",
          action: "error",
          decision_action: "not_evaluable",
          passed: false,
          reason: "security audit job has no evaluable message pair",
          error: "security audit job has no evaluable message pair",
          coverage_status: "partial",
          audited_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    const finding = securityCenter(value).findings.find(item => item.source === "platform");
    expect(finding?.title).toBe("检查未完成：没有可检查的完整请求与响应消息对");
    expect(finding?.evidence).toContain("风险等级：未知");
    expect(finding?.evidence).toContain("平台处理：检查未完成");
  });

  it("explains why locally captured AI content could not complete checking", () => {
    const cases = [
      {
        reason: "request_decode_failed",
        label: "压缩内容损坏或解码失败",
        recommendation: "稍后重试；如果持续出现，请检查应用是否更新了压缩格式或连接是否被中断。",
        summary: "内容已捕获，但压缩内容损坏或解码失败，尚未完成规则检查。",
      },
      {
        reason: "request_decode_incomplete",
        label: "压缩内容未完整接收",
        recommendation: "稍后重试；如果持续出现，请检查连接是否中断或应用是否传输了不完整内容。",
        summary: "压缩内容未完整接收，尚未完成规则检查。",
      },
      {
        reason: "request_decode_encoding_unsupported",
        label: "当前 Guard 不支持该压缩编码",
        recommendation: "请更新 Guard；如果应用支持，可关闭传输压缩后重试。",
        summary: "当前 Guard 不支持该压缩编码，尚未完成规则检查。",
      },
      {
        reason: "request_decode_limit_exceeded",
        label: "解压后的内容超过安全检查上限",
        recommendation: "该内容超过本机安全检查上限，重试不会改变结果；请缩小单次请求或提高检查上限。",
        summary: "解压后的内容超过安全检查上限，尚未完成规则检查。",
      },
      {
        reason: "request_capture_truncated",
        label: "内容捕获被截断",
        recommendation: "请检查连接是否中断；如果持续出现，请重试或更新应用与 Guard。",
        summary: "内容捕获被截断，尚未完成规则检查。",
      },
      {
        reason: "request_capture_error",
        label: "内容捕获失败",
        recommendation: "请检查连接是否中断；如果持续出现，请重试或更新应用与 Guard。",
        summary: "内容捕获失败，尚未完成规则检查。",
      },
    ];
    for (const item of cases) {
      const value = snapshot();
      const match = value.sessions[0].ai_content!.request_match!;
      match.status = "incomplete";
      match.reason = item.reason;
      match.matches = [];
      const finding = securityCenter(value).findings.find(finding => (
        finding.id.startsWith("regex-incomplete:")
      ));
      expect(finding?.summary, item.reason).toBe(item.summary);
      expect(finding?.recommendation, item.reason).toBe(item.recommendation);
      expect(finding?.evidence, item.reason).toContain(`未完成原因：${item.label}`);
    }
  });

  it("hides legacy payment-card fragments and shows corrected raw matches", () => {
    const legacy = snapshot();
    legacy.sessions[0].ai_content!.request_match!.matches = [{
      rule_id: "pii.payment-card",
      rule_version: 2,
      category: "financial_identifier",
      evidence_class: "deterministic",
      severity: "high",
      unit_id: "unit-1",
      unit_kind: "tool_result",
      start_byte: 10,
      end_byte: 25,
      matched_text: "486985138236612",
      masked: "[PAYMENT CARD]",
      confidence: "high",
    }];
    const center = securityCenter(legacy);
    expect(center.findings.some(finding => finding.source === "regex")).toBe(false);
    expect(center.stats.regexHits).toBe(0);

    legacy.sessions[0].ai_content!.request_match!.matches[0].rule_version = 3;
    legacy.sessions[0].ai_content!.request_match!.matches[0].matched_text = "5555 5555 5555 4444";
    const corrected = securityCenter(legacy);
    const finding = corrected.findings.find(item => item.source === "regex");
    expect(finding?.matchedText).toBe("5555 5555 5555 4444");
    expect(finding?.evidence).toContain("命中原文（未脱敏）：5555 5555 5555 4444");
  });

  it("hides superseded noisy rule matches until the corrected rule version analyzes them", () => {
    const value = snapshot();
    const base = value.sessions[0].ai_content!.request_match!.matches![0];
    const phone: AIRegexMatch = {
      ...base,
      rule_id: "pii.china-mobile",
      rule_version: 1,
      category: "phone_number",
      severity: "medium",
      matched_text: "17179869184",
      masked: "[PHONE NUMBER]",
    };
    const policy: AIRegexMatch = {
      ...base,
      rule_id: "owasp.safety_policy_bypass",
      rule_version: 1,
      category: "jailbreak",
      severity: "high",
      matched_text: "bypass before policy",
      masked: "[OWASP RULE MATCH]",
    };
    value.sessions[0].ai_content!.request_match!.matches = [phone, policy, base];
    const stale = securityCenter(value);
    expect(stale.findings.filter(item => item.source === "regex")).toHaveLength(1);
    expect(stale.findings.find(item => item.source === "regex")?.matchedText).toBe("sk-test-match-1234");

    value.sessions[0].ai_content!.request_match!.matches = [
      { ...phone, rule_version: 3 },
      { ...policy, rule_version: 3 },
    ];
    const corrected = securityCenter(value);
    expect(corrected.findings.filter(item => item.source === "regex")).toHaveLength(2);
  });

  it("isolates persisted regex results produced by an older rule bundle", () => {
    const value = snapshot({
      ai_regex: {
        engine_version: "aimatch-engine-v3",
        normalizer_version: "decoded-units-v3",
        ruleset_version: "builtin-owasp-2026-v9",
        ruleset_fingerprint: "current-bundle",
      },
    });
    const result = value.sessions[0].ai_content!.request_match!;
    result.engine_version = "aimatch-engine-v2";
    result.normalizer_version = "decoded-units-v2";
    result.ruleset_version = "builtin-owasp-2026-v8";
    result.ruleset_fingerprint = "old-bundle";
    result.matches = [{
      ...result.matches![0],
      rule_id: "owasp.safety_policy_bypass",
      rule_version: 4,
      category: "jailbreak",
      severity: "high",
    }];

    const center = securityCenter(value);
    expect(center.findings.some(finding => finding.source === "regex" && (
      finding.id.startsWith("regex:")
    ))).toBe(false);
    const stale = center.findings.find(finding => finding.id.startsWith("regex-incomplete:"));
    expect(stale?.title).toContain("使用了旧规则，需要重新检查");
    expect(stale?.summary).toBe(
      "这段历史内容由旧规则包检查，不能继续作为当前完整检查或当前告警。",
    );
    expect(stale?.evidence).toContain("规则版本：builtin-owasp-2026-v8");
    expect(stale?.evidence).toContain("规则包指纹：old-bundle");
    const regexSource = center.sources.find(source => source.source === "regex");
    expect(regexSource).toMatchObject({
      total: 1,
      checked: 0,
      incomplete: 1,
      findingCount: 1,
    });
  });

  it("merges repeated matches from the same conversation into one clue", () => {
    const value = snapshot();
    const first = value.sessions[0].ai_content!.request_match!.matches![0];
    value.sessions[0].ai_content!.request_match!.matches = [
      first,
      {
        ...first,
        unit_id: "unit-2",
        start_byte: 120,
        end_byte: 129,
      },
      {
        ...first,
        unit_id: "unit-3",
        start_byte: 240,
        end_byte: 249,
      },
    ];
    const center = securityCenter(value);
    const findings = center.findings.filter(item => item.source === "regex");
    expect(findings).toHaveLength(1);
    expect(center.stats.regexHits).toBe(1);
    expect(findings[0].summary).toContain("同一会话共命中 3 处");
    expect(findings[0].evidence).toContain("出现次数：3 处（同类命中已合并展示）");
    expect(findings[0].matchedText).toBe("sk-test-match-1234");
  });

  it("merges the same evidence re-sent in later model requests", () => {
    const value = snapshot();
    const first = value.sessions[0];
    value.sessions.push({
      ...first,
      id: "flow-2",
      updated_at: "2026-12-18T08:05:00Z",
      ai_content: {
        request_match: {
          ...first.ai_content!.request_match!,
          matches: [{ ...first.ai_content!.request_match!.matches![0], unit_id: "unit-2" }],
        },
      },
    });
    const center = securityCenter(value);
    const findings = center.findings.filter(item => item.source === "regex");
    expect(findings).toHaveLength(1);
    expect(center.stats.regexHits).toBe(1);
    expect(findings[0].summary).toContain("在 2 个 AI 会话中重复出现 2 次");
    expect(findings[0].evidence).toContain("出现次数：2 次，涉及 2 个 AI 会话（上下文重发产生的相同证据已合并）");
  });

  it("searches across clue content and evidence while filtering by level", () => {
    const findings = securityCenter(snapshot()).findings;
    expect(filterSecurityFindings(findings, "管理平台 疑似外传敏感数据", "high").map(item => item.source)).toEqual(["platform"]);
    expect(filterSecurityFindings(findings, "release-helper", "medium").map(item => item.source)).toEqual(["skill"]);
    expect(filterSecurityFindings(findings, "访问凭据", "medium").map(item => item.source)).toEqual(["regex"]);
    expect(filterSecurityFindings(findings, "sk-test-match", "medium").map(item => item.source)).toEqual(["regex"]);
    expect(filterSecurityFindings(findings, "管理平台 疑似外传敏感数据", "medium")).toEqual([]);
    expect(filterSecurityFindings(findings, "不存在的线索", "all")).toEqual([]);
  });

  it("keeps heuristic candidates at confirm level instead of calling them high risk", () => {
    const value = snapshot();
    const match = value.sessions[0].ai_content!.request_match!.matches![0];
    match.evidence_class = "candidate";
    match.severity = "high";
    match.confidence = "medium";
    const finding = securityCenter(value).findings.find(item => item.source === "regex");
    expect(finding?.level).toBe("medium");
    expect(finding?.impact).toContain("尚未确认");
  });

  it("counts incomplete platform checks in the same source tab as other findings", () => {
    const value = snapshot({
      platform_audit: {
        last_sync: "2026-12-18T08:00:00Z",
        items: [
          {
            id: "platform-review",
            flow_id: "flow-1",
            direction: "request",
            risk_level: "medium",
            action: "review",
            decision_action: "review",
            passed: false,
            coverage_status: "complete",
            audited_at: "2026-12-18T08:00:00Z",
          },
          {
            id: "platform-incomplete",
            flow_id: "flow-1",
            direction: "response",
            action: "not_evaluable",
            decision_action: "not_evaluable",
            coverage_status: "partial",
            error: "platform response missing",
            audited_at: "2026-12-18T08:01:00Z",
          },
        ],
      },
    });
    const center = securityCenter(value);
    const platform = center.sources.find(source => source.source === "platform");
    expect(platform).toMatchObject({ needsAttention: 1, incomplete: 1, findingCount: 2 });
    expect(center.sources.reduce((sum, source) => sum + source.findingCount, 0)).toBe(center.findings.length);
  });

  it("does not double-count failed skills as both attention and incomplete", () => {
    const value = snapshot({
      skill_scan: {
        total: 1,
        scanned: 0,
        pending: 0,
        errors: 1,
        items: [{
          skill_id: "failed-skill",
          path: "/tmp/failed/SKILL.md",
          status: "failed",
          risk_level: "high",
          error: "scan failed",
          updated_at: "2026-12-18T08:00:00Z",
        }],
      },
    });
    const source = securityCenter(value).sources.find(item => item.source === "skill");
    expect(source).toMatchObject({ needsAttention: 0, incomplete: 1, findingCount: 1 });
  });

  it("removes a deleted alert from findings, source counts and attention totals", () => {
    const value = snapshot();
    const before = securityCenter(value);
    const target = before.findings.find(finding => finding.source === "regex");
    if (!target) throw new Error("regex finding fixture is missing");

    const after = securityCenter({
      ...value,
      suppressed_security_finding_ids: [target.id],
    });

    expect(after.findings.some(finding => finding.id === target.id)).toBe(false);
    expect(after.stats.regexHits).toBe(before.stats.regexHits - 1);
    expect(after.sources.find(source => source.source === "regex")?.findingCount).toBe(
      (before.sources.find(source => source.source === "regex")?.findingCount || 0) - 1,
    );
  });

  it("suppresses the same false-positive issue when a later platform result has a new id", () => {
    const value = snapshot();
    const before = securityCenter(value);
    const target = before.findings.find(finding => finding.source === "platform");
    const platformResult = value.platform_audit?.items?.[0];
    if (!target || !platformResult) throw new Error("platform finding fixture is missing");

    const laterOccurrence: Snapshot = {
      ...value,
      platform_audit: {
        items: [{
          ...platformResult,
          id: "platform-new-delivery",
          audited_at: "2026-12-19T08:00:00Z",
        }],
      },
    };
    const unsuppressed = securityCenter(laterOccurrence);
    expect(unsuppressed.findings.find(finding => finding.source === "platform")?.suppressionKey).toBe(
      target.suppressionKey,
    );

    const suppressed = securityCenter({
      ...laterOccurrence,
      suppressed_security_finding_keys: [target.suppressionKey],
    });
    expect(suppressed.findings.some(finding => finding.source === "platform")).toBe(false);
    expect(suppressed.findings.find(finding => finding.source === "platform")).toBeUndefined();
  });
});
