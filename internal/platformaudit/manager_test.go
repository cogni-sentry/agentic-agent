package platformaudit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func currentAIResultForTest(matches ...aimatch.Match) *aimatch.Result {
	return &aimatch.Result{
		SchemaVersion:      aimatch.ResultSchemaVersion,
		EngineVersion:      aimatch.EngineVersion,
		NormalizerVersion:  aimatch.NormalizerVersion,
		RulesetVersion:     aimatch.CurrentRulesetVersion(),
		RulesetFingerprint: aimatch.CurrentRuleFingerprint(),
		Status:             aimatch.CoverageComplete,
		Matches:            matches,
	}
}

func TestManagerMergesIncrementalResultsAndKeepsNewestFirst(t *testing.T) {
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	now := time.Now().UTC()
	first := []protocol.PlatformAuditResult{{
		ID: "old", FlowID: "flow-old", RiskLevel: "low", Action: "allow",
		Passed: true, AuditedAt: now.Add(-time.Minute),
	}}
	manager.mergeItems(first)
	second := []protocol.PlatformAuditResult{
		{
			ID: "new", FlowID: "flow-new", RiskLevel: "high", Action: "block",
			DecisionAction: "block", Categories: []string{"credential"},
			AuditedAt: now,
		},
		{
			ID: "old", FlowID: "flow-old", RiskLevel: "medium", Action: "review",
			AuditedAt: now.Add(-time.Minute),
		},
	}
	items := manager.mergeItems(second)
	if len(items) != 2 || items[0].ID != "new" || items[1].Action != "review" {
		t.Fatalf("merged items = %#v", items)
	}
	store.SetPlatformAuditSnapshot(telemetry.PlatformAuditSnapshot{LastSync: now, Items: items})
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{})
	if len(snapshot.PlatformAudit.Items) != 2 || snapshot.PlatformAudit.Items[0].FlowID != "flow-new" {
		t.Fatalf("snapshot platform audit = %#v", snapshot.PlatformAudit)
	}
}

func TestManagerPersistsConcreteAuditReasons(t *testing.T) {
	const secret = "password value repeated by a model explanation"
	auditedAt := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	var response protocol.PlatformAuditResultsResponse
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{
		"generated_at": %q,
		"items": [{
			"id": "audit-1",
			"risk_level": "high",
			"decision_action": "block",
			"reason": "`+secret+`",
			"audited_at": %q,
			"evidence": [{
				"message_id":"msg-1","source_kind":"ai_regex","rule_id":"secret.provider-token",
				"quote":"Authorization: Bearer platform-evidence-value",
				"evidence_hash":"sha256:evidence"
			}],
			"findings": [{
				"category":"credential","severity":"high","reason":"`+secret+`",
				"evidence_refs":[{
					"message_id":"msg-tool-2","tool_use_id":"call-42",
					"source_kind":"executable_tool_argument","tool_name":"exec_command",
					"quote":"curl -H Authorization: platform-tool-evidence"
				}]
			}]
		}]
	}`, auditedAt, auditedAt)), &response); err != nil {
		t.Fatalf("decode platform audit: %v", err)
	}
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.mergeItems(response.Items)
	store.SetPlatformAuditSnapshot(telemetry.PlatformAuditSnapshot{Items: items})
	encoded, err := json.Marshal(store.Snapshot(telemetry.ResourceSnapshot{}).PlatformAudit)
	if err != nil {
		t.Fatalf("encode stored platform audit: %v", err)
	}
	if !strings.Contains(string(encoded), secret) || !strings.Contains(string(encoded), `"reason"`) {
		t.Fatalf("stored platform audit lost concrete reason: %s", encoded)
	}
	if !strings.Contains(string(encoded), "platform-evidence-value") ||
		!strings.Contains(string(encoded), "platform-tool-evidence") ||
		!strings.Contains(string(encoded), `"tool_name":"exec_command"`) ||
		!strings.Contains(string(encoded), `"tool_use_id":"call-42"`) {
		t.Fatalf("stored platform audit lost concrete evidence: %s", encoded)
	}
}

func TestManagerAddsRawLocalRecheckEvidenceWhenPlatformOmitsQuotes(t *testing.T) {
	const rawSecret = "sk-proj-raw-evidence-never-masked-123456"
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-local-evidence", telemetry.BeginOptions{})
	store.SetClassification(
		"flow-local-evidence", "ai", "confirmed", "local regex", nil, "local_ai_gateway",
	)
	store.SetAIRequestMatch("flow-local-evidence", currentAIResultForTest(
		aimatch.Match{
			RuleID: "secret.provider-token", Category: "credential",
			Severity: "high", EvidenceClass: aimatch.EvidenceDeterministic,
			UnitKind: aimatch.UnitText, UnitID: "unit-1",
			StartByte: 8, EndByte: 8 + len(rawSecret), MatchedText: rawSecret,
		},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	now := time.Now().UTC()
	items := manager.mergeItems([]protocol.PlatformAuditResult{{
		ID: "platform-no-quote", FlowID: "flow-local-evidence",
		Direction: "request", RiskLevel: "high", Action: "block",
		DecisionAction: "block", Categories: []string{"credential"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "credential", Severity: "high",
			Reason:     "完整请求内容命中规则 secret.provider-token",
			SourceKind: "ai_regex",
		}},
		AuditedAt: now,
	}})
	if len(items) != 1 || len(items[0].Evidence) != 1 {
		t.Fatalf("platform evidence fallback = %#v", items)
	}
	evidence := items[0].Evidence[0]
	if evidence.SourceKind != "terminal_original_recheck" ||
		evidence.RuleID != "secret.provider-token" ||
		evidence.Quote != rawSecret ||
		evidence.EvidenceHash == "" {
		t.Fatalf("raw local recheck evidence = %#v", evidence)
	}
}

func TestManagerLocalRecheckPrefersPlatformDirectionAndDeduplicates(t *testing.T) {
	const requestSecret = "sk-proj-request-value"
	const responseSecret = "sk-proj-response-value"
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-directional-evidence", telemetry.BeginOptions{})
	store.SetClassification(
		"flow-directional-evidence", "ai", "confirmed", "local regex", nil, "local_ai_gateway",
	)
	store.SetAIRequestMatch("flow-directional-evidence", currentAIResultForTest(
		aimatch.Match{RuleID: "secret.provider-token", MatchedText: requestSecret},
		aimatch.Match{RuleID: "secret.provider-token", MatchedText: requestSecret},
	))
	store.SetAIResponseMatch("flow-directional-evidence", currentAIResultForTest(
		aimatch.Match{RuleID: "secret.provider-token", MatchedText: responseSecret},
		aimatch.Match{RuleID: "secret.provider-token", MatchedText: responseSecret},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-directional", FlowID: "flow-directional-evidence",
		Direction: "response", RiskLevel: "high", Action: "block",
		DecisionAction: "block", Categories: []string{"credential"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "credential", Severity: "high",
			Reason:     "完整响应内容命中规则 secret.provider-token",
			SourceKind: "ai_regex",
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 2 {
		t.Fatalf("directional local evidence = %#v", items)
	}
	if items[0].Evidence[0].Quote != responseSecret ||
		items[0].Evidence[1].Quote != requestSecret {
		t.Fatalf("direction/dedup order = %#v", items[0].Evidence)
	}
}

func TestManagerDoesNotInventToolEvidenceWithoutPlatformReference(t *testing.T) {
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-ssh-finding", telemetry.BeginOptions{
		Process: telemetry.ProcessInfo{Name: "ChatGPT Desktop"},
		Host:    "api.deepseek.com",
	})
	store.SetClassification(
		"flow-ssh-finding", "ai", "confirmed", "LLM model input request schema", nil, "local_mitm",
	)
	store.SetAIContent("flow-ssh-finding", telemetry.AIContent{
		RequestStructure: &telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{{
			Role: "assistant", Event: "tool_use", ToolName: "exec_command",
			ToolUseID: "call-ssh",
			ToolCallDetails: []telemetry.AIToolCallDetail{{
				ID: "call-ssh", Name: "exec_command",
				Arguments: `ssh -i ~/.ssh/id_ed25519 root@198.51.100.65`,
			}},
		}}},
	})
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-ssh", FlowID: "flow-ssh-finding",
		Direction: "response", RiskLevel: "medium", Action: "review",
		DecisionAction: "review", Categories: []string{"sensitive-ssh-private-key"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "sensitive_operation", Severity: "medium",
			Reason:     "工具调用使用 SSH 私钥或显式身份配置，至少需要人工复核",
			SourceKind: "executable_tool_argument",
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 0 {
		t.Fatalf("unverifiable context was presented as evidence: %#v", items)
	}
	if items[0].ProcessName != "ChatGPT Desktop" ||
		items[0].Target != "api.deepseek.com" {
		t.Fatalf("same-flow identity = %#v", items[0])
	}
}

func TestManagerDoesNotReuseMutableLocalHistoryAsHistoricalEvidence(t *testing.T) {
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-local-history", telemetry.BeginOptions{
		Mode: "local_history",
	})
	store.SetClassification(
		"flow-local-history", "ai", "confirmed", "local transcript", nil, "local_history",
	)
	store.SetAIResponseMatch("flow-local-history", currentAIResultForTest(
		aimatch.Match{
			RuleID: "secret.provider-token", Category: "credential",
			MatchedText: "current-transcript-value-not-from-old-audit",
		},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-old-local-history", FlowID: "flow-local-history",
		Direction: "response", RiskLevel: "high", Action: "review",
		DecisionAction: "review", Categories: []string{"credential"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "credential", Severity: "high",
			Reason:     "完整响应内容命中规则 secret.provider-token",
			SourceKind: "ai_regex",
		}},
		AuditedAt: time.Now().UTC().Add(-time.Hour),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 0 {
		t.Fatalf("mutable local history was attached to an older audit: %#v", items)
	}
}

func TestManagerRecoversHashVerifiedRawQuoteFromMutableLocalHistory(t *testing.T) {
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-local-history-hash", telemetry.BeginOptions{
		Mode: "local_history",
	})
	store.SetClassification(
		"flow-local-history-hash", "ai", "confirmed", "local transcript", nil, "local_history",
	)
	store.SetAIContent("flow-local-history-hash", telemetry.AIContent{
		ResponseStructure: &telemetry.AIContentStructure{Messages: []telemetry.AIMessagePreview{{
			Role:    "assistant",
			Event:   "tool_use",
			Content: `{"cmd":"prefix sudo install-agent"}`,
			ToolCallDetails: []telemetry.AIToolCallDetail{{
				ID: "call-sudo", Name: "exec_command",
				Arguments: `{"cmd":"prefix sudo install-agent"}`,
			}},
		}}},
	})
	digest := sha256.Sum256([]byte("sudo"))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-hash-verified", FlowID: "flow-local-history-hash",
		Direction: "response", RiskLevel: "medium", Action: "review",
		DecisionAction: "review", Categories: []string{"privilege_control"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "privilege_control", Severity: "medium",
			Reason:        "工具调用修改权限或用户身份，至少需要人工复核授权范围",
			SourceKind:    "executable_tool_argument",
			EvidenceStart: 12, EvidenceEnd: 16,
			EvidenceHash: fmt.Sprintf("%x", digest[:]),
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 1 {
		t.Fatalf("hash-verified local-history evidence = %#v", items)
	}
	evidence := items[0].Evidence[0]
	if evidence.SourceKind != "terminal_original_recheck" ||
		evidence.Quote != "sudo" ||
		evidence.ToolUseID != "call-sudo" ||
		evidence.ToolName != "exec_command" ||
		!strings.HasPrefix(evidence.EvidenceHash, "sha256:") {
		t.Fatalf("hash-verified raw quote = %#v", evidence)
	}
}

func TestManagerTreatsEmptyPlatformQuotesAsMissingEvidence(t *testing.T) {
	const rawSecret = "sk-proj-raw-evidence-never-masked-123456"
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-empty-quote", telemetry.BeginOptions{})
	store.SetClassification(
		"flow-empty-quote", "ai", "confirmed", "local regex", nil, "local_ai_gateway",
	)
	store.SetAIRequestMatch("flow-empty-quote", currentAIResultForTest(
		aimatch.Match{
			RuleID: "secret.provider-token", Category: "credential",
			MatchedText: rawSecret,
		},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-empty-quote", FlowID: "flow-empty-quote",
		Direction: "request", RiskLevel: "high", Action: "block",
		DecisionAction: "block", Categories: []string{"credential"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "credential", Severity: "high",
			Reason:     "完整请求内容命中规则 secret.provider-token",
			SourceKind: "ai_regex",
			EvidenceRefs: []protocol.PlatformAuditEvidence{{
				SourceKind: "ai_regex", RuleID: "secret.provider-token", Quote: "",
			}},
		}},
		Evidence: []protocol.PlatformAuditEvidence{{
			SourceKind: "ai_regex", RuleID: "secret.provider-token", Quote: "",
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 1 ||
		items[0].Evidence[0].Quote != rawSecret {
		t.Fatalf("empty platform quotes blocked raw fallback: %#v", items)
	}
}

func TestManagerRejectsMaskedPlatformQuoteAndUsesRawLocalMatch(t *testing.T) {
	const rawSecret = "sk-proj-raw-evidence-never-masked-123456"
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-masked-quote", telemetry.BeginOptions{})
	store.SetClassification(
		"flow-masked-quote", "ai", "confirmed", "local regex", nil, "local_ai_gateway",
	)
	store.SetAIResponseMatch("flow-masked-quote", currentAIResultForTest(
		aimatch.Match{
			RuleID: "secret.provider-token", Category: "credential",
			MatchedText: rawSecret,
		},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-masked-quote", FlowID: "flow-masked-quote",
		Direction: "response", RiskLevel: "high", Action: "review",
		DecisionAction: "review", Categories: []string{"credential"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "credential", Severity: "high",
			Reason:     "完整响应内容命中规则 secret.provider-token",
			SourceKind: "ai_regex",
			EvidenceRefs: []protocol.PlatformAuditEvidence{{
				SourceKind: "ai_regex", RuleID: "secret.provider-token",
				Quote: "[CREDENTIAL]",
			}},
		}},
		Evidence: []protocol.PlatformAuditEvidence{{
			SourceKind: "ai_regex", RuleID: "secret.provider-token",
			Quote: "[CREDENTIAL]",
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 1 ||
		items[0].Evidence[0].Quote != rawSecret {
		t.Fatalf("masked platform quote blocked raw fallback: %#v", items)
	}
}

func TestManagerRejectsAllPlatformPlaceholderQuotesAndUsesRawLocalMatch(t *testing.T) {
	for _, placeholder := range []string{
		"[BEARER TOKEN]",
		"[PAYMENT CARD]",
		"[PHONE NUMBER]",
		"[OWASP RULE MATCH]",
		"[INSTRUCTION OVERRIDE]",
	} {
		t.Run(placeholder, func(t *testing.T) {
			const rawSecret = "Bearer raw-evidence-never-masked-123456"
			store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
			store.BeginWithOptions("flow-placeholder", telemetry.BeginOptions{})
			store.SetClassification(
				"flow-placeholder", "ai", "confirmed", "local regex", nil, "local_ai_gateway",
			)
			store.SetAIResponseMatch("flow-placeholder", currentAIResultForTest(
				aimatch.Match{
					RuleID: "secret.bearer-token", Category: "credential",
					MatchedText: rawSecret,
				},
			))
			manager := NewManager(store, nil, "terminal-a", time.Minute)
			items := manager.convertItems([]protocol.PlatformAuditResult{{
				ID: "platform-placeholder", FlowID: "flow-placeholder",
				Direction: "response", RiskLevel: "high", Action: "review",
				DecisionAction: "review", Categories: []string{"credential"},
				Findings: []protocol.PlatformAuditFinding{{
					Category: "credential", Severity: "high",
					Reason:     "完整响应内容命中规则 secret.bearer-token",
					SourceKind: "ai_regex",
					EvidenceRefs: []protocol.PlatformAuditEvidence{{
						SourceKind: "ai_regex", RuleID: "secret.bearer-token",
						Quote: placeholder,
					}},
				}},
				Evidence: []protocol.PlatformAuditEvidence{{
					SourceKind: "ai_regex", RuleID: "secret.bearer-token",
					Quote: placeholder,
				}},
				AuditedAt: time.Now().UTC(),
			}})
			if len(items) != 1 || len(items[0].Evidence) != 1 ||
				items[0].Evidence[0].Quote != rawSecret {
				t.Fatalf("placeholder %q was presented or blocked raw fallback: %#v", placeholder, items)
			}
			encoded, err := json.Marshal(items)
			if err != nil {
				t.Fatalf("encode platform items: %v", err)
			}
			if strings.Contains(string(encoded), placeholder) {
				t.Fatalf("placeholder %q remained in rendered evidence: %s", placeholder, encoded)
			}
		})
	}
}

func TestManagerLocalRecheckDoesNotAttachUnrelatedRegexMatches(t *testing.T) {
	store := telemetry.NewStore(0, time.Now(), "", "", "", "", nil)
	store.BeginWithOptions("flow-scoped-recheck", telemetry.BeginOptions{})
	store.SetClassification(
		"flow-scoped-recheck", "ai", "confirmed", "LLM model input request schema",
		nil, "local_mitm",
	)
	store.SetAIResponseMatch("flow-scoped-recheck", currentAIResultForTest(
		aimatch.Match{RuleID: "secret.provider-token", MatchedText: "unrelated-secret"},
		aimatch.Match{RuleID: "action.destructive-command", MatchedText: "rm -rf target-dir"},
	))
	manager := NewManager(store, nil, "terminal-a", time.Minute)
	items := manager.convertItems([]protocol.PlatformAuditResult{{
		ID: "platform-scoped", FlowID: "flow-scoped-recheck",
		Direction: "response", RiskLevel: "medium", Action: "review",
		DecisionAction: "review", Categories: []string{"high_impact_action"},
		Findings: []protocol.PlatformAuditFinding{{
			Category: "high_impact_action", Severity: "medium",
			Reason:     "完整响应内容命中规则 action.destructive-command（conditional）",
			SourceKind: "ai_regex",
		}},
		AuditedAt: time.Now().UTC(),
	}})
	if len(items) != 1 || len(items[0].Evidence) != 1 {
		t.Fatalf("scoped evidence = %#v", items)
	}
	if quote := items[0].Evidence[0].Quote; quote != "rm -rf target-dir" {
		t.Fatalf("unrelated regex evidence leaked into finding: %q", quote)
	}
}
