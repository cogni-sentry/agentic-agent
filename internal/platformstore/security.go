package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agentic-agent/internal/securityaudit"
)

func (s *Store) LatestSecurityAuditMessageTimes(
	ctx context.Context,
	sessionIDs []string,
) (map[string]time.Time, error) {
	result := make(map[string]time.Time)
	if s == nil || s.db == nil || len(sessionIDs) == 0 {
		return result, nil
	}
	_ = ctx
	ids := make([]any, 0, len(sessionIDs))
	placeholders := make([]string, 0, len(sessionIDs))
	for _, sessionID := range sessionIDs {
		sessionID = strings.TrimSpace(sessionID)
		if sessionID == "" {
			continue
		}
		ids = append(ids, sessionID)
		placeholders = append(placeholders, "?")
	}
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := s.db.Query(`
		SELECT chat_session_id, max(latest_message_at)
		FROM security_audit_results
		WHERE chat_session_id IN (`+strings.Join(placeholders, ",")+`)
		  AND latest_message_at IS NOT NULL
		GROUP BY chat_session_id`, ids...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sessionID string
		var latest time.Time
		if err := rows.Scan(&sessionID, &latest); err != nil {
			return nil, err
		}
		result[sessionID] = latest
	}
	return result, rows.Err()
}

// SecurityAuditFilter narrows an audit list before rows are materialized.
// Identity-derived filters (asset/agent) still require Flow evidence, so the
// server evaluates those on the bounded candidates returned by the store.
type SecurityAuditFilter struct {
	Query          string
	Risk           string
	Terminal       string
	Action         string
	Direction      string
	Agent          string
	Asset          string
	SessionID      string
	DateFrom       time.Time
	DateTo         time.Time
	ActionableOnly bool
	Limit          int
	Offset         int
}

type TokenUsageFilter struct {
	Since        time.Time
	Until        time.Time
	Query        string
	Model        string
	Stage        string
	AnalysisType string
	Direction    string
	Success      *bool
	Limit        int
	Offset       int
}

type TokenUsageAggregate struct {
	Calls            int
	Sessions         int
	Stages           int
	FailedCalls      int
	PromptTokens     int
	CompletionTokens int
	CachedTokens     int
	ReasoningTokens  int
	TotalTokens      int
	LatencyMS        int64
}

type TokenUsageGroup struct {
	Name string
	TokenUsageAggregate
}

type TokenUsageBucket struct {
	Start time.Time
	TokenUsageAggregate
}

// TokenUsageReportData contains the SQL-side aggregation needed by the LLM
// usage API. Recent rows and filter options stay separate so a page request
// never needs to materialize the entire reporting window.
type TokenUsageReportData struct {
	Total                  int
	Page                   int
	PageSize               int
	Pages                  int
	Summary                TokenUsageAggregate
	ByModel                []TokenUsageGroup
	ByStage                []TokenUsageGroup
	ByAnalysisType         []TokenUsageGroup
	ByDirection            []TokenUsageGroup
	Trend                  []TokenUsageBucket
	Recent                 []securityaudit.TokenUsage
	AvailableModels        []string
	AvailableStages        []string
	AvailableAnalysisTypes []string
	AvailableDirections    []string
}

func (s *Store) SaveSecurityAudit(result securityaudit.AuditResult) error {
	return s.SaveSecurityAudits([]securityaudit.AuditResult{result})
}

// SaveSecurityAudits persists a bounded audit batch in one transaction. The
// security statistics revision is advanced once per batch instead of once per
// result, avoiding write amplification during gateway bursts.
func (s *Store) SaveSecurityAudits(results []securityaudit.AuditResult) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if len(results) == 0 {
		return nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	objectCache := make(map[string]bool)
	for index := range results {
		if err := s.saveSecurityAuditTxMode(transaction, &results[index], true, objectCache); err != nil {
			return fmt.Errorf("persist security audit %q: %w", results[index].ID, err)
		}
	}
	if err := bumpStatRevision(transaction, securityStatsScope); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return err
	}
	s.rememberContentHashes(objectCache)
	return nil
}

func (s *Store) saveSecurityAuditTx(
	transaction *platformTx,
	result *securityaudit.AuditResult,
) error {
	return s.saveSecurityAuditTxMode(transaction, result, true, nil)
}

func (s *Store) saveSecurityAuditTxMode(
	transaction *platformTx,
	result *securityaudit.AuditResult,
	emitAlert bool,
	objectCache map[string]bool,
) error {
	if result == nil {
		return errors.New("security audit result is required")
	}
	if result.ID == "" || result.ChatSessionID == "" {
		return errors.New("security audit ID and chat session are required")
	}
	if result.AuditedAt.IsZero() {
		result.AuditedAt = time.Now().UTC()
	}
	result.EnsureAlertIdentity()
	conversationCount, latestMessageAt, latestPrompt, latestResponse := auditConversationSummary(*result)
	projected, err := projectAuditContentForStorage(s, transaction, *result, objectCache)
	if err != nil {
		return fmt.Errorf("store content-addressed audit evidence: %w", err)
	}
	payload, err := json.Marshal(projected)
	if err != nil {
		return err
	}
	categories, err := json.Marshal(auditSummaryCategories(*result))
	if err != nil {
		return err
	}
	coverageReasonList := result.CoverageReasons
	if coverageReasonList == nil {
		coverageReasonList = []string{}
	}
	coverageReasons, err := json.Marshal(coverageReasonList)
	if err != nil {
		return err
	}
	evidencePreview := ""
	if len(result.Evidence) > 0 {
		evidencePreview = strings.TrimSpace(result.Evidence[0].Text)
	}
	latestPromptHash, err := s.saveContentObject(transaction, latestPrompt, objectCache)
	if err != nil {
		return err
	}
	latestResponseHash, err := s.saveContentObject(transaction, latestResponse, objectCache)
	if err != nil {
		return err
	}
	evidencePreviewHash, err := s.saveContentObject(transaction, evidencePreview, objectCache)
	if err != nil {
		return err
	}
	// Plaintext summary columns stay empty. The hashes point to encrypted
	// content-addressed objects and are hydrated only on an authorized read.
	latestPrompt = ""
	latestResponse = ""
	evidencePreview = ""
	if _, err := transaction.Exec(
		`INSERT INTO security_audit_results(
			audit_id, storage_version, job_id, analysis_unit_id, analysis_trace_id,
			flow_id, chat_session_id, terminal_id, app_id,
			agent_type, domain, direction, risk_level, action, passed, reason,
			decision_action, decision_source, enforcement_mode, enforcement_status, enforcement_target,
			error, latency_ms, audited_at, categories_json, conversation_count,
			normalized_conversation_scope,
			latest_message_at, latest_prompt, latest_response, evidence_preview,
			latest_prompt_hash, latest_response_hash, evidence_preview_hash,
			model_call_count, billable_model_call_count, model_budget_exceeded,
			reaudit_of, superseded_by,
			coverage_status, input_mode, coverage_reasons_json, history_summary_used, source_message_count,
			incremental_overlap_count, analyzed_message_count,
			total_message_count, payload
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(audit_id) DO UPDATE SET
			storage_version=excluded.storage_version,
			job_id=excluded.job_id,
			analysis_unit_id=excluded.analysis_unit_id,
			analysis_trace_id=excluded.analysis_trace_id,
			flow_id=excluded.flow_id,
			chat_session_id=excluded.chat_session_id,
			terminal_id=excluded.terminal_id,
			app_id=excluded.app_id,
			agent_type=excluded.agent_type,
			domain=excluded.domain,
			direction=excluded.direction,
			risk_level=excluded.risk_level,
			action=excluded.action,
			passed=excluded.passed,
			decision_action=excluded.decision_action,
			decision_source=excluded.decision_source,
			enforcement_mode=excluded.enforcement_mode,
			enforcement_status=excluded.enforcement_status,
			enforcement_target=excluded.enforcement_target,
			reason=excluded.reason,
			error=excluded.error,
			latency_ms=excluded.latency_ms,
			audited_at=excluded.audited_at,
			categories_json=excluded.categories_json,
			conversation_count=excluded.conversation_count,
			normalized_conversation_scope=excluded.normalized_conversation_scope,
			latest_message_at=excluded.latest_message_at,
			latest_prompt=excluded.latest_prompt,
			latest_response=excluded.latest_response,
			evidence_preview=excluded.evidence_preview,
			latest_prompt_hash=excluded.latest_prompt_hash,
			latest_response_hash=excluded.latest_response_hash,
			evidence_preview_hash=excluded.evidence_preview_hash,
			model_call_count=excluded.model_call_count,
			billable_model_call_count=excluded.billable_model_call_count,
			model_budget_exceeded=excluded.model_budget_exceeded,
			reaudit_of=excluded.reaudit_of,
			coverage_status=excluded.coverage_status,
			input_mode=excluded.input_mode,
			coverage_reasons_json=excluded.coverage_reasons_json,
			history_summary_used=excluded.history_summary_used,
			source_message_count=excluded.source_message_count,
			incremental_overlap_count=excluded.incremental_overlap_count,
			analyzed_message_count=excluded.analyzed_message_count,
			total_message_count=excluded.total_message_count,
			payload=excluded.payload`,
		result.ID, projected.StorageVersion, result.JobID, result.AnalysisUnitID,
		result.AnalysisTraceID, result.FlowID, result.ChatSessionID, result.TerminalID,
		result.AppID, result.AgentType, result.Domain, result.Direction,
		result.RiskLevel, result.Action, result.Passed,
		safePostgresText(result.Reason),
		safePostgresText(result.DecisionAction), safePostgresText(result.DecisionSource),
		safePostgresText(result.EnforcementMode),
		safePostgresText(result.EnforcementStatus), safePostgresText(result.EnforcementTarget),
		safePostgresText(result.Error),
		result.LatencyMS, result.AuditedAt.UTC().Format(time.RFC3339Nano),
		string(categories), conversationCount, safePostgresText(result.NormalizedConversationScope), nullableTime(latestMessageAt),
		safePostgresText(latestPrompt), safePostgresText(latestResponse),
		safePostgresText(evidencePreview), safePostgresText(latestPromptHash),
		safePostgresText(latestResponseHash), safePostgresText(evidencePreviewHash),
		result.ModelCallCount, result.BillableModelCallCount, result.ModelBudgetExceeded,
		safePostgresText(result.ReauditOf), "",
		safePostgresText(result.CoverageStatus), safePostgresText(result.InputMode),
		safePostgresText(string(coverageReasons)),
		result.HistorySummaryUsed,
		result.SourceMessageCount, result.IncrementalOverlapCount,
		result.AnalyzedMessageCount, result.TotalMessageCount,
		payload,
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		UPDATE security_audit_results
		SET semantic_probe_count=?, semantic_candidate_count=?,
			semantic_hit_count=?, semantic_direct_allow_count=?,
			semantic_direct_alert_count=?, semantic_fallback_count=?,
			model_calls_saved=?, semantic_total_ms=?
		WHERE audit_id=?`,
		result.SemanticProbeCount, result.SemanticCandidateCount,
		result.SemanticHitCount, result.SemanticDirectAllowCount,
		result.SemanticDirectAlertCount, result.SemanticFallbackCount,
		result.ModelCallsSaved, result.SemanticTotalMS,
		result.ID,
	); err != nil {
		return err
	}
	if result.ReauditOf != "" && result.Error == "" &&
		!strings.EqualFold(strings.TrimSpace(result.CoverageStatus), "partial") {
		if _, err := transaction.Exec(
			`UPDATE security_audit_results
			 SET superseded_by=?
			 WHERE audit_id=? AND superseded_by=''`,
			result.ID, result.ReauditOf,
		); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(
		`DELETE FROM security_audit_evidence WHERE audit_id=?`,
		result.ID,
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(
		`DELETE FROM security_audit_finding_evidence_refs WHERE audit_id=?`,
		result.ID,
	); err != nil {
		return err
	}
	for index, evidence := range projected.Evidence {
		signals, err := json.Marshal(evidence.Signals)
		if err != nil {
			return err
		}
		facts, err := json.Marshal(evidence.Facts)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO security_audit_evidence(
				audit_id, evidence_index, segment_id, message_id, tool_use_id,
				role, event, tool_name, source_kind, rule_id, risk_level,
				evidence_start, evidence_end, evidence_hash, content_hash,
				signals_json, facts_json, text
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			result.ID, index,
			safePostgresText(evidence.SegmentID), safePostgresText(evidence.MessageID),
			safePostgresText(evidence.ToolUseID), safePostgresText(evidence.Role),
			safePostgresText(evidence.Event), safePostgresText(evidence.ToolName),
			safePostgresText(evidence.SourceKind), safePostgresText(evidence.RuleID),
			safePostgresText(evidence.RiskLevel), evidence.Start, evidence.End,
			safePostgresText(evidence.EvidenceHash), safePostgresText(evidence.ContentHash),
			safePostgresText(string(signals)), safePostgresText(string(facts)),
			safePostgresText(evidence.Text),
		); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(
		`DELETE FROM security_audit_messages WHERE audit_id=?`,
		result.ID,
	); err != nil {
		return err
	}
	if err := insertSecurityAuditMessagesTx(
		transaction, result.ID, projected.Conversation,
	); err != nil {
		return err
	}
	for findingIndex, finding := range projected.Findings {
		for refIndex, ref := range finding.EvidenceRefs {
			if _, err := transaction.Exec(
				`INSERT INTO security_audit_finding_evidence_refs(
					audit_id, finding_index, ref_index, message_id, tool_use_id,
					source_kind, evidence_start, evidence_end, evidence_hash, quote_hash
				) VALUES(?,?,?,?,?,?,?,?,?,?)`,
				result.ID, findingIndex, refIndex,
				safePostgresText(ref.MessageID), safePostgresText(ref.ToolUseID),
				safePostgresText(ref.SourceKind), ref.Start, ref.End,
				safePostgresText(ref.EvidenceHash), safePostgresText(ref.QuoteHash),
			); err != nil {
				return err
			}
		}
	}
	if emitAlert {
		if err := saveSecurityAlertEventTx(transaction, result); err != nil {
			return err
		}
	}
	return nil
}

func insertSecurityAuditMessagesTx(
	tx *platformTx,
	auditID string,
	messages []securityaudit.Message,
) error {
	const columns = 8
	const chunkSize = 200
	for offset := 0; offset < len(messages); offset += chunkSize {
		end := min(offset+chunkSize, len(messages))
		values := strings.TrimRight(strings.Repeat("(?,?,?,?,?,?,?,?),", end-offset), ",")
		args := make([]any, 0, (end-offset)*columns)
		for index := offset; index < end; index++ {
			message := messages[index]
			args = append(args,
				auditID, index, safePostgresText(message.Role),
				safePostgresText(message.Content), safePostgresText(message.ContentHash),
				safePostgresText(message.Event), safePostgresText(message.ToolName),
				safePostgresText(message.ToolUseID),
			)
		}
		if _, err := tx.Exec(
			`INSERT INTO security_audit_messages(
				audit_id, message_index, role, content, content_hash,
				event, tool_name, tool_use_id
			) VALUES `+values,
			args...,
		); err != nil {
			return err
		}
	}
	return nil
}

func saveSecurityAlertEventTx(transaction *platformTx, result *securityaudit.AuditResult) error {
	if transaction == nil || result == nil || strings.TrimSpace(result.AlertID) == "" {
		return nil
	}
	categories, err := json.Marshal(auditSummaryCategories(*result))
	if err != nil {
		return err
	}
	rules, err := json.Marshal(result.MatchRuleIDs)
	if err != nil {
		return err
	}
	factIDs := make([]string, 0)
	decisionIDs := []string{}
	if result.DecisionID != "" {
		decisionIDs = append(decisionIDs, result.DecisionID)
	}
	evidenceRefs := make([]string, 0, len(result.Evidence))
	seenEvidence := make(map[string]bool)
	for _, evidence := range result.Evidence {
		segmentID := strings.TrimSpace(evidence.SegmentID)
		if segmentID != "" && !seenEvidence[segmentID] {
			seenEvidence[segmentID] = true
			evidenceRefs = append(evidenceRefs, segmentID)
		}
	}
	factsJSON, err := json.Marshal(factIDs)
	if err != nil {
		return err
	}
	decisionsJSON, err := json.Marshal(decisionIDs)
	if err != nil {
		return err
	}
	evidenceJSON, err := json.Marshal(evidenceRefs)
	if err != nil {
		return err
	}
	seenAt := result.AuditedAt.UTC()
	dueAt := DefaultAlertDueAt(result.RiskLevel, seenAt)
	incidentID := CanonicalIncidentID(
		result.ChatSessionID, result.TerminalID, auditSummaryCategories(*result), seenAt,
	)
	_, err = transaction.Exec(
		`INSERT INTO security_alert_events(
			alert_id, fingerprint, source, chat_session_id, terminal_id,
			first_seen_at, last_seen_at, occurrence_count, risk_level,
			decision_action, status, sla_due_at, latest_decision_id, latest_enforcement_id,
			categories_json, rule_ids_json, fact_ids_json, decision_ids_json,
			evidence_refs_json, policy_version, canonical_incident_id, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,'new',?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(alert_id) DO UPDATE SET
			last_seen_at=GREATEST(security_alert_events.last_seen_at,excluded.last_seen_at),
			occurrence_count=security_alert_events.occurrence_count+1,
			risk_level=excluded.risk_level,
			decision_action=excluded.decision_action,
			latest_decision_id=excluded.latest_decision_id,
			latest_enforcement_id=excluded.latest_enforcement_id,
			categories_json=excluded.categories_json,
			rule_ids_json=(
				SELECT COALESCE(jsonb_agg(DISTINCT value),'[]'::jsonb)::text
				FROM jsonb_array_elements_text(
					security_alert_events.rule_ids_json::jsonb || excluded.rule_ids_json::jsonb
				)
			),
			fact_ids_json=(
				SELECT COALESCE(jsonb_agg(DISTINCT value),'[]'::jsonb)::text
				FROM jsonb_array_elements_text(
					security_alert_events.fact_ids_json::jsonb || excluded.fact_ids_json::jsonb
				)
			),
			decision_ids_json=(
				SELECT COALESCE(jsonb_agg(DISTINCT value),'[]'::jsonb)::text
				FROM jsonb_array_elements_text(
					security_alert_events.decision_ids_json::jsonb || excluded.decision_ids_json::jsonb
				)
			),
			evidence_refs_json=(
				SELECT COALESCE(jsonb_agg(DISTINCT value),'[]'::jsonb)::text
				FROM jsonb_array_elements_text(
					security_alert_events.evidence_refs_json::jsonb || excluded.evidence_refs_json::jsonb
				)
			),
			policy_version=excluded.policy_version,
			canonical_incident_id=excluded.canonical_incident_id,
			updated_at=excluded.updated_at`,
		result.AlertID, result.AlertFingerprint, safePostgresText(result.DecisionSource),
		safePostgresText(result.ChatSessionID), safePostgresText(result.TerminalID),
		seenAt, seenAt, int64(1), safePostgresText(result.RiskLevel),
		safePostgresText(result.DecisionAction), dueAt, safePostgresText(result.DecisionID),
		safePostgresText(result.EnforcementID), safePostgresText(string(categories)),
		safePostgresText(string(rules)), safePostgresText(string(factsJSON)),
		safePostgresText(string(decisionsJSON)), safePostgresText(string(evidenceJSON)),
		safePostgresText(result.PolicyVersion), incidentID, seenAt, seenAt,
	)
	return err
}

func safePostgresText(value string) string {
	if strings.IndexByte(value, 0) >= 0 {
		value = strings.ReplaceAll(value, "\x00", "")
	}
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "\uFFFD")
	}
	return value
}

func auditConversationSummary(result securityaudit.AuditResult) (int, time.Time, string, string) {
	count := len(result.Conversation)
	latestMessageAt := result.LatestMessageAt
	if latestMessageAt.IsZero() && count > 0 &&
		!strings.EqualFold(strings.TrimSpace(result.CoverageStatus), "skipped") {
		latestMessageAt = result.AuditedAt
	}
	latestPrompt := strings.TrimSpace(result.LatestPrompt)
	latestResponse := strings.TrimSpace(result.LatestResponse)
	if count == 0 {
		return count, latestMessageAt, latestPrompt, latestResponse
	}
	for index := len(result.Conversation) - 1; index >= 0; index-- {
		message := result.Conversation[index]
		content := strings.TrimSpace(securityaudit.SanitizeNormalizedText(message.Content))
		if content == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "user":
			if latestPrompt == "" {
				latestPrompt = content
			}
		case "assistant":
			if latestResponse == "" {
				latestResponse = content
			}
		}
		if latestPrompt != "" && latestResponse != "" {
			break
		}
	}
	return count, latestMessageAt, latestPrompt, latestResponse
}

func auditSummaryCategories(result securityaudit.AuditResult) []string {
	categories := append([]string{}, result.Categories...)
	seen := make(map[string]bool, len(categories))
	for _, category := range categories {
		seen[category] = true
	}
	for _, finding := range result.Findings {
		category := strings.TrimSpace(finding.Category)
		if category != "" && !seen[category] {
			categories = append(categories, category)
			seen[category] = true
		}
	}
	return categories
}

func (s *Store) SaveTokenUsage(usage securityaudit.TokenUsage) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if usage.RecordedAt.IsZero() {
		usage.RecordedAt = time.Now().UTC()
	}
	if strings.TrimSpace(usage.AnalysisType) == "" {
		switch {
		case usage.Direction == "sandbox" || usage.SessionID == "sandbox-analysis":
			usage.AnalysisType = securityaudit.AnalysisTypeVirtualSandbox
		case usage.Direction == "request" || usage.Direction == "response" || usage.Direction == "turn":
			usage.AnalysisType = securityaudit.AnalysisTypeAIMessageAudit
		case usage.Direction == "settings" || usage.Stage == "guidance_review":
			usage.AnalysisType = securityaudit.AnalysisTypeSettings
		case usage.Direction == "skill_scan" || usage.Stage == "skill_scan":
			usage.AnalysisType = securityaudit.AnalysisTypeSkillScan
		default:
			usage.AnalysisType = securityaudit.AnalysisTypeOther
		}
	}
	if strings.TrimSpace(usage.ChatSessionID) == "" &&
		(usage.AnalysisType == securityaudit.AnalysisTypeAIMessageAudit ||
			usage.AnalysisType == "ai_message_summary" ||
			usage.AnalysisType == securityaudit.AnalysisTypeSettings) {
		usage.ChatSessionID = usage.SessionID
	}
	if usage.AnalysisType == securityaudit.AnalysisTypeVirtualSandbox ||
		usage.AnalysisType == securityaudit.AnalysisTypeThreatHunting ||
		usage.AnalysisType == securityaudit.AnalysisTypeAlertTrace {
		if strings.TrimSpace(usage.RunID) == "" {
			usage.RunID = usage.SessionID
		}
		if strings.TrimSpace(usage.CallGroupID) == "" {
			usage.CallGroupID = usage.SessionID
		}
	}
	if _, err := s.db.Exec(
		`INSERT INTO llm_token_usage(
			recorded_at, session_id, chat_session_id, run_id, call_group_id,
			analysis_type, direction, stage, model,
			prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens,
			total_tokens, latency_ms, status_code, success
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		usage.RecordedAt.UTC().Format(time.RFC3339Nano),
		usage.SessionID, usage.ChatSessionID, usage.RunID, usage.CallGroupID,
		usage.AnalysisType, usage.Direction, usage.Stage, usage.Model,
		usage.PromptTokens, usage.CompletionTokens, usage.CachedTokens, usage.ReasoningTokens,
		usage.TotalTokens, usage.LatencyMS, usage.StatusCode, usage.Success,
	); err != nil {
		return err
	}
	return nil
}

func (s *Store) LoadTokenUsageSince(since time.Time, limit int) ([]securityaudit.TokenUsage, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	rows, err := s.db.Query(
		`SELECT usage_id, recorded_at, session_id, chat_session_id, run_id, call_group_id,
			analysis_type, direction, stage, model,
			prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens,
			total_tokens, latency_ms, status_code, success
		 FROM llm_token_usage WHERE recorded_at >= ? ORDER BY recorded_at DESC LIMIT ?`,
		since.UTC().Format(time.RFC3339Nano), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	usage := make([]securityaudit.TokenUsage, 0)
	for rows.Next() {
		var item securityaudit.TokenUsage
		if err := rows.Scan(
			&item.ID, &item.RecordedAt, &item.SessionID, &item.ChatSessionID,
			&item.RunID, &item.CallGroupID, &item.AnalysisType,
			&item.Direction, &item.Stage, &item.Model,
			&item.PromptTokens, &item.CompletionTokens, &item.CachedTokens, &item.ReasoningTokens,
			&item.TotalTokens, &item.LatencyMS, &item.StatusCode, &item.Success,
		); err != nil {
			return nil, err
		}
		usage = append(usage, item)
	}
	return usage, rows.Err()
}

// LoadTokenUsageReport computes the LLM usage dashboard in PostgreSQL. The
// previous read path loaded 50,000 raw rows and filtered them in Go; that made
// request latency grow with the reporting window even when only one page was
// requested.
func (s *Store) LoadTokenUsageReport(filter TokenUsageFilter, bucketSize time.Duration) (TokenUsageReportData, error) {
	if s == nil || s.db == nil {
		return TokenUsageReportData{}, errors.New("platform store is closed")
	}
	if filter.Since.IsZero() {
		filter.Since = time.Now().UTC().Add(-24 * time.Hour)
	}
	if filter.Until.IsZero() {
		filter.Until = time.Now().UTC()
	}
	if filter.Limit <= 0 {
		filter.Limit = 20
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	if bucketSize <= 0 {
		bucketSize = time.Hour
	}
	from, args := tokenUsageAggregateFrom(filter)
	data := TokenUsageReportData{}
	summary, err := s.sumTokenUsage(from, args)
	if err != nil {
		return TokenUsageReportData{}, err
	}
	data.Summary = summary
	data.Total = summary.Calls
	for _, group := range []struct {
		column string
		target *[]TokenUsageGroup
	}{
		{"model", &data.ByModel},
		{"stage", &data.ByStage},
		{"analysis_type", &data.ByAnalysisType},
		{"direction", &data.ByDirection},
	} {
		groups, err := s.tokenUsageGroups(from, args, group.column)
		if err != nil {
			return TokenUsageReportData{}, err
		}
		*group.target = groups
	}
	trend, err := s.tokenUsageTrend(filter, bucketSize, from, args)
	if err != nil {
		return TokenUsageReportData{}, err
	}
	data.Trend = trend
	data.PageSize = filter.Limit
	data.Pages = (data.Total + filter.Limit - 1) / filter.Limit
	data.Page = filter.Offset/filter.Limit + 1
	if data.Pages > 0 && data.Page > data.Pages {
		data.Page = data.Pages
		filter.Offset = (data.Page - 1) * filter.Limit
	}
	pageWhere, pageArgs := tokenUsageWhere(filter, true)
	pageArgs = append(pageArgs, filter.Limit, filter.Offset)
	rows, err := s.db.Query(`
		SELECT usage_id, recorded_at, session_id, chat_session_id, run_id, call_group_id,
			analysis_type, direction, stage, model,
			prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens,
			total_tokens, latency_ms, status_code, success
		FROM llm_token_usage`+pageWhere+`
		ORDER BY recorded_at DESC, usage_id DESC LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return TokenUsageReportData{}, fmt.Errorf("load recent token usage: %w", err)
	}
	defer rows.Close()
	data.Recent = make([]securityaudit.TokenUsage, 0, min(filter.Limit, 100))
	for rows.Next() {
		var item securityaudit.TokenUsage
		if err := rows.Scan(
			&item.ID, &item.RecordedAt, &item.SessionID, &item.ChatSessionID,
			&item.RunID, &item.CallGroupID, &item.AnalysisType,
			&item.Direction, &item.Stage, &item.Model,
			&item.PromptTokens, &item.CompletionTokens, &item.CachedTokens, &item.ReasoningTokens,
			&item.TotalTokens, &item.LatencyMS, &item.StatusCode, &item.Success,
		); err != nil {
			return TokenUsageReportData{}, err
		}
		data.Recent = append(data.Recent, item)
	}
	if err := rows.Err(); err != nil {
		return TokenUsageReportData{}, err
	}
	optionsFrom, optionsArgs := tokenUsageAggregateFrom(TokenUsageFilter{
		Since: filter.Since, Until: filter.Until,
	})
	for _, option := range []struct {
		column string
		target *[]string
	}{
		{"model", &data.AvailableModels},
		{"stage", &data.AvailableStages},
		{"analysis_type", &data.AvailableAnalysisTypes},
		{"direction", &data.AvailableDirections},
	} {
		values, err := s.tokenUsageDistinct(optionsFrom, optionsArgs, option.column)
		if err != nil {
			return TokenUsageReportData{}, err
		}
		*option.target = values
	}
	return data, nil
}

// TokenUsageSummary returns only the dashboard totals for a bounded window.
// Overview aggregation uses this path so it does not materialize model/stage
// groups, trends, recent rows, and filter options just to render four KPIs.
func (s *Store) TokenUsageSummary(filter TokenUsageFilter) (TokenUsageAggregate, error) {
	if s == nil || s.db == nil {
		return TokenUsageAggregate{}, errors.New("platform store is closed")
	}
	if filter.Since.IsZero() {
		filter.Since = time.Now().UTC().Add(-24 * time.Hour)
	}
	if filter.Until.IsZero() {
		filter.Until = time.Now().UTC()
	}
	from, args := tokenUsageAggregateFrom(filter)
	return s.sumTokenUsage(from, args)
}

func (s *Store) sumTokenUsage(from string, args []any) (TokenUsageAggregate, error) {
	var summary TokenUsageAggregate
	if err := s.db.QueryRow(`
		SELECT COALESCE(SUM(calls), 0),
			COUNT(DISTINCT NULLIF(trim(session_key), '')),
			COUNT(DISTINCT NULLIF(trim(stage), '')),
			COALESCE(SUM(CASE WHEN NOT success THEN calls ELSE 0 END), 0),
			COALESCE(SUM(prompt_tokens), 0),
			COALESCE(SUM(completion_tokens), 0),
			COALESCE(SUM(cached_tokens), 0),
			COALESCE(SUM(reasoning_tokens), 0),
			COALESCE(SUM(total_tokens), 0),
			COALESCE(SUM(latency_ms), 0)
		FROM `+from, args...,
	).Scan(
		&summary.Calls, &summary.Sessions, &summary.Stages, &summary.FailedCalls, &summary.PromptTokens,
		&summary.CompletionTokens, &summary.CachedTokens,
		&summary.ReasoningTokens, &summary.TotalTokens, &summary.LatencyMS,
	); err != nil {
		return TokenUsageAggregate{}, fmt.Errorf("summarize token usage: %w", err)
	}
	return summary, nil
}

func (s *Store) tokenUsageGroups(from string, args []any, column string) ([]TokenUsageGroup, error) {
	if column != "model" && column != "stage" && column != "analysis_type" && column != "direction" {
		return nil, errors.New("unsupported token usage grouping")
	}
	rows, err := s.db.Query(`
		SELECT COALESCE(NULLIF(`+column+`, ''), 'unknown'),
			COALESCE(SUM(calls), 0),
			COALESCE(SUM(CASE WHEN NOT success THEN calls ELSE 0 END), 0),
			COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
			COALESCE(SUM(cached_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
			COALESCE(SUM(total_tokens), 0), COALESCE(SUM(latency_ms), 0)
		FROM `+from+`
			GROUP BY 1 ORDER BY SUM(total_tokens) DESC, SUM(calls) DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("group token usage by %s: %w", column, err)
	}
	defer rows.Close()
	result := make([]TokenUsageGroup, 0, 16)
	for rows.Next() {
		var item TokenUsageGroup
		if err := rows.Scan(
			&item.Name, &item.Calls, &item.FailedCalls, &item.PromptTokens,
			&item.CompletionTokens, &item.CachedTokens, &item.ReasoningTokens,
			&item.TotalTokens, &item.LatencyMS,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) tokenUsageTrend(filter TokenUsageFilter, bucketSize time.Duration, from string, args []any) ([]TokenUsageBucket, error) {
	seconds := int64(bucketSize / time.Second)
	if seconds <= 0 {
		seconds = 3600
	}
	rows, err := s.db.Query(`
		SELECT to_timestamp(floor(extract(epoch FROM recorded_at) / ?) * ?),
			COALESCE(SUM(calls), 0),
			COALESCE(SUM(CASE WHEN NOT success THEN calls ELSE 0 END), 0),
			COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
			COALESCE(SUM(cached_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
			COALESCE(SUM(total_tokens), 0)
		FROM `+from+`
		GROUP BY 1 ORDER BY 1`, append([]any{seconds, seconds}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("trend token usage: %w", err)
	}
	defer rows.Close()
	values := make(map[int64]TokenUsageBucket)
	for rows.Next() {
		var bucket TokenUsageBucket
		if err := rows.Scan(
			&bucket.Start, &bucket.Calls, &bucket.FailedCalls, &bucket.PromptTokens,
			&bucket.CompletionTokens, &bucket.CachedTokens, &bucket.ReasoningTokens,
			&bucket.TotalTokens,
		); err != nil {
			return nil, err
		}
		values[bucket.Start.Unix()] = bucket
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	start := filter.Since.UTC().Truncate(bucketSize)
	until := filter.Until.UTC()
	count := int(until.Sub(start)/bucketSize) + 1
	result := make([]TokenUsageBucket, 0, count)
	for index := 0; index < count; index++ {
		current := start.Add(time.Duration(index) * bucketSize)
		bucket := values[current.Unix()]
		bucket.Start = current
		result = append(result, bucket)
	}
	return result, nil
}

func (s *Store) tokenUsageDistinct(from string, args []any, column string) ([]string, error) {
	if column != "model" && column != "stage" && column != "analysis_type" && column != "direction" {
		return nil, errors.New("unsupported token usage option")
	}
	rows, err := s.db.Query(`
		SELECT DISTINCT trim(`+column+`) FROM `+from+`
		AND trim(`+column+`) != '' ORDER BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("list token usage %s options: %w", column, err)
	}
	defer rows.Close()
	result := make([]string, 0, 8)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func tokenUsageWhere(filter TokenUsageFilter, includeUpperBound bool) (string, []any) {
	where := ` WHERE recorded_at >= ?`
	args := []any{filter.Since.UTC()}
	if includeUpperBound && !filter.Until.IsZero() {
		where += ` AND recorded_at <= ?`
		args = append(args, filter.Until.UTC())
	}
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		where += ` AND lower(session_id::text || ' ' || chat_session_id::text || ' ' || run_id::text || ' ' || call_group_id::text || ' ' || analysis_type::text || ' ' || direction::text || ' ' || stage::text || ' ' || model::text) LIKE ?`
		args = append(args, "%"+query+"%")
	}
	if model := strings.ToLower(strings.TrimSpace(filter.Model)); model != "" {
		where += ` AND lower(model)=?`
		args = append(args, model)
	}
	if stage := strings.ToLower(strings.TrimSpace(filter.Stage)); stage != "" {
		where += ` AND lower(stage)=?`
		args = append(args, stage)
	}
	if analysisType := strings.ToLower(strings.TrimSpace(filter.AnalysisType)); analysisType != "" {
		where += ` AND lower(analysis_type)=?`
		args = append(args, analysisType)
	}
	if direction := strings.ToLower(strings.TrimSpace(filter.Direction)); direction != "" {
		where += ` AND lower(direction)=?`
		args = append(args, direction)
	}
	if filter.Success != nil {
		where += ` AND success=?`
		args = append(args, *filter.Success)
	}
	return where, args
}

// tokenUsageAggregateFrom combines complete hourly buckets with call-level
// boundary rows. Hourly rollups are efficient, but a bucket cannot be clipped:
// using the whole bucket at either edge would include calls outside the exact
// reporting window.
func tokenUsageAggregateFrom(filter TokenUsageFilter) (string, []any) {
	source, args := tokenUsageAggregateSource(filter)
	where, filterArgs := tokenUsageAggregateWhere(filter)
	args = append(args, filterArgs...)
	return source + "\n" + where, args
}

func tokenUsageAggregateSource(filter TokenUsageFilter) (string, []any) {
	since := filter.Since.UTC()
	until := filter.Until.UTC()
	fullStart := ceilTokenUsageHour(since)
	fullEnd := until.Truncate(time.Hour)
	source := `(
		SELECT bucket_start AS recorded_at, session_key, model, stage, analysis_type,
			direction, success, calls, prompt_tokens, completion_tokens, cached_tokens,
			reasoning_tokens, total_tokens, latency_ms
		FROM llm_token_usage_hourly_metrics
		WHERE bucket_start >= ? AND bucket_start < ?
		UNION ALL
		SELECT recorded_at,
			trim(COALESCE(NULLIF(chat_session_id, ''), session_id)),
			model, stage, analysis_type, direction, success, 1,
			prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens,
			total_tokens, latency_ms
		FROM llm_token_usage
		WHERE recorded_at >= ? AND recorded_at <= ?
		  AND (recorded_at < ? OR recorded_at >= ?)
	) AS usage`
	return source, []any{
		fullStart, fullEnd,
		since, until, fullStart, fullEnd,
	}
}

func ceilTokenUsageHour(value time.Time) time.Time {
	value = value.UTC()
	truncated := value.Truncate(time.Hour)
	if truncated.Equal(value) {
		return truncated
	}
	return truncated.Add(time.Hour)
}

// tokenUsageAggregateWhere applies non-time filters to the exact aggregate
// source. Session text search uses the normalized session identity.
func tokenUsageAggregateWhere(filter TokenUsageFilter) (string, []any) {
	where := ` WHERE 1=1`
	args := make([]any, 0, 6)
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		where += ` AND lower(session_key::text || ' ' || analysis_type::text || ' ' ||
			direction::text || ' ' || stage::text || ' ' || model::text) LIKE ?`
		args = append(args, "%"+query+"%")
	}
	if model := strings.ToLower(strings.TrimSpace(filter.Model)); model != "" {
		where += ` AND lower(model)=?`
		args = append(args, model)
	}
	if stage := strings.ToLower(strings.TrimSpace(filter.Stage)); stage != "" {
		where += ` AND lower(stage)=?`
		args = append(args, stage)
	}
	if analysisType := strings.ToLower(strings.TrimSpace(filter.AnalysisType)); analysisType != "" {
		where += ` AND lower(analysis_type)=?`
		args = append(args, analysisType)
	}
	if direction := strings.ToLower(strings.TrimSpace(filter.Direction)); direction != "" {
		where += ` AND lower(direction)=?`
		args = append(args, direction)
	}
	if filter.Success != nil {
		where += ` AND success=?`
		args = append(args, *filter.Success)
	}
	return where, args
}

func (s *Store) LoadSecurityAudits(sessionID string, limit int) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	query := `SELECT payload FROM security_audit_results WHERE superseded_by=''`
	args := []any{}
	if sessionID != "" {
		query += ` AND chat_session_id=?`
		args = append(args, sessionID)
	}
	query += ` ORDER BY audited_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]securityaudit.AuditResult, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var result securityaudit.AuditResult
		if err := json.Unmarshal(payload, &result); err == nil {
			results = append(results, result)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.hydrateAuditResults(results); err != nil {
		return nil, err
	}
	return results, nil
}

// LoadSecurityAuditSnapshots returns a bounded set of the newest complete
// conversation snapshots. Every LLM Guard turn persists the full normalized
// conversation, so loading a long session's complete audit history decodes the
// same messages hundreds of times. The newest snapshot already represents the
// full conversation; a few extra rows provide a safe fallback when the latest
// audit failed or has no conversation body.
func (s *Store) LoadSecurityAuditSnapshots(
	sessionID string,
	limit int,
) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 16 {
		limit = 8
	}
	rows, err := s.db.Query(
		`SELECT payload FROM security_audit_results
		 WHERE chat_session_id=? AND superseded_by=''
		 ORDER BY audited_at DESC LIMIT ?`,
		sessionID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]securityaudit.AuditResult, 0, limit)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var result securityaudit.AuditResult
		if err := json.Unmarshal(payload, &result); err != nil {
			continue
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.hydrateAuditResults(results); err != nil {
		return nil, err
	}
	return results, nil
}

// LoadSecurityAuditSnapshotsNear retrieves complete audit snapshots around the
// time a semantic cache entry was learned. The Qdrant point does not carry the
// originating audit ID, but the cache write follows its source audit closely.
// The indexed session/time window avoids decoding hundreds of repeated full
// conversation payloads merely to locate one source message set.
func (s *Store) LoadSecurityAuditSnapshotsNear(
	sessionID string,
	at time.Time,
	limit int,
) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || at.IsZero() {
		return nil, nil
	}
	if limit <= 0 || limit > 16 {
		limit = 8
	}
	from := at.Add(-5 * time.Minute).UTC()
	to := at.Add(1 * time.Minute).UTC()
	rows, err := s.db.Query(
		`SELECT payload FROM security_audit_results
		 WHERE chat_session_id=? AND superseded_by=''
		   AND audited_at BETWEEN ? AND ?
		 ORDER BY abs(extract(epoch FROM (audited_at - ?))) ASC
		 LIMIT ?`,
		sessionID, from, to, at.UTC(), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]securityaudit.AuditResult, 0, limit)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var result securityaudit.AuditResult
		if err := json.Unmarshal(payload, &result); err != nil {
			continue
		}
		if err := s.hydrateAuditContent(&result); err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, rows.Err()
}

// LoadSecurityAuditSummaries reads only list/dashboard fields. Audit payloads
// can contain tens of thousands of conversation messages, so browsing must not
// decode them.
func (s *Store) LoadSecurityAuditSummaries(sessionID string, limit int) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	query := `SELECT ` + securityAuditSummaryColumns + ` FROM security_audit_results WHERE superseded_by=''`
	args := []any{}
	if sessionID != "" {
		query += ` AND chat_session_id=?`
		args = append(args, sessionID)
	}
	query += ` ORDER BY audited_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]securityaudit.AuditResult, 0)
	results, err = s.scanSecurityAuditSummaries(rows, results)
	if err != nil {
		return nil, err
	}
	return results, rows.Err()
}

const securityAuditSummaryColumns = `audit_id, job_id, analysis_unit_id, analysis_trace_id,
	flow_id, chat_session_id, terminal_id, app_id, agent_type, domain, direction, risk_level, action,
	decision_action, decision_source, enforcement_mode, enforcement_status, enforcement_target, passed,
	reason, error, latency_ms, audited_at, categories_json, conversation_count,
	normalized_conversation_scope,
	latest_message_at, latest_prompt, latest_response, evidence_preview,
	latest_prompt_hash, latest_response_hash, evidence_preview_hash,
	model_call_count, billable_model_call_count, model_budget_exceeded,
	reaudit_of, superseded_by,
	coverage_status, input_mode, coverage_reasons_json, history_summary_used, source_message_count,
	incremental_overlap_count, analyzed_message_count, total_message_count,
	semantic_probe_count, semantic_candidate_count, semantic_hit_count,
	semantic_direct_allow_count, semantic_direct_alert_count,
	semantic_fallback_count, semantic_total_ms, model_calls_saved`

func (s *Store) scanSecurityAuditSummaries(rows *sql.Rows, results []securityaudit.AuditResult) ([]securityaudit.AuditResult, error) {
	for rows.Next() {
		var result securityaudit.AuditResult
		var categories, coverageReasons, evidencePreview string
		var latestPromptHash, latestResponseHash, evidencePreviewHash string
		var latestMessageAt sql.NullTime
		if err := rows.Scan(
			&result.ID, &result.JobID, &result.AnalysisUnitID, &result.AnalysisTraceID,
			&result.FlowID, &result.ChatSessionID,
			&result.TerminalID, &result.AppID, &result.AgentType, &result.Domain,
			&result.Direction, &result.RiskLevel, &result.Action,
			&result.DecisionAction, &result.DecisionSource, &result.EnforcementMode,
			&result.EnforcementStatus, &result.EnforcementTarget, &result.Passed,
			&result.Reason, &result.Error, &result.LatencyMS, &result.AuditedAt,
			&categories, &result.ConversationCount, &result.NormalizedConversationScope, &latestMessageAt,
			&result.LatestPrompt, &result.LatestResponse, &evidencePreview,
			&latestPromptHash, &latestResponseHash, &evidencePreviewHash,
			&result.ModelCallCount, &result.BillableModelCallCount,
			&result.ModelBudgetExceeded, &result.ReauditOf, &result.SupersededBy,
			&result.CoverageStatus, &result.InputMode,
			&coverageReasons, &result.HistorySummaryUsed, &result.SourceMessageCount,
			&result.IncrementalOverlapCount, &result.AnalyzedMessageCount,
			&result.TotalMessageCount,
			&result.SemanticProbeCount, &result.SemanticCandidateCount,
			&result.SemanticHitCount, &result.SemanticDirectAllowCount,
			&result.SemanticDirectAlertCount, &result.SemanticFallbackCount,
			&result.SemanticTotalMS, &result.ModelCallsSaved,
		); err != nil {
			return nil, err
		}
		if latestMessageAt.Valid {
			result.LatestMessageAt = latestMessageAt.Time.UTC()
		}
		_ = json.Unmarshal([]byte(categories), &result.Categories)
		_ = json.Unmarshal([]byte(coverageReasons), &result.CoverageReasons)
		result.Evidence = []securityaudit.Evidence{{
			Role: "user", Text: evidencePreview, ContentHash: evidencePreviewHash,
		}}
		result.AuditInputConversation = []securityaudit.Message{{ContentHash: latestPromptHash}}
		result.NormalizedConversation = []securityaudit.Message{{ContentHash: latestResponseHash}}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hashes := make([]string, 0, len(results)*3)
	for _, result := range results {
		hashes = append(hashes,
			result.AuditInputConversation[0].ContentHash,
			result.NormalizedConversation[0].ContentHash,
			result.Evidence[0].ContentHash,
		)
	}
	objects, err := s.loadContentObjects(hashes)
	if err != nil {
		return nil, err
	}
	for index := range results {
		item := &results[index]
		if item.LatestPrompt == "" {
			item.LatestPrompt = objects[item.AuditInputConversation[0].ContentHash]
		}
		if item.LatestResponse == "" {
			item.LatestResponse = objects[item.NormalizedConversation[0].ContentHash]
		}
		if item.Evidence[0].Text == "" {
			item.Evidence[0].Text = objects[item.Evidence[0].ContentHash]
		}
		item.AuditInputConversation = nil
		item.NormalizedConversation = nil
		if item.Evidence[0].Text == "" {
			item.Evidence = nil
		}
		normalizeLegacyOperationalFields(item)
	}
	return results, nil
}

func normalizeLegacyOperationalFields(result *securityaudit.AuditResult) {
	if result == nil {
		return
	}
	if result.DecisionAction == "" {
		result.DecisionAction = result.Action
	}
	if result.EnforcementMode == "" {
		result.EnforcementMode = "unknown"
	}
	if result.EnforcementStatus == "" {
		result.EnforcementStatus = "unknown"
	}
	if result.EnforcementTarget == "" {
		result.EnforcementTarget = "unknown"
	}
	if result.CoverageStatus == "" {
		result.CoverageStatus = "legacy_unverified"
	}
	if result.TotalMessageCount <= 0 {
		result.TotalMessageCount = result.ConversationCount
	}
	if result.SourceMessageCount <= 0 {
		result.SourceMessageCount = result.TotalMessageCount
	}
}

// SecurityAudits returns a bounded newest-first window of filtered audit
// summaries. Filters that can be represented by indexed columns are applied
// here; the caller still resolves asset/agent identity from live Flow data.
func (s *Store) SecurityAudits(filter SecurityAuditFilter) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if filter.Limit <= 0 || filter.Limit > 50000 {
		filter.Limit = securityAuditSearchLimit
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	where, args := securityAuditWhere(filter)
	query := `SELECT ` + securityAuditSummaryColumns + ` FROM security_audit_results` +
		where + ` ORDER BY audited_at DESC, audit_id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("search security audits: %w", err)
	}
	defer rows.Close()
	results, err := s.scanSecurityAuditSummaries(rows, make([]securityaudit.AuditResult, 0, min(filter.Limit, 128)))
	if err != nil {
		return nil, err
	}
	return results, rows.Err()
}

// SecurityAuditReauditCandidates returns only audits with visible coverage
// gaps. Re-audit APIs must not materialize a large newest-first audit window
// and then reject most of it in memory.
func (s *Store) SecurityAuditReauditCandidates(limit int) ([]securityaudit.AuditResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 2000 {
		limit = 2000
	}
	query := `SELECT ` + securityAuditSummaryColumns + `
		FROM security_audit_results
		WHERE superseded_by=''
		  AND (
			coverage_status NOT IN ('', 'complete', 'skipped')
			OR model_budget_exceeded=TRUE
			OR action IN ('not_evaluable', 'error')
			OR (total_message_count>0 AND analyzed_message_count<total_message_count)
		  )
		ORDER BY audited_at DESC, audit_id DESC
		LIMIT ?`
	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, fmt.Errorf("load security reaudit candidates: %w", err)
	}
	defer rows.Close()
	return s.scanSecurityAuditSummaries(
		rows, make([]securityaudit.AuditResult, 0, min(limit, 128)),
	)
}

// CountSecurityAudits counts the same indexed predicates used by SecurityAudits.
// It is used for pagination and summary cards without loading audit rows.
func (s *Store) CountSecurityAudits(filter SecurityAuditFilter) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if securityAuditAggregateEligible(filter) {
		where, args := securityAuditAggregateRange(filter, time.Time{})
		var total int
		if err := s.db.QueryRow(`
			SELECT COALESCE(SUM(audits),0)
			FROM security_audit_hourly_metrics`+where, args...).Scan(&total); err != nil {
			return 0, fmt.Errorf("count security audit aggregates: %w", err)
		}
		return total, nil
	}
	where, args := securityAuditWhere(filter)
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM security_audit_results`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count security audits: %w", err)
	}
	return total, nil
}

const securityAuditSearchLimit = 10000

func securityAuditWhere(filter SecurityAuditFilter) (string, []any) {
	where := " WHERE superseded_by=''"
	args := make([]any, 0, 8)
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		where += ` AND lower(chat_session_id::text || ' ' || analysis_unit_id::text || ' ' ||
			analysis_trace_id::text || ' ' || flow_id::text || ' ' || terminal_id::text || ' ' ||
			app_id::text || ' ' || agent_type::text || ' ' || domain::text || ' ' || risk_level::text || ' ' ||
			action::text || ' ' || reason::text || ' ' || categories_json::text || ' ' || evidence_preview::text) LIKE ?`
		args = append(args, "%"+query+"%")
	}
	if risk := strings.ToLower(strings.TrimSpace(filter.Risk)); risk != "" {
		if risk == "error" {
			where += ` AND (error != '' OR risk_level='error')`
		} else {
			where += ` AND risk_level=?`
			args = append(args, risk)
		}
	}
	if terminal := strings.TrimSpace(filter.Terminal); terminal != "" {
		where += ` AND terminal_id=?`
		args = append(args, terminal)
	}
	if action := strings.ToLower(strings.TrimSpace(filter.Action)); action != "" {
		where += ` AND action=?`
		args = append(args, action)
	}
	if filter.ActionableOnly {
		where += ` AND COALESCE(coverage_status,'') <> 'skipped'
			AND risk_level IN ('medium','high')
			AND action IN ('review','block')
			AND COALESCE(decision_source,'') <> 'policy_sensitive_action_floor'`
	}
	if direction := strings.ToLower(strings.TrimSpace(filter.Direction)); direction != "" {
		where += ` AND direction=?`
		args = append(args, direction)
	}
	if sessionID := strings.TrimSpace(filter.SessionID); sessionID != "" {
		where += ` AND chat_session_id=?`
		args = append(args, sessionID)
	}
	if !filter.DateFrom.IsZero() {
		where += ` AND audited_at >= ?`
		args = append(args, filter.DateFrom.UTC())
	}
	if !filter.DateTo.IsZero() {
		where += ` AND audited_at < ?`
		args = append(args, filter.DateTo.UTC())
	}
	return where, args
}

func (s *Store) LoadSecurityAudit(id string) (securityaudit.AuditResult, bool, error) {
	if s == nil || s.db == nil {
		return securityaudit.AuditResult{}, false, errors.New("platform store is closed")
	}
	var payload []byte
	var supersededBy string
	err := s.db.QueryRow(
		`SELECT payload, superseded_by FROM security_audit_results WHERE audit_id=?`,
		strings.TrimSpace(id),
	).Scan(&payload, &supersededBy)
	if errors.Is(err, sql.ErrNoRows) {
		return securityaudit.AuditResult{}, false, nil
	}
	if err != nil {
		return securityaudit.AuditResult{}, false, err
	}
	var result securityaudit.AuditResult
	if err := json.Unmarshal(payload, &result); err != nil {
		return securityaudit.AuditResult{}, false, err
	}
	result.SupersededBy = supersededBy
	if err := s.hydrateAuditContent(&result); err != nil {
		return securityaudit.AuditResult{}, false, err
	}
	return result, true, nil
}

func (s *Store) SecurityAuditFailure(sessionID string) (string, error) {
	if s == nil || s.db == nil {
		return "", errors.New("platform store is closed")
	}
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM audit_events
		 WHERE session_id=? AND kind='audit_failure'
		 ORDER BY event_id DESC LIMIT 1`,
		"client-"+sessionID,
	).Scan(&payload)
	if err != nil {
		return "", err
	}
	var value map[string]any
	if err := json.Unmarshal(payload, &value); err != nil {
		return "", err
	}
	message, _ := value["error"].(string)
	if message == "" {
		return "", errors.New("audit failure has no error")
	}
	return message, nil
}

func (s *Store) SecurityPolicy(terminalID string) (securityaudit.TerminalPolicy, error) {
	if s == nil || s.db == nil {
		return securityaudit.TerminalPolicy{}, errors.New("platform store is closed")
	}
	var policy securityaudit.TerminalPolicy
	err := s.db.QueryRow(
		`SELECT terminal_id, block_on_risk, quarantined, reason, updated_at
		 FROM security_terminal_policies WHERE terminal_id=?`,
		terminalID,
	).Scan(&policy.TerminalID, &policy.BlockOnRisk, &policy.Quarantined, &policy.Reason, &policy.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		policy.TerminalID = terminalID
		defaultValue, _, configErr := s.Config("security.default_block_on_risk")
		if configErr != nil {
			return policy, configErr
		}
		policy.BlockOnRisk, _ = strconv.ParseBool(defaultValue)
		policy.Configured = false
		policy.UpdatedAt = time.Now().UTC()
		return policy, nil
	}
	if err != nil {
		return policy, err
	}
	policy.Configured = true
	if !policy.BlockOnRisk {
		policy.Quarantined = false
	}
	return policy, nil
}

func (s *Store) SaveSecurityPolicy(policy securityaudit.TerminalPolicy) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if policy.TerminalID == "" {
		return errors.New("terminal ID is required")
	}
	if !policy.BlockOnRisk {
		policy.Quarantined = false
		policy.Reason = ""
	}
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(
		`INSERT INTO security_terminal_policies(
			terminal_id, block_on_risk, quarantined, reason, updated_at
		) VALUES(?,?,?,?,?)
		ON CONFLICT(terminal_id) DO UPDATE SET
			block_on_risk=excluded.block_on_risk,
			quarantined=excluded.quarantined,
			reason=excluded.reason,
			updated_at=excluded.updated_at`,
		policy.TerminalID, policy.BlockOnRisk, policy.Quarantined,
		policy.Reason, policy.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("save security policy: %w", err)
	}
	return nil
}

func (s *Store) DeleteSecurityAuditsBySession(sessionID string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	result, err := transaction.Exec(`DELETE FROM security_audit_results WHERE chat_session_id=?`, sessionID)
	if err != nil {
		return 0, err
	}
	if err := bumpStatRevision(transaction, securityStatsScope); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) DeleteSecurityAudits(ids []string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if len(ids) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, id := range ids {
		result, err := transaction.Exec(`DELETE FROM security_audit_results WHERE audit_id=?`, id)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := bumpStatRevision(transaction, securityStatsScope); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
