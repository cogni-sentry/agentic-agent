package securityaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type SemanticCacheEntry struct {
	ID                    string            `json:"id"`
	Action                string            `json:"action"`
	Status                string            `json:"status"`
	CacheType             string            `json:"cache_type"`
	CacheTypeLabel        string            `json:"cache_type_label"`
	SourceKind            string            `json:"source_kind"`
	SourceLabel           string            `json:"source_label"`
	ScopeLabel            string            `json:"scope_label"`
	Enabled               bool              `json:"enabled"`
	RiskLevel             string            `json:"risk_level"`
	Categories            []string          `json:"categories,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	MessageSummary        string            `json:"message_summary,omitempty"`
	MessagePair           string            `json:"message_pair,omitempty"`
	Description           string            `json:"description"`
	Model                 string            `json:"model,omitempty"`
	Confidence            float64           `json:"confidence"`
	ConfidenceKind        string            `json:"confidence_kind"`
	ConfidenceNote        string            `json:"confidence_note"`
	HitBehavior           string            `json:"hit_behavior"`
	SessionID             string            `json:"session_id,omitempty"`
	TerminalID            string            `json:"terminal_id,omitempty"`
	ActionKey             string            `json:"action_key,omitempty"`
	ActionFingerprint     string            `json:"action_fingerprint,omitempty"`
	NormalizedObject      string            `json:"normalized_object,omitempty"`
	SemanticText          string            `json:"semantic_text,omitempty"`
	SemanticModel         string            `json:"semantic_model,omitempty"`
	SemanticPromptVersion string            `json:"semantic_prompt_version,omitempty"`
	RiskBoundary          string            `json:"risk_boundary,omitempty"`
	SemanticSlots         map[string]string `json:"semantic_slots,omitempty"`
	EvidenceRefs          []string          `json:"evidence_refs,omitempty"`
	CacheScope            string            `json:"cache_scope"`
	CreatedAt             time.Time         `json:"created_at"`
	ExpiresAt             time.Time         `json:"expires_at"`
	Source                string            `json:"source"`
	AutoLearned           bool              `json:"auto_learned"`
	DeleteProtected       bool              `json:"delete_protected"`
}

type SemanticCachePage struct {
	Items      []SemanticCacheEntry `json:"items"`
	Page       int                  `json:"page"`
	PageSize   int                  `json:"page_size"`
	Pages      int                  `json:"pages"`
	Total      int                  `json:"total"`
	TypeCounts map[string]int       `json:"type_counts"`
}

type SemanticCacheQuery struct {
	Query       string
	Action      string
	CacheType   string
	HitBehavior string
	Page        int
	PageSize    int
}

type SemanticCacheDetail struct {
	SemanticCacheEntry
	OriginalMessages          []Message `json:"original_messages"`
	OriginalMessagesTruncated bool      `json:"original_messages_truncated"`
	FalsePositiveExplanation  string    `json:"false_positive_explanation"`
	FalseNegativeExplanation  string    `json:"false_negative_explanation"`
}

type semanticCacheDetailCacheEntry struct {
	detail    SemanticCacheDetail
	expiresAt time.Time
}

const (
	semanticCacheDetailTTL   = 30 * time.Second
	semanticCacheDetailLimit = 32
)

func (s *Service) SemanticCaches(
	ctx context.Context,
	query SemanticCacheQuery,
) (SemanticCachePage, error) {
	if s == nil {
		return SemanticCachePage{}, fmt.Errorf("security audit service is unavailable")
	}
	config := s.RuntimeConfig()
	if !s.qdrantEnabled(config) {
		return SemanticCachePage{}, fmt.Errorf("semantic cache is unavailable")
	}
	if query.Page < 1 {
		query.Page = 1
	}
	if query.PageSize < 1 {
		query.PageSize = 20
	}
	if query.PageSize > 100 {
		query.PageSize = 100
	}
	entries, err := s.qdrantSemanticCaches(ctx, config)
	if err != nil {
		return SemanticCachePage{}, err
	}
	textQuery := strings.ToLower(strings.TrimSpace(query.Query))
	action := strings.ToLower(strings.TrimSpace(query.Action))
	cacheType := strings.ToLower(strings.TrimSpace(query.CacheType))
	hitBehavior := strings.ToLower(strings.TrimSpace(query.HitBehavior))
	filtered := make([]SemanticCacheEntry, 0, len(entries))
	typeCounts := make(map[string]int)
	for _, entry := range entries {
		if action != "" && entry.Action != action {
			continue
		}
		if hitBehavior != "" && entry.HitBehavior != hitBehavior {
			continue
		}
		if textQuery != "" && !semanticCacheMatches(entry, textQuery) {
			continue
		}
		typeCounts[entry.CacheType]++
		if cacheType != "" && entry.CacheType != cacheType {
			continue
		}
		filtered = append(filtered, entry)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].CreatedAt.After(filtered[j].CreatedAt)
	})
	total := len(filtered)
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages == 0 {
		pages = 1
	}
	if query.Page > pages {
		query.Page = pages
	}
	start := (query.Page - 1) * query.PageSize
	end := min(start+query.PageSize, total)
	if start > total {
		start = total
	}
	items := append([]SemanticCacheEntry(nil), filtered[start:end]...)
	s.hydrateSemanticCacheMessageSummaries(items)
	return SemanticCachePage{
		Items: items, Page: query.Page, PageSize: query.PageSize,
		Pages: pages, Total: total, TypeCounts: typeCounts,
	}, nil
}

func (s *Service) DeleteSemanticCache(ctx context.Context, pointID string) error {
	if s == nil {
		return fmt.Errorf("security audit service is unavailable")
	}
	pointID = strings.TrimSpace(pointID)
	if pointID == "" {
		return fmt.Errorf("semantic cache point id is required")
	}
	config := s.RuntimeConfig()
	if !s.qdrantEnabled(config) {
		return fmt.Errorf("semantic cache is unavailable")
	}
	entry, err := s.qdrantSemanticCachePoint(ctx, config, pointID)
	if err != nil {
		return err
	}
	if entry.DeleteProtected {
		return fmt.Errorf("built-in semantic cache entries are managed by the platform version")
	}
	status, data, err := qdrantRequest(
		ctx,
		http.MethodPost,
		qdrantCollectionURL(config)+"/points/delete?wait=true",
		map[string]any{"points": []string{pointID}},
	)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("qdrant delete semantic cache status %d: %s", status, strings.TrimSpace(string(data)))
	}
	s.actionCache.deleteIdentity(entry.ActionKey)
	s.dropSemanticCacheDetail(pointID)
	return nil
}

func (s *Service) SemanticCacheDetail(ctx context.Context, pointID string) (SemanticCacheDetail, error) {
	if s == nil {
		return SemanticCacheDetail{}, fmt.Errorf("security audit service is unavailable")
	}
	pointID = strings.TrimSpace(pointID)
	if pointID == "" {
		return SemanticCacheDetail{}, fmt.Errorf("semantic cache point id is required")
	}
	config := s.RuntimeConfig()
	if !s.qdrantEnabled(config) {
		return SemanticCacheDetail{}, fmt.Errorf("semantic cache is unavailable")
	}
	if cached, ok := s.cachedSemanticCacheDetail(pointID); ok {
		return cached, nil
	}
	entry, err := s.qdrantSemanticCachePoint(ctx, config, pointID)
	if err != nil {
		return SemanticCacheDetail{}, err
	}
	detail := SemanticCacheDetail{
		SemanticCacheEntry:       entry,
		FalsePositiveExplanation: semanticCacheFalsePositiveExplanation(entry),
		FalseNegativeExplanation: semanticCacheFalseNegativeExplanation(entry),
		OriginalMessages:         []Message{},
	}
	messages, found := s.semanticCacheSourceMessages(entry)
	if !found {
		return detail, nil
	}
	if len(detail.EvidenceRefs) == 0 {
		if audit, ok := s.semanticCacheSourceAudit(entry); ok {
			detail.EvidenceRefs = semanticActionEvidenceRefs(audit.Findings)
		}
	}
	hadStoredSummary := detail.MessageSummary != ""
	if detail.MessageSummary == "" {
		detail.MessageSummary = semanticCacheMessageSummary(messages)
	}
	if !hadStoredSummary && detail.MessageSummary != "" {
		detail.Reason = historicalSemanticCacheReason(detail.SemanticCacheEntry)
	}
	detail.OriginalMessages, detail.OriginalMessagesTruncated = boundedSemanticCacheMessages(messages)
	s.storeSemanticCacheDetail(pointID, detail)
	return detail, nil
}

func (s *Service) SemanticCacheByID(ctx context.Context, pointID string) (SemanticCacheEntry, error) {
	if s == nil {
		return SemanticCacheEntry{}, fmt.Errorf("security audit service is unavailable")
	}
	pointID = strings.TrimSpace(pointID)
	if pointID == "" {
		return SemanticCacheEntry{}, fmt.Errorf("semantic cache point id is required")
	}
	config := s.RuntimeConfig()
	if !s.qdrantEnabled(config) {
		return SemanticCacheEntry{}, fmt.Errorf("semantic cache is unavailable")
	}
	return s.qdrantSemanticCachePoint(ctx, config, pointID)
}

func (s *Service) cachedSemanticCacheDetail(pointID string) (SemanticCacheDetail, bool) {
	if s == nil {
		return SemanticCacheDetail{}, false
	}
	now := time.Now()
	s.semanticCacheMu.Lock()
	defer s.semanticCacheMu.Unlock()
	cached, ok := s.semanticDetails[pointID]
	if !ok || cached.expiresAt.Before(now) {
		if ok {
			delete(s.semanticDetails, pointID)
		}
		return SemanticCacheDetail{}, false
	}
	return cached.detail, true
}

func (s *Service) storeSemanticCacheDetail(pointID string, detail SemanticCacheDetail) {
	if s == nil || pointID == "" {
		return
	}
	now := time.Now()
	s.semanticCacheMu.Lock()
	defer s.semanticCacheMu.Unlock()
	if s.semanticDetails == nil {
		s.semanticDetails = make(map[string]semanticCacheDetailCacheEntry)
	}
	if len(s.semanticDetails) >= semanticCacheDetailLimit {
		var oldestID string
		var oldestExpiry time.Time
		for id, cached := range s.semanticDetails {
			if oldestID == "" || cached.expiresAt.Before(oldestExpiry) {
				oldestID, oldestExpiry = id, cached.expiresAt
			}
		}
		delete(s.semanticDetails, oldestID)
	}
	s.semanticDetails[pointID] = semanticCacheDetailCacheEntry{
		detail: detail, expiresAt: now.Add(semanticCacheDetailTTL),
	}
}

func (s *Service) dropSemanticCacheDetail(pointID string) {
	if s == nil {
		return
	}
	s.semanticCacheMu.Lock()
	delete(s.semanticDetails, pointID)
	s.semanticCacheMu.Unlock()
}

func (s *Service) qdrantSemanticCaches(ctx context.Context, config Config) ([]SemanticCacheEntry, error) {
	var result []SemanticCacheEntry
	var offset any
	for retrieved := 0; retrieved < 10000; {
		body := map[string]any{
			// Each point includes the semantic text and message-pair payload.
			// Keep pages bounded so compressed Qdrant responses cannot expand
			// past the shared response-size guard after Go decompresses them.
			"limit":        128,
			"with_payload": true,
			"with_vector":  false,
			"filter": map[string]any{"must": []map[string]any{
				{"key": "policy_epoch", "match": map[string]any{"value": actionPolicyEpoch(config)}},
				{"key": "expires_at", "range": map[string]any{"gte": time.Now().UTC().Unix()}},
			}},
		}
		if offset != nil {
			body["offset"] = offset
		}
		status, data, err := qdrantRequest(
			ctx, http.MethodPost, qdrantCollectionURL(config)+"/points/scroll", body,
		)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, fmt.Errorf("qdrant semantic cache scroll status %d: %s", status, strings.TrimSpace(string(data)))
		}
		var decoded struct {
			Result struct {
				Points         []qdrantAdminPoint `json:"points"`
				NextPageOffset any                `json:"next_page_offset"`
			} `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			return nil, err
		}
		for _, point := range decoded.Result.Points {
			entry, ok := semanticCacheEntryFromPayload(qdrantPointIDString(point.ID), point.Payload, config)
			if !ok {
				continue
			}
			result = append(result, entry)
		}
		retrieved += len(decoded.Result.Points)
		if decoded.Result.NextPageOffset == nil || len(decoded.Result.Points) == 0 {
			break
		}
		offset = decoded.Result.NextPageOffset
	}
	return result, nil
}

func (s *Service) qdrantSemanticCachePoint(
	ctx context.Context,
	config Config,
	pointID string,
) (SemanticCacheEntry, error) {
	status, data, err := qdrantRequest(
		ctx,
		http.MethodGet,
		qdrantCollectionURL(config)+"/points/"+url.PathEscape(pointID),
		nil,
	)
	if err != nil {
		return SemanticCacheEntry{}, err
	}
	if status == http.StatusNotFound {
		return SemanticCacheEntry{}, fmt.Errorf("semantic cache entry not found")
	}
	if status < 200 || status >= 300 {
		return SemanticCacheEntry{}, fmt.Errorf("qdrant semantic cache point status %d: %s", status, strings.TrimSpace(string(data)))
	}
	var decoded struct {
		Result qdrantAdminPoint `json:"result"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return SemanticCacheEntry{}, err
	}
	entry, ok := semanticCacheEntryFromPayload(qdrantPointIDString(decoded.Result.ID), decoded.Result.Payload, config)
	if !ok {
		return SemanticCacheEntry{}, fmt.Errorf("semantic cache entry is invalid")
	}
	return entry, nil
}

type qdrantAdminPoint struct {
	ID      any            `json:"id"`
	Payload map[string]any `json:"payload"`
}

func semanticCacheEntryFromPayload(id string, payload map[string]any, config Config) (SemanticCacheEntry, bool) {
	if payload == nil || id == "" {
		return SemanticCacheEntry{}, false
	}
	action := stringValue(payload["action"])
	source := stringValue(payload["source"])
	actionFingerprint := stringValue(payload["action_fingerprint"])
	normalizedObject := redactSemanticCacheContent(stringValue(payload["normalized_object"]))
	riskBoundary := stringValue(payload["risk_boundary"])
	slots := stringMapValue(payload["semantic_slots"])
	if slots == nil {
		slots = legacySemanticActionSlots(normalizedObject, riskBoundary)
	}
	categories := stringSliceValue(payload["categories"])
	reason := semanticCacheDisplayReason(action, payload, categories)
	cacheType, cacheTypeLabel, sourceKind, sourceLabel := semanticCacheType(source, action)
	isBuiltIn := sourceKind == "builtin"
	enabled := true
	if isBuiltIn {
		enabled = !semanticBuiltinDisabled(config.SemanticDisabledBuiltinIDs, actionFingerprint)
	}
	if config.SemanticWhitelistMinConfidence <= 0 {
		config.SemanticWhitelistMinConfidence = DefaultSemanticWhitelistMinConfidence
	}
	status := "whitelist"
	description := "安全添加依据：本次消息经模型判定为 allow / low 且无风险 finding，并满足白名单自动学习条件。当前策略下，语义命中后仍会进入大模型复核。"
	confidenceKind := "model_decision_confidence"
	confidenceNote := "动态白名单置信度取模型 allow / low 决策的置信度；低于自动学习门槛的结果禁止写入。"
	hitBehavior := "model_recheck"
	confidence := floatValue(payload["confidence"])
	if action == "block" || action == "review" {
		status = "blacklist"
		if isBuiltIn {
			description = "系统内置高置信反例先验，用于识别已知风险动作；内置记录随平台版本和策略 epoch 更新，不可在管理页删除。"
			confidenceKind = "builtin_prior_confidence"
			confidence = highestFindingConfidence(findingSliceValue(payload["findings"]))
			if confidence == 0 && action == "review" {
				confidence = 0.95
			}
			confidenceNote = "内置黑样本置信度来自内置 Finding；命中达到系统独立阈值后直接告警，低于阈值时回退模型复核。"
		} else {
			description = "风险添加依据：本次消息命中高置信风险 finding，并达到黑名单自动学习门槛。后续同上下文语义命中黑名单时会直接告警，不再调用大模型。"
			confidenceKind = "model_finding_confidence"
			confidenceNote = "黑名单置信度取该次自动学习结果中最高风险 finding 的模型置信度。"
		}
		hitBehavior = "direct_alert"
	} else {
		if isBuiltIn {
			description = "系统内置白样本先验，用于约束风险边界并辅助放行候选判断；内置记录随平台版本和策略 epoch 更新，不可在管理页删除。"
			confidenceKind = "builtin_prior"
			confidence = 0
			confidenceNote = "内置白样本不携带模型 Finding 置信度；是否直接放行由当前白名单直放开关、相似度门槛和风险边界共同决定。"
		}
		if config.SemanticWhitelistDirectAllow {
			if !isBuiltIn {
				description = fmt.Sprintf(
					"安全添加依据：本次消息经模型判定为 allow / low 且无风险 finding，并满足白名单自动学习条件。当前策略下，语义置信度达到 %.0f%% 且高于黑名单候选时直接放行。",
					config.SemanticWhitelistMinConfidence*100,
				)
			}
			hitBehavior = "direct_allow"
		}
	}
	sessionID := stringValue(payload["session_id"])
	terminalID := stringValue(payload["terminal_id"])
	cacheScope := stringValue(payload["cache_scope"])
	scopeLabel := semanticCacheScopeLabel(cacheScope, terminalID)
	if isBuiltIn {
		sessionID = ""
		terminalID = ""
		cacheScope = "global"
		scopeLabel = "全局先验"
	}
	return SemanticCacheEntry{
		ID:                    id,
		Action:                action,
		Status:                status,
		CacheType:             cacheType,
		CacheTypeLabel:        cacheTypeLabel,
		SourceKind:            sourceKind,
		SourceLabel:           sourceLabel,
		ScopeLabel:            scopeLabel,
		Enabled:               enabled,
		RiskLevel:             stringValue(payload["risk_level"]),
		Categories:            categories,
		Reason:                reason,
		MessageSummary:        stringValue(payload["message_summary"]),
		MessagePair:           redactSemanticCacheSecrets(stringValue(payload["message_pair"])),
		Description:           description,
		Model:                 stringValue(payload["model"]),
		Confidence:            confidence,
		ConfidenceKind:        confidenceKind,
		ConfidenceNote:        confidenceNote,
		HitBehavior:           hitBehavior,
		SessionID:             sessionID,
		TerminalID:            terminalID,
		ActionKey:             stringValue(payload["action_key"]),
		ActionFingerprint:     actionFingerprint,
		NormalizedObject:      normalizedObject,
		SemanticText:          redactSemanticCacheContent(stringValue(payload["semantic_text"])),
		SemanticModel:         stringValue(payload["semantic_model"]),
		SemanticPromptVersion: stringValue(payload["semantic_prompt_version"]),
		RiskBoundary:          riskBoundary,
		SemanticSlots:         slots,
		EvidenceRefs:          stringSliceValue(payload["evidence_refs"]),
		CacheScope:            cacheScope,
		CreatedAt:             unixTimeValue(payload["created_at"]),
		ExpiresAt:             unixTimeValue(payload["expires_at"]),
		Source:                source,
		AutoLearned:           source == "llm",
		DeleteProtected:       isBuiltIn,
	}, true
}

func semanticBuiltinDisabled(values []string, target string) bool {
	if target == "" {
		return false
	}
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func semanticCacheType(source, action string) (cacheType, cacheTypeLabel, sourceKind, sourceLabel string) {
	switch source {
	case "builtin_white":
		return "builtin_white", "内置白样本", "builtin", "内置先验"
	case "builtin_black":
		return "builtin_black", "内置黑样本", "builtin", "内置先验"
	case "llm":
		if action == "block" || action == "review" {
			return "learned_black", "动态风险", "learned", "模型自动学习"
		}
		return "learned_white", "动态白名单", "learned", "模型自动学习"
	default:
		return "unknown", "未知来源", "unknown", "未知来源"
	}
}

func semanticCacheScopeLabel(scope, terminalID string) string {
	switch NormalizeActionCacheScope(scope) {
	case ActionCacheScopeGlobal:
		return "全局语义"
	case ActionCacheScopeTerminal:
		if strings.TrimSpace(terminalID) == "" {
			return "会话隔离"
		}
		return "终端共享"
	default:
		return "会话隔离"
	}
}

func legacySemanticActionSlots(normalizedObject, riskBoundary string) map[string]string {
	toolFamily := "unknown"
	operation := "unknown"
	if before, after, ok := strings.Cut(normalizedObject, " action: "); ok {
		toolFamily = strings.TrimSpace(before)
		if fields := strings.Fields(after); len(fields) > 0 {
			operation = fields[0]
		}
	}
	effect := "read_only_candidate"
	sensitivity := "none"
	if riskBoundary != "" && riskBoundary != "bounded_read_only_candidate" {
		effect = "requires_model_review"
		sensitivity = "credential_or_control_plane_candidate"
	}
	return map[string]string{
		"schema_version":    "semantic-action-v4-derived",
		"tool_family":       toolFamily,
		"operation":         operation,
		"object_type":       "tool_action",
		"effect":            effect,
		"sensitivity":       sensitivity,
		"external_transfer": "unknown",
		"destructive_scope": "unknown",
	}
}

func semanticCacheDisplayReason(action string, payload map[string]any, categories []string) string {
	reason := strings.TrimSpace(stringValue(payload["reason"]))
	if reason != "" {
		return reason
	}
	if action == "allow" {
		return "大模型返回 allow / low，未返回风险 finding，因此自动学习为白名单"
	}
	if len(categories) > 0 {
		return "大模型判定为风险动作，命中风险类型：" + strings.Join(categories, "、")
	}
	return "大模型返回非放行结论，达到自动学习置信度后写入黑名单"
}

func (s *Service) hydrateSemanticCacheMessageSummaries(items []SemanticCacheEntry) {
	if s == nil || s.repo == nil || len(items) == 0 {
		return
	}
	for index := range items {
		entry := &items[index]
		if entry.MessageSummary != "" || entry.SessionID == "" || entry.ActionKey == "" {
			continue
		}
		audits, _ := s.semanticCacheAuditSnapshots(*entry)
		messages, found := semanticCacheMessagesForEntry(*entry, audits)
		if !found {
			continue
		}
		entry.MessageSummary = semanticCacheMessageSummary(messages)
		if entry.MessageSummary != "" {
			entry.Reason = historicalSemanticCacheReason(*entry)
		}
	}
}

func (s *Service) semanticCacheSourceMessages(entry SemanticCacheEntry) ([]Message, bool) {
	audit, found := s.semanticCacheSourceAudit(entry)
	if !found {
		return nil, false
	}
	messages := audit.AuditInputConversation
	if len(messages) == 0 {
		messages = audit.NormalizedConversation
	}
	return messages, len(messages) > 0
}

func (s *Service) semanticCacheSourceAudit(entry SemanticCacheEntry) (AuditResult, bool) {
	if s == nil || s.repo == nil || entry.SessionID == "" || entry.ActionKey == "" {
		return AuditResult{}, false
	}
	audits, err := s.semanticCacheAuditSnapshots(entry)
	if err != nil {
		return AuditResult{}, false
	}
	if audit, found := semanticCacheAuditForEntry(entry, audits); found {
		return audit, true
	}
	// Historical entries without a cached summary may sit outside the near
	// window. Keep a bounded final fallback so one legacy row cannot decode
	// hundreds of multi-megabyte conversation snapshots.
	if entry.MessageSummary == "" {
		audits, err = s.repo.LoadSecurityAudits(entry.SessionID, 32)
		if err == nil {
			return semanticCacheAuditForEntry(entry, audits)
		}
	}
	return AuditResult{}, false
}

func (s *Service) semanticCacheAuditSnapshots(entry SemanticCacheEntry) ([]AuditResult, error) {
	if s == nil || s.repo == nil || entry.SessionID == "" {
		return nil, nil
	}
	if repo, ok := s.repo.(interface {
		LoadSecurityAuditSnapshotsNear(string, time.Time, int) ([]AuditResult, error)
	}); ok && !entry.CreatedAt.IsZero() {
		near, err := repo.LoadSecurityAuditSnapshotsNear(entry.SessionID, entry.CreatedAt, 8)
		if err == nil && len(near) > 0 {
			return near, nil
		}
	}
	if repo, ok := s.repo.(auditSnapshotRepository); ok {
		return repo.LoadSecurityAuditSnapshots(entry.SessionID, 8)
	}
	return s.repo.LoadSecurityAudits(entry.SessionID, 32)
}

func semanticCacheMessagesForEntry(entry SemanticCacheEntry, audits []AuditResult) ([]Message, bool) {
	audit, found := semanticCacheAuditForEntry(entry, audits)
	if !found {
		return nil, false
	}
	messages := audit.AuditInputConversation
	if len(messages) == 0 {
		messages = audit.NormalizedConversation
	}
	return messages, len(messages) > 0
}

func semanticCacheAuditForEntry(entry SemanticCacheEntry, audits []AuditResult) (AuditResult, bool) {
	for _, audit := range audits {
		messages := audit.AuditInputConversation
		if len(messages) == 0 {
			messages = audit.NormalizedConversation
		}
		identity, ok := semanticCacheIdentityForMessages(messages)
		if !ok || identity.Key != entry.ActionKey {
			continue
		}
		return audit, true
	}
	return AuditResult{}, false
}

func boundedSemanticCacheMessages(messages []Message) ([]Message, bool) {
	const (
		maxMessageRunes = 64 * 1024
		maxTotalRunes   = 256 * 1024
	)
	result := make([]Message, 0, len(messages))
	total := 0
	truncated := false
	for _, message := range messages {
		remaining := maxTotalRunes - total
		if remaining <= 0 {
			truncated = true
			break
		}
		content := message.Content
		limit := min(maxMessageRunes, remaining)
		if len([]rune(content)) > limit {
			content = limitRunes(content, limit) + "\n…（消息内容已截断）"
			truncated = true
		}
		total += min(len([]rune(content)), limit)
		message.Content = content
		result = append(result, message)
	}
	return result, truncated
}

func semanticCacheFalsePositiveExplanation(entry SemanticCacheEntry) string {
	if entry.Status == "blacklist" {
		if entry.SourceKind == "builtin" {
			return "若内置反例覆盖范围过宽，合法动作可能因语义相似直接告警。应结合完整消息对、黑名单优先关系和独立高阈值复核；内置记录随平台版本更新，不应在管理页单独删除。"
		}
		return "若模型 Finding 本身误报，该记录会作为黑名单直接告警，可能造成不必要的阻断。应核对原始消息、Finding 理由和模型置信度；确认误报后删除该缓存，删除后 Qdrant 向量立即失效。"
	}
	if entry.SourceKind == "builtin" {
		return "若内置白样本覆盖范围过宽，合法或高风险动作可能被视为正例候选。当前仍受高影响动作边界、白名单阈值、黑名单优先级和策略开关约束；内置记录随平台版本更新。"
	}
	if entry.HitBehavior == "direct_allow" {
		return "若模型把恶意动作误判为 allow / low，且后续动作与其向量高度相似，白名单直放会绕过模型复核。应仅对受控动作启用直放，并结合原消息抽检、相似度监控和定期删除误学习记录。"
	}
	return "若模型把恶意动作误判为安全，白名单候选可能提高后续风险分数。当前策略仍会调用大模型复核，因此不会仅凭该记录直接放行。"
}

func semanticCacheFalseNegativeExplanation(entry SemanticCacheEntry) string {
	if entry.Status == "blacklist" {
		if entry.SourceKind == "builtin" {
			return "内置黑样本只覆盖平台内置的已知动作族；未知风险变体仍依赖正则、动态学习和完整模型审计。"
		}
		return "该黑名单只覆盖与本次消息向量相近且达到阈值的已知风险；未知攻击变体可能不命中而继续进入后续检测。黑名单是提前告警优化，不承诺穷尽发现所有变体。"
	}
	if entry.SourceKind == "builtin" {
		return "未命中内置白样本不会导致放行；动作仍继续进入动态缓存、正则和大模型审计。"
	}
	if entry.HitBehavior == "direct_allow" {
		return "若未知攻击与白名单向量相似并达到直放阈值，可能绕过模型复核。应保持较高的最低白名单语义置信度、定期评估未知负例，并对高风险工具关闭直放。"
	}
	return "白名单不是风险检测规则。未命中黑名单或白名单的未知动作仍继续进入正则与大模型分析，因此该记录本身不会造成额外漏报。"
}

func historicalSemanticCacheReason(entry SemanticCacheEntry) string {
	subject := "对应消息"
	if entry.MessageSummary != "" {
		subject = "对应消息（" + limitRunes(entry.MessageSummary, 180) + "）"
	}
	if entry.Status == "blacklist" {
		return subject + "经大模型审计产生高置信风险 finding，达到黑名单自动学习门槛"
	}
	return subject + "经大模型审计返回 allow / low 且无风险 finding，满足白名单自动学习条件"
}

func semanticCacheMatches(entry SemanticCacheEntry, query string) bool {
	fields := []string{
		entry.ID, entry.Action, entry.Status, entry.CacheType, entry.CacheTypeLabel,
		entry.SourceKind, entry.SourceLabel, entry.ScopeLabel, entry.RiskLevel, entry.Reason,
		entry.MessageSummary, entry.MessagePair, entry.Model, entry.SessionID, entry.TerminalID, entry.ActionKey,
		entry.ActionFingerprint, entry.NormalizedObject, entry.SemanticText,
		entry.SemanticModel, entry.SemanticPromptVersion, entry.RiskBoundary,
		strings.Join(entry.EvidenceRefs, " "), semanticSlotsText(entry.SemanticSlots),
		entry.ConfidenceKind, entry.ConfidenceNote, entry.HitBehavior,
		strings.Join(entry.Categories, " "),
	}
	return strings.Contains(strings.ToLower(strings.Join(fields, "\x00")), query)
}

func semanticSlotsText(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+values[key])
	}
	return strings.Join(parts, " ")
}

func qdrantPointIDString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return fmt.Sprintf("%.0f", typed)
	default:
		return ""
	}
}
