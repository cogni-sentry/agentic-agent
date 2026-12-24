package securityaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const qdrantRequestTimeout = 8 * time.Second

func (s *Service) qdrantEnabled(config Config) bool {
	return config.SemanticCacheEnabled && s.qdrantConfigured(config)
}

func (s *Service) qdrantConfigured(config Config) bool {
	return config.VectorStoreEndpoint != ""
}

func (s *Service) ensureQdrantCollection(ctx context.Context, config Config, dimension int) error {
	if s == nil || !s.qdrantEnabled(config) || dimension <= 0 {
		return fmt.Errorf("qdrant collection is not configured")
	}
	key := config.VectorStoreEndpoint + "\x00" + config.VectorStoreCollection
	s.qdrantMu.Lock()
	defer s.qdrantMu.Unlock()
	if s.qdrantDims[key] == dimension {
		return nil
	}
	collectionURL := qdrantCollectionURL(config)
	status, _, err := qdrantRequest(ctx, http.MethodGet, collectionURL, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		status, _, err = qdrantRequest(ctx, http.MethodPut, collectionURL, map[string]any{
			"vectors": map[string]any{"size": dimension, "distance": "Cosine"},
		})
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("create qdrant collection status %d", status)
		}
		go s.createQdrantIndexes(config)
	} else if status < 200 || status >= 300 {
		return fmt.Errorf("inspect qdrant collection status %d", status)
	}
	s.qdrantDims[key] = dimension
	return nil
}

func (s *Service) createQdrantIndexes(config Config) {
	ctx, cancel := context.WithTimeout(context.Background(), qdrantRequestTimeout)
	defer cancel()
	collectionURL := qdrantCollectionURL(config)
	for _, field := range []string{
		"session_id", "terminal_id", "message_pair_key",
		"cache_scope", "policy_epoch", "source", "action",
	} {
		_, _, _ = qdrantRequest(
			ctx,
			http.MethodPut,
			collectionURL+"/index?wait=true",
			map[string]any{"field_name": field, "field_schema": "keyword"},
		)
	}
	_, _, _ = qdrantRequest(
		ctx,
		http.MethodPut,
		collectionURL+"/index?wait=true",
		map[string]any{"field_name": "expires_at", "field_schema": "integer"},
	)
}

func (s *Service) qdrantSearch(
	ctx context.Context,
	config Config,
	sessionID, terminalID, policyEpoch string,
	vector []float32,
) (cachedDecision, float64, bool, error) {
	return s.qdrantSearchByActions(
		ctx, config, sessionID, terminalID, policyEpoch, vector, nil, "",
	)
}

func (s *Service) qdrantSearchByActions(
	ctx context.Context,
	config Config,
	sessionID, terminalID, policyEpoch string,
	vector []float32,
	actions []string,
	sourceMode string,
) (cachedDecision, float64, bool, error) {
	if err := s.ensureQdrantCollection(ctx, config, len(vector)); err != nil {
		return cachedDecision{}, 0, false, err
	}
	body := map[string]any{
		"query":        vector,
		"limit":        1,
		"with_payload": true,
		"with_vector":  false,
		"params":       map[string]any{"exact": true},
		"filter": qdrantScopeFilter(
			config,
			sessionID, terminalID, config.ActionCacheScope, policyEpoch,
			actions, sourceMode, time.Now().UTC(),
		),
	}
	status, data, err := qdrantRequest(
		ctx,
		http.MethodPost,
		qdrantCollectionURL(config)+"/points/query",
		body,
	)
	queryAPI := true
	if err != nil {
		return cachedDecision{}, 0, false, err
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		queryAPI = false
		body = map[string]any{
			"vector":       vector,
			"limit":        1,
			"with_payload": true,
			"with_vector":  false,
			"filter": qdrantScopeFilter(
				config,
				sessionID, terminalID, config.ActionCacheScope, policyEpoch,
				actions, sourceMode, time.Now().UTC(),
			),
		}
		status, data, err = qdrantRequest(
			ctx,
			http.MethodPost,
			qdrantCollectionURL(config)+"/points/search",
			body,
		)
	}
	if err != nil {
		return cachedDecision{}, 0, false, err
	}
	if status < 200 || status >= 300 {
		return cachedDecision{}, 0, false, fmt.Errorf("qdrant search status %d: %s", status, strings.TrimSpace(string(data)))
	}
	score := 0.0
	payload := map[string]any(nil)
	type point struct {
		ID      any            `json:"id"`
		Score   float64        `json:"score"`
		Payload map[string]any `json:"payload"`
	}
	var pointID string
	if queryAPI {
		var decoded struct {
			Result struct {
				Points []point `json:"points"`
			} `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			return cachedDecision{}, 0, false, err
		}
		if len(decoded.Result.Points) > 0 {
			pointID = stringValue(decoded.Result.Points[0].ID)
			score = decoded.Result.Points[0].Score
			payload = decoded.Result.Points[0].Payload
		}
	} else {
		var decoded struct {
			Result []point `json:"result"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			return cachedDecision{}, 0, false, err
		}
		if len(decoded.Result) > 0 {
			pointID = stringValue(decoded.Result[0].ID)
			score = decoded.Result[0].Score
			payload = decoded.Result[0].Payload
		}
	}
	if payload == nil {
		return cachedDecision{}, 0, false, nil
	}
	return cachedDecision{
		PointID:               pointID,
		Action:                stringValue(payload["action"]),
		Passed:                boolValue(payload["passed"]),
		RiskLevel:             stringValue(payload["risk_level"]),
		Categories:            stringSliceValue(payload["categories"]),
		Findings:              findingSliceValue(payload["findings"]),
		Reason:                stringValue(payload["reason"]),
		Model:                 stringValue(payload["model"]),
		Source:                stringValue(payload["source"]),
		Authorize:             boolValue(payload["authorize"]),
		Confidence:            floatValue(payload["confidence"]),
		MessageSummary:        stringValue(payload["message_summary"]),
		MessagePair:           stringValue(payload["message_pair"]),
		ActionFingerprint:     stringValue(payload["action_fingerprint"]),
		NormalizedObject:      stringValue(payload["normalized_object"]),
		SemanticText:          stringValue(payload["semantic_text"]),
		SemanticModel:         stringValue(payload["semantic_model"]),
		SemanticPromptVersion: stringValue(payload["semantic_prompt_version"]),
		RiskBoundary:          stringValue(payload["risk_boundary"]),
		SemanticSlots:         stringMapValue(payload["semantic_slots"]),
		CreatedAt:             unixTimeValue(payload["created_at"]),
	}, score, true, nil
}

func (s *Service) qdrantStore(
	ctx context.Context,
	config Config,
	sessionID, terminalID, policyEpoch string,
	identity actionIdentity,
	vector []float32,
	decision cachedDecision,
	expiresAt time.Time,
) error {
	if err := s.ensureQdrantCollection(ctx, config, len(vector)); err != nil {
		return err
	}
	payload := map[string]any{
		"session_id":              sessionID,
		"terminal_id":             terminalID,
		"cache_scope":             effectiveActionCacheScope(config.ActionCacheScope, terminalID),
		"policy_epoch":            policyEpoch,
		"message_pair_key":        identity.Key,
		"action_key":              identity.Key,
		"action":                  decision.Action,
		"passed":                  decision.Passed,
		"risk_level":              decision.RiskLevel,
		"categories":              decision.Categories,
		"findings":                decision.Findings,
		"reason":                  decision.Reason,
		"model":                   decision.Model,
		"source":                  decision.Source,
		"authorize":               decision.Authorize,
		"confidence":              decision.Confidence,
		"message_summary":         decision.MessageSummary,
		"message_pair":            decision.MessagePair,
		"action_fingerprint":      decision.ActionFingerprint,
		"normalized_object":       decision.NormalizedObject,
		"semantic_text":           decision.SemanticText,
		"semantic_model":          decision.SemanticModel,
		"semantic_prompt_version": decision.SemanticPromptVersion,
		"risk_boundary":           decision.RiskBoundary,
		"semantic_slots":          decision.SemanticSlots,
		"evidence_refs":           decision.EvidenceRefs,
		"created_at":              time.Now().UTC().Unix(),
		"expires_at":              expiresAt.Unix(),
	}
	status, data, err := qdrantRequest(
		ctx,
		http.MethodPut,
		qdrantCollectionURL(config)+"/points?wait=true",
		map[string]any{"points": []map[string]any{{
			"id":      qdrantPointID(sessionID, policyEpoch, identity.Key),
			"vector":  vector,
			"payload": payload,
		}}},
	)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("qdrant upsert status %d: %s", status, strings.TrimSpace(string(data)))
	}
	return nil
}

func (s *Service) qdrantDeleteSession(ctx context.Context, config Config, sessionID string) {
	if !s.qdrantConfigured(config) || strings.TrimSpace(sessionID) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, qdrantRequestTimeout)
	defer cancel()
	_, _, _ = qdrantRequest(
		ctx,
		http.MethodPost,
		qdrantCollectionURL(config)+"/points/delete?wait=true",
		map[string]any{"filter": map[string]any{"must": []map[string]any{
			{"key": "session_id", "match": map[string]any{"value": sessionID}},
			{"key": "cache_scope", "match": map[string]any{"value": ActionCacheScopeSession}},
		}}},
	)
}

func (s *Service) qdrantDeleteExpired(ctx context.Context, config Config, now time.Time) error {
	if !s.qdrantConfigured(config) {
		return nil
	}
	status, data, err := qdrantRequest(
		ctx,
		http.MethodPost,
		qdrantCollectionURL(config)+"/points/delete?wait=true",
		map[string]any{"filter": map[string]any{"must": []map[string]any{{
			"key": "expires_at", "range": map[string]any{"lt": now.Unix()},
		}}}},
	)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return nil
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("qdrant expired-point delete status %d: %s", status, strings.TrimSpace(string(data)))
	}
	return nil
}

func (s *Service) qdrantDeleteStalePolicyEpoch(
	ctx context.Context,
	config Config,
	policyEpoch string,
) error {
	if !s.qdrantConfigured(config) {
		return nil
	}
	status, data, err := qdrantRequest(
		ctx,
		http.MethodPost,
		qdrantCollectionURL(config)+"/points/delete?wait=true",
		map[string]any{"filter": map[string]any{"must_not": []map[string]any{{
			"key": "policy_epoch", "match": map[string]any{"value": policyEpoch},
		}}}},
	)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return nil
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("qdrant stale-policy delete status %d: %s", status, strings.TrimSpace(string(data)))
	}
	return nil
}

func qdrantScopeFilter(
	config Config,
	sessionID, terminalID, cacheScope, policyEpoch string,
	actions []string,
	sourceMode string,
	now time.Time,
) map[string]any {
	must := []map[string]any{
		{"key": "policy_epoch", "match": map[string]any{"value": policyEpoch}},
		{"key": "expires_at", "range": map[string]any{"gte": now.Unix()}},
	}
	if len(actions) == 1 {
		must = append(must, map[string]any{
			"key": "action", "match": map[string]any{"value": actions[0]},
		})
	} else if len(actions) > 1 {
		must = append(must, map[string]any{
			"key": "action", "match": map[string]any{"any": actions},
		})
	}
	scope := []map[string]any{
		{"key": "source", "match": map[string]any{"value": "llm"}},
	}
	effectiveScope := effectiveActionCacheScope(cacheScope, terminalID)
	if effectiveScope == ActionCacheScopeTerminal {
		scope = append(scope, map[string]any{
			"key": "terminal_id", "match": map[string]any{"value": terminalID},
		})
	} else if effectiveScope == ActionCacheScopeSession {
		scope = append(scope,
			map[string]any{"key": "session_id", "match": map[string]any{"value": sessionID}},
			map[string]any{
				"key": "terminal_id", "match": map[string]any{"value": terminalID},
			},
		)
	}
	scope = append(scope, map[string]any{
		"key": "cache_scope", "match": map[string]any{"value": effectiveScope},
	})
	if sourceMode == "llm" {
		must = append(must, scope...)
		return qdrantFilterWithDisabledBuiltins(config, map[string]any{"must": must})
	}
	if sourceMode == "builtin" {
		must = append(must, map[string]any{
			"key":   "source",
			"match": map[string]any{"any": []string{"builtin_white", "builtin_black"}},
		})
		return qdrantFilterWithDisabledBuiltins(config, map[string]any{"must": must})
	}
	should := []map[string]any{
		{"must": scope},
		{"must": []map[string]any{{
			"key":   "source",
			"match": map[string]any{"any": []string{"builtin_white", "builtin_black"}},
		}}},
	}
	return qdrantFilterWithDisabledBuiltins(config, map[string]any{"must": must, "should": should})
}

func qdrantFilterWithDisabledBuiltins(config Config, filter map[string]any) map[string]any {
	if len(config.SemanticDisabledBuiltinIDs) == 0 {
		return filter
	}
	filter["must_not"] = []map[string]any{{
		"key": "action_fingerprint",
		"match": map[string]any{
			"any": append([]string(nil), config.SemanticDisabledBuiltinIDs...),
		},
	}}
	return filter
}

func qdrantCollectionURL(config Config) string {
	return strings.TrimRight(config.VectorStoreEndpoint, "/") +
		"/collections/" + url.PathEscape(config.VectorStoreCollection)
}

func qdrantRequest(ctx context.Context, method, endpoint string, payload any) (int, []byte, error) {
	requestCtx, cancel := context.WithTimeout(ctx, qdrantRequestTimeout)
	defer cancel()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(requestCtx, method, endpoint, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	// Admin scrolls can contain hundreds of complete message-pair payloads.
	// Qdrant compresses the HTTP response, so the 8 MiB wire response can expand
	// well beyond 8 MiB after Go's transparent gzip decoding. Keep enough room
	// for a bounded 128-point page while still rejecting unbounded responses.
	const maxResponseBytes = 32 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err == nil && len(data) > maxResponseBytes {
		return response.StatusCode, nil, fmt.Errorf("qdrant response exceeds %d bytes", maxResponseBytes)
	}
	return response.StatusCode, data, err
}

func qdrantPointID(sessionID, policyEpoch, actionKey string) string {
	digest := sha256.Sum256([]byte(sessionID + "\x00" + policyEpoch + "\x00" + actionKey))
	encoded := hex.EncodeToString(digest[:16])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:32]
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func stringSliceValue(value any) []string {
	values, _ := value.([]any)
	result := make([]string, 0, len(values))
	for _, item := range values {
		if text := stringValue(item); text != "" {
			result = append(result, text)
		}
	}
	return result
}

func stringMapValue(value any) map[string]string {
	switch typed := value.(type) {
	case map[string]string:
		return cloneStringMap(typed)
	case map[string]any:
		result := make(map[string]string, len(typed))
		for key, item := range typed {
			if text := stringValue(item); text != "" {
				result[key] = text
			}
		}
		return result
	default:
		return nil
	}
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}

func floatValue(value any) float64 {
	switch typed := value.(type) {
	case float64:
		return typed
	case float32:
		return float64(typed)
	case int:
		return float64(typed)
	case json.Number:
		result, _ := typed.Float64()
		return result
	default:
		return 0
	}
}

func unixTimeValue(value any) time.Time {
	seconds := int64(floatValue(value))
	if seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func findingSliceValue(value any) []Finding {
	values, _ := value.([]any)
	result := make([]Finding, 0, len(values))
	for _, item := range values {
		object, _ := item.(map[string]any)
		if object == nil {
			continue
		}
		confidence, _ := object["confidence"].(float64)
		result = append(result, Finding{
			Category:   stringValue(object["category"]),
			Severity:   stringValue(object["severity"]),
			Confidence: confidence,
			Reason:     stringValue(object["reason"]),
			Segments:   stringSliceValue(object["segments"]),
		})
	}
	return result
}
