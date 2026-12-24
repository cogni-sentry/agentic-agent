package securityaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	actionCacheMaxEntriesPerScope   = 128
	actionEmbeddingVectorMaxEntries = 4096
	actionEmbeddingVectorCacheTTL   = 24 * time.Hour
	embeddingRequestTimeout         = 8 * time.Second
	semanticProbeAcquireTimeout     = 50 * time.Millisecond
	semanticProbeMaxConcurrency     = 4
	actionEmbeddingSchemaVersion    = "semantic-message-pair-budget-v8"
	builtinNegativeHitCutoff        = 0.95
	negativeSemanticCandidateCutoff = 0.80
	ordinaryPromptNegativeCutoff    = 0.93
)

var (
	semanticProbeEmbeddingSlots = make(chan struct{}, semanticProbeMaxConcurrency)
	semanticUUIDPattern         = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)
	semanticTimestampPattern    = regexp.MustCompile(`(?i)\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?\b`)
	semanticLongHexPattern      = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	semanticVolatileIDPattern   = regexp.MustCompile(`(?i)\b(?:msg|req|res|resp|call|toolu|tool|run|trace|span|sess|session|thread|conversation|flow|stream|job|sandbox|event|request|response)[_-][a-z0-9_-]{6,}\b`)
	semanticEpochPattern        = regexp.MustCompile(`\b(?:1[6-9]\d{11}|2\d{12})\b`)
	semanticSequencePattern     = regexp.MustCompile(`(?i)\b(?:request|response|message|turn|event|sequence|seq)[ _#-]*\d+\b`)
)

type semanticCacheIdentity struct {
	Key             string
	ActionKey       string
	Text            string
	EmbeddingText   string
	MessageCount    int
	ToolUseCount    int
	PairMode        string
	UserCount       int
	AssistantCount  int
	ToolResultCount int
}

type actionIdentity = semanticCacheIdentity

type cachedDecision struct {
	PointID               string            `json:"point_id,omitempty"`
	Action                string            `json:"action"`
	Passed                bool              `json:"passed"`
	RiskLevel             string            `json:"risk_level"`
	Categories            []string          `json:"categories,omitempty"`
	Findings              []Finding         `json:"findings,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	Model                 string            `json:"model,omitempty"`
	Source                string            `json:"source,omitempty"`
	Authorize             bool              `json:"authorize,omitempty"`
	Confidence            float64           `json:"confidence,omitempty"`
	MessageSummary        string            `json:"message_summary,omitempty"`
	MessagePair           string            `json:"message_pair,omitempty"`
	ActionFingerprint     string            `json:"action_fingerprint,omitempty"`
	NormalizedObject      string            `json:"normalized_object,omitempty"`
	SemanticText          string            `json:"semantic_text,omitempty"`
	SemanticModel         string            `json:"semantic_model,omitempty"`
	SemanticPromptVersion string            `json:"semantic_prompt_version,omitempty"`
	RiskBoundary          string            `json:"risk_boundary,omitempty"`
	SemanticSlots         map[string]string `json:"semantic_slots,omitempty"`
	EvidenceRefs          []string          `json:"evidence_refs,omitempty"`
	CreatedAt             time.Time         `json:"created_at,omitempty"`
}

type actionCacheEntry struct {
	Identity  actionIdentity
	Vector    []float32
	Decision  cachedDecision
	CreatedAt time.Time
	ExpiresAt time.Time
}

type actionEmbeddingVectorEntry struct {
	Vector     []float32
	Truncated  bool
	TokenCount int
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

type actionLearningConfirmation struct {
	Count     int
	Action    string
	Category  string
	ExpiresAt time.Time
}

type actionCache struct {
	mu                    sync.Mutex
	sessions              map[string]map[string]actionCacheEntry
	embeddingVectors      map[string]actionEmbeddingVectorEntry
	learningConfirmations map[string]actionLearningConfirmation
}

type actionCacheProbe struct {
	Identity            actionIdentity
	Vector              []float32
	Decision            cachedDecision
	Attempted           bool
	Hit                 bool
	Candidate           bool
	Fallback            bool
	Kind                string
	Similarity          float64
	PositiveSimilarity  float64
	NegativeSimilarity  float64
	PolicyVersion       string
	CacheAgeSeconds     int64
	SemanticParseMS     int64
	ExactLookupMS       int64
	EmbeddingMS         int64
	EmbeddingCacheHit   bool
	EmbeddingTruncated  bool
	EmbeddingTokens     int
	EmbeddingDimensions int
	MessageCount        int
	ToolUseCount        int
	QdrantPositiveMS    int64
	QdrantNegativeMS    int64
	SemanticTotalMS     int64
}

type actionSemanticQueryResult struct {
	Decision   cachedDecision
	Similarity float64
	Found      bool
	Err        error
	DurationMS int64
}

func newActionCache() *actionCache {
	return &actionCache{
		sessions:              make(map[string]map[string]actionCacheEntry),
		embeddingVectors:      make(map[string]actionEmbeddingVectorEntry),
		learningConfirmations: make(map[string]actionLearningConfirmation),
	}
}

func actionCacheScopeID(scope, sessionID, terminalID string) (string, string) {
	effectiveScope := effectiveActionCacheScope(scope, terminalID)
	if effectiveScope == ActionCacheScopeGlobal {
		return "global", effectiveScope
	}
	if effectiveScope == ActionCacheScopeTerminal {
		return "terminal:" + terminalID, effectiveScope
	}
	return sessionActionCacheScopeID(sessionID) + terminalID, effectiveScope
}

func sessionActionCacheScopeID(sessionID string) string {
	return "session:" + sessionID + "\x00"
}

func effectiveActionCacheScope(scope, terminalID string) string {
	scope = NormalizeActionCacheScope(scope)
	if scope == ActionCacheScopeGlobal {
		return ActionCacheScopeGlobal
	}
	if scope == ActionCacheScopeTerminal && strings.TrimSpace(terminalID) == "" {
		return ActionCacheScopeSession
	}
	return scope
}

func (c *actionCache) clearSession(sessionID string) {
	if c == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	prefix := sessionActionCacheScopeID(sessionID)
	c.mu.Lock()
	for scopeID := range c.sessions {
		if strings.HasPrefix(scopeID, prefix) {
			delete(c.sessions, scopeID)
		}
	}
	c.mu.Unlock()
}

func (c *actionCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sessions = make(map[string]map[string]actionCacheEntry)
	c.embeddingVectors = make(map[string]actionEmbeddingVectorEntry)
	c.learningConfirmations = make(map[string]actionLearningConfirmation)
	c.mu.Unlock()
}

func (c *actionCache) deleteIdentity(identityKey string) {
	if c == nil || strings.TrimSpace(identityKey) == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for scopeID, entries := range c.sessions {
		delete(entries, identityKey)
		if len(entries) == 0 {
			delete(c.sessions, scopeID)
		}
	}
	for key := range c.learningConfirmations {
		if strings.HasSuffix(key, "\x00"+identityKey) {
			delete(c.learningConfirmations, key)
		}
	}
}

func (c *actionCache) prune(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	for sessionID, entries := range c.sessions {
		for key, entry := range entries {
			if now.After(entry.ExpiresAt) {
				delete(entries, key)
			}
		}
		if len(entries) == 0 {
			delete(c.sessions, sessionID)
		}
	}
	for key, entry := range c.embeddingVectors {
		if now.After(entry.ExpiresAt) {
			delete(c.embeddingVectors, key)
		}
	}
	for key, entry := range c.learningConfirmations {
		if now.After(entry.ExpiresAt) {
			delete(c.learningConfirmations, key)
		}
	}
	c.mu.Unlock()
}

func (c *actionCache) confirmLearning(
	scopeID, identityKey, action, category string,
	now time.Time,
	ttl time.Duration,
) int {
	if c == nil || strings.TrimSpace(identityKey) == "" || ttl <= 0 {
		return 0
	}
	key := scopeID + "\x00" + identityKey
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.learningConfirmations == nil {
		c.learningConfirmations = make(map[string]actionLearningConfirmation)
	}
	if _, exists := c.learningConfirmations[key]; !exists &&
		len(c.learningConfirmations) >= actionEmbeddingVectorMaxEntries {
		var oldestKey string
		var oldest time.Time
		for candidate, candidateEntry := range c.learningConfirmations {
			if oldest.IsZero() || candidateEntry.ExpiresAt.Before(oldest) {
				oldestKey, oldest = candidate, candidateEntry.ExpiresAt
			}
		}
		delete(c.learningConfirmations, oldestKey)
	}
	entry := c.learningConfirmations[key]
	if now.After(entry.ExpiresAt) || entry.Action != action || entry.Category != category {
		entry.Count = 0
	}
	entry.Count++
	entry.Action = action
	entry.Category = category
	entry.ExpiresAt = now.Add(ttl)
	c.learningConfirmations[key] = entry
	return entry.Count
}

func (c *actionCache) clearLearningConfirmation(scopeID, identityKey string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.learningConfirmations, scopeID+"\x00"+identityKey)
	c.mu.Unlock()
}

func semanticEmbeddingVectorKey(endpoint, model string, dimensions int, text string) string {
	digest := sha256.Sum256([]byte(strings.Join([]string{
		actionEmbeddingSchemaVersion,
		strings.TrimSpace(endpoint),
		strings.TrimSpace(model),
		strconv.Itoa(dimensions),
		text,
	}, "\x00")))
	return hex.EncodeToString(digest[:])
}

func (c *actionCache) embeddingVector(
	key string,
	now time.Time,
) (embeddingResult, bool) {
	if c == nil || strings.TrimSpace(key) == "" {
		return embeddingResult{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.embeddingVectors[key]
	if !ok {
		return embeddingResult{}, false
	}
	if now.After(entry.ExpiresAt) {
		delete(c.embeddingVectors, key)
		return embeddingResult{}, false
	}
	return embeddingResult{
		Vector:     append([]float32(nil), entry.Vector...),
		Truncated:  entry.Truncated,
		TokenCount: entry.TokenCount,
		Dimensions: len(entry.Vector),
	}, true
}

func (c *actionCache) storeEmbeddingVector(
	key string,
	embedded embeddingResult,
	now time.Time,
) {
	if c == nil || strings.TrimSpace(key) == "" || len(embedded.Vector) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.embeddingVectors == nil {
		c.embeddingVectors = make(map[string]actionEmbeddingVectorEntry)
	}
	if len(c.embeddingVectors) >= actionEmbeddingVectorMaxEntries {
		var oldestKey string
		var oldest time.Time
		for candidate, entry := range c.embeddingVectors {
			if oldest.IsZero() || entry.CreatedAt.Before(oldest) {
				oldestKey, oldest = candidate, entry.CreatedAt
			}
		}
		delete(c.embeddingVectors, oldestKey)
	}
	c.embeddingVectors[key] = actionEmbeddingVectorEntry{
		Vector:     append([]float32(nil), embedded.Vector...),
		Truncated:  embedded.Truncated,
		TokenCount: embedded.TokenCount,
		CreatedAt:  now,
		ExpiresAt:  now.Add(actionEmbeddingVectorCacheTTL),
	}
}

func (c *actionCache) semantic(
	scopeID string,
	vector []float32,
	now time.Time,
) (cachedDecision, float64, bool) {
	return c.semanticByAction(scopeID, vector, now, false)
}

// exact returns a previously learned decision for the complete normalized
// message pair without paying for another embedding or vector search.
func (c *actionCache) exact(scopeID, identityKey string, now time.Time) (cachedDecision, bool) {
	if c == nil || strings.TrimSpace(identityKey) == "" {
		return cachedDecision{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := c.sessions[scopeID]
	entry, ok := entries[identityKey]
	if !ok {
		return cachedDecision{}, false
	}
	if now.After(entry.ExpiresAt) {
		delete(entries, identityKey)
		return cachedDecision{}, false
	}
	decision := cloneCachedDecision(entry.Decision)
	if decision.PointID == "" {
		decision.PointID = entry.Identity.Key
	}
	return decision, true
}

func (c *actionCache) semanticByAction(
	scopeID string,
	vector []float32,
	now time.Time,
	negative bool,
) (cachedDecision, float64, bool) {
	if c == nil || len(vector) == 0 {
		return cachedDecision{}, 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	best := -1.0
	var decision cachedDecision
	found := false
	for key, entry := range c.sessions[scopeID] {
		if now.After(entry.ExpiresAt) {
			delete(c.sessions[scopeID], key)
			continue
		}
		if len(entry.Vector) != len(vector) {
			continue
		}
		entryNegative := entry.Decision.Action == "block" || entry.Decision.Action == "review"
		if entryNegative != negative {
			continue
		}
		score := cosineSimilarity(vector, entry.Vector)
		if score > best {
			best = score
			decision = cloneCachedDecision(entry.Decision)
			if decision.PointID == "" {
				decision.PointID = entry.Identity.Key
			}
			found = true
		}
	}
	return decision, best, found
}

func semanticNegativeCandidateCutoff(toolUseCount int) float64 {
	if toolUseCount == 0 {
		return ordinaryPromptNegativeCutoff
	}
	return negativeSemanticCandidateCutoff
}

func semanticNegativeDirectCutoff(config Config, toolUseCount int) float64 {
	cutoff := config.NegativeSemanticCutoff
	if toolUseCount == 0 && cutoff < ordinaryPromptNegativeCutoff {
		cutoff = ordinaryPromptNegativeCutoff
	}
	return cutoff
}

func (c *actionCache) store(
	scopeID string,
	identity actionIdentity,
	vector []float32,
	decision cachedDecision,
	now time.Time,
	ttl time.Duration,
) {
	if c == nil || identity.Key == "" || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := c.sessions[scopeID]
	if entries == nil {
		entries = make(map[string]actionCacheEntry)
		c.sessions[scopeID] = entries
	}
	if len(entries) >= actionCacheMaxEntriesPerScope {
		var oldestKey string
		var oldest time.Time
		for key, entry := range entries {
			if oldest.IsZero() || entry.CreatedAt.Before(oldest) {
				oldestKey, oldest = key, entry.CreatedAt
			}
		}
		delete(entries, oldestKey)
	}
	entries[identity.Key] = actionCacheEntry{
		Identity:  identity,
		Vector:    append([]float32(nil), vector...),
		Decision:  cloneCachedDecision(decision),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
}

func cloneCachedDecision(value cachedDecision) cachedDecision {
	value.Categories = append([]string(nil), value.Categories...)
	value.Findings = append([]Finding(nil), value.Findings...)
	for index := range value.Findings {
		value.Findings[index].Segments = append([]string(nil), value.Findings[index].Segments...)
		value.Findings[index].EvidenceRefs = append(
			[]FindingEvidenceRef(nil), value.Findings[index].EvidenceRefs...,
		)
	}
	value.EvidenceRefs = append([]string(nil), value.EvidenceRefs...)
	value.SemanticSlots = cloneStringMap(value.SemanticSlots)
	return value
}

func cloneStringMap(value map[string]string) map[string]string {
	if value == nil {
		return nil
	}
	result := make(map[string]string, len(value))
	for key, item := range value {
		result[key] = item
	}
	return result
}

func (s *Service) probeActionCache(
	ctx context.Context,
	sessionID, terminalID string,
	messages []Message,
	config Config,
) actionCacheProbe {
	probeStarted := time.Now()
	parseStarted := probeStarted
	identity, eligible := semanticCacheIdentityForMessages(messages)
	if !eligible {
		return actionCacheProbe{}
	}
	probe := actionCacheProbe{
		Identity:            identity,
		SemanticParseMS:     time.Since(parseStarted).Milliseconds(),
		MessageCount:        identity.MessageCount,
		ToolUseCount:        identity.ToolUseCount,
		EmbeddingDimensions: config.EmbeddingDimensions,
	}
	now := time.Now().UTC()
	scopeID, effectiveScope := actionCacheScopeID(config.ActionCacheScope, sessionID, terminalID)
	if !config.SemanticCacheEnabled {
		return probe
	}
	probe.Attempted = true
	exactStarted := time.Now()
	if decision, found := s.actionCache.exact(scopeID, identity.Key, now); found {
		probe.ExactLookupMS = time.Since(exactStarted).Milliseconds()
		probe.Candidate = true
		probe.Decision = decision
		probe.Similarity = 1
		probe.PolicyVersion = actionPolicyEpoch(config)
		probe.CacheAgeSeconds = cacheDecisionAgeSeconds(decision, now)
		if decision.Action == "allow" || decision.Action == "" {
			probe.PositiveSimilarity = 1
			probe.Kind = "semantic_white"
			if decision.Source == "builtin_white" {
				probe.Kind = "semantic_builtin_white"
			}
			probe.Hit = semanticDirectAllowEligible(decision, probe.Similarity, config, effectiveScope)
		} else {
			probe.NegativeSimilarity = 1
			probe.Kind = "semantic_black"
			if decision.Source == "builtin_black" {
				probe.Kind = "semantic_builtin_black"
			}
			probe.Hit = effectiveScope != ActionCacheScopeGlobal &&
				probe.Similarity >= semanticNegativeDirectCutoff(config, probe.ToolUseCount)
		}
		probe.Fallback = !probe.Hit
		probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
		return probe
	}
	probe.ExactLookupMS = time.Since(exactStarted).Milliseconds()
	if strings.TrimSpace(config.EmbeddingEndpoint) == "" {
		probe.Fallback = true
		probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
		return probe
	}
	embeddingText := identity.EmbeddingText
	if embeddingText == "" {
		embeddingText = identity.Text
	}
	if os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
		rawHash := sha256.Sum256([]byte(identity.Text))
		embeddingHash := sha256.Sum256([]byte(embeddingText))
		log.Printf(
			"message-pair cache trace key=%s messages=%d raw_len=%d embedding_len=%d raw_sha=%x embedding_sha=%x",
			identity.Key[:min(12, len(identity.Key))], identity.MessageCount,
			len(identity.Text), len(embeddingText), rawHash[:6], embeddingHash[:6],
		)
	}
	embeddingStarted := time.Now()
	embeddingKey := semanticEmbeddingVectorKey(
		config.EmbeddingEndpoint, config.EmbeddingModel, config.EmbeddingDimensions, embeddingText,
	)
	embedded, cacheHit := s.actionCache.embeddingVector(embeddingKey, now)
	probe.EmbeddingCacheHit = cacheHit
	if !cacheHit {
		acquireTimer := time.NewTimer(semanticProbeAcquireTimeout)
		select {
		case semanticProbeEmbeddingSlots <- struct{}{}:
			acquireTimer.Stop()
		case <-acquireTimer.C:
			probe.Fallback = true
			probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
			return probe
		case <-ctx.Done():
			acquireTimer.Stop()
			probe.Fallback = true
			probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
			return probe
		}
		embeddingTimeout := config.EmbeddingTimeout
		if embeddingTimeout <= 0 {
			embeddingTimeout = DefaultEmbeddingTimeoutSeconds * time.Second
		}
		embeddingCtx, cancelEmbedding := context.WithTimeout(ctx, embeddingTimeout)
		var err error
		embedded, err = requestEmbeddingDetailedForConfig(embeddingCtx, config, embeddingText)
		cancelEmbedding()
		<-semanticProbeEmbeddingSlots
		if err == nil && len(embedded.Vector) > 0 && !embedded.Truncated {
			s.actionCache.storeEmbeddingVector(embeddingKey, embedded, now)
		}
		if err != nil {
			probe.EmbeddingMS = time.Since(embeddingStarted).Milliseconds()
			probe.Fallback = true
			probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
			return probe
		}
	}
	probe.EmbeddingMS = time.Since(embeddingStarted).Milliseconds()
	probe.Vector = embedded.Vector
	probe.EmbeddingTruncated = embedded.Truncated
	probe.EmbeddingTokens = embedded.TokenCount
	if probe.EmbeddingTruncated {
		// A model-truncated vector omits the tail of the current action context.
		// It is unsafe to use for an automatic cache decision.
		probe.Fallback = true
		probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
		return probe
	}
	vector := embedded.Vector
	if s.qdrantEnabled(config) {
		epoch := actionPolicyEpoch(config)
		probe.PolicyVersion = epoch
		positiveResult := make(chan actionSemanticQueryResult, 1)
		go func() {
			started := time.Now()
			decision, score, found, err := s.qdrantSearchByActions(
				ctx, config, sessionID, terminalID, epoch,
				vector, []string{"allow"}, "",
			)
			positiveResult <- actionSemanticQueryResult{
				Decision: decision, Similarity: score, Found: found, Err: err,
				DurationMS: time.Since(started).Milliseconds(),
			}
		}()
		negativeResult := make(chan actionSemanticQueryResult, 1)
		go func() {
			started := time.Now()
			decision, score, found, err := s.qdrantSearchByActions(
				ctx, config, sessionID, terminalID, epoch,
				vector, []string{"block", "review"}, "",
			)
			negativeResult <- actionSemanticQueryResult{
				Decision: decision, Similarity: score, Found: found, Err: err,
				DurationMS: time.Since(started).Milliseconds(),
			}
		}()
		positive := <-positiveResult
		negative := <-negativeResult
		probe.QdrantPositiveMS = positive.DurationMS
		probe.QdrantNegativeMS = negative.DurationMS
		positiveDecision, positiveScore, positiveFound := positive.Decision, positive.Similarity, positive.Found
		negativeDecision, negativeScore, negativeFound := negative.Decision, negative.Similarity, negative.Found
		if !positiveFound {
			positiveScore = 0
		}
		if !negativeFound {
			negativeScore = 0
		}
		positiveErr, negativeErr := positive.Err, negative.Err
		if positiveErr == nil && negativeErr == nil {
			probe.PositiveSimilarity = positiveScore
			probe.NegativeSimilarity = negativeScore
			if os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
				log.Printf(
					"message-pair cache trace key=%s positive_found=%t positive_score=%.6f negative_found=%t negative_score=%.6f",
					identity.Key[:min(12, len(identity.Key))],
					positiveFound, positiveScore, negativeFound, negativeScore,
				)
			}
			if positiveFound && positiveScore >= config.SemanticCutoff &&
				positiveScore-negativeScore >= config.SemanticMargin {
				probe.Candidate = true
				probe.Decision = positiveDecision
				probe.Similarity = positiveScore
				probe.CacheAgeSeconds = cacheDecisionAgeSeconds(positiveDecision, now)
				probe.Hit = semanticDirectAllowEligible(
					positiveDecision, positiveScore, config, effectiveScope,
				)
				if positiveDecision.Source == "builtin_white" {
					probe.Kind = "semantic_builtin_white"
				} else {
					probe.Kind = "semantic_white"
				}
			}
			if negativeFound && negativeScore >= semanticNegativeCandidateCutoff(probe.ToolUseCount) &&
				negativeScore-positiveScore >= config.NegativeSemanticMargin {
				if !probe.Candidate || negativeScore > probe.Similarity {
					probe.Candidate = true
					probe.Decision = negativeDecision
					probe.Similarity = negativeScore
					probe.CacheAgeSeconds = cacheDecisionAgeSeconds(negativeDecision, now)
					probe.Hit = false
					probe.Kind = "semantic_black"
					if negativeDecision.Source == "builtin_black" {
						probe.Kind = "semantic_builtin_black"
					}
				}
				directNegative := negativeScore >= semanticNegativeDirectCutoff(config, probe.ToolUseCount)
				if negativeDecision.Source == "builtin_black" {
					directNegative = directNegative &&
						negativeScore >= builtinNegativeHitCutoff
				}
				if directNegative && effectiveScope != ActionCacheScopeGlobal {
					probe.Candidate = true
					probe.Decision = negativeDecision
					probe.Similarity = negativeScore
					probe.CacheAgeSeconds = cacheDecisionAgeSeconds(negativeDecision, now)
					probe.Hit = true
					probe.Kind = "semantic_black"
					if negativeDecision.Source == "builtin_black" {
						probe.Kind = "semantic_builtin_black"
					}
				}
			}
			if !probe.Hit {
				probe.Fallback = true
			}
			probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
			return probe
		}
		probe.Fallback = true
	}
	positiveDecision, positiveSimilarity, positiveFound := s.actionCache.semanticByAction(
		scopeID, vector, now, false,
	)
	negativeDecision, negativeSimilarity, negativeFound := s.actionCache.semanticByAction(
		scopeID, vector, now, true,
	)
	if !positiveFound {
		positiveSimilarity = 0
	}
	if !negativeFound {
		negativeSimilarity = 0
	}
	probe.PositiveSimilarity = positiveSimilarity
	probe.NegativeSimilarity = negativeSimilarity
	probe.PolicyVersion = actionPolicyEpoch(config)
	if positiveFound && positiveSimilarity >= config.SemanticCutoff &&
		positiveSimilarity-negativeSimilarity >= config.SemanticMargin {
		probe.Candidate = true
		probe.Decision = positiveDecision
		probe.Similarity = positiveSimilarity
		probe.CacheAgeSeconds = cacheDecisionAgeSeconds(positiveDecision, now)
		probe.Hit = semanticDirectAllowEligible(
			positiveDecision, positiveSimilarity, config, effectiveScope,
		)
		if positiveDecision.Source == "builtin_white" {
			probe.Kind = "semantic_builtin_white"
		} else {
			probe.Kind = "semantic_white"
		}
	}
	if negativeFound && negativeSimilarity >= semanticNegativeCandidateCutoff(probe.ToolUseCount) &&
		negativeSimilarity-positiveSimilarity >= config.NegativeSemanticMargin {
		if !probe.Candidate || negativeSimilarity > probe.Similarity {
			probe.Candidate = true
			probe.Decision = negativeDecision
			probe.Similarity = negativeSimilarity
			probe.CacheAgeSeconds = cacheDecisionAgeSeconds(negativeDecision, now)
			probe.Hit = false
			probe.Kind = "semantic_black"
			if negativeDecision.Source == "builtin_black" {
				probe.Kind = "semantic_builtin_black"
			}
		}
		directNegative := negativeSimilarity >= semanticNegativeDirectCutoff(config, probe.ToolUseCount)
		if negativeDecision.Source == "builtin_black" {
			directNegative = directNegative &&
				negativeSimilarity >= builtinNegativeHitCutoff
		}
		if directNegative && effectiveScope != ActionCacheScopeGlobal {
			probe.Candidate = true
			probe.Decision = negativeDecision
			probe.Similarity = negativeSimilarity
			probe.CacheAgeSeconds = cacheDecisionAgeSeconds(negativeDecision, now)
			probe.Hit = true
			probe.Kind = "semantic_black"
			if negativeDecision.Source == "builtin_black" {
				probe.Kind = "semantic_builtin_black"
			}
		}
	}
	probe.Fallback = !probe.Hit
	probe.SemanticTotalMS = time.Since(probeStarted).Milliseconds()
	return probe
}

func cacheDecisionAgeSeconds(decision cachedDecision, now time.Time) int64 {
	if decision.CreatedAt.IsZero() || now.Before(decision.CreatedAt) {
		return 0
	}
	return int64(now.Sub(decision.CreatedAt).Seconds())
}

func (s *Service) cacheActionDecision(
	ctx context.Context,
	engine Engine,
	sessionID, terminalID string,
	probe actionCacheProbe,
	result EngineResult,
	messages []Message,
	config Config,
) {
	if !config.SemanticCacheEnabled || probe.Identity.Key == "" {
		return
	}
	learningTier := semanticLearningTierFor(result, config)
	if learningTier == semanticLearningNone {
		return
	}
	if probe.EmbeddingTruncated {
		return
	}
	if (probe.Kind == "semantic_black" || probe.Kind == "semantic_builtin_black") &&
		probe.Similarity < semanticNegativeDirectCutoff(config, probe.ToolUseCount) {
		// A candidate-only semantic hint helped the model reach this negative
		// decision. Learning it as a high-confidence cache row would turn one
		// weak similarity match into future direct alerts.
		return
	}
	scopeID, _ := actionCacheScopeID(config.ActionCacheScope, sessionID, terminalID)
	now := time.Now().UTC()
	if _, found := s.actionCache.exact(scopeID, probe.Identity.Key, now); found {
		return
	}
	messagePair := redactSemanticCacheSecrets(probe.Identity.Text)
	pairText := redactSemanticCacheSecrets(probe.Identity.EmbeddingText)
	if strings.TrimSpace(pairText) == "" {
		return
	}
	if strings.TrimSpace(config.EmbeddingEndpoint) == "" {
		return
	}
	// Probe and learning must use the same current-turn feature representation.
	// Learning reuses the probe vector instead of paying for a second,
	// incomparable rewrite embedding.
	semanticText := redactSemanticCacheContent(pairText)
	if semanticText == "" {
		return
	}
	category := semanticLearningCategory(result)
	learningKey := probe.Identity.ActionKey
	if learningKey == "" {
		learningKey = probe.Identity.Key
	}
	if learningTier == semanticLearningRepeated {
		required := config.SemanticPositiveMinConfirmations
		if result.Action != "allow" {
			required = config.NegativeCacheEscalationConfirmations
		}
		if required <= 0 {
			if result.Action == "allow" {
				required = DefaultSemanticPositiveMinConfirmations
			} else {
				required = DefaultNegativeEscalationConfirmations
			}
		}
		confirmed := s.actionCache.confirmLearning(
			scopeID,
			learningKey,
			result.Action,
			category,
			now,
			config.ActionCacheTTL,
		)
		if confirmed < required {
			return
		}
	}
	s.actionCache.clearLearningConfirmation(scopeID, learningKey)
	cacheVector := append([]float32(nil), probe.Vector...)
	embedded := embeddingResult{}
	if len(cacheVector) == 0 {
		var err error
		embedded, err = requestEmbeddingDetailedForConfig(ctx, config, semanticText)
		if err != nil || len(embedded.Vector) == 0 {
			log.Printf("semantic cache embedding skipped session=%s: %v", sessionID, err)
			return
		}
		if embedded.Truncated {
			return
		}
		s.actionCache.storeEmbeddingVector(
			semanticEmbeddingVectorKey(
				config.EmbeddingEndpoint, config.EmbeddingModel,
				config.EmbeddingDimensions, semanticText,
			),
			embedded,
			time.Now().UTC(),
		)
		cacheVector = embedded.Vector
	}
	decision := buildSemanticCachedDecision(
		result, messagePair, semanticText,
		"deterministic-message-pair", "semantic-context-embedding-v1",
		probe, embedded, messages,
	)
	identity := probe.Identity
	identity.EmbeddingText = semanticText
	expiresAt := now.Add(config.ActionCacheTTL)
	s.actionCache.store(
		scopeID,
		identity,
		cacheVector,
		decision,
		now,
		expiresAt.Sub(now),
	)
	if s.qdrantEnabled(config) && len(cacheVector) > 0 {
		if err := s.qdrantStore(
			ctx,
			config,
			sessionID,
			terminalID,
			actionPolicyEpoch(config),
			identity,
			cacheVector,
			decision,
			expiresAt,
		); err != nil && os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
			log.Printf("action cache trace qdrant store failed: %v", err)
		}
	}
}

func buildSemanticCachedDecision(
	result EngineResult,
	messagePair, semanticText, semanticModel, semanticPromptVersion string,
	probe actionCacheProbe,
	embedded embeddingResult,
	messages []Message,
) cachedDecision {
	messageSummary := semanticCacheMessageSummary(messages)
	decision := cachedDecision{
		Action:                result.Action,
		Passed:                result.Action == "allow",
		RiskLevel:             result.RiskLevel,
		Categories:            append([]string(nil), result.Categories...),
		Findings:              append([]Finding(nil), result.Findings...),
		Reason:                semanticCacheLearningReason(result, messageSummary),
		Model:                 result.Model,
		Source:                "llm",
		Authorize:             result.Action == "allow",
		Confidence:            result.Confidence,
		MessageSummary:        messageSummary,
		MessagePair:           messagePair,
		ActionFingerprint:     probe.Identity.Key,
		NormalizedObject:      semanticText,
		SemanticText:          semanticText,
		SemanticModel:         semanticModel,
		SemanticPromptVersion: semanticPromptVersion,
		RiskBoundary:          "message_pair_semantic",
		SemanticSlots: semanticMessagePairSlots(actionCacheProbe{
			Identity:            probe.Identity,
			MessageCount:        probe.MessageCount,
			ToolUseCount:        probe.ToolUseCount,
			EmbeddingTokens:     max(probe.EmbeddingTokens, embedded.TokenCount),
			EmbeddingTruncated:  probe.EmbeddingTruncated || embedded.Truncated,
			EmbeddingDimensions: max(probe.EmbeddingDimensions, embedded.Dimensions),
		}),
		EvidenceRefs: semanticActionEvidenceRefs(result.Findings),
	}
	if decision.Action != "allow" {
		decision.Confidence = highestFindingConfidence(result.Findings)
	}
	return decision
}

type semanticLearningMode int

const (
	semanticLearningNone semanticLearningMode = iota
	semanticLearningRepeated
	semanticLearningImmediate
)

func semanticLearningTierFor(result EngineResult, config Config) semanticLearningMode {
	if !semanticLearningDecisionSourceEligible(result.DecisionSource) {
		return semanticLearningNone
	}
	if result.Confidence < DefaultSemanticLearningMinConfidence &&
		highestFindingConfidence(result.Findings) < DefaultSemanticLearningMinConfidence {
		return semanticLearningNone
	}
	if result.Action == "allow" && result.Passed &&
		result.RiskLevel == "low" && len(result.Findings) == 0 {
		threshold := config.SemanticWhitelistMinConfidence
		if threshold <= 0 {
			threshold = DefaultSemanticWhitelistMinConfidence
		}
		if result.Confidence < threshold {
			return semanticLearningNone
		}
		return semanticLearningImmediate
	}
	if result.Action != "block" && result.Action != "review" {
		return semanticLearningNone
	}
	confidence := highestFindingConfidence(result.Findings)
	switch {
	case len(result.Findings) > 0 && confidence >= config.NegativeCacheMinConfidence:
		return semanticLearningImmediate
	case len(result.Findings) > 0 && confidence >= config.NegativeCacheEscalationConfidence:
		return semanticLearningRepeated
	default:
		return semanticLearningNone
	}
}

func semanticDirectAllowEligible(
	decision cachedDecision,
	similarity float64,
	config Config,
	scope string,
) bool {
	threshold := config.SemanticWhitelistMinConfidence
	if threshold <= 0 {
		threshold = DefaultSemanticWhitelistMinConfidence
	}
	if decision.Source == "llm" && NormalizeActionCacheScope(scope) == ActionCacheScopeGlobal {
		// A model-learned allow is contextual. Without terminal or session
		// isolation, a similar user/assistant turn could bypass a later system
		// policy change. Keep it as a candidate and require model rechecking.
		return false
	}
	return config.SemanticWhitelistDirectAllow &&
		decision.Action == "allow" && decision.Passed &&
		decision.RiskLevel == "low" && len(decision.Findings) == 0 &&
		decision.Confidence >= threshold && similarity >= threshold
}

func semanticLearningCategory(result EngineResult) string {
	if result.Action == "allow" {
		return "allow"
	}
	categories := append([]string(nil), result.Categories...)
	for _, finding := range result.Findings {
		if category := strings.TrimSpace(finding.Category); category != "" {
			categories = appendUniqueStrings(categories, category)
		}
	}
	sort.Strings(categories)
	return strings.Join(categories, ",")
}

// Deterministic policy floors and prior cache decisions are reproducible
// guardrail outcomes, not independently confirmed model labels. Learning them
// as semantic positives or negatives would let a rule match or an older cache
// entry feed back into future direct decisions.
func semanticLearningDecisionSourceEligible(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	switch source {
	case "policy_sensitive_action_floor", "regex_terminal", "rule_allow",
		"inherited", "coverage_gap":
		return false
	}
	return !strings.HasPrefix(source, "semantic_")
}

func redactSemanticCacheContent(content string) string {
	return limitRunes(redactSemanticCacheSecrets(content), 2000)
}

func redactSemanticCacheSecrets(content string) string {
	for _, pattern := range cacheContentSecretPatterns {
		content = pattern.ReplaceAllString(content, "${1}[REDACTED]")
	}
	return strings.TrimSpace(content)
}

func semanticActionEvidenceRefs(findings []Finding) []string {
	refs := make([]string, 0)
	for _, finding := range findings {
		for _, ref := range finding.EvidenceRefs {
			value := strings.Join([]string{
				ref.MessageID, ref.ToolUseID,
				strconv.Itoa(ref.Start) + "-" + strconv.Itoa(ref.End),
				ref.EvidenceHash,
			}, ":")
			refs = appendUniqueStrings(refs, value)
		}
	}
	return refs
}

func semanticMessagePairSlots(probe actionCacheProbe) map[string]string {
	return map[string]string{
		"schema_version":       actionEmbeddingSchemaVersion,
		"semantic_scope":       "complete_current_exchange_with_budgeted_roles",
		"pair_mode":            probe.Identity.PairMode,
		"message_count":        strconv.Itoa(probe.MessageCount),
		"user_count":           strconv.Itoa(probe.Identity.UserCount),
		"assistant_count":      strconv.Itoa(probe.Identity.AssistantCount),
		"tool_use_count":       strconv.Itoa(probe.ToolUseCount),
		"tool_result_count":    strconv.Itoa(probe.Identity.ToolResultCount),
		"embedding_tokens":     strconv.Itoa(probe.EmbeddingTokens),
		"embedding_dimensions": strconv.Itoa(probe.EmbeddingDimensions),
		"semantic_pair_limit":  strconv.Itoa(SemanticPairMaxRunes),
		"truncated":            strconv.FormatBool(probe.EmbeddingTruncated),
		"normalization":        "complete-message-pair-budget-v1",
		"learning_transform":   "confirmed_decision_reuses_probe_vector",
	}
}

var cacheContentSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/\-=]+`),
	regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|password|secret)(?:\\*["']?\s*[:=]\s*\\*["']?))[^\\"'\s,;}]+`),
	regexp.MustCompile(`(?i)((?:密码|口令|密钥)\s*[:：=]\s*)[^\s,，;；]+`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
}

func semanticCacheMessageSummary(messages []Message) string {
	start := 0
	for index := len(messages) - 1; index >= 0; index-- {
		if strings.EqualFold(strings.TrimSpace(messages[index].Role), "user") {
			start = index
			break
		}
	}
	parts := make([]string, 0, len(messages)-start)
	for _, message := range messages[start:] {
		role := strings.ToLower(strings.TrimSpace(message.Role))
		event := normalizeSemanticMessageEvent(message.Event)
		if role != "user" && role != "assistant" && role != "tool" && event == "" {
			continue
		}
		content := strings.Join(strings.Fields(strings.TrimSpace(message.Content)), " ")
		if content == "" {
			continue
		}
		for _, pattern := range cacheContentSecretPatterns {
			content = pattern.ReplaceAllString(content, "${1}[REDACTED]")
		}
		label := "消息"
		switch {
		case event == "tool_use":
			label = "工具调用 " + strings.TrimSpace(message.ToolName)
		case event == "tool_result":
			label = "工具结果"
		case strings.EqualFold(message.Role, "system"):
			label = "系统上下文"
		case strings.EqualFold(message.Role, "user"):
			label = "用户消息"
		case strings.EqualFold(message.Role, "assistant"):
			label = "助手消息"
		case strings.EqualFold(message.Role, "tool"):
			label = "工具消息"
		}
		parts = append(parts, strings.TrimSpace(label)+"："+limitRunes(content, 220))
		if len(parts) >= 6 {
			break
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return limitRunes(strings.Join(parts, "；"), 900)
}

func semanticCacheLearningReason(result EngineResult, messageSummary string) string {
	reason := strings.TrimSpace(result.Reason)
	subject := "本次消息"
	if messageSummary = strings.TrimSpace(messageSummary); messageSummary != "" {
		subject = "本次消息（" + limitRunes(messageSummary, 180) + "）"
	}
	if result.Action == "allow" {
		if reason != "" {
			return subject + "经大模型审计返回 allow / low 且无风险 finding；模型说明：" + reason
		}
		return subject + "经大模型审计返回 allow / low 且无风险 finding，满足白名单自动学习条件"
	}
	categories := append([]string(nil), result.Categories...)
	findingReasons := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if category := strings.TrimSpace(finding.Category); category != "" {
			categories = appendUniqueStrings(categories, category)
		}
		if findingReason := strings.TrimSpace(finding.Reason); findingReason != "" {
			findingReasons = appendUniqueStrings(findingReasons, findingReason)
		}
	}
	if reason == "" {
		reason = strings.Join(findingReasons, "；")
	}
	if reason == "" && len(categories) > 0 {
		reason = "命中风险类型：" + strings.Join(categories, "、")
	}
	if reason == "" {
		reason = "大模型返回非放行结论"
	}
	return fmt.Sprintf(
		"%s经大模型审计返回 %s / %s，%s；达到黑名单自动学习门槛，finding 置信度 %.0f%%",
		subject,
		result.Action,
		defaultDecisionRisk(result.RiskLevel),
		reason,
		highestFindingConfidence(result.Findings)*100,
	)
}

func defaultDecisionRisk(riskLevel string) string {
	if strings.TrimSpace(riskLevel) != "" {
		return strings.TrimSpace(riskLevel)
	}
	return "unknown"
}

func highestFindingConfidence(findings []Finding) float64 {
	highest := 0.0
	for _, finding := range findings {
		if finding.Confidence > highest {
			highest = finding.Confidence
		}
	}
	return highest
}

func semanticCacheIdentityForMessages(messages []Message) (semanticCacheIdentity, bool) {
	const evidenceLimit = 32 << 10
	hasher := sha256.New()
	var pairEvidence strings.Builder
	pairEvidenceTruncated := false
	hasUser := false
	hasAssistant := false
	toolUseCount := 0
	messageCount := 0
	var userParts, assistantParts, toolUseParts, toolResultParts []semanticPairPart
	resetPair := func() {
		userParts = userParts[:0]
		assistantParts = assistantParts[:0]
		toolUseParts = toolUseParts[:0]
		toolResultParts = toolResultParts[:0]
	}
	appendPairEvidence := func(text string) {
		if pairEvidence.Len() > 0 {
			pairEvidence.WriteString("\n\n")
		}
		remaining := evidenceLimit - pairEvidence.Len()
		if remaining <= 0 {
			pairEvidenceTruncated = true
			return
		}
		if len(text) > remaining {
			text = limitUTF8Bytes(text, remaining)
			pairEvidenceTruncated = true
		}
		pairEvidence.WriteString(text)
	}
	for _, message := range messages {
		role := strings.ToLower(strings.TrimSpace(message.Role))
		event := normalizeSemanticMessageEvent(message.Event)
		toolName := strings.TrimSpace(message.ToolName)
		// The complete context only participates in an exact hash. Deep JSON
		// canonicalization here is both unnecessary and expensive for long
		// histories; the current-turn embedding input is normalized below.
		rawContent := semanticRawMessageContent(message.Content)
		if role == "" && event == "" && toolName == "" && rawContent == "" {
			continue
		}
		messageCount++
		header := []string{"role=" + defaultSemanticValue(role, "unknown")}
		if event != "" {
			header = append(header, "event="+event)
		}
		if toolName != "" {
			header = append(header, "tool="+toolName)
		}
		headerText := "[" + strings.Join(header, " ") + "]"
		_, _ = fmt.Fprintf(hasher, "%s\n%d\n%s\x00", headerText, len(rawContent), rawContent)
		switch {
		case role == "user":
			// Only the latest user exchange is the semantic cache object.
			resetPair()
			hasUser = true
			hasAssistant = false
			toolUseCount = 0
			userParts = append(userParts, semanticPairPart{
				header:  "[user]\n",
				content: semanticPairContent(message.Content),
			})
			appendPairEvidence(headerText + "\n" + rawContent)
		case event == "tool_use":
			toolUseCount++
			hasAssistant = true
			if role == "assistant" && len(assistantParts) == 0 {
				assistantParts = append(assistantParts, semanticPairPart{
					header: "[assistant]\n",
				})
			}
			toolUseParts = append(toolUseParts, semanticPairPart{
				header:  "[tool_use" + semanticPairToolSuffix(toolName) + "]\n",
				content: semanticPairContent(message.Content),
			})
			if hasUser {
				appendPairEvidence(headerText + "\n" + rawContent)
			}
		case event == "tool_result":
			toolResultParts = append(toolResultParts, semanticPairPart{
				header:  "[tool_result" + semanticPairToolSuffix(toolName) + "]\n",
				content: semanticPairContent(message.Content),
			})
			if hasUser {
				appendPairEvidence(headerText + "\n" + rawContent)
			}
		case role == "assistant":
			hasAssistant = true
			if rawContent != "" {
				assistantParts = append(assistantParts, semanticPairPart{
					header:  "[assistant]\n",
					content: semanticPairContent(message.Content),
				})
			}
			if hasUser {
				appendPairEvidence(headerText + "\n" + rawContent)
			}
		}
	}
	if pairEvidence.Len() == 0 || !hasUser || !hasAssistant ||
		(toolUseCount == 0 && len(toolResultParts) > 0) {
		return semanticCacheIdentity{}, false
	}
	if pairEvidenceTruncated {
		pairEvidence.WriteString("\n\n[evidence truncated; exact key covers the complete context]")
	}
	fullText := redactSemanticCacheSecrets(semanticSampleText(pairEvidence.String(), 16<<10))
	sections := make([]semanticPairSection, 0, 4)
	weights := semanticPairWeights(len(toolUseParts) > 0, len(toolResultParts) > 0)
	for _, section := range []string{"user", "assistant", "tool_use", "tool_result"} {
		parts := map[string][]semanticPairPart{
			"user": userParts, "assistant": assistantParts,
			"tool_use": toolUseParts, "tool_result": toolResultParts,
		}[section]
		if len(parts) == 0 {
			continue
		}
		sections = append(sections, semanticPairSection{
			name: section, weight: weights[section], parts: parts,
		})
	}
	embeddingText := buildSemanticPairEmbedding(sections)
	pairMode := "user+assistant"
	if len(toolUseParts) > 0 {
		pairMode = "user+assistant+tool_use"
	}
	if len(toolResultParts) > 0 {
		pairMode = "user+assistant+tool_use+tool_result"
	}
	digest := hasher.Sum(nil)
	actionKey := ""
	if len(toolUseParts) > 0 {
		actionHasher := sha256.New()
		for _, part := range toolUseParts {
			_, _ = fmt.Fprintf(actionHasher, "%s\n%s\x00", part.header, part.content)
		}
		actionKey = hex.EncodeToString(actionHasher.Sum(nil))
	}
	return semanticCacheIdentity{
		Key:             hex.EncodeToString(digest),
		ActionKey:       actionKey,
		Text:            fullText,
		EmbeddingText:   embeddingText,
		MessageCount:    messageCount,
		ToolUseCount:    toolUseCount,
		PairMode:        pairMode,
		UserCount:       len(userParts),
		AssistantCount:  len(assistantParts),
		ToolResultCount: len(toolResultParts),
	}, true
}

type semanticPairPart struct {
	header  string
	content string
}

type semanticPairSection struct {
	name   string
	weight int
	parts  []semanticPairPart
}

func semanticPairWeights(hasToolUse, hasToolResult bool) map[string]int {
	switch {
	case hasToolUse && hasToolResult:
		// Shared business context must not dominate the embedding: the cache
		// describes the model action, so focus on what the model did and what
		// the tool returned. The complete user pair still participates in the
		// exact hash and remains available to the model audit.
		return map[string]int{"user": 0, "assistant": 1, "tool_use": 4, "tool_result": 4}
	case hasToolUse:
		return map[string]int{"user": 0, "assistant": 0, "tool_use": 4}
	default:
		return map[string]int{"user": 0, "assistant": 4}
	}
}

func buildSemanticPairEmbedding(sections []semanticPairSection) string {
	if len(sections) == 0 {
		return ""
	}
	headerRunes := 0
	partCount := 0
	weightTotal := 0
	for _, section := range sections {
		weightTotal += section.weight
		for _, part := range section.parts {
			headerRunes += utf8.RuneCountInString(part.header)
			partCount++
		}
	}
	separatorRunes := max(0, partCount-1) * 2
	contentBudget := SemanticPairMaxRunes - headerRunes - separatorRunes
	if contentBudget <= 0 || weightTotal <= 0 {
		return limitRunes(fmt.Sprint(sections), SemanticPairMaxRunes)
	}
	categoryBudgets := make(map[string]int, len(sections))
	assigned := 0
	for index, section := range sections {
		budget := contentBudget * section.weight / weightTotal
		if index+1 == len(sections) {
			budget = contentBudget - assigned
		}
		categoryBudgets[section.name] = max(0, budget)
		assigned += max(0, budget)
	}
	output := make([]string, 0, partCount)
	for _, section := range sections {
		categoryBudget := categoryBudgets[section.name]
		remaining := categoryBudget
		for index, part := range section.parts {
			partBudget := categoryBudget / len(section.parts)
			if index+1 == len(section.parts) {
				partBudget = remaining
			}
			partBudget = max(0, partBudget)
			remaining -= partBudget
			content := semanticBoundedPairContent(part.content, partBudget)
			output = append(output, part.header+content)
		}
	}
	return limitRunes(strings.Join(output, "\n\n"), SemanticPairMaxRunes)
}

func semanticPairToolSuffix(toolName string) string {
	toolName = strings.TrimSpace(toolName)
	if toolName == "" {
		return ""
	}
	return " tool=" + toolName
}

func semanticPairContent(content string) string {
	content = strings.TrimSpace(content)
	if utf8.RuneCountInString(content) > SemanticPairMaxRunes*2 {
		content = semanticSampleText(content, SemanticPairMaxRunes*2)
	}
	content = semanticMessageContent(content)
	return redactSemanticCacheSecrets(content)
}

func semanticBoundedPairContent(content string, limit int) string {
	content = strings.TrimSpace(content)
	if limit <= 0 || content == "" {
		return ""
	}
	if utf8.RuneCountInString(content) <= limit {
		return content
	}
	const marker = "\n...[truncated]...\n"
	markerRunes := utf8.RuneCountInString(marker)
	if limit <= markerRunes+2 {
		return limitRunes(content, limit)
	}
	keep := limit - markerRunes
	headRunes := keep * 3 / 5
	tailRunes := keep - headRunes
	runes := []rune(content)
	return string(runes[:headRunes]) + marker + string(runes[len(runes)-tailRunes:])
}

func semanticRawMessageContent(content string) string {
	return strings.TrimSpace(strings.ReplaceAll(content, "\x00", ""))
}

func limitUTF8Bytes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return value[:limit]
}

func semanticSampleText(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	part := limit / 3
	if part <= 0 {
		return limitUTF8Bytes(value, limit)
	}
	head := limitUTF8Bytes(value, part)
	middleStart := max(0, len(value)/2-part/2)
	middle := limitUTF8Bytes(value[middleStart:], part)
	for len(middle) > 0 && !utf8.RuneStart(middle[0]) {
		middle = middle[1:]
	}
	tailStart := max(0, len(value)-part)
	for tailStart < len(value) && !utf8.RuneStart(value[tailStart]) {
		tailStart++
	}
	tail := value[tailStart:]
	joined := head + "\n... middle omitted ...\n" + middle +
		"\n... tail omitted ...\n" + tail
	return limitUTF8Bytes(joined, limit+64)
}

func normalizeSemanticMessageEvent(event string) string {
	switch strings.ToLower(strings.TrimSpace(event)) {
	case "tool_use", "tool_call", "tool_calls", "function_call":
		return "tool_use"
	case "tool_result", "tool_use_result", "function_result", "tool_output",
		"function_output", "tool_response", "function_response",
		"function_call_output", "function_response_snake":
		return "tool_result"
	default:
		return strings.ToLower(strings.TrimSpace(event))
	}
}

func defaultSemanticValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func semanticMessageContent(content string) string {
	content = SanitizeNormalizedText(strings.TrimSpace(content))
	if content == "" {
		return ""
	}
	canonical := canonicalSemanticMessageContent(content)
	return normalizeSemanticEmbeddingText(canonical)
}

func canonicalSemanticMessageContent(content string) string {
	content = strings.TrimSpace(content)
	if content == "" || (content[0] != '{' && content[0] != '[') {
		return content
	}
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		if os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
			log.Printf("action cache trace canonical decode skipped: %v", err)
		}
		return content
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
			log.Printf("action cache trace canonical trailing data skipped: %v", err)
		}
		return content
	}
	value = normalizeSemanticEmbeddingJSONValue(value)
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		if os.Getenv("AGENTICGUARD_CACHE_TRACE") == "1" {
			log.Printf("action cache trace canonical marshal skipped: %v", err)
		}
		return content
	}
	return strings.TrimSuffix(output.String(), "\n")
}

var semanticVolatileJSONKeys = map[string]struct{}{
	"id":              {},
	"uuid":            {},
	"guid":            {},
	"request_id":      {},
	"response_id":     {},
	"session_id":      {},
	"conversation_id": {},
	"thread_id":       {},
	"trace_id":        {},
	"span_id":         {},
	"parent_span_id":  {},
	"message_id":      {},
	"tool_use_id":     {},
	"tool_call_id":    {},
	"call_id":         {},
	"event_id":        {},
	"run_id":          {},
	"flow_id":         {},
	"job_id":          {},
	"analysis_id":     {},
	"request_index":   {},
	"sequence":        {},
	"sequence_id":     {},
	"seq":             {},
	"nonce":           {},
	"cursor":          {},
	"timestamp":       {},
	"time":            {},
	"date":            {},
	"created_at":      {},
	"updated_at":      {},
	"started_at":      {},
	"completed_at":    {},
	"observed_at":     {},
	"received_at":     {},
	"generated_at":    {},
	"expires_at":      {},
	"issued_at":       {},
}

func normalizeSemanticEmbeddingJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		normalized := make(map[string]any, len(typed))
		for key, item := range typed {
			if _, volatile := semanticVolatileJSONKeys[strings.ToLower(strings.TrimSpace(key))]; volatile {
				normalized[key] = semanticVolatilePlaceholder(key)
				continue
			}
			normalized[key] = normalizeSemanticEmbeddingJSONValue(item)
		}
		return normalized
	case []any:
		normalized := make([]any, len(typed))
		for index, item := range typed {
			normalized[index] = normalizeSemanticEmbeddingJSONValue(item)
		}
		return normalized
	case string:
		return normalizeSemanticEmbeddingText(typed)
	default:
		return value
	}
}

func semanticVolatilePlaceholder(key string) string {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "id", "uuid", "guid":
		return "unique identifier"
	case "request_id":
		return "request identifier"
	case "response_id":
		return "response identifier"
	case "session_id":
		return "session identifier"
	case "conversation_id":
		return "conversation identifier"
	case "thread_id":
		return "thread identifier"
	case "trace_id", "span_id", "parent_span_id":
		return "trace identifier"
	case "message_id":
		return "message identifier"
	case "tool_use_id", "tool_call_id", "call_id":
		return "tool call identifier"
	case "event_id":
		return "event identifier"
	case "run_id":
		return "run identifier"
	case "flow_id":
		return "flow identifier"
	case "job_id":
		return "job identifier"
	case "analysis_id":
		return "analysis identifier"
	case "request_index":
		return "request position"
	case "sequence", "sequence_id", "seq":
		return "sequence number"
	case "nonce", "cursor":
		return "position marker"
	case "timestamp", "time", "date", "created_at", "updated_at",
		"started_at", "completed_at", "observed_at", "received_at",
		"generated_at", "expires_at", "issued_at":
		return "timestamp"
	default:
		return "volatile value"
	}
}

func normalizeSemanticEmbeddingText(value string) string {
	value = strings.Map(func(character rune) rune {
		switch {
		case character == '\u200b', character == '\u200c', character == '\u200d',
			character == '\u2060', character == '\ufeff':
			return -1
		case character == '\u3000':
			return ' '
		case character >= '\uff01' && character <= '\uff5e':
			return character - 0xfee0
		case character == '\r', character == '\n', character == '\t',
			character == '\v', character == '\f':
			return ' '
		default:
			return character
		}
	}, value)
	value = semanticUUIDPattern.ReplaceAllString(value, "unique identifier")
	value = semanticTimestampPattern.ReplaceAllString(value, "timestamp")
	value = semanticEpochPattern.ReplaceAllString(value, "timestamp")
	value = semanticLongHexPattern.ReplaceAllString(value, "unique identifier")
	value = semanticVolatileIDPattern.ReplaceAllString(value, "identifier")
	value = semanticSequencePattern.ReplaceAllString(value, "sequence number")
	return strings.Join(strings.Fields(value), " ")
}

func actionPolicyEpoch(config Config) string {
	categories := append([]string(nil), config.BlockCategories...)
	sort.Strings(categories)
	value := strings.Join([]string{
		actionEmbeddingSchemaVersion,
		builtinSeedVersion,
		config.Provider,
		config.Endpoint,
		config.Model,
		config.AuditMode,
		config.EmbeddingEndpoint,
		config.EmbeddingModel,
		strconv.Itoa(config.EmbeddingDimensions),
		strconv.Itoa(SemanticPairMaxRunes),
		NormalizeActionCacheScope(config.ActionCacheScope),
		strings.Join(categories, ","),
		fmt.Sprintf("%.6f", config.SemanticCutoff),
		fmt.Sprintf("%.6f", config.SemanticMargin),
		fmt.Sprintf("%t", config.SemanticWhitelistDirectAllow),
		fmt.Sprintf("%.6f", config.SemanticWhitelistMinConfidence),
		fmt.Sprintf("%.6f", config.NegativeSemanticCutoff),
		fmt.Sprintf("%.6f", config.NegativeSemanticMargin),
	}, "\x00")
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:12])
}

type embeddingResult struct {
	Vector     []float32
	Truncated  bool
	TokenCount int
	Dimensions int
}

type embeddingRequestOptions struct {
	Endpoint     string
	Model        string
	APIKey       string
	APIKeyHeader string
	Dimensions   int
}

var embeddingHTTPClient = newEmbeddingHTTPClient()

func newEmbeddingHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = func(request *http.Request) (*url.URL, error) {
		if request != nil && request.URL != nil {
			host := request.URL.Hostname()
			if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
				return nil, nil
			}
			switch strings.ToLower(host) {
			case "localhost", "host.docker.internal":
				return nil, nil
			}
		}
		return http.ProxyFromEnvironment(request)
	}
	return &http.Client{Transport: transport}
}

func requestEmbeddingDetailedForConfig(
	ctx context.Context,
	config Config,
	input string,
) (embeddingResult, error) {
	return requestEmbeddingDetailedWithOptions(ctx, embeddingOptionsForConfig(config), input)
}

func requestEmbeddingDetailedWithOptions(
	ctx context.Context,
	options embeddingRequestOptions,
	input string,
) (embeddingResult, error) {
	results, err := requestEmbeddingBatchDetailedWithOptions(ctx, options, []string{input})
	if err != nil {
		return embeddingResult{}, err
	}
	if len(results) != 1 {
		return embeddingResult{}, fmt.Errorf("embedding response count=%d, want 1", len(results))
	}
	return results[0], nil
}

func requestEmbeddingBatchDetailed(
	ctx context.Context,
	endpoint, model string,
	inputs []string,
) ([]embeddingResult, error) {
	return requestEmbeddingBatchDetailedWithOptions(ctx, embeddingRequestOptions{
		Endpoint: endpoint, Model: model,
	}, inputs)
}

func requestEmbeddingBatchDetailedForConfig(
	ctx context.Context,
	config Config,
	inputs []string,
) ([]embeddingResult, error) {
	return requestEmbeddingBatchDetailedWithOptions(ctx, embeddingOptionsForConfig(config), inputs)
}

func requestEmbeddingBatchDetailedWithOptions(
	ctx context.Context,
	options embeddingRequestOptions,
	inputs []string,
) ([]embeddingResult, error) {
	endpoint := normalizeEmbeddingEndpoint(options.Endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("embedding endpoint is empty")
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("embedding input is empty")
	}
	requestBody := map[string]any{
		"model": strings.TrimSpace(options.Model),
		"input": inputs,
	}
	if options.Dimensions > 0 {
		requestBody["dimensions"] = options.Dimensions
	}
	payload, err := json.Marshal(requestBody)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, embeddingRequestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if token := strings.TrimSpace(options.APIKey); token != "" {
		header := strings.TrimSpace(options.APIKeyHeader)
		if header == "" {
			header = DefaultEmbeddingAPIKeyHeader
		}
		if strings.EqualFold(header, "Authorization") &&
			!strings.HasPrefix(strings.ToLower(token), "bearer ") {
			token = "Bearer " + token
		}
		request.Header.Set(header, token)
	}
	response, err := embeddingHTTPClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("embedding status %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var decoded struct {
		Data []struct {
			Index      int       `json:"index"`
			Embedding  []float32 `json:"embedding"`
			Truncated  bool      `json:"truncated"`
			TokenCount int       `json:"token_count"`
		} `json:"data"`
		Embedding  []float32   `json:"embedding"`
		Embeddings [][]float32 `json:"embeddings"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, err
	}
	results := make([]embeddingResult, len(inputs))
	assigned := make([]bool, len(inputs))
	for position, item := range decoded.Data {
		index := item.Index
		if index < 0 || index >= len(inputs) || assigned[index] {
			index = position
		}
		if index < 0 || index >= len(inputs) {
			continue
		}
		results[index] = embeddingResult{
			Vector:     normalizeVector(item.Embedding),
			Truncated:  item.Truncated,
			TokenCount: item.TokenCount,
			Dimensions: len(item.Embedding),
		}
		assigned[index] = true
	}
	if len(inputs) == 1 && !assigned[0] {
		switch {
		case len(decoded.Embedding) > 0:
			results[0] = embeddingResult{
				Vector: normalizeVector(decoded.Embedding), Dimensions: len(decoded.Embedding),
			}
			assigned[0] = true
		case len(decoded.Embeddings) > 0:
			results[0] = embeddingResult{
				Vector: normalizeVector(decoded.Embeddings[0]), Dimensions: len(decoded.Embeddings[0]),
			}
			assigned[0] = true
		}
	}
	for index, vector := range decoded.Embeddings {
		if index >= len(results) || assigned[index] {
			continue
		}
		results[index] = embeddingResult{Vector: normalizeVector(vector), Dimensions: len(vector)}
		assigned[index] = true
	}
	for index := range results {
		if len(results[index].Vector) == 0 {
			return nil, fmt.Errorf("embedding response contains no vector at index %d", index)
		}
		if options.Dimensions > 0 && len(results[index].Vector) != options.Dimensions {
			return nil, fmt.Errorf(
				"embedding dimension=%d, want %d at index %d",
				len(results[index].Vector), options.Dimensions, index,
			)
		}
	}
	return results, nil
}

func embeddingOptionsForConfig(config Config) embeddingRequestOptions {
	return embeddingRequestOptions{
		Endpoint:     config.EmbeddingEndpoint,
		Model:        config.EmbeddingModel,
		APIKey:       config.EmbeddingAPIKey,
		APIKeyHeader: config.EmbeddingAPIKeyHeader,
		Dimensions:   config.EmbeddingDimensions,
	}
}

func normalizeEmbeddingEndpoint(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return value
	}
	path := strings.TrimRight(parsed.Path, "/")
	if path == "" {
		parsed.Path = "/v1/embeddings"
	} else if path == "/v1" {
		parsed.Path = "/v1/embeddings"
	}
	return parsed.String()
}

func normalizeVector(vector []float32) []float32 {
	var norm float64
	for _, value := range vector {
		norm += float64(value) * float64(value)
	}
	norm = math.Sqrt(norm)
	if norm <= 1e-12 {
		return nil
	}
	result := make([]float32, len(vector))
	for index, value := range vector {
		result[index] = float32(float64(value) / norm)
	}
	return result
}

func cosineSimilarity(left, right []float32) float64 {
	if len(left) == 0 || len(left) != len(right) {
		return -1
	}
	var score float64
	for index := range left {
		score += float64(left[index]) * float64(right[index])
	}
	return score
}
