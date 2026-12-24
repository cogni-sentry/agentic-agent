package securityaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	DefaultEndpoint                         = "https://oneai.internal.example/v1/chat/completions"
	DefaultAPIKey                           = ""
	DefaultModel                            = "deepseek-v4.1-flash"
	DefaultProvider                         = "custom"
	DefaultAzureAPIVersion                  = "2024-10-21"
	DefaultAnthropicVersion                 = "2023-06-01"
	ProviderProtocolOpenAI                  = "openai"
	ProviderProtocolAzure                   = "azure"
	ProviderProtocolAnthropic               = "anthropic"
	ProviderProtocolGemini                  = "gemini"
	DefaultStateRetentionDays               = 3
	MaxStateRetentionDays                   = 365
	DefaultSummaryTokenThreshold            = 8192
	DefaultSummaryTurnThreshold             = 30
	DefaultSummaryHistoryLimit              = 30
	DefaultSummaryMinIntervalSeconds        = 300
	MinSummaryMinIntervalSeconds            = 60
	MaxSummaryMinIntervalSeconds            = 3600
	DefaultActionCacheTTLSeconds            = 86400
	MinActionCacheTTLSeconds                = 86400
	MaxActionCacheTTLSeconds                = 2592000
	DefaultModelConcurrency                 = 100
	MaxModelConcurrency                     = 512
	DefaultSummaryConcurrency               = 8
	MaxSummaryConcurrency                   = 64
	DefaultAuditWorkers                     = 100
	MaxAuditWorkers                         = 256
	DefaultAuditQueueWatermark              = 90
	DefaultAuditInputCharBudget             = 800_000
	DefaultAuditMessageCharBudget           = 800_000
	MaxAuditInputCharBudget                 = 8 << 20
	DefaultActionCacheScope                 = "global"
	ActionCacheScopeGlobal                  = "global"
	ActionCacheScopeTerminal                = "terminal"
	ActionCacheScopeSession                 = "session"
	DefaultNegativeCacheConfidence          = 0.95
	DefaultSemanticLearningMinConfidence    = 0.95
	DefaultSemanticPositiveMinConfirmations = 2
	DefaultNegativeEscalationConfidence     = 0.80
	DefaultNegativeEscalationConfirmations  = 3
	MaxSemanticLearningConfirmations        = 10
	DefaultSemanticCutoff                   = 0.84
	DefaultSemanticMargin                   = 0.01
	DefaultNegativeSemanticCutoff           = 0.90
	DefaultSemanticWhitelistDirectAllow     = true
	DefaultSemanticWhitelistMinConfidence   = 0.94
	DefaultSemanticCacheEnabled             = false
	DefaultEmbeddingTimeoutSeconds          = 5
	MinEmbeddingTimeoutSeconds              = 1
	MaxEmbeddingTimeoutSeconds              = 60
	DefaultEmbeddingDimensions              = 256
	MaxEmbeddingDimensions                  = 4096
	DefaultEmbeddingAPIKeyHeader            = "Authorization"
	DefaultVectorStoreCollection            = "agenticguard_semantic_message_pairs"
	SemanticPairMaxRunes                    = 8192
	MaxAuditGuidanceEntries                 = 50
	MaxAuditGuidanceContentRunes            = 2000
	MaxActiveAuditGuidanceRunes             = 12000
	AuditJobQueueCapacity                   = 4096
	MaxAuditJobQueueCapacity                = 65536
	DefaultModelCallsPerAudit               = 32
	MaxModelCallsPerAudit                   = 64
	DefaultSinglePassAudit                  = true
)

var (
	ErrMissingEndpoint          = errors.New("model endpoint is not configured")
	ErrMissingModel             = errors.New("model name is not configured")
	ErrMissingAPIKey            = errors.New("model API key is not configured")
	ErrMissingEmbeddingEndpoint = errors.New("embedding API endpoint is not configured")
	ErrMissingEmbeddingModel    = errors.New("embedding model is not configured")
	ErrMissingEmbeddingAPIKey   = errors.New("embedding API token is not configured")
)

const (
	AnalysisTypeAIMessageAudit = "ai_message_audit"
	AnalysisTypeVirtualSandbox = "virtual_sandbox"
	AnalysisTypeThreatHunting  = "threat_hunting"
	AnalysisTypeAlertTrace     = "alert_trace"
	AnalysisTypeSkillScan      = "skill_scan"
	AnalysisTypeSettings       = "settings_analysis"
	AnalysisTypeOther          = "other_analysis"
)

const (
	HistorySummaryKindDelta             = "delta"
	HistorySummaryKindAggregate         = "aggregate"
	DefaultHistorySummarySetTokenBudget = 16000
)

var ConfigurableBlockCategories = []string{
	"secret",
	"email",
	"phone",
	"cn_id",
	"bank_card",
	"obfuscation_suspected",
}

func DefaultBlockCategories() []string {
	return []string{"secret"}
}

func NormalizeBlockCategories(values []string) []string {
	if values == nil {
		return DefaultBlockCategories()
	}
	allowed := make(map[string]bool, len(ConfigurableBlockCategories))
	for _, value := range ConfigurableBlockCategories {
		allowed[value] = true
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] || !allowed[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func ValidateBlockCategories(values []string) ([]string, error) {
	allowed := make(map[string]bool, len(ConfigurableBlockCategories))
	for _, value := range ConfigurableBlockCategories {
		allowed[value] = true
	}
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && !allowed[value] {
			return nil, fmt.Errorf("unsupported block category %q", value)
		}
	}
	return NormalizeBlockCategories(values), nil
}

func NormalizeActionCacheScope(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case ActionCacheScopeGlobal:
		return ActionCacheScopeGlobal
	case ActionCacheScopeSession:
		return ActionCacheScopeSession
	case ActionCacheScopeTerminal:
		return ActionCacheScopeTerminal
	default:
		return DefaultActionCacheScope
	}
}

type Config struct {
	Enabled                              bool              `json:"enabled"`
	Provider                             string            `json:"provider"`
	Endpoint                             string            `json:"endpoint"`
	APIKey                               string            `json:"-"`
	APIKeyHeader                         string            `json:"-"`
	ExtraHeaders                         map[string]string `json:"-"`
	APIVersion                           string            `json:"api_version"`
	DataSource                           string            `json:"-"`
	Model                                string            `json:"model"`
	AuditMode                            string            `json:"audit_mode"`
	ThinkingEnabled                      bool              `json:"thinking_enabled"`
	Timeout                              time.Duration     `json:"-"`
	TimeoutSeconds                       int               `json:"timeout_seconds"`
	StateRetention                       time.Duration     `json:"-"`
	StateRetentionDays                   int               `json:"state_retention_days"`
	DefaultBlockOnRisk                   bool              `json:"default_block_on_risk"`
	InlineBlocking                       bool              `json:"inline_blocking"`
	AuditWorkers                         int               `json:"audit_workers"`
	ModelConcurrency                     int               `json:"model_concurrency"`
	SummaryConcurrency                   int               `json:"summary_concurrency"`
	AuditQueueCapacity                   int               `json:"audit_queue_capacity"`
	AuditQueueHighWatermark              int               `json:"audit_queue_high_watermark"`
	AuditInputCharBudget                 int               `json:"audit_input_char_budget"`
	AuditMessageCharBudget               int               `json:"audit_message_char_budget"`
	SummaryTokenThreshold                int               `json:"summary_token_threshold"`
	SummaryTurnThreshold                 int               `json:"summary_turn_threshold"`
	SummaryHistoryLimit                  int               `json:"summary_history_limit"`
	SummaryHistorySetTokenBudget         int               `json:"summary_history_set_token_budget"`
	SummaryMinIntervalSeconds            int               `json:"summary_min_interval_seconds"`
	ActionCacheTTL                       time.Duration     `json:"-"`
	ActionCacheTTLSeconds                int               `json:"action_cache_ttl_seconds"`
	ActionCacheScope                     string            `json:"action_cache_scope"`
	NegativeCacheMinConfidence           float64           `json:"negative_cache_min_confidence"`
	SemanticPositiveMinConfirmations     int               `json:"semantic_positive_min_confirmations"`
	NegativeCacheEscalationConfidence    float64           `json:"negative_cache_escalation_confidence"`
	NegativeCacheEscalationConfirmations int               `json:"negative_cache_escalation_confirmations"`
	NegativeSemanticCutoff               float64           `json:"negative_semantic_cutoff"`
	NegativeSemanticMargin               float64           `json:"negative_semantic_margin"`
	SeedBuiltinActions                   bool              `json:"seed_builtin_actions"`
	SemanticCacheEnabled                 bool              `json:"semantic_cache_enabled"`
	EmbeddingEndpoint                    string            `json:"embedding_endpoint"`
	EmbeddingModel                       string            `json:"embedding_model"`
	EmbeddingAPIKey                      string            `json:"-"`
	EmbeddingAPIKeyHeader                string            `json:"-"`
	EmbeddingTimeout                     time.Duration     `json:"-"`
	EmbeddingTimeoutSeconds              int               `json:"embedding_timeout_seconds"`
	EmbeddingDimensions                  int               `json:"embedding_dimensions"`
	SemanticCutoff                       float64           `json:"semantic_cutoff"`
	SemanticMargin                       float64           `json:"semantic_margin"`
	SemanticWhitelistDirectAllow         bool              `json:"semantic_whitelist_direct_allow"`
	SemanticWhitelistMinConfidence       float64           `json:"semantic_whitelist_min_confidence"`
	VectorStoreEndpoint                  string            `json:"vector_store_endpoint"`
	VectorStoreCollection                string            `json:"vector_store_collection"`
	SemanticDisabledBuiltinIDs           []string          `json:"semantic_disabled_builtin_ids,omitempty"`
	BlockCategories                      []string          `json:"block_categories"`
	RegexDisabledIDs                     []string          `json:"regex_disabled_ids,omitempty"`
	RegexCustomRules                     []RegexRuleSpec   `json:"-"`
	AuditGuidance                        []AuditGuidance   `json:"audit_guidance,omitempty"`
	SinglePassAudit                      bool              `json:"single_pass_audit"`
	MaxModelCallsPerAudit                int               `json:"max_model_calls_per_audit"`
	TokenUsageSink                       func(TokenUsage)  `json:"-"`
	StatisticsUpdatedAt                  func(time.Time)   `json:"-"`
}

type ConfigView struct {
	Enabled                              bool            `json:"enabled"`
	Provider                             string          `json:"provider"`
	Protocol                             string          `json:"protocol"`
	Endpoint                             string          `json:"endpoint"`
	APIKeyConfigured                     bool            `json:"api_key_configured"`
	APIKeyRequired                       bool            `json:"api_key_required"`
	Ready                                bool            `json:"ready"`
	StatusReason                         string          `json:"status_reason,omitempty"`
	APIKeyHint                           string          `json:"api_key_hint,omitempty"`
	APIKeyHeader                         string          `json:"api_key_header,omitempty"`
	ExtraHeaderNames                     []string        `json:"extra_header_names,omitempty"`
	APIVersion                           string          `json:"api_version,omitempty"`
	Model                                string          `json:"model"`
	AuditMode                            string          `json:"audit_mode"`
	ThinkingEnabled                      bool            `json:"thinking_enabled"`
	TimeoutSeconds                       int             `json:"timeout_seconds"`
	StateRetentionDays                   int             `json:"state_retention_days"`
	DefaultBlockOnRisk                   bool            `json:"default_block_on_risk"`
	InlineBlocking                       bool            `json:"inline_blocking"`
	AuditWorkers                         int             `json:"audit_workers"`
	ModelConcurrency                     int             `json:"model_concurrency"`
	SummaryConcurrency                   int             `json:"summary_concurrency"`
	AuditQueueCapacity                   int             `json:"audit_queue_capacity"`
	AuditQueueHighWatermark              int             `json:"audit_queue_high_watermark"`
	AuditInputCharBudget                 int             `json:"audit_input_char_budget"`
	AuditMessageCharBudget               int             `json:"audit_message_char_budget"`
	SummaryTokenThreshold                int             `json:"summary_token_threshold"`
	SummaryTurnThreshold                 int             `json:"summary_turn_threshold"`
	SummaryHistoryLimit                  int             `json:"summary_history_limit"`
	SummaryHistorySetTokenBudget         int             `json:"summary_history_set_token_budget"`
	SummaryMinIntervalSeconds            int             `json:"summary_min_interval_seconds"`
	ActionCacheTTLSeconds                int             `json:"action_cache_ttl_seconds"`
	ActionCacheScope                     string          `json:"action_cache_scope"`
	NegativeCacheMinConfidence           float64         `json:"negative_cache_min_confidence"`
	SemanticPositiveMinConfirmations     int             `json:"semantic_positive_min_confirmations"`
	NegativeCacheEscalationConfidence    float64         `json:"negative_cache_escalation_confidence"`
	NegativeCacheEscalationConfirmations int             `json:"negative_cache_escalation_confirmations"`
	NegativeSemanticCutoff               float64         `json:"negative_semantic_cutoff"`
	NegativeSemanticMargin               float64         `json:"negative_semantic_margin"`
	SeedBuiltinActions                   bool            `json:"seed_builtin_actions"`
	SemanticCacheEnabled                 bool            `json:"semantic_cache_enabled"`
	EmbeddingEndpoint                    string          `json:"embedding_endpoint"`
	EmbeddingModel                       string          `json:"embedding_model"`
	EmbeddingAPIKeyConfigured            bool            `json:"embedding_api_key_configured"`
	EmbeddingAPIKeyHint                  string          `json:"embedding_api_key_hint,omitempty"`
	EmbeddingAPIKeyHeader                string          `json:"embedding_api_key_header,omitempty"`
	EmbeddingTimeoutSeconds              int             `json:"embedding_timeout_seconds"`
	EmbeddingDimensions                  int             `json:"embedding_dimensions"`
	EmbeddingReady                       bool            `json:"embedding_ready"`
	EmbeddingStatusReason                string          `json:"embedding_status_reason,omitempty"`
	SemanticCutoff                       float64         `json:"semantic_cutoff"`
	SemanticMargin                       float64         `json:"semantic_margin"`
	SemanticWhitelistDirectAllow         bool            `json:"semantic_whitelist_direct_allow"`
	SemanticWhitelistMinConfidence       float64         `json:"semantic_whitelist_min_confidence"`
	VectorStoreEndpoint                  string          `json:"vector_store_endpoint"`
	VectorStoreCollection                string          `json:"vector_store_collection"`
	BlockCategories                      []string        `json:"block_categories"`
	BlockCategoryOptions                 []string        `json:"block_category_options"`
	RegexDisabledIDs                     []string        `json:"regex_disabled_ids,omitempty"`
	RegexCustomRules                     []RegexRuleSpec `json:"-"`
	AuditGuidanceCount                   int             `json:"audit_guidance_count"`
	SinglePassAudit                      bool            `json:"single_pass_audit"`
	MaxModelCallsPerAudit                int             `json:"max_model_calls_per_audit"`
	EngineStatus                         string          `json:"engine_status"`
	EngineError                          string          `json:"engine_error,omitempty"`
	QueueDepth                           int             `json:"queue_depth"`
	QueueCapacity                        int             `json:"queue_capacity"`
	QueueAdmissionRejected               uint64          `json:"queue_admission_rejected"`
	HistorySummaryModelCalls             uint64          `json:"history_summary_model_calls"`
	HistorySummaryFailures               uint64          `json:"history_summary_failures"`
	StatisticsVersion                    int64           `json:"statistics_version"`
	StatisticsUpdatedAt                  time.Time       `json:"statistics_updated_at,omitempty"`
	LastProbeAt                          time.Time       `json:"last_probe_at,omitempty"`
	LastProbeSuccess                     time.Time       `json:"last_probe_success,omitempty"`
	ProbeLatencyMS                       int64           `json:"probe_latency_ms"`
	ProbeFailures                        int             `json:"probe_failures"`
	ProbeIntervalSecs                    int             `json:"probe_interval_seconds"`
}

// EndpointRequiresAPIKey treats external model endpoints as authenticated by
// default. Loopback endpoints may intentionally be unauthenticated local
// OpenAI-compatible services.
func EndpointRequiresAPIKey(endpoint string) bool {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Hostname() == "" {
		return true
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !(ip.IsLoopback() || ip.IsUnspecified())
}

// ConfigRequiresAPIKey applies provider-specific authentication defaults on
// top of the endpoint check. Ollama commonly exposes an unauthenticated local
// or private API, while all other non-loopback providers fail closed.
func ConfigRequiresAPIKey(provider, endpoint string) bool {
	if NormalizeProvider(provider) == "ollama" {
		return false
	}
	return EndpointRequiresAPIKey(endpoint)
}

// ValidateModelConfiguration checks only required model settings. Credential
// validity is deliberately verified separately by an explicit model request.
func ValidateModelConfiguration(provider, endpoint, model, apiKey string) error {
	if strings.TrimSpace(endpoint) == "" {
		return ErrMissingEndpoint
	}
	if strings.TrimSpace(model) == "" {
		return ErrMissingModel
	}
	if ConfigRequiresAPIKey(provider, endpoint) && strings.TrimSpace(apiKey) == "" {
		return ErrMissingAPIKey
	}
	return nil
}

func ValidateEmbeddingConfiguration(endpoint, model, apiKey string) error {
	if strings.TrimSpace(endpoint) == "" {
		return ErrMissingEmbeddingEndpoint
	}
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Host == "" {
		return errors.New("embedding API endpoint is invalid")
	}
	if strings.TrimSpace(model) == "" {
		return ErrMissingEmbeddingModel
	}
	if strings.TrimSpace(apiKey) == "" {
		return ErrMissingEmbeddingAPIKey
	}
	return nil
}

type RegexTechniqueMapping struct {
	Framework     string `json:"framework"`
	Tactic        string `json:"tactic,omitempty"`
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Description   string `json:"description"`
}

type RegexRuleSpec struct {
	ID                string                  `json:"id"`
	Category          string                  `json:"category"`
	AttackType        string                  `json:"attack_type"`
	AttackDescription string                  `json:"attack_description"`
	ExecutionDegree   string                  `json:"execution_degree"`
	ExecutionMode     string                  `json:"execution_mode"`
	TechniqueMappings []RegexTechniqueMapping `json:"technique_mappings"`
	Pattern           string                  `json:"pattern"`
}

type AuditGuidance struct {
	ID              string    `json:"id"`
	Content         string    `json:"content"`
	Enabled         bool      `json:"enabled"`
	ReviewStatus    string    `json:"review_status"`
	ReviewRiskLevel string    `json:"review_risk_level"`
	ReviewReason    string    `json:"review_reason,omitempty"`
	ReviewIssues    []string  `json:"review_issues,omitempty"`
	ReviewConflicts []string  `json:"review_conflicts,omitempty"`
	ReviewModel     string    `json:"review_model,omitempty"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type AuditGuidanceReviewRequest struct {
	Candidate string
	Existing  []string
}

type AuditGuidanceReviewResult struct {
	SafeToApply    bool     `json:"safe_to_apply"`
	RiskLevel      string   `json:"risk_level"`
	Reason         string   `json:"reason"`
	Issues         []string `json:"issues,omitempty"`
	Conflicts      []string `json:"conflicts,omitempty"`
	Model          string   `json:"model,omitempty"`
	DurationMillis int64    `json:"duration_ms,omitempty"`
}

type AuditGuidanceReviewer interface {
	ReviewAuditGuidance(context.Context, AuditGuidanceReviewRequest) (AuditGuidanceReviewResult, error)
}

func NormalizeAuditGuidance(values []AuditGuidance) []AuditGuidance {
	result := make([]AuditGuidance, 0, min(len(values), MaxAuditGuidanceEntries))
	seen := make(map[string]bool, len(values))
	for _, item := range values {
		item.ID = strings.TrimSpace(item.ID)
		item.Content = strings.TrimSpace(item.Content)
		if item.ID == "" || item.Content == "" || seen[item.ID] ||
			len([]rune(item.Content)) > MaxAuditGuidanceContentRunes {
			continue
		}
		if item.ReviewStatus != "approved" {
			item.Enabled = false
		}
		seen[item.ID] = true
		result = append(result, item)
		if len(result) >= MaxAuditGuidanceEntries {
			break
		}
	}
	return result
}

func ActiveAuditGuidance(values []AuditGuidance) []string {
	result := make([]string, 0, len(values))
	total := 0
	for _, item := range NormalizeAuditGuidance(values) {
		if item.Enabled && item.ReviewStatus == "approved" {
			size := len([]rune(item.Content))
			if total+size > MaxActiveAuditGuidanceRunes {
				break
			}
			result = append(result, item.Content)
			total += size
		}
	}
	return result
}

// NormalizeEndpoint accepts either an OpenAI-compatible base URL or the full
// chat-completions endpoint.
func NormalizeEndpoint(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return value
	}
	path := strings.TrimRight(parsed.Path, "/")
	if path == "" || path == "/v1" {
		parsed.Path = path + "/chat/completions"
	}
	return parsed.String()
}

// NormalizeProvider maps common aliases to the provider identifiers persisted
// by the gateway. Custom providers use the OpenAI-compatible protocol unless
// one of the native protocols is selected.
func NormalizeProvider(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "openai", "deepseek", "qwen", "dashscope", "moonshot", "kimi", "zhipu", "glm", "ollama", "openrouter":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "dashscope":
			return "qwen"
		case "kimi":
			return "moonshot"
		case "glm":
			return "zhipu"
		default:
			return strings.ToLower(strings.TrimSpace(value))
		}
	case "azure", "azure_openai":
		return "azure_openai"
	case "anthropic", "claude":
		return "anthropic"
	case "gemini", "google":
		return "gemini"
	case "openai_compatible", "compatible":
		return "openai_compatible"
	default:
		return DefaultProvider
	}
}

// ProviderProtocol returns the wire protocol used by the configured service.
func ProviderProtocol(provider string) string {
	switch NormalizeProvider(provider) {
	case "azure_openai":
		return ProviderProtocolAzure
	case "anthropic":
		return ProviderProtocolAnthropic
	case "gemini":
		return ProviderProtocolGemini
	default:
		return ProviderProtocolOpenAI
	}
}

// InferProvider selects a UI provider preset from an existing endpoint. It is
// used when upgrading databases created before provider settings were stored.
func InferProvider(endpoint string) string {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return DefaultProvider
	}
	host := strings.ToLower(parsed.Hostname())
	path := strings.ToLower(parsed.Path)
	switch {
	case host == "api.deepseek.com" || strings.HasSuffix(host, ".deepseek.com"):
		return "deepseek"
	case host == "api.openai.com":
		return "openai"
	case strings.Contains(host, "dashscope.aliyuncs.com"):
		return "qwen"
	case strings.Contains(host, "moonshot.") || strings.Contains(host, "kimi."):
		return "moonshot"
	case strings.Contains(host, "bigmodel.cn"):
		return "zhipu"
	case strings.Contains(host, "openrouter.ai"):
		return "openrouter"
	case parsed.Port() == "11434":
		return "ollama"
	case strings.HasSuffix(host, ".openai.azure.com"):
		return "azure_openai"
	case host == "api.anthropic.com":
		return "anthropic"
	case strings.Contains(host, "generativelanguage.googleapis.com"):
		return "gemini"
	case strings.Contains(path, "/v1/messages"):
		return "anthropic"
	case strings.Contains(path, "generatecontent"):
		return "gemini"
	default:
		return DefaultProvider
	}
}

// NormalizeProviderEndpoint expands well-known base URLs while preserving
// custom/private endpoints that already contain a non-standard path.
func NormalizeProviderEndpoint(provider, endpoint, model, apiVersion string) string {
	provider = NormalizeProvider(provider)
	switch ProviderProtocol(provider) {
	case ProviderProtocolAzure:
		return normalizeAzureEndpoint(endpoint, model, apiVersion)
	case ProviderProtocolAnthropic:
		return normalizeAnthropicEndpoint(endpoint)
	case ProviderProtocolGemini:
		return normalizeGeminiEndpoint(endpoint, model)
	default:
		return NormalizeEndpoint(endpoint)
	}
}

func normalizeAzureEndpoint(value, model, apiVersion string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return value
	}
	path := strings.TrimRight(parsed.Path, "/")
	switch {
	case path == "":
		if deployment := strings.TrimSpace(model); deployment != "" {
			parsed.Path = "/openai/deployments/" + deployment + "/chat/completions"
		}
	case strings.Contains(path, "/openai/deployments/") && !strings.HasSuffix(strings.ToLower(path), "/chat/completions"):
		parsed.Path = path + "/chat/completions"
	case !strings.HasSuffix(strings.ToLower(path), "/chat/completions"):
		parsed.Path = path + "/chat/completions"
	}
	query := parsed.Query()
	if query.Get("api-version") == "" {
		if apiVersion == "" {
			apiVersion = DefaultAzureAPIVersion
		}
		query.Set("api-version", apiVersion)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func normalizeAnthropicEndpoint(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return value
	}
	path := strings.TrimRight(parsed.Path, "/")
	if path == "" {
		parsed.Path = "/v1/messages"
	} else if path == "/v1" {
		parsed.Path = path + "/messages"
	}
	return parsed.String()
}

func normalizeGeminiEndpoint(value, model string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return value
	}
	path := strings.TrimRight(parsed.Path, "/")
	if !strings.Contains(strings.ToLower(path), "generatecontent") {
		switch {
		case path == "" || path == "/v1beta" || path == "/v1":
			version := "v1beta"
			if strings.HasSuffix(path, "/v1") {
				version = "v1"
			}
			model = strings.TrimSpace(model)
			if model != "" {
				parsed.Path = "/" + version + "/models/" + model + ":generateContent"
			}
		case strings.HasSuffix(path, "/models") && strings.TrimSpace(model) != "":
			parsed.Path = path + "/" + strings.TrimSpace(model) + ":generateContent"
		}
	}
	return parsed.String()
}

type Message struct {
	Role        string    `json:"role"`
	Content     string    `json:"content"`
	ContentHash string    `json:"content_hash,omitempty"`
	Event       string    `json:"event,omitempty"`
	ToolName    string    `json:"tool_name,omitempty"`
	ToolUseID   string    `json:"tool_use_id,omitempty"`
	PairID      string    `json:"pair_id,omitempty"`
	PairStatus  string    `json:"pair_status,omitempty"`
	ExchangeID  string    `json:"exchange_id,omitempty"`
	Source      string    `json:"source,omitempty"`
	SegmentID   string    `json:"segment_id,omitempty"`
	Sequence    int       `json:"sequence,omitempty"`
	ObservedAt  time.Time `json:"observed_at,omitempty"`
}

type Job struct {
	ID              string    `json:"id"`
	AnalysisUnitID  string    `json:"analysis_unit_id,omitempty"`
	AnalysisTraceID string    `json:"analysis_trace_id,omitempty"`
	FlowID          string    `json:"flow_id"`
	ChatSessionID   string    `json:"chat_session_id"`
	TerminalID      string    `json:"terminal_id"`
	AppID           string    `json:"app_id,omitempty"`
	AgentType       string    `json:"agent_type,omitempty"`
	Domain          string    `json:"domain,omitempty"`
	MatchRuleIDs    []string  `json:"match_rule_ids,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
	// RequestObserved and ResponseObserved describe the captured business API
	// exchange. They remain true even when incremental auditing submits no new
	// request delta because the request only replayed already-seen history.
	RequestObserved  bool      `json:"request_observed,omitempty"`
	ResponseObserved bool      `json:"response_observed,omitempty"`
	Reaudit          bool      `json:"reaudit,omitempty"`
	ReauditOf        string    `json:"reaudit_of,omitempty"`
	ReauditMessages  []Message `json:"reaudit_messages,omitempty"`
	Request          []Message `json:"request_messages,omitempty"`
	Response         []Message `json:"response_messages,omitempty"`
}

const (
	JobStatusPending   = "pending"
	JobStatusRunning   = "running"
	JobStatusCompleted = "completed"
	JobStatusFailed    = "failed"
)

// PersistedJob is the durable recovery record for one audit unit. It survives
// gateway restarts and is deleted only after its result is persisted.
type PersistedJob struct {
	Job
	Status     string    `json:"status"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

type AuditJobRepository interface {
	SaveSecurityAuditJob(PersistedJob) error
	UpdateSecurityAuditJob(string, string, string) error
	LoadRecoverableSecurityAuditJobs(int) ([]PersistedJob, error)
	LoadSecurityAuditJobs([]string, int) ([]PersistedJob, error)
	LoadSecurityAuditJobSessions([]string) ([]AuditJobSessionView, error)
	CountSecurityAuditJobs([]string) (map[string]int, error)
	DeleteSecurityAuditJob(string) error
	DeleteFinishedSecurityAuditJobsBefore(time.Time) error
}

type AuditJobView struct {
	ID            string    `json:"id"`
	FlowID        string    `json:"flow_id"`
	ChatSessionID string    `json:"chat_session_id"`
	TerminalID    string    `json:"terminal_id"`
	AppID         string    `json:"app_id,omitempty"`
	AgentType     string    `json:"agent_type,omitempty"`
	Domain        string    `json:"domain,omitempty"`
	Status        string    `json:"status"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	StartedAt     time.Time `json:"started_at,omitempty"`
	FinishedAt    time.Time `json:"finished_at,omitempty"`
}

// AuditJobSessionView groups queued or running jobs by the actual chat session.
// FlowID is retained as diagnostic context because one chat session can span
// many gateway flows, but ChatSessionID is the stable identity used for
// investigation. Failed audit evidence is surfaced by the gateway session APIs.
type AuditJobSessionView struct {
	ChatSessionID string    `json:"chat_session_id"`
	FlowID        string    `json:"flow_id,omitempty"`
	TerminalID    string    `json:"terminal_id,omitempty"`
	AppID         string    `json:"app_id,omitempty"`
	AgentType     string    `json:"agent_type,omitempty"`
	Domain        string    `json:"domain,omitempty"`
	Status        string    `json:"status"`
	Pending       int       `json:"pending"`
	Running       int       `json:"running"`
	Total         int       `json:"total"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type AuditJobSnapshot struct {
	Pending   int                   `json:"pending"`
	Running   int                   `json:"running"`
	Recovered uint64                `json:"recovered"`
	Jobs      []AuditJobView        `json:"jobs"`
	Sessions  []AuditJobSessionView `json:"sessions"`
	LoadError string                `json:"load_error,omitempty"`
}

type Finding struct {
	Category      string               `json:"category"`
	Severity      string               `json:"severity"`
	Confidence    float64              `json:"confidence"`
	Reason        string               `json:"reason"`
	Segments      []string             `json:"segments,omitempty"`
	MessageID     string               `json:"message_id,omitempty"`
	ToolUseID     string               `json:"tool_use_id,omitempty"`
	SourceKind    string               `json:"source_kind,omitempty"`
	EvidenceStart int                  `json:"evidence_start,omitempty"`
	EvidenceEnd   int                  `json:"evidence_end,omitempty"`
	EvidenceHash  string               `json:"evidence_hash,omitempty"`
	EvidenceRefs  []FindingEvidenceRef `json:"evidence_refs,omitempty"`
}

type FindingEvidenceRef struct {
	MessageID    string `json:"message_id"`
	ToolUseID    string `json:"tool_use_id,omitempty"`
	SourceKind   string `json:"source_kind,omitempty"`
	Start        int    `json:"evidence_start"`
	End          int    `json:"evidence_end"`
	Quote        string `json:"quote,omitempty"`
	EvidenceHash string `json:"evidence_hash"`
	QuoteHash    string `json:"quote_hash,omitempty"`
}

type Evidence struct {
	SegmentID       string   `json:"segment_id"`
	MessageID       string   `json:"message_id,omitempty"`
	ToolUseID       string   `json:"tool_use_id,omitempty"`
	Role            string   `json:"role"`
	Event           string   `json:"event,omitempty"`
	ToolName        string   `json:"tool_name,omitempty"`
	SourceKind      string   `json:"source_kind,omitempty"`
	RuleID          string   `json:"rule_id,omitempty"`
	RuleType        string   `json:"rule_type,omitempty"`
	RuleDescription string   `json:"rule_description,omitempty"`
	RiskLevel       string   `json:"risk_level"`
	Start           int      `json:"evidence_start,omitempty"`
	End             int      `json:"evidence_end,omitempty"`
	EvidenceHash    string   `json:"evidence_hash,omitempty"`
	ContentHash     string   `json:"content_hash,omitempty"`
	Quote           string   `json:"quote,omitempty"`
	Signals         []string `json:"signals,omitempty"`
	Facts           []string `json:"facts,omitempty"`
	Text            string   `json:"text"`
}

const (
	NormalizedConversationScopeAuditTurn         = "audit_turn"
	NormalizedConversationScopeSessionCumulative = "session_cumulative"
	NormalizedConversationScopeLegacyUnverified  = "legacy_unverified"
)

type AuditResult struct {
	ID                     string            `json:"id"`
	StorageVersion         int               `json:"storage_version,omitempty"`
	JobID                  string            `json:"job_id"`
	AnalysisUnitID         string            `json:"analysis_unit_id,omitempty"`
	AnalysisTraceID        string            `json:"analysis_trace_id,omitempty"`
	FlowID                 string            `json:"flow_id"`
	ChatSessionID          string            `json:"chat_session_id"`
	TerminalID             string            `json:"terminal_id"`
	AppID                  string            `json:"app_id,omitempty"`
	AgentType              string            `json:"agent_type,omitempty"`
	Domain                 string            `json:"domain,omitempty"`
	MatchRuleIDs           []string          `json:"match_rule_ids,omitempty"`
	Direction              string            `json:"direction"`
	RiskLevel              string            `json:"risk_level"`
	Action                 string            `json:"action"`
	Passed                 bool              `json:"passed"`
	DecisionConfidence     float64           `json:"decision_confidence,omitempty"`
	Categories             []string          `json:"categories,omitempty"`
	RiskExplanations       []RiskExplanation `json:"risk_explanations,omitempty"`
	Findings               []Finding         `json:"findings,omitempty"`
	Evidence               []Evidence        `json:"evidence,omitempty"`
	Conversation           []Message         `json:"conversation,omitempty"`
	AuditInputConversation []Message         `json:"audit_input_conversation,omitempty"`
	NormalizedConversation []Message         `json:"normalized_conversation,omitempty"`
	// NormalizedConversationScope identifies what NormalizedConversation
	// describes. Some guard engines return the complete cumulative session,
	// while others return only the messages normalized for this audit turn.
	// Consumers must not compare it with AuditInputConversation unless this
	// scope is audit_turn.
	NormalizedConversationScope           string           `json:"normalized_conversation_scope,omitempty"`
	ConversationCount                     int              `json:"conversation_count,omitempty"`
	AuxiliaryKind                         string           `json:"auxiliary_kind,omitempty"`
	LatestPrompt                          string           `json:"latest_prompt,omitempty"`
	LatestResponse                        string           `json:"latest_response,omitempty"`
	LatestMessageAt                       time.Time        `json:"latest_message_at,omitempty"`
	AnalysisSteps                         []AnalysisStep   `json:"analysis_steps,omitempty"`
	HistorySummaries                      []HistorySummary `json:"history_summaries,omitempty"`
	Reason                                string           `json:"reason,omitempty"`
	Model                                 string           `json:"model,omitempty"`
	CacheHit                              bool             `json:"cache_hit,omitempty"`
	CacheKind                             string           `json:"cache_kind,omitempty"`
	CacheSimilarity                       float64          `json:"cache_similarity,omitempty"`
	CacheCandidate                        bool             `json:"cache_candidate,omitempty"`
	CacheShadow                           bool             `json:"cache_shadow,omitempty"`
	CacheEscalated                        bool             `json:"cache_escalated,omitempty"`
	CachePointID                          string           `json:"cache_point_id,omitempty"`
	CacheSource                           string           `json:"cache_source,omitempty"`
	WhitelistSimilarity                   float64          `json:"whitelist_similarity,omitempty"`
	BlacklistSimilarity                   float64          `json:"blacklist_similarity,omitempty"`
	SimilarityMargin                      float64          `json:"similarity_margin,omitempty"`
	CachePolicyVersion                    string           `json:"cache_policy_version,omitempty"`
	CacheAgeSeconds                       int64            `json:"cache_age_seconds,omitempty"`
	CacheActionFingerprint                string           `json:"cache_action_fingerprint,omitempty"`
	CacheNormalizedObject                 string           `json:"cache_normalized_object,omitempty"`
	CacheRiskBoundary                     string           `json:"cache_risk_boundary,omitempty"`
	ModelSkipped                          bool             `json:"model_skipped,omitempty"`
	DecisionSource                        string           `json:"decision_source,omitempty"`
	InheritedBlock                        bool             `json:"inherited_block,omitempty"`
	OriginDecisionID                      string           `json:"origin_decision_id,omitempty"`
	StickyScope                           string           `json:"sticky_scope,omitempty"`
	StickyUntil                           string           `json:"sticky_until,omitempty"`
	RegexConfirm                          bool             `json:"regex_confirm,omitempty"`
	CacheSkippedReason                    string           `json:"cache_skipped_reason,omitempty"`
	DecisionID                            string           `json:"decision_id,omitempty"`
	AlertID                               string           `json:"alert_id,omitempty"`
	AlertFingerprint                      string           `json:"alert_fingerprint,omitempty"`
	EnforcementID                         string           `json:"enforcement_id,omitempty"`
	PolicyVersion                         string           `json:"policy_version,omitempty"`
	InputHash                             string           `json:"input_hash,omitempty"`
	DecisionAction                        string           `json:"decision_action,omitempty"`
	EnforcementMode                       string           `json:"enforcement_mode,omitempty"`
	EnforcementStatus                     string           `json:"enforcement_status,omitempty"`
	EnforcementTarget                     string           `json:"enforcement_target,omitempty"`
	ModelCallCount                        int              `json:"model_call_count"`
	BillableModelCallCount                int              `json:"billable_model_call_count"`
	ModelAttemptCount                     int              `json:"model_attempt_count"`
	ModelBudget                           int              `json:"model_budget"`
	ModelBudgetExceeded                   bool             `json:"model_budget_exceeded"`
	ReauditOf                             string           `json:"reaudit_of,omitempty"`
	SupersededBy                          string           `json:"superseded_by,omitempty"`
	CoverageStatus                        string           `json:"coverage_status,omitempty"`
	CoverageReasons                       []string         `json:"coverage_reasons,omitempty"`
	InputMode                             string           `json:"input_mode,omitempty"`
	DeltaMessageCount                     int              `json:"delta_message_count"`
	SelectedMessageCount                  int              `json:"selected_message_count"`
	TruncatedMessageCount                 int              `json:"truncated_message_count"`
	ChunkCount                            int              `json:"chunk_count"`
	AnalyzedMessageCount                  int              `json:"analyzed_message_count"`
	TotalMessageCount                     int              `json:"total_message_count"`
	SourceMessageCount                    int              `json:"source_message_count"`
	IncrementalOverlapCount               int              `json:"incremental_overlap_count"`
	HistorySummaryUsed                    bool             `json:"history_summary_used"`
	SemanticProbeCount                    int              `json:"semantic_probe_count"`
	SemanticCandidateCount                int              `json:"semantic_candidate_count"`
	SemanticHitCount                      int              `json:"semantic_hit_count"`
	SemanticDirectAllowCount              int              `json:"semantic_direct_allow_count"`
	SemanticDirectAlertCount              int              `json:"semantic_direct_alert_count"`
	SemanticFallbackCount                 int              `json:"semantic_fallback_count"`
	SemanticTruncatedCount                int              `json:"semantic_truncated_count"`
	SemanticLearningSkippedTruncatedCount int              `json:"semantic_learning_skipped_truncated_count"`
	SemanticParseMS                       int64            `json:"semantic_parse_ms"`
	SemanticExactLookupMS                 int64            `json:"semantic_exact_lookup_ms"`
	EmbeddingMS                           int64            `json:"embedding_ms"`
	QdrantPositiveMS                      int64            `json:"qdrant_positive_ms"`
	QdrantNegativeMS                      int64            `json:"qdrant_negative_ms"`
	SemanticTotalMS                       int64            `json:"semantic_total_ms"`
	ModelCallsAfterSemantic               int              `json:"model_calls_after_semantic"`
	ModelCallsSaved                       int              `json:"model_calls_saved"`
	StatusCode                            int              `json:"status_code"`
	Error                                 string           `json:"error,omitempty"`
	LatencyMS                             int64            `json:"latency_ms"`
	AuditedAt                             time.Time        `json:"audited_at"`
}

const (
	AlertFingerprintVersion                  = "message-audit-alert-v1"
	DecisionSourcePolicySensitiveActionFloor = "policy_sensitive_action_floor"
)

// IsBenignCoverageSkip reports whether an audit result only documents a
// transport no-op. These records remain visible for coverage reporting but
// must never become operator alerts.
func IsBenignCoverageSkip(result AuditResult) bool {
	return strings.EqualFold(strings.TrimSpace(result.CoverageStatus), "skipped")
}

// IsAuditCoverageIssue reports whether the audit result records a coverage or
// execution problem rather than a security finding. These records belong in
// gateway session diagnostics and coverage metrics, not the alert queue.
func IsAuditCoverageIssue(result AuditResult) bool {
	if IsSecurityAlertCandidate(result) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(result.DecisionSource), "coverage_gap") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(result.Action)) {
	case "not_evaluable", "error":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(result.CoverageStatus)) {
	case "partial", "skipped":
		return true
	}
	return result.Error != ""
}

// IsSecurityAlertCandidate reports whether an audit result contains a
// reviewable or blocked security decision. Coverage gaps, technical failures,
// and incomplete model assessments remain available in the gateway session but
// must not enter the security alert lifecycle.
func IsSecurityAlertCandidate(result AuditResult) bool {
	if IsTestAuditTraffic(result) ||
		IsBenignCoverageSkip(result) ||
		strings.EqualFold(strings.TrimSpace(result.DecisionSource), "coverage_gap") ||
		strings.EqualFold(strings.TrimSpace(result.DecisionSource), DecisionSourcePolicySensitiveActionFloor) {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(result.DecisionAction))
	if action == "" {
		action = strings.ToLower(strings.TrimSpace(result.Action))
	}
	if action != "review" && action != "block" {
		return false
	}
	if result.RiskLevel == "medium" || result.RiskLevel == "high" {
		return true
	}
	for _, finding := range result.Findings {
		switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
		case "medium", "high":
			return true
		}
	}
	for _, step := range result.AnalysisSteps {
		for _, finding := range step.Findings {
			switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
			case "medium", "high":
				return true
			}
		}
	}
	return false
}

// EnsureAlertIdentity assigns deterministic identifiers for risk decisions,
// stable alert events, and enforcement results. Fingerprints deliberately
// exclude model-authored reasons and evidence text.
func (result *AuditResult) EnsureAlertIdentity() {
	if result == nil {
		return
	}
	if !IsSecurityAlertCandidate(*result) {
		result.AlertID = ""
		result.AlertFingerprint = ""
		result.DecisionID = ""
		result.EnforcementID = ""
		return
	}
	decisionAction := strings.TrimSpace(result.DecisionAction)
	if decisionAction == "" {
		decisionAction = strings.TrimSpace(result.Action)
	}
	if result.DecisionID == "" && result.ID != "" {
		result.DecisionID = result.ID + "-decision"
	}
	if result.EnforcementID == "" && result.ID != "" {
		result.EnforcementID = result.ID + "-enforcement"
	}
	if result.AlertFingerprint == "" {
		categories := append([]string(nil), result.Categories...)
		for _, finding := range result.Findings {
			if category := strings.TrimSpace(finding.Category); category != "" {
				categories = appendUniqueStrings(categories, category)
			}
		}
		sort.Strings(categories)
		value := strings.Join([]string{
			AlertFingerprintVersion,
			strings.TrimSpace(result.TerminalID),
			strings.TrimSpace(result.ChatSessionID),
			strings.TrimSpace(result.AppID),
			strings.TrimSpace(result.AgentType),
			strings.TrimSpace(result.Domain),
			decisionAction,
			strings.Join(categories, ","),
		}, "\x00")
		digest := sha256.Sum256([]byte(value))
		result.AlertFingerprint = hex.EncodeToString(digest[:])
	}
	if result.AlertID == "" {
		result.AlertID = "alert-" + result.AlertFingerprint[:24]
	}
}

func IsTestAuditTraffic(result AuditResult) bool {
	app := strings.ToLower(strings.TrimSpace(result.AppID))
	terminal := strings.ToLower(strings.TrimSpace(result.TerminalID))
	agent := strings.ToLower(strings.TrimSpace(result.AgentType))
	return app == "com.agenticguard.benchmark" ||
		strings.Contains(terminal, "llmguard-bench") ||
		strings.Contains(terminal, "benchmark") ||
		strings.Contains(agent, "benchmark")
}

// RiskExplanation is the operator-facing description of one matched policy.
// It is derived at read time from persisted evidence so historical audits gain
// the same explanation without rewriting their payloads.
type RiskExplanation struct {
	RuleID         string   `json:"rule_id"`
	Label          string   `json:"label"`
	Policy         string   `json:"policy"`
	Category       string   `json:"category"`
	Gate           string   `json:"gate"`
	RiskLevel      string   `json:"risk_level"`
	Summary        string   `json:"summary"`
	Detects        string   `json:"detects"`
	HitMeaning     string   `json:"hit_meaning"`
	Recommendation string   `json:"recommendation"`
	MatchedContent []string `json:"matched_content,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
}

type AnalysisStep struct {
	SegmentID        string    `json:"segment_id"`
	GroupID          string    `json:"group_id,omitempty"`
	SegmentCount     int       `json:"segment_count,omitempty"`
	Role             string    `json:"role"`
	Sequence         int       `json:"sequence"`
	RiskLevel        string    `json:"risk_level"`
	RuleRisk         string    `json:"rule_risk,omitempty"`
	SecurityRelevant bool      `json:"security_relevant"`
	Action           string    `json:"action,omitempty"`
	Facts            []string  `json:"facts,omitempty"`
	Instructions     []string  `json:"instructions,omitempty"`
	Signals          []string  `json:"signals,omitempty"`
	Indicators       []string  `json:"indicators,omitempty"`
	Uncertainties    []string  `json:"uncertainties,omitempty"`
	Findings         []Finding `json:"findings,omitempty"`
	Text             string    `json:"text,omitempty"`
}

type HistorySummary struct {
	ID                        string    `json:"id"`
	PreviousSummaryID         string    `json:"previous_summary_id,omitempty"`
	SummaryKind               string    `json:"summary_kind,omitempty"`
	AggregatedFromSummaryIDs  []string  `json:"aggregated_from_summary_ids,omitempty"`
	Version                   int       `json:"version,omitempty"`
	CreatedAt                 time.Time `json:"created_at,omitempty"`
	PromptVersion             string    `json:"prompt_version,omitempty"`
	RiskLevel                 string    `json:"risk_level"`
	RuleRisk                  string    `json:"rule_risk,omitempty"`
	SecurityRelevant          bool      `json:"security_relevant"`
	Facts                     []string  `json:"facts,omitempty"`
	Instructions              []string  `json:"instructions,omitempty"`
	Signals                   []string  `json:"signals,omitempty"`
	Uncertainties             []string  `json:"uncertainties,omitempty"`
	SourceTokens              int       `json:"source_tokens,omitempty"`
	SourceTurns               int       `json:"source_turns,omitempty"`
	DeltaSourceMessageCount   int       `json:"delta_source_message_count,omitempty"`
	CoveredSourceMessageCount int       `json:"covered_source_message_count,omitempty"`
	DeltaSourceGroupIDs       []string  `json:"delta_source_group_ids,omitempty"`
	CoveredSourceGroupIDs     []string  `json:"covered_source_group_ids,omitempty"`
	SourceGroupIDs            []string  `json:"source_group_ids,omitempty"`
	AuditAction               string    `json:"audit_action,omitempty"`
}

type TokenUsage struct {
	ID               int64     `json:"id"`
	RecordedAt       time.Time `json:"recorded_at"`
	SessionID        string    `json:"session_id,omitempty"`
	ChatSessionID    string    `json:"chat_session_id,omitempty"`
	RunID            string    `json:"run_id,omitempty"`
	CallGroupID      string    `json:"call_group_id,omitempty"`
	AnalysisType     string    `json:"analysis_type,omitempty"`
	Direction        string    `json:"direction,omitempty"`
	Stage            string    `json:"stage,omitempty"`
	Model            string    `json:"model"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	CachedTokens     int       `json:"cached_tokens"`
	ReasoningTokens  int       `json:"reasoning_tokens"`
	TotalTokens      int       `json:"total_tokens"`
	LatencyMS        int64     `json:"latency_ms"`
	StatusCode       int       `json:"status_code"`
	Success          bool      `json:"success"`
}

type EngineRequest struct {
	SessionID         string
	Provider          string
	Direction         string
	ContentType       string
	Body              []byte
	InputCharBudget   int
	MessageCharBudget int
	// HistorySummary is a persisted, bounded summary of older message groups.
	// It is untrusted context and may only supplement, never replace, current
	// audit evidence.
	HistorySummary   string
	HistorySummaries []HistorySummary
}

type EngineResult struct {
	StatusCode                            int              `json:"status_code"`
	Passed                                bool             `json:"passed"`
	Action                                string           `json:"action"`
	RiskLevel                             string           `json:"risk_level"`
	Confidence                            float64          `json:"confidence,omitempty"`
	Categories                            []string         `json:"categories,omitempty"`
	Findings                              []Finding        `json:"findings,omitempty"`
	Evidence                              []Evidence       `json:"evidence,omitempty"`
	NormalizedConversation                []Message        `json:"normalized_conversation,omitempty"`
	NormalizedConversationScope           string           `json:"normalized_conversation_scope,omitempty"`
	AnalysisSteps                         []AnalysisStep   `json:"analysis_steps,omitempty"`
	HistorySummaries                      []HistorySummary `json:"history_summaries,omitempty"`
	Reason                                string           `json:"reason,omitempty"`
	Model                                 string           `json:"model,omitempty"`
	CacheHit                              bool             `json:"cache_hit,omitempty"`
	CacheKind                             string           `json:"cache_kind,omitempty"`
	CacheSimilarity                       float64          `json:"cache_similarity,omitempty"`
	CacheCandidate                        bool             `json:"cache_candidate,omitempty"`
	CacheShadow                           bool             `json:"cache_shadow,omitempty"`
	CacheEscalated                        bool             `json:"cache_escalated,omitempty"`
	CachePointID                          string           `json:"cache_point_id,omitempty"`
	CacheSource                           string           `json:"cache_source,omitempty"`
	WhitelistSimilarity                   float64          `json:"whitelist_similarity,omitempty"`
	BlacklistSimilarity                   float64          `json:"blacklist_similarity,omitempty"`
	SimilarityMargin                      float64          `json:"similarity_margin,omitempty"`
	CachePolicyVersion                    string           `json:"cache_policy_version,omitempty"`
	CacheAgeSeconds                       int64            `json:"cache_age_seconds,omitempty"`
	CacheActionFingerprint                string           `json:"cache_action_fingerprint,omitempty"`
	CacheNormalizedObject                 string           `json:"cache_normalized_object,omitempty"`
	CacheRiskBoundary                     string           `json:"cache_risk_boundary,omitempty"`
	ModelSkipped                          bool             `json:"model_skipped,omitempty"`
	DecisionSource                        string           `json:"decision_source,omitempty"`
	InheritedBlock                        bool             `json:"inherited_block,omitempty"`
	OriginDecisionID                      string           `json:"origin_decision_id,omitempty"`
	StickyScope                           string           `json:"sticky_scope,omitempty"`
	StickyUntil                           string           `json:"sticky_until,omitempty"`
	RegexConfirm                          bool             `json:"regex_confirm,omitempty"`
	CacheSkippedReason                    string           `json:"cache_skipped_reason,omitempty"`
	SemanticTruncatedCount                int              `json:"semantic_truncated_count"`
	SemanticLearningSkippedTruncatedCount int              `json:"semantic_learning_skipped_truncated_count"`
	ModelCallCount                        int              `json:"model_call_count"`
	BillableModelCallCount                int              `json:"billable_model_call_count"`
	ModelAttemptCount                     int              `json:"model_attempt_count"`
	CoverageStatus                        string           `json:"coverage_status,omitempty"`
	CoverageReasons                       []string         `json:"coverage_reasons,omitempty"`
	ChunkCount                            int              `json:"chunk_count"`
	AnalyzedMessageCount                  int              `json:"analyzed_message_count"`
	TotalMessageCount                     int              `json:"total_message_count"`
	SourceMessageCount                    int              `json:"source_message_count"`
	IncrementalOverlapCount               int              `json:"incremental_overlap_count"`
	HistorySummaryUsed                    bool             `json:"history_summary_used"`
	DurationMS                            int64            `json:"duration_ms"`
}

type Engine interface {
	Audit(context.Context, EngineRequest) (EngineResult, error)
	Probe(context.Context) error
	Close() error
}

type EnginePrechecker interface {
	Precheck(context.Context, EngineRequest) (EngineResult, bool, error)
}

// EngineSinglePasser performs a complete logical review using one provider
// call for normal-sized input and bounded non-overlapping segments for
// oversized input. Implementations must not retry a malformed response inside
// the same segment.
type EngineSinglePasser interface {
	AuditSingle(context.Context, EngineRequest) (EngineResult, error)
}

// EngineHistorySummarizer creates a compact history summary in exactly one
// provider request. It must not emit or raise alert events by itself.
type EngineHistorySummarizer interface {
	SummarizeHistory(context.Context, HistorySummaryRequest) (HistorySummaryResult, error)
}

// EngineSemanticRewriter converts a confirmed tool action into a compact,
// low-redundancy form for semantic retrieval. It is a separate auxiliary model
// call after the audit decision; callers must never use it to create or change
// the audit conclusion.
type EngineSemanticRewriter interface {
	RewriteSemantic(context.Context, SemanticRewriteRequest) (SemanticRewriteResult, error)
}

type SemanticRewriteRequest struct {
	SessionID      string
	MessagePair    string
	PairText       string
	Action         string
	RiskLevel      string
	Categories     []string
	FindingReasons []string
}

type SemanticRewriteResult struct {
	Text           string
	Model          string
	PromptVersion  string
	ModelCallCount int
	DurationMS     int64
}

type HistorySummaryRequest struct {
	SessionID       string
	PreviousSummary string
	Messages        []Message
	SourceGroupIDs  []string
	PromptVersion   string
}

type HistorySummaryResult struct {
	Summary                HistorySummary
	Model                  string
	PromptVersion          string
	SourceGroupIDs         []string
	SourceMessageCount     int
	CoverageComplete       bool
	CoverageReasons        []string
	ModelCallCount         int
	BillableModelCallCount int
	DurationMS             int64
}

type HistorySummaryTask struct {
	ID              string    `json:"id"`
	SessionID       string    `json:"session_id"`
	PreviousSummary string    `json:"previous_summary,omitempty"`
	Messages        []Message `json:"messages"`
	SourceGroupIDs  []string  `json:"source_group_ids"`
	SourceHash      string    `json:"source_hash,omitempty"`
	PromptVersion   string    `json:"prompt_version"`
	Status          string    `json:"status"`
	Attempts        int       `json:"attempts"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type PersistedHistorySummary struct {
	SessionID                 string    `json:"session_id"`
	SummaryID                 string    `json:"summary_id,omitempty"`
	ParentSummaryID           string    `json:"parent_summary_id,omitempty"`
	SummaryKind               string    `json:"summary_kind,omitempty"`
	AggregatedFromSummaryIDs  []string  `json:"aggregated_from_summary_ids,omitempty"`
	Version                   int       `json:"version,omitempty"`
	Active                    bool      `json:"active"`
	SummaryJSON               string    `json:"summary_json"`
	SourceGroupIDs            []string  `json:"source_group_ids"`
	DeltaSourceGroupIDs       []string  `json:"delta_source_group_ids,omitempty"`
	CoveredSourceGroupIDs     []string  `json:"covered_source_group_ids,omitempty"`
	DeltaSourceMessageCount   int       `json:"delta_source_message_count,omitempty"`
	CoveredSourceMessageCount int       `json:"covered_source_message_count,omitempty"`
	SourceMessageCount        int       `json:"source_message_count"`
	SourceTokens              int       `json:"source_tokens,omitempty"`
	SourceTurns               int       `json:"source_turns,omitempty"`
	SummaryHash               string    `json:"summary_hash,omitempty"`
	SourceHash                string    `json:"source_hash,omitempty"`
	Model                     string    `json:"model"`
	PromptVersion             string    `json:"prompt_version"`
	CreatedAt                 time.Time `json:"created_at"`
}

type HistorySummaryRepository interface {
	SaveSecurityHistorySummaryTask(HistorySummaryTask) error
	LoadPendingSecurityHistorySummaryTasks(int) ([]HistorySummaryTask, error)
	CompleteSecurityHistorySummaryTask(string, PersistedHistorySummary) error
	FailSecurityHistorySummaryTask(string, string, int) error
	LoadSecurityHistorySummary(string) (PersistedHistorySummary, bool, error)
}

// HistorySummarySetRepository is the versioned, multi-summary extension of the
// legacy single-summary repository. Production storage implements it; lightweight
// test repositories may continue using HistorySummaryRepository as a fallback.
type HistorySummarySetRepository interface {
	HistorySummaryRepository
	LoadSecurityHistorySummaries(string) ([]PersistedHistorySummary, error)
	SaveSecurityHistorySummarySet(string, []PersistedHistorySummary) error
}

type AuditSourceStateRepository interface {
	LoadSecurityAuditSourceFingerprints(string) ([]string, bool, error)
	SaveSecurityAuditSourceFingerprints(string, []string) error
}

// SessionReleaser is optional for engine fakes. Production engines release
// unpaired tool state when a transport session ends.
type SessionReleaser interface {
	CloseSession(context.Context, string) error
}

type EngineFactory func(Config) (Engine, error)

type Repository interface {
	SaveSecurityAudit(AuditResult) error
	LoadSecurityAudits(sessionID string, limit int) ([]AuditResult, error)
	LoadSecurityAuditSnapshots(sessionID string, limit int) ([]AuditResult, error)
	DeleteSecurityAudits(ids []string) (int64, error)
	SecurityAuditFailure(sessionID string) (string, error)
	SecurityPolicy(terminalID string) (TerminalPolicy, error)
	SaveSecurityPolicy(TerminalPolicy) error
}

type AuditBatchRepository interface {
	SaveSecurityAudits([]AuditResult) error
}

type TerminalPolicy struct {
	TerminalID     string    `json:"terminal_id"`
	BlockOnRisk    bool      `json:"block_on_risk"`
	InlineBlocking bool      `json:"inline_blocking"`
	Quarantined    bool      `json:"quarantined"`
	Configured     bool      `json:"configured"`
	Reason         string    `json:"reason,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type RiskEvent struct {
	TerminalID    string
	FlowID        string
	ChatSessionID string
	AuditID       string
	RiskLevel     string
	Reason        string
	Action        string
	Categories    []string
	ToolUseIDs    []string
	AuditedAt     time.Time
}
