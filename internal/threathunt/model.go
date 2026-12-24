package threathunt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

const (
	PromptVersion             = "threat-hunt-v1"
	DefaultInputBudgetTokens  = 800_000
	DefaultLookbackHours      = 24
	DefaultScheduleMinutes    = 24 * 60
	DefaultMaxSessions        = 256
	DefaultMaxTerminals       = 128
	DefaultMaxExchanges       = 5_000
	DefaultBacklogSoftLimit   = 1_000
	DefaultBacklogHardLimit   = 5_000
	DefaultMergeWindowMinutes = 10
	DefaultIngressPerMinute   = 120
	DefaultJobLeaseMinutes    = 30
	StartupAlertGraceMinutes  = 2

	TriggerAlert     = "alert"
	TriggerScheduled = "scheduled"
	TriggerManual    = "manual"

	AlertSourceAIMessage = "ai_message"
	AlertSourceSandbox   = "sandbox"
	RiskMedium           = "medium"
	RiskHigh             = "high"

	JobStatusQueued   = "queued"
	JobStatusDeferred = "deferred"
	JobStatusRunning  = "running"
	JobStatusDone     = "done"
	JobStatusFailed   = "failed"
	JobStatusMerged   = "merged"

	PressureNormal   = "normal"
	PressureElevated = "elevated"
	PressureHigh     = "high"
	PressureCritical = "critical"
)

type Settings struct {
	AlertTriggerEnabled       bool      `json:"alert_trigger_enabled"`
	TriggerConfigVersion      int       `json:"trigger_config_version"`
	AIAuditTriggerEnabled     bool      `json:"ai_audit_trigger_enabled"`
	SandboxTriggerEnabled     bool      `json:"sandbox_trigger_enabled"`
	AIAuditMinimumRisk        string    `json:"ai_audit_minimum_risk"`
	SandboxMinimumRisk        string    `json:"sandbox_minimum_risk"`
	TriggerOnReview           bool      `json:"trigger_on_review"`
	TriggerOnBlock            bool      `json:"trigger_on_block"`
	ScheduleEnabled           bool      `json:"schedule_enabled"`
	ScheduleIntervalMinutes   int       `json:"schedule_interval_minutes"`
	LookbackHours             int       `json:"lookback_hours"`
	ManualDefaultHours        int       `json:"manual_default_hours"`
	InputBudgetTokens         int       `json:"input_budget_tokens"`
	MaxConcurrentRuns         int       `json:"max_concurrent_runs"`
	MaxSessions               int       `json:"max_sessions"`
	MaxTerminals              int       `json:"max_terminals"`
	MaxExchanges              int       `json:"max_exchanges"`
	AutoExpandRelatedEntities bool      `json:"auto_expand_related_entities"`
	BacklogSoftLimit          int       `json:"backlog_soft_limit"`
	BacklogHardLimit          int       `json:"backlog_hard_limit"`
	MaxOldestTaskMinutes      int       `json:"max_oldest_task_minutes"`
	StormMode                 bool      `json:"storm_mode"`
	MergeWindowMinutes        int       `json:"merge_window_minutes"`
	IngressRatePerMinute      int       `json:"ingress_rate_per_minute"`
	UpdatedAt                 time.Time `json:"updated_at,omitempty"`
}

func DefaultSettings() Settings {
	return Settings{
		AlertTriggerEnabled:       false,
		TriggerConfigVersion:      2,
		AIAuditTriggerEnabled:     false,
		SandboxTriggerEnabled:     false,
		AIAuditMinimumRisk:        RiskMedium,
		SandboxMinimumRisk:        RiskMedium,
		TriggerOnReview:           false,
		TriggerOnBlock:            false,
		ScheduleEnabled:           false,
		ScheduleIntervalMinutes:   DefaultScheduleMinutes,
		LookbackHours:             DefaultLookbackHours,
		ManualDefaultHours:        DefaultLookbackHours,
		InputBudgetTokens:         DefaultInputBudgetTokens,
		MaxConcurrentRuns:         2,
		MaxSessions:               DefaultMaxSessions,
		MaxTerminals:              DefaultMaxTerminals,
		MaxExchanges:              DefaultMaxExchanges,
		AutoExpandRelatedEntities: true,
		BacklogSoftLimit:          DefaultBacklogSoftLimit,
		BacklogHardLimit:          DefaultBacklogHardLimit,
		MaxOldestTaskMinutes:      15,
		MergeWindowMinutes:        DefaultMergeWindowMinutes,
		IngressRatePerMinute:      DefaultIngressPerMinute,
	}
}

func NormalizeSettings(settings Settings) Settings {
	defaults := DefaultSettings()
	if settings.TriggerConfigVersion < 1 {
		settings.AIAuditTriggerEnabled = settings.AlertTriggerEnabled
		settings.SandboxTriggerEnabled = settings.AlertTriggerEnabled
		settings.TriggerOnReview = settings.AlertTriggerEnabled
		settings.TriggerOnBlock = settings.AlertTriggerEnabled
	}
	if settings.TriggerConfigVersion < 2 {
		// Action flags are optional filters, not alternate severity triggers.
		// Reset legacy values so a stored block=true cannot promote low-risk
		// events into automatic threat hunting.
		settings.TriggerOnReview = false
		settings.TriggerOnBlock = false
	}
	settings.TriggerConfigVersion = defaults.TriggerConfigVersion
	settings.AIAuditMinimumRisk = normalizeTriggerRisk(settings.AIAuditMinimumRisk)
	settings.SandboxMinimumRisk = normalizeTriggerRisk(settings.SandboxMinimumRisk)
	if settings.ScheduleIntervalMinutes <= 0 {
		settings.ScheduleIntervalMinutes = defaults.ScheduleIntervalMinutes
	}
	if settings.LookbackHours <= 0 {
		settings.LookbackHours = defaults.LookbackHours
	}
	if settings.ManualDefaultHours <= 0 {
		settings.ManualDefaultHours = defaults.ManualDefaultHours
	}
	if settings.InputBudgetTokens <= 0 {
		settings.InputBudgetTokens = defaults.InputBudgetTokens
	}
	if settings.InputBudgetTokens > DefaultInputBudgetTokens {
		settings.InputBudgetTokens = DefaultInputBudgetTokens
	}
	if settings.MaxConcurrentRuns <= 0 {
		settings.MaxConcurrentRuns = defaults.MaxConcurrentRuns
	}
	if settings.MaxConcurrentRuns > 16 {
		settings.MaxConcurrentRuns = 16
	}
	if settings.MaxSessions <= 0 {
		settings.MaxSessions = defaults.MaxSessions
	}
	if settings.MaxTerminals <= 0 {
		settings.MaxTerminals = defaults.MaxTerminals
	}
	if settings.MaxExchanges <= 0 {
		settings.MaxExchanges = defaults.MaxExchanges
	}
	if settings.BacklogSoftLimit <= 0 {
		settings.BacklogSoftLimit = defaults.BacklogSoftLimit
	}
	if settings.BacklogHardLimit < settings.BacklogSoftLimit {
		settings.BacklogHardLimit = maxInt(settings.BacklogSoftLimit, defaults.BacklogHardLimit)
	}
	if settings.MaxOldestTaskMinutes <= 0 {
		settings.MaxOldestTaskMinutes = defaults.MaxOldestTaskMinutes
	}
	if settings.MergeWindowMinutes <= 0 {
		settings.MergeWindowMinutes = defaults.MergeWindowMinutes
	}
	if settings.IngressRatePerMinute <= 0 {
		settings.IngressRatePerMinute = defaults.IngressRatePerMinute
	}
	settings.UpdatedAt = time.Now().UTC()
	return settings
}

func normalizeTriggerRisk(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), RiskHigh) {
		return RiskHigh
	}
	return RiskMedium
}

func TriggerMatchesSettings(settings Settings, alert AlertCandidate) bool {
	if !settings.AlertTriggerEnabled {
		return false
	}
	source := strings.ToLower(strings.TrimSpace(alert.AlertType))
	minimum := ""
	switch source {
	case AlertSourceAIMessage:
		if !settings.AIAuditTriggerEnabled {
			return false
		}
		minimum = normalizeTriggerRisk(settings.AIAuditMinimumRisk)
	case AlertSourceSandbox:
		if !settings.SandboxTriggerEnabled {
			return false
		}
		minimum = normalizeTriggerRisk(settings.SandboxMinimumRisk)
	default:
		return false
	}
	risk := strings.ToLower(strings.TrimSpace(alert.RiskLevel))
	if riskRank(risk) < riskRank(minimum) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(alert.AuthorizationStatus), "authorized") {
		return false
	}
	if !settings.TriggerOnReview && !settings.TriggerOnBlock {
		return true
	}
	action := strings.ToLower(strings.TrimSpace(alert.Action))
	return (settings.TriggerOnReview && action == "review") ||
		(settings.TriggerOnBlock && action == "block")
}

func riskRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case RiskHigh:
		return 2
	case RiskMedium:
		return 1
	default:
		return 0
	}
}

type Request struct {
	Trigger          string    `json:"trigger"`
	SourceAlertID    string    `json:"source_alert_id,omitempty"`
	SourceAlertType  string    `json:"source_alert_type,omitempty"`
	IncidentKey      string    `json:"incident_key,omitempty"`
	AlertIDs         []string  `json:"alert_ids,omitempty"`
	Start            time.Time `json:"start,omitempty"`
	End              time.Time `json:"end,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	SessionIDs       []string  `json:"session_ids,omitempty"`
	TerminalID       string    `json:"terminal_id,omitempty"`
	TerminalIDs      []string  `json:"terminal_ids,omitempty"`
	AgentType        string    `json:"agent_type,omitempty"`
	ToolName         string    `json:"tool_name,omitempty"`
	Domain           string    `json:"domain,omitempty"`
	Query            string    `json:"q,omitempty"`
	EntityKeys       []string  `json:"entity_keys,omitempty"`
	ExpansionLevels  int       `json:"expansion_levels,omitempty"`
	Objective        string    `json:"objective,omitempty"`
	TriggerReason    string    `json:"trigger_reason,omitempty"`
	ScheduleWindowID string    `json:"schedule_window_id,omitempty"`
	IdempotencyKey   string    `json:"-"`
	Priority         int       `json:"-"`
}

func NormalizeRequest(request Request, settings Settings, now time.Time) Request {
	request.Trigger = strings.ToLower(strings.TrimSpace(request.Trigger))
	switch request.Trigger {
	case TriggerAlert, TriggerScheduled, TriggerManual:
	default:
		request.Trigger = TriggerManual
	}
	if request.End.IsZero() {
		request.End = now.UTC()
	}
	if request.Start.IsZero() {
		hours := settings.ManualDefaultHours
		if request.Trigger == TriggerScheduled || request.Trigger == TriggerAlert {
			hours = settings.LookbackHours
		}
		request.Start = request.End.Add(-time.Duration(hours) * time.Hour)
	}
	if request.ExpansionLevels <= 0 {
		request.ExpansionLevels = 3
		if !settings.AutoExpandRelatedEntities || settings.StormMode {
			request.ExpansionLevels = 1
		}
	}
	if request.ExpansionLevels > 4 {
		request.ExpansionLevels = 4
	}
	if request.Priority <= 0 {
		switch request.Trigger {
		case TriggerAlert:
			request.Priority = 100
		case TriggerScheduled:
			request.Priority = 40
		default:
			request.Priority = 150
		}
	}
	if strings.TrimSpace(request.TriggerReason) == "" {
		request.TriggerReason = request.Trigger
	}
	return request
}

type Job struct {
	ID             string    `json:"id"`
	IdempotencyKey string    `json:"idempotency_key"`
	Trigger        string    `json:"trigger"`
	Status         string    `json:"status"`
	Priority       int       `json:"priority"`
	Request        Request   `json:"request"`
	RunID          string    `json:"run_id,omitempty"`
	Reused         bool      `json:"reused,omitempty"`
	Attempts       int       `json:"attempts"`
	LastError      string    `json:"last_error,omitempty"`
	AvailableAt    time.Time `json:"available_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type AlertCandidate struct {
	ID                  string    `json:"id"`
	AlertType           string    `json:"alert_type"`
	SemanticKey         string    `json:"semantic_key,omitempty"`
	GroupKey            string    `json:"group_key,omitempty"`
	SessionID           string    `json:"session_id"`
	TerminalID          string    `json:"terminal_id"`
	RiskLevel           string    `json:"risk_level"`
	Action              string    `json:"action"`
	AuthorizationStatus string    `json:"authorization_status,omitempty"`
	Categories          []string  `json:"categories,omitempty"`
	OccurredAt          time.Time `json:"occurred_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func (alert AlertCandidate) canonicalIncidentKey(window time.Duration) string {
	if window <= 0 {
		window = 10 * time.Minute
	}
	scope := alert.canonicalIncidentScope()
	if strings.EqualFold(alert.AlertType, AlertSourceSandbox) &&
		strings.TrimSpace(alert.SemanticKey) != "" {
		// The sandbox semantic key already scopes the alert to its canonical
		// one-hour incident window. Binning again by last occurrence can split
		// one active chain when it crosses the hunt merge boundary.
		digest := sha256.Sum256([]byte(scope))
		return hex.EncodeToString(digest[:12])
	}
	bucket := alert.OccurredAt.UTC().Truncate(window)
	digest := sha256.Sum256([]byte(scope + "\x00" + bucket.Format(time.RFC3339)))
	return hex.EncodeToString(digest[:12])
}

func (alert AlertCandidate) canonicalIncidentScope() string {
	categories := sandbox.CanonicalFindingCategories(alert.Categories)
	semanticKey := strings.ToLower(strings.TrimSpace(alert.AlertType))
	if strings.EqualFold(alert.AlertType, AlertSourceSandbox) &&
		strings.TrimSpace(alert.SemanticKey) != "" {
		semanticKey = "sandbox-alert:" + strings.ToLower(strings.TrimSpace(alert.SemanticKey))
	} else if strings.EqualFold(alert.AlertType, AlertSourceSandbox) &&
		strings.TrimSpace(alert.GroupKey) != "" {
		semanticKey = "sandbox-group:" + strings.ToLower(strings.TrimSpace(alert.GroupKey))
	} else if len(categories) > 0 && categories[0] != "" {
		semanticKey = categories[0]
	}
	digest := sha256.Sum256([]byte(strings.Join([]string{
		strings.TrimSpace(alert.SessionID),
		strings.TrimSpace(alert.TerminalID),
		semanticKey,
	}, "\x00")))
	return hex.EncodeToString(digest[:12])
}

type EntityRef struct {
	Kind       string  `json:"kind"`
	Key        string  `json:"key"`
	Label      string  `json:"label"`
	Role       string  `json:"role,omitempty"`
	Evidence   string  `json:"evidence,omitempty"`
	Confidence float64 `json:"confidence"`
}

type RecallStats struct {
	SeedExchanges     int      `json:"seed_exchanges"`
	CurrentSession    int      `json:"current_session"`
	CurrentTerminal   int      `json:"current_terminal"`
	CrossTerminal     int      `json:"cross_terminal"`
	AssetContext      int      `json:"asset_context"`
	TotalCandidates   int      `json:"total_candidates"`
	SelectedExchanges int      `json:"selected_exchanges"`
	OmittedExchanges  int      `json:"omitted_exchanges"`
	Sessions          int      `json:"sessions"`
	Terminals         int      `json:"terminals"`
	EntityCount       int      `json:"entity_count"`
	EstimatedTokens   int      `json:"estimated_tokens"`
	StoppedAtLevel    int      `json:"stopped_at_level"`
	StopReason        string   `json:"stop_reason"`
	Warnings          []string `json:"warnings,omitempty"`
}

type RecallResult struct {
	Exchanges []sandbox.ToolExchange `json:"exchanges"`
	Entities  []EntityRef            `json:"entities"`
	Stats     RecallStats            `json:"stats"`
}

type RecallRequest struct {
	Request  Request
	Settings Settings
}

type BacklogMetrics struct {
	Queued            int     `json:"queued"`
	Deferred          int     `json:"deferred"`
	Running           int     `json:"running"`
	Failed            int     `json:"failed"`
	OldestAgeSec      float64 `json:"oldest_age_seconds"`
	IngressLastMin    int     `json:"ingress_last_minute"`
	ConsumedLastMin   int     `json:"consumed_last_minute"`
	MergedLastMin     int     `json:"merged_last_minute"`
	AverageRunSeconds float64 `json:"average_run_seconds"`
}

type PressureSnapshot struct {
	AnalysisKind      string    `json:"analysis_kind"`
	Level             string    `json:"level"`
	Queued            int       `json:"queued"`
	Deferred          int       `json:"deferred"`
	Running           int       `json:"running"`
	Failed            int       `json:"failed"`
	OldestAgeSeconds  float64   `json:"oldest_age_seconds"`
	IngressPerMinute  int       `json:"ingress_per_minute"`
	ConsumedPerMinute int       `json:"consumed_per_minute"`
	MergedPerMinute   int       `json:"merged_per_minute"`
	SoftLimit         int       `json:"soft_limit"`
	HardLimit         int       `json:"hard_limit"`
	MaxConcurrent     int       `json:"max_concurrent"`
	CapacityPerMinute float64   `json:"capacity_per_minute"`
	EstimatedDrainSec float64   `json:"estimated_drain_seconds"`
	AverageRunSeconds float64   `json:"average_run_seconds"`
	InputBudgetTokens int       `json:"input_budget_tokens"`
	StormMode         bool      `json:"storm_mode"`
	RecommendedLevels int       `json:"recommended_expansion_levels"`
	GeneratedAt       time.Time `json:"generated_at"`
}

type RuntimeState struct {
	AlertCursor       time.Time `json:"alert_cursor"`
	LastScheduledAt   time.Time `json:"last_scheduled_at"`
	CorrelationCursor time.Time `json:"correlation_cursor"`
}

type QualityCase struct {
	ID                 string                 `json:"id"`
	Label              string                 `json:"label"`
	ExpectedRisk       string                 `json:"expected_risk,omitempty"`
	ExpectedAlert      bool                   `json:"expected_alert"`
	ExpectedCategories []string               `json:"expected_categories,omitempty"`
	Exchanges          []sandbox.ToolExchange `json:"exchanges"`
}

type QualityMetrics struct {
	Total             int     `json:"total"`
	TruePositive      int     `json:"true_positive"`
	TrueNegative      int     `json:"true_negative"`
	FalsePositive     int     `json:"false_positive"`
	FalseNegative     int     `json:"false_negative"`
	Accuracy          float64 `json:"accuracy"`
	Precision         float64 `json:"precision"`
	Recall            float64 `json:"recall"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
	CategoryCorrect   int     `json:"category_correct"`
	CategoryTotal     int     `json:"category_total"`
	CategoryAccuracy  float64 `json:"category_accuracy"`
}

type QualityResult struct {
	DatasetVersion string              `json:"dataset_version"`
	Model          string              `json:"model"`
	PromptVersion  string              `json:"prompt_version"`
	Metrics        QualityMetrics      `json:"metrics"`
	Cases          []QualityCaseResult `json:"cases"`
	EvaluatedAt    time.Time           `json:"evaluated_at"`
}

type QualityCaseResult struct {
	ID                 string   `json:"id"`
	ExpectedAlert      bool     `json:"expected_alert"`
	ActualAlert        bool     `json:"actual_alert"`
	Risk               string   `json:"risk"`
	Action             string   `json:"action"`
	ExpectedCategories []string `json:"expected_categories,omitempty"`
	Categories         []string `json:"categories,omitempty"`
	Error              string   `json:"error,omitempty"`
}

type Analyzer interface {
	AnalyzeThreatHunt(context.Context, sandbox.ModelRequest) (sandbox.ModelResult, error)
	SandboxModelName() string
}

type Repository interface {
	sandbox.Repository
	LoadThreatHuntSettings(context.Context) (Settings, error)
	SaveThreatHuntSettings(context.Context, Settings) (Settings, error)
	LoadThreatHuntRuntimeState(context.Context) (RuntimeState, error)
	SaveThreatHuntRuntimeState(context.Context, RuntimeState) error
	EnqueueThreatHuntJob(context.Context, Job) (Job, bool, error)
	FindRecentThreatHuntJob(context.Context, string, time.Time) (Job, bool, error)
	AppendThreatHuntAlertID(context.Context, string, string) error
	ClaimThreatHuntJob(context.Context, string) (Job, bool, error)
	LoadThreatHuntJob(context.Context, string) (Job, bool, error)
	AttachThreatHuntJobRun(context.Context, string, string) error
	CompleteThreatHuntJob(context.Context, string, string) error
	FailThreatHuntJob(context.Context, string, string, time.Time) error
	PromoteDeferredThreatHuntJobs(context.Context, int) (int, error)
	CoalesceThreatHuntBacklog(context.Context) (int, error)
	CoalesceThreatHuntBacklogByScope(context.Context) (int, error)
	ThreatHuntBacklogMetrics(context.Context) (BacklogMetrics, error)
	LoadThreatHuntAlerts(context.Context, time.Time, int) ([]AlertCandidate, error)
	RecallThreatHuntEvidence(context.Context, RecallRequest) (RecallResult, error)
	SyncThreatHuntCorrelationIndex(context.Context, time.Time, time.Time) error
	SaveThreatHuntContextManifests(context.Context, string, []sandbox.ContextManifest) error
}

var ErrUnavailable = errors.New("threat hunting repository is unavailable")

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
