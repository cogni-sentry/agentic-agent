package sandbox

import (
	"context"
	"errors"
	"time"
)

var ErrInvalidModelOutput = errors.New("sandbox model output is invalid")

const (
	RunStatusQueued      = "queued"
	RunStatusAnalyzing   = "analyzing"
	RunStatusCompleted   = "completed"
	RunStatusPartial     = "partial"
	RunStatusError       = "error"
	TriggerRealtime      = "realtime"
	TriggerThreshold     = "threshold"
	TriggerManual        = "manual"
	TriggerScheduled     = "scheduled"
	TriggerHunt          = "hunt"
	TriggerTrace         = "trace"
	DefaultBatchSize     = 12
	DefaultPendingLimit  = 96
	DefaultStaleAfter    = 60 * time.Second
	DefaultThreshold     = 8
	DefaultHuntThreshold = 10
)

// ToolExchange is the stable unit analyzed by the virtual sandbox. Repeated
// cumulative audit snapshots are folded into one exchange unless the actual
// call or result content changes.
type ToolExchange struct {
	ID                    string    `json:"id"`
	SessionID             string    `json:"session_id"`
	FlowID                string    `json:"flow_id,omitempty"`
	TerminalID            string    `json:"terminal_id,omitempty"`
	AppID                 string    `json:"app_id,omitempty"`
	AgentType             string    `json:"agent_type,omitempty"`
	Domain                string    `json:"domain,omitempty"`
	TurnID                string    `json:"turn_id"`
	CallID                string    `json:"call_id,omitempty"`
	CallIDSource          string    `json:"call_id_source,omitempty"`
	SourceEventType       string    `json:"source_event_type,omitempty"`
	EventType             string    `json:"event_type,omitempty"`
	OriginalToolName      string    `json:"original_tool_name,omitempty"`
	CanonicalToolName     string    `json:"canonical_tool_name,omitempty"`
	ToolName              string    `json:"tool_name,omitempty"`
	Capability            string    `json:"capability,omitempty"`
	AssetKind             string    `json:"asset_kind,omitempty"`
	Arguments             string    `json:"arguments,omitempty"`
	Result                string    `json:"result,omitempty"`
	ResultStatus          string    `json:"result_status,omitempty"`
	TransportStatus       string    `json:"transport_status,omitempty"`
	ExecutionStatus       string    `json:"execution_status,omitempty"`
	AnalysisCoverage      string    `json:"analysis_coverage,omitempty"`
	PairStatus            string    `json:"pair_status"`
	Context               string    `json:"context,omitempty"`
	Relations             []string  `json:"relations,omitempty"`
	Sequence              int       `json:"sequence"`
	Fingerprint           string    `json:"fingerprint"`
	ArgumentsRawHash      string    `json:"arguments_raw_hash,omitempty"`
	ResultRawHash         string    `json:"result_raw_hash,omitempty"`
	ContentType           string    `json:"content_type,omitempty"`
	ContentSize           int       `json:"content_size,omitempty"`
	ContentRef            string    `json:"content_ref,omitempty"`
	NormalizationVersion  string    `json:"normalization_version,omitempty"`
	NormalizationWarnings []string  `json:"normalization_warnings,omitempty"`
	AnalysisDisposition   string    `json:"analysis_disposition,omitempty"`
	CoverageStatus        string    `json:"coverage_status,omitempty"`
	SourceUpdatedAt       time.Time `json:"source_updated_at"`
	FirstSeenAt           time.Time `json:"first_seen_at"`
	LastSeenAt            time.Time `json:"last_seen_at"`
	ResultReceivedAt      time.Time `json:"result_received_at,omitempty"`
	PendingDeadline       time.Time `json:"pending_deadline,omitempty"`
	AnalyzedAt            time.Time `json:"analyzed_at,omitempty"`
	AnalysisVersion       string    `json:"analysis_version,omitempty"`
	ExistingRisk          string    `json:"existing_risk,omitempty"`
	ExistingFindings      int       `json:"existing_findings,omitempty"`
}

type ExchangeFilter struct {
	Start         time.Time
	End           time.Time
	TerminalID    string
	AgentType     string
	ToolName      string
	SessionID     string
	SessionIDs    []string
	TerminalIDs   []string
	FlowIDs       []string
	TurnIDs       []string
	Domain        string
	PairStatus    string
	Query         string
	IDs           []string
	Limit         int
	Offset        int
	PendingOnly   bool
	UncoveredOnly bool
	Model         string
}

type ModelRequest struct {
	RunID              string                `json:"run_id,omitempty"`
	Scope              string                `json:"scope"`
	Mode               string                `json:"mode,omitempty"`
	Exchanges          []ToolExchange        `json:"exchanges"`
	PreviousSummary    string                `json:"previous_summary,omitempty"`
	Authorization      *AuthorizationContext `json:"authorization,omitempty"`
	Memory             *ContextMemory        `json:"memory,omitempty"`
	ContextManifest    ContextManifest       `json:"context_manifest,omitempty"`
	TaxonomyVersion    string                `json:"taxonomy_version,omitempty"`
	NormalizationVer   string                `json:"normalization_version,omitempty"`
	Objective          string                `json:"objective,omitempty"`
	SourceAlertIDs     []string              `json:"source_alert_ids,omitempty"`
	SeedEntities       []string              `json:"seed_entities,omitempty"`
	CorrelationSummary string                `json:"correlation_summary,omitempty"`
	Topology           *SessionTopology      `json:"topology,omitempty"`
}

type ModelFinding struct {
	ExchangeIDs           []string `json:"exchange_ids,omitempty"`
	Intent                string   `json:"intent,omitempty"`
	Capabilities          []string `json:"capabilities,omitempty"`
	Impact                string   `json:"impact,omitempty"`
	Harm                  string   `json:"harm,omitempty"`
	SecurityIssues        []string `json:"security_issues,omitempty"`
	Categories            []string `json:"categories,omitempty"`
	Evidence              []string `json:"evidence,omitempty"`
	Hypothesis            string   `json:"hypothesis,omitempty"`
	EvidenceOrigin        string   `json:"evidence_origin,omitempty"`
	AttackEntry           string   `json:"attack_entry,omitempty"`
	Confidence            float64  `json:"confidence"`
	RiskLevel             string   `json:"risk_level"`
	Action                string   `json:"action"`
	AuthorizationStatus   string   `json:"authorization_status,omitempty"`
	RecommendedAction     string   `json:"recommended_action,omitempty"`
	AuthorizationEvidence []string `json:"authorization_evidence,omitempty"`
}

type ModelRelation struct {
	SourceExchangeID string   `json:"source_exchange_id"`
	TargetExchangeID string   `json:"target_exchange_id"`
	SourceEntityKey  string   `json:"source_entity_key,omitempty"`
	TargetEntityKey  string   `json:"target_entity_key,omitempty"`
	Kind             string   `json:"kind"`
	Confidence       float64  `json:"confidence"`
	Reason           string   `json:"reason,omitempty"`
	Evidence         []string `json:"evidence,omitempty"`
}

type ModelEntity struct {
	ExchangeID string   `json:"exchange_id"`
	Kind       string   `json:"kind"`
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
}

type ModelResult struct {
	Summary             string          `json:"summary,omitempty"`
	RiskLevel           string          `json:"risk_level"`
	Action              string          `json:"action"`
	Categories          []string        `json:"categories,omitempty"`
	Findings            []ModelFinding  `json:"findings,omitempty"`
	Entities            []ModelEntity   `json:"entities,omitempty"`
	Relations           []ModelRelation `json:"relations,omitempty"`
	Model               string          `json:"model,omitempty"`
	AuthorizationStatus string          `json:"authorization_status,omitempty"`
	RecommendedAction   string          `json:"recommended_action,omitempty"`
	Checkpoint          *TurnCheckpoint `json:"checkpoint,omitempty"`
	ModelCallCount      int             `json:"model_call_count,omitempty"`
	PromptTokens        int             `json:"prompt_tokens,omitempty"`
	CompletionTokens    int             `json:"completion_tokens,omitempty"`
	CachedTokens        int             `json:"cached_tokens,omitempty"`
	TotalTokens         int             `json:"total_tokens,omitempty"`
}

type Analyzer interface {
	AnalyzeToolExchanges(context.Context, ModelRequest) (ModelResult, error)
	SandboxModelName() string
}

type RunRequest struct {
	Trigger       string    `json:"trigger"`
	ScopeKind     string    `json:"scope_kind,omitempty"`
	ScopeValue    string    `json:"scope_value,omitempty"`
	Start         time.Time `json:"start,omitempty"`
	End           time.Time `json:"end,omitempty"`
	TerminalID    string    `json:"terminal_id,omitempty"`
	AgentType     string    `json:"agent_type,omitempty"`
	ToolName      string    `json:"tool_name,omitempty"`
	SessionID     string    `json:"session_id,omitempty"`
	SessionIDs    []string  `json:"session_ids,omitempty"`
	TerminalIDs   []string  `json:"terminal_ids,omitempty"`
	FlowIDs       []string  `json:"flow_ids,omitempty"`
	TurnID        string    `json:"turn_id,omitempty"`
	TurnIDs       []string  `json:"turn_ids,omitempty"`
	Domain        string    `json:"domain,omitempty"`
	PairStatus    string    `json:"pair_status,omitempty"`
	Query         string    `json:"q,omitempty"`
	ExchangeIDs   []string  `json:"exchange_ids,omitempty"`
	AlertID       string    `json:"alert_id,omitempty"`
	AlertType     string    `json:"alert_type,omitempty"`
	LockKey       string    `json:"-"`
	Limit         int       `json:"limit,omitempty"`
	TriggerReason string    `json:"trigger_reason,omitempty"`
	SkipSync      bool      `json:"-"`
}

type Run struct {
	ID                   string         `json:"id"`
	DedupeKey            string         `json:"-"`
	Trigger              string         `json:"trigger"`
	Status               string         `json:"status"`
	ScopeKind            string         `json:"scope_kind,omitempty"`
	ScopeValue           string         `json:"scope_value,omitempty"`
	RangeStart           time.Time      `json:"range_start,omitempty"`
	RangeEnd             time.Time      `json:"range_end,omitempty"`
	ExchangeCount        int            `json:"exchange_count"`
	AnalyzedCount        int            `json:"analyzed_exchange_count"`
	FindingCount         int            `json:"finding_count"`
	AnalysisPath         string         `json:"analysis_path,omitempty"`
	ModelCallCount       int            `json:"model_call_count"`
	PromptTokens         int            `json:"prompt_tokens"`
	CompletionTokens     int            `json:"completion_tokens"`
	CachedTokens         int            `json:"cached_tokens"`
	TotalTokens          int            `json:"total_tokens"`
	RiskLevel            string         `json:"risk_level,omitempty"`
	Action               string         `json:"action,omitempty"`
	Summary              string         `json:"summary,omitempty"`
	Categories           []string       `json:"categories,omitempty"`
	Model                string         `json:"model,omitempty"`
	PromptVersion        string         `json:"prompt_version,omitempty"`
	TaxonomyVersion      string         `json:"taxonomy_version,omitempty"`
	NormalizationVersion string         `json:"normalization_version,omitempty"`
	TriggerReason        string         `json:"trigger_reason,omitempty"`
	SeedEventID          string         `json:"seed_event_id,omitempty"`
	SeedEventIDs         []string       `json:"seed_event_ids,omitempty"`
	NewFindingCount      int            `json:"new_finding_count"`
	NoAdditionalRisk     bool           `json:"no_additional_risk"`
	EnforcementStatus    string         `json:"enforcement_status,omitempty"`
	VerdictConflict      bool           `json:"verdict_conflict"`
	DetailMissing        bool           `json:"detail_missing"`
	Recall               RecallCoverage `json:"recall"`
	Error                string         `json:"error,omitempty"`
	StartedAt            time.Time      `json:"started_at"`
	CompletedAt          time.Time      `json:"completed_at,omitempty"`
	Identity             RunIdentity    `json:"identity,omitempty"`
	Assets               []RunAsset     `json:"assets,omitempty"`
}

type RecallCoverage struct {
	CandidateExchanges       int      `json:"candidate_exchange_count"`
	SelectedExchanges        int      `json:"selected_exchange_count"`
	OmittedExchanges         int      `json:"omitted_exchange_count"`
	CurrentSessionCandidates int      `json:"current_session_candidates"`
	CurrentSessionCovered    int      `json:"current_session_covered"`
	StopReason               string   `json:"stop_reason,omitempty"`
	Warnings                 []string `json:"warnings,omitempty"`
	Status                   string   `json:"status,omitempty"`
}

// RunIdentity is the aggregate ownership footprint of one analysis run. It is
// derived from the exchanges selected for the run so the queue can identify
// the terminal, session, and agent without requiring operators to decode a
// provider turn identifier.
type RunIdentity struct {
	SessionIDs  []string `json:"session_ids,omitempty"`
	TerminalIDs []string `json:"terminal_ids,omitempty"`
	AppIDs      []string `json:"app_ids,omitempty"`
	AgentTypes  []string `json:"agent_types,omitempty"`
	Domains     []string `json:"domains,omitempty"`
}

// RunAsset is a display identity resolved by the platform web layer from the
// run's exchange identities. It intentionally stays presentation-oriented.
type RunAsset struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	KindLabel  string `json:"kind_label"`
	Source     string `json:"source,omitempty"`
	TerminalID string `json:"terminal_id,omitempty"`
}

type Finding struct {
	ID                    string    `json:"id"`
	RunID                 string    `json:"run_id"`
	ExchangeID            string    `json:"exchange_id"`
	ExchangeFingerprint   string    `json:"exchange_fingerprint,omitempty"`
	SessionID             string    `json:"session_id"`
	TerminalID            string    `json:"terminal_id,omitempty"`
	AgentType             string    `json:"agent_type,omitempty"`
	ToolName              string    `json:"tool_name,omitempty"`
	ExchangeIDs           []string  `json:"exchange_ids,omitempty"`
	Intent                string    `json:"intent,omitempty"`
	Capabilities          []string  `json:"capabilities,omitempty"`
	Impact                string    `json:"impact,omitempty"`
	Harm                  string    `json:"harm,omitempty"`
	SecurityIssues        []string  `json:"security_issues,omitempty"`
	Categories            []string  `json:"categories,omitempty"`
	Evidence              []string  `json:"evidence,omitempty"`
	Hypothesis            string    `json:"hypothesis,omitempty"`
	EvidenceOrigin        string    `json:"evidence_origin,omitempty"`
	AttackEntry           string    `json:"attack_entry,omitempty"`
	Confidence            float64   `json:"confidence"`
	RiskLevel             string    `json:"risk_level"`
	Action                string    `json:"action"`
	RecommendedAction     string    `json:"recommended_action,omitempty"`
	AuthorizationStatus   string    `json:"authorization_status,omitempty"`
	AuthorizationEvidence []string  `json:"authorization_evidence,omitempty"`
	TaxonomyVersion       string    `json:"taxonomy_version,omitempty"`
	EnforcementStatus     string    `json:"enforcement_status,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
}

type Relation struct {
	ID               string    `json:"id"`
	RunID            string    `json:"run_id"`
	SourceExchangeID string    `json:"source_exchange_id"`
	TargetExchangeID string    `json:"target_exchange_id"`
	SourceEntityKey  string    `json:"source_entity_key,omitempty"`
	TargetEntityKey  string    `json:"target_entity_key,omitempty"`
	Kind             string    `json:"kind"`
	Confidence       float64   `json:"confidence"`
	Reason           string    `json:"reason,omitempty"`
	Evidence         []string  `json:"evidence,omitempty"`
	InferredBy       string    `json:"inferred_by"`
	CreatedAt        time.Time `json:"created_at"`
}

type SessionTopologyNode struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Status      string   `json:"status,omitempty"`
	Sequence    int      `json:"sequence,omitempty"`
	RiskLevel   string   `json:"risk_level,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}

type SessionTopologyEdge struct {
	ID               string   `json:"id"`
	From             string   `json:"from"`
	To               string   `json:"to"`
	Kind             string   `json:"kind"`
	Confidence       float64  `json:"confidence,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	SourceExchangeID string   `json:"source_exchange_id,omitempty"`
	TargetExchangeID string   `json:"target_exchange_id,omitempty"`
	Evidence         []string `json:"evidence,omitempty"`
	InferredBy       string   `json:"inferred_by,omitempty"`
}

type SessionTopology struct {
	SessionID          string                `json:"session_id"`
	ExecutionKey       string                `json:"execution_key,omitempty"`
	Revision           int64                 `json:"revision"`
	ParentRevision     int64                 `json:"parent_revision,omitempty"`
	Nodes              []SessionTopologyNode `json:"nodes"`
	Edges              []SessionTopologyEdge `json:"edges"`
	CoveredExchangeIDs []string              `json:"covered_exchange_ids,omitempty"`
	CreatedAt          time.Time             `json:"created_at"`
	UpdatedAt          time.Time             `json:"updated_at"`
}

type SessionTopologyDiff struct {
	SessionID      string   `json:"session_id"`
	FromRevision   int64    `json:"from_revision"`
	ToRevision     int64    `json:"to_revision"`
	AddedNodeIDs   []string `json:"added_node_ids"`
	RemovedNodeIDs []string `json:"removed_node_ids"`
	AddedEdgeIDs   []string `json:"added_edge_ids"`
	RemovedEdgeIDs []string `json:"removed_edge_ids"`
}

type Entity struct {
	ID         string    `json:"id"`
	RunID      string    `json:"run_id"`
	ExchangeID string    `json:"exchange_id"`
	Kind       string    `json:"kind"`
	Key        string    `json:"key"`
	Label      string    `json:"label"`
	Confidence float64   `json:"confidence"`
	Evidence   []string  `json:"evidence,omitempty"`
	InferredBy string    `json:"inferred_by"`
	CreatedAt  time.Time `json:"created_at"`
}

type RunDetail struct {
	Run         Run              `json:"run"`
	Exchanges   []ToolExchange   `json:"exchanges"`
	Findings    []Finding        `json:"findings"`
	Entities    []Entity         `json:"entities"`
	Relations   []Relation       `json:"relations"`
	Topology    *SessionTopology `json:"topology,omitempty"`
	SummaryHTML string           `json:"summary_html,omitempty"`
}

type RunFilter struct {
	Start                time.Time
	End                  time.Time
	Status               string
	Trigger              string
	Query                string
	Risk                 string
	Action               string
	Session              string
	Terminal             string
	Agent                string
	Tool                 string
	Category             string
	State                string
	Sort                 string
	ExcludeEmptyBaseline bool
	Page                 int
	PageSize             int
}

type RunScope struct {
	SessionID  string
	TerminalID string
	Kind       string
}

type RunsPage struct {
	Items    []Run `json:"items"`
	Total    int   `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	Pages    int   `json:"pages"`
}

type FindingFilter struct {
	Start    time.Time
	End      time.Time
	Trigger  string
	Risk     string
	Action   string
	Session  string
	Terminal string
	Agent    string
	Tool     string
	Category string
	Query    string
	State    string
	Sort     string
	Page     int
	PageSize int
}

type FindingItem struct {
	Finding
	Trigger         string    `json:"trigger"`
	RunStatus       string    `json:"run_status"`
	AlertID         string    `json:"alert_id,omitempty"`
	AlertStatus     string    `json:"alert_status"`
	AlertOwner      string    `json:"alert_owner,omitempty"`
	AlertNote       string    `json:"alert_note,omitempty"`
	OccurrenceCount int       `json:"occurrence_count"`
	FirstOccurredAt time.Time `json:"first_occurred_at,omitempty"`
	LastOccurredAt  time.Time `json:"last_occurred_at,omitempty"`
}

type FindingsPage struct {
	Items    []FindingItem `json:"items"`
	Total    int           `json:"total"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`
	Pages    int           `json:"pages"`
	RawCount int           `json:"raw_count"`
	Unique   int           `json:"unique_risk_events"`
}

type AlertState struct {
	AlertID   string     `json:"alert_id"`
	Status    string     `json:"status"`
	Owner     string     `json:"owner,omitempty"`
	DueAt     *time.Time `json:"due_at,omitempty"`
	Note      string     `json:"note,omitempty"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
	UpdatedAt time.Time  `json:"updated_at,omitempty"`
}

type AlertHistoryEvent struct {
	ID         int64      `json:"id"`
	AlertID    string     `json:"alert_id"`
	FromStatus string     `json:"from_status,omitempty"`
	ToStatus   string     `json:"to_status"`
	Owner      string     `json:"owner,omitempty"`
	DueAt      *time.Time `json:"due_at,omitempty"`
	Note       string     `json:"note,omitempty"`
	Actor      string     `json:"actor"`
	CreatedAt  time.Time  `json:"created_at"`
}

type RiskAlert struct {
	AlertID                 string     `json:"alert_id"`
	CanonicalIncidentID     string     `json:"canonical_incident_id,omitempty"`
	Source                  string     `json:"source"`
	RepresentativeFindingID string     `json:"representative_finding_id"`
	RepresentativeRunID     string     `json:"representative_run_id"`
	SessionID               string     `json:"session_id"`
	TerminalID              string     `json:"terminal_id"`
	AgentType               string     `json:"agent_type"`
	ToolName                string     `json:"tool_name"`
	RiskLevel               string     `json:"risk_level"`
	Action                  string     `json:"action"`
	AuthorizationStatus     string     `json:"authorization_status,omitempty"`
	Categories              []string   `json:"categories,omitempty"`
	Description             string     `json:"description,omitempty"`
	Evidence                []string   `json:"evidence,omitempty"`
	FirstSeenAt             time.Time  `json:"first_seen_at"`
	LastSeenAt              time.Time  `json:"last_seen_at"`
	OccurrenceCount         int        `json:"occurrence_count"`
	Status                  string     `json:"status"`
	Owner                   string     `json:"owner,omitempty"`
	DueAt                   *time.Time `json:"due_at,omitempty"`
	Note                    string     `json:"note,omitempty"`
}

type ToolCoverage struct {
	Tool          string  `json:"tool"`
	Calls         int     `json:"calls"`
	WithResult    int     `json:"with_result"`
	Pending       int     `json:"pending"`
	Orphan        int     `json:"orphan"`
	Unavailable   int     `json:"unavailable"`
	CoverageRatio float64 `json:"coverage_ratio"`
	TerminalRatio float64 `json:"terminal_ratio"`
}

type ToolUsageSummary struct {
	Name           string `json:"name"`
	CallCount      int    `json:"call_count"`
	TerminalCount  int    `json:"terminal_count"`
	SuccessCount   int    `json:"success_count"`
	ErrorCount     int    `json:"error_count"`
	PendingCount   int    `json:"pending_count"`
	ArgumentsBytes int64  `json:"arguments_bytes"`
	ResultBytes    int64  `json:"result_bytes"`
}

type ToolCallRecord struct {
	TerminalID     string    `json:"terminal_id"`
	AgentType      string    `json:"agent_type"`
	ProcessPath    string    `json:"process_path,omitempty"`
	ChatSessionID  string    `json:"chat_session_id,omitempty"`
	CallID         string    `json:"call_id"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	ArgumentsBytes int       `json:"arguments_bytes"`
	ResultBytes    int       `json:"result_bytes"`
	Domains        []string  `json:"domains,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type TerminalToolUsage struct {
	TerminalID   string             `json:"terminal_id"`
	AgentType    string             `json:"agent_type"`
	ProcessPath  string             `json:"process_path,omitempty"`
	CallCount    int                `json:"call_count"`
	ToolCount    int                `json:"tool_count"`
	SuccessCount int                `json:"success_count"`
	ErrorCount   int                `json:"error_count"`
	TopTools     []ToolUsageSummary `json:"top_tools"`
}

type ToolAnalyticsReport struct {
	TotalCalls     int                 `json:"total_calls"`
	UniqueTools    int                 `json:"unique_tools"`
	TerminalCount  int                 `json:"terminal_count"`
	SuccessCount   int                 `json:"success_count"`
	ErrorCount     int                 `json:"error_count"`
	PendingCount   int                 `json:"pending_count"`
	ArgumentsBytes int64               `json:"arguments_bytes"`
	ResultBytes    int64               `json:"result_bytes"`
	ByTool         []ToolUsageSummary  `json:"by_tool"`
	ByTerminal     []TerminalToolUsage `json:"by_terminal"`
	Recent         []ToolCallRecord    `json:"recent"`
}

type CountValue struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type SandboxHealthBreakdown struct {
	Dimension string  `json:"dimension"`
	Name      string  `json:"name"`
	Runs      int     `json:"runs"`
	Findings  int     `json:"findings"`
	Alerts    int     `json:"alerts"`
	Rate      float64 `json:"rate"`
}

type SandboxVersionMetric struct {
	Trigger       string  `json:"trigger"`
	Model         string  `json:"model"`
	PromptVersion string  `json:"prompt_version"`
	Runs          int     `json:"runs"`
	Completed     int     `json:"completed"`
	Partial       int     `json:"partial"`
	Error         int     `json:"error"`
	Findings      int     `json:"findings"`
	Alerts        int     `json:"alerts"`
	P50Seconds    float64 `json:"p50_seconds"`
	P95Seconds    float64 `json:"p95_seconds"`
}

type SandboxQualityVersionMetric struct {
	EvaluationID      string    `json:"evaluation_id"`
	DatasetVersion    string    `json:"dataset_version"`
	Model             string    `json:"model"`
	PromptVersion     string    `json:"prompt_version"`
	TaxonomyVersion   string    `json:"taxonomy_version"`
	Accuracy          float64   `json:"accuracy"`
	Precision         float64   `json:"precision"`
	Recall            float64   `json:"recall"`
	FalsePositiveRate float64   `json:"false_positive_rate"`
	CreatedAt         time.Time `json:"created_at"`
}

type SandboxHealth struct {
	GeneratedAt                  time.Time                     `json:"generated_at"`
	CurrentPromptVersion         string                        `json:"current_prompt_version"`
	CurrentTaxonomyVersion       string                        `json:"current_taxonomy_version"`
	CurrentNormalizationVersion  string                        `json:"current_normalization_version"`
	RecentPromptVersions         []CountValue                  `json:"recent_prompt_versions"`
	RecentTaxonomyVersions       []CountValue                  `json:"recent_taxonomy_versions"`
	RecentNormalizationVersions  []CountValue                  `json:"recent_normalization_versions"`
	VersionMismatch              bool                          `json:"version_mismatch"`
	ToolCoverage                 []ToolCoverage                `json:"tool_coverage"`
	Dispositions                 []CountValue                  `json:"dispositions"`
	ResultStatuses               []CountValue                  `json:"result_statuses"`
	TransportStatuses            []CountValue                  `json:"transport_statuses"`
	ExecutionStatuses            []CountValue                  `json:"execution_statuses"`
	AnalysisCoverages            []CountValue                  `json:"analysis_coverages"`
	PendingExchanges             int                           `json:"pending_exchanges"`
	OldestPendingAgeSec          float64                       `json:"oldest_pending_age_sec"`
	UnknownToolEvents            int                           `json:"unknown_tool_events"`
	UnpairedWithoutID            int                           `json:"unpaired_without_call_id"`
	OrphanResults                int                           `json:"orphan_results"`
	MultimodalResults            int                           `json:"multimodal_results"`
	UnavailableResults           int                           `json:"unavailable_results"`
	TurnCollecting               int                           `json:"turn_collecting"`
	TurnReady                    int                           `json:"turn_ready"`
	TurnIncomplete               int                           `json:"turn_incomplete"`
	TurnsWithoutRun              int                           `json:"turns_without_run"`
	TurnMultipleRuns             int                           `json:"turns_multiple_runs"`
	CheckpointCoverage           float64                       `json:"checkpoint_coverage"`
	SegmentCount                 int                           `json:"segment_count"`
	ContextManifestCount         int                           `json:"context_manifest_count"`
	ContextBudgetHits            int                           `json:"context_budget_hits"`
	VerdictConflicts             int                           `json:"verdict_conflicts"`
	RiskRunsWithoutDetail        int                           `json:"risk_runs_without_detail"`
	AlertCounts                  []CountValue                  `json:"alert_counts"`
	PendingOverdue               int                           `json:"pending_overdue"`
	MultimodalReferenceCoverage  float64                       `json:"multimodal_reference_coverage"`
	TurnsWithLateResults         int                           `json:"turns_with_late_results"`
	TurnWaitP95Seconds           float64                       `json:"turn_wait_p95_seconds"`
	SegmentCoverage              float64                       `json:"segment_coverage"`
	EvidenceReferenceCoverage    float64                       `json:"evidence_reference_coverage"`
	ManifestCoverage             float64                       `json:"manifest_coverage"`
	CompressionRatio             float64                       `json:"compression_ratio"`
	AutoAnalysisSamples          int                           `json:"auto_analysis_samples"`
	AutoAnalysisCompletionRate   float64                       `json:"auto_analysis_completion_rate"`
	AnalysisP50Seconds           float64                       `json:"analysis_p50_seconds"`
	AnalysisP95Seconds           float64                       `json:"analysis_p95_seconds"`
	ExchangeToAnalysisP95Sec     float64                       `json:"exchange_to_analysis_p95_seconds"`
	PairedUnanalyzed             int                           `json:"paired_unanalyzed"`
	DuplicateAlertRate           float64                       `json:"duplicate_alert_rate"`
	LowConfidenceFindings        int                           `json:"low_confidence_findings"`
	UnknownAttackEntries         int                           `json:"unknown_attack_entries"`
	AuthorizationCounts          []CountValue                  `json:"authorization_counts"`
	AlertBacklog                 int                           `json:"alert_backlog"`
	AverageAlertResolutionSec    float64                       `json:"average_alert_resolution_seconds"`
	ActiveSessionStates          int                           `json:"active_session_states"`
	OldestSessionLastSeenSec     float64                       `json:"oldest_session_last_seen_seconds"`
	PendingToolCallsDurable      int                           `json:"pending_tool_calls_durable"`
	OldestPendingToolWaitSec     float64                       `json:"oldest_pending_tool_wait_seconds"`
	ToolPairsRepaired            int                           `json:"tool_pairs_repaired"`
	ToolPairCompletedTotal       int                           `json:"tool_pair_completed_total"`
	ToolPairOrphanTotal          int                           `json:"tool_pair_orphan_total"`
	ToolPairRepairedTotal        int                           `json:"tool_pair_repaired_total"`
	TurnContentUpdatedTotal      int                           `json:"turn_content_updated_total"`
	ModelExchangesWithoutAudit   int                           `json:"model_exchanges_without_audit"`
	OutboxPending                int                           `json:"outbox_pending"`
	OldestOutboxAgeSec           float64                       `json:"oldest_outbox_age_seconds"`
	UnclaimedTurns               int                           `json:"unclaimed_turns"`
	UnclaimedTurnOldestSec       float64                       `json:"unclaimed_turn_oldest_seconds"`
	RunQueued                    int                           `json:"run_queued"`
	RunAnalyzing                 int                           `json:"run_analyzing"`
	RunQueueOldestSec            float64                       `json:"run_queue_oldest_seconds"`
	ReadyToRunP95Sec             float64                       `json:"ready_to_run_p95_seconds"`
	SessionCleanupGaps           int                           `json:"session_cleanup_gaps"`
	SessionStateActiveSessions   int                           `json:"session_state_active_sessions"`
	SessionStateOldestLastSeen   float64                       `json:"session_state_oldest_last_seen_seconds"`
	SessionStatePendingToolTotal int                           `json:"session_state_pending_tool_total"`
	PendingToolOldestWaitSec     float64                       `json:"pending_tool_oldest_wait_seconds"`
	ModelExchangeWithoutAudit    int                           `json:"model_exchange_without_audit_total"`
	OutboxPendingTotal           int                           `json:"outbox_pending_total"`
	SandboxTurnUnclaimedTotal    int                           `json:"sandbox_turn_unclaimed_total"`
	SandboxTurnUnclaimedOldest   float64                       `json:"sandbox_turn_unclaimed_oldest_seconds"`
	SandboxRunDuplicateTurnTotal int                           `json:"sandbox_run_duplicate_turn_total"`
	SessionStateExpiredPending   int                           `json:"session_state_expired_with_pending_total"`
	VersionMetrics               []SandboxVersionMetric        `json:"version_metrics"`
	Breakdowns                   []SandboxHealthBreakdown      `json:"breakdowns"`
	QualityVersions              []SandboxQualityVersionMetric `json:"quality_versions"`
	Quality                      *QualityEvaluation            `json:"quality,omitempty"`
}

type NormalizedToolEvent struct {
	ID                    string    `json:"id"`
	AuditID               string    `json:"audit_id"`
	MessageIndex          int       `json:"message_index"`
	SessionID             string    `json:"session_id"`
	FlowID                string    `json:"flow_id,omitempty"`
	TerminalID            string    `json:"terminal_id,omitempty"`
	AppID                 string    `json:"app_id,omitempty"`
	AgentType             string    `json:"agent_type,omitempty"`
	Domain                string    `json:"domain,omitempty"`
	SourceEventType       string    `json:"source_event_type"`
	EventType             string    `json:"event_type"`
	OriginalToolName      string    `json:"original_tool_name,omitempty"`
	CanonicalToolName     string    `json:"canonical_tool_name,omitempty"`
	CallID                string    `json:"call_id,omitempty"`
	CallIDSource          string    `json:"call_id_source,omitempty"`
	ArgumentsRawHash      string    `json:"arguments_raw_hash,omitempty"`
	ResultRawHash         string    `json:"result_raw_hash,omitempty"`
	ContentType           string    `json:"content_type,omitempty"`
	ContentSize           int       `json:"content_size,omitempty"`
	ContentRef            string    `json:"content_ref,omitempty"`
	ResultStatus          string    `json:"result_status,omitempty"`
	PairStatus            string    `json:"pair_status,omitempty"`
	AnalysisDisposition   string    `json:"analysis_disposition"`
	NormalizationVersion  string    `json:"normalization_version"`
	NormalizationWarnings []string  `json:"normalization_warnings,omitempty"`
	ObservedAt            time.Time `json:"observed_at"`
	CreatedAt             time.Time `json:"created_at"`
}

type ToolEventFilter struct {
	Start        time.Time
	End          time.Time
	Disposition  string
	EventType    string
	CallIDSource string
	Tool         string
	Query        string
	Page         int
	PageSize     int
}

type ToolEventsPage struct {
	Items    []NormalizedToolEvent `json:"items"`
	Total    int                   `json:"total"`
	Page     int                   `json:"page"`
	PageSize int                   `json:"page_size"`
	Pages    int                   `json:"pages"`
}

type ToolEventRepository interface {
	SandboxToolEvents(context.Context, ToolEventFilter) (ToolEventsPage, error)
}

type TurnStatus string

const (
	TurnCollecting      TurnStatus = "collecting"
	TurnReady           TurnStatus = "ready"
	TurnIncomplete      TurnStatus = "incomplete"
	TurnEvidenceMissing TurnStatus = "evidence_missing"
	TurnSuperseded      TurnStatus = "superseded"
)

type TurnState struct {
	SessionID        string     `json:"session_id"`
	TurnID           string     `json:"turn_id"`
	Status           TurnStatus `json:"status"`
	ContentVersion   int        `json:"content_version"`
	ExchangeCount    int        `json:"exchange_count"`
	PairedCount      int        `json:"paired_count"`
	PendingCount     int        `json:"pending_count"`
	OrphanCount      int        `json:"orphan_count"`
	UnavailableCount int        `json:"unavailable_count"`
	FirstSeenAt      time.Time  `json:"first_seen_at"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	CompletedAt      time.Time  `json:"completed_at,omitempty"`
	RunID            string     `json:"run_id,omitempty"`
	RunCount         int        `json:"run_count"`
}

type TurnFilter struct {
	Start            time.Time
	End              time.Time
	Statuses         []TurnStatus
	UncoveredOnly    bool
	UnclaimedOnly    bool
	AutoEligibleOnly bool
	OldestFirst      bool
	MaxRunCount      int
	Limit            int
}

type TurnRepository interface {
	SandboxTurns(context.Context, TurnFilter) ([]TurnState, error)
	ClaimSandboxTurn(context.Context, string, string, string) (bool, error)
	ReleaseSandboxTurnClaim(context.Context, string, string, string) error
}

type FindingRepository interface {
	SandboxFindings(context.Context, FindingFilter) (FindingsPage, error)
	SandboxFinding(context.Context, string) (FindingItem, bool, error)
}

type AlertRepository interface {
	SaveSandboxAlertState(context.Context, string, AlertState, string) (AlertState, error)
	SandboxAlertState(context.Context, string) (AlertState, bool, error)
	SandboxRiskAlerts(context.Context, time.Time, time.Time, string) ([]RiskAlert, error)
	SandboxAlertHistory(context.Context, string) ([]AlertHistoryEvent, error)
}

type MemoryRepository interface {
	LoadSandboxMemory(context.Context, string, int) (ContextMemory, error)
	SaveSandboxMemory(context.Context, Run, TurnCheckpoint, SessionMemory, *MemorySegment, []Finding, []ToolExchange, []ContextManifest) error
	SandboxContextManifests(context.Context, string) ([]ContextManifest, error)
}

type AuthorizationRepository interface {
	SandboxAuthorizationContext(context.Context, string, string) (AuthorizationContext, error)
}

type OverviewQuery struct {
	Start      time.Time
	End        time.Time
	ScopeKind  string
	ScopeValue string
	Trigger    string
}

type CountItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type PosturePoint struct {
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	Exchanges    int       `json:"exchanges"`
	Runs         int       `json:"runs"`
	Findings     int       `json:"findings"`
	High         int       `json:"high"`
	Medium       int       `json:"medium"`
	Low          int       `json:"low"`
	Review       int       `json:"review"`
	Block        int       `json:"block"`
	NotEvaluable int       `json:"not_evaluable"`
}

type Overview struct {
	RangeStart            time.Time      `json:"range_start"`
	RangeEnd              time.Time      `json:"range_end"`
	SnapshotAsOf          time.Time      `json:"snapshot_as_of"`
	Stale                 bool           `json:"stale"`
	Status                string         `json:"status"`
	Model                 string         `json:"model,omitempty"`
	QueuedRuns            int            `json:"queued_runs"`
	AnalyzingRuns         int            `json:"analyzing_runs"`
	CompletedRuns         int            `json:"completed_runs"`
	PartialRuns           int            `json:"partial_runs"`
	FailedRuns            int            `json:"failed_runs"`
	ExchangeCount         int            `json:"exchange_count"`
	AnalyzedExchangeCount int            `json:"analyzed_exchange_count"`
	PendingExchanges      int            `json:"pending_exchanges"`
	FindingCount          int            `json:"finding_count"`
	RiskFindingCount      int            `json:"risk_finding_count"`
	ObservationCount      int            `json:"observation_count"`
	High                  int            `json:"high"`
	Medium                int            `json:"medium"`
	Review                int            `json:"review"`
	Block                 int            `json:"block"`
	NotEvaluable          int            `json:"not_evaluable"`
	RecentRuns            []Run          `json:"recent_runs"`
	RecentFindings        []Finding      `json:"recent_findings"`
	Posture               []PosturePoint `json:"posture"`
	ByTool                []CountItem    `json:"by_tool"`
	ByTerminal            []CountItem    `json:"by_terminal"`
	ByAgent               []CountItem    `json:"by_agent"`
	ByCategory            []CountItem    `json:"by_category"`
	TerminalOptions       []string       `json:"terminal_options"`
	AgentOptions          []string       `json:"agent_options"`
	ToolOptions           []string       `json:"tool_options"`
	SessionOptions        []string       `json:"session_options"`
	DomainOptions         []string       `json:"domain_options"`
	LastError             string         `json:"last_error,omitempty"`
}

type Repository interface {
	SyncToolExchanges(context.Context, time.Time, time.Time) (int, error)
	ToolExchanges(context.Context, ExchangeFilter) ([]ToolExchange, error)
	CreateSandboxRun(context.Context, Run) error
	ClaimSandboxRun(context.Context, Run) (Run, bool, error)
	SaveSandboxAnalysis(context.Context, Run, []Finding, []Entity, []Relation, []string) error
	SandboxRuns(context.Context, RunFilter) (RunsPage, error)
	LoadSandboxRun(context.Context, string) (RunDetail, bool, error)
	LoadSandboxRunScope(context.Context, string, RunScope) (RunDetail, bool, error)
	SandboxOverview(context.Context, OverviewQuery, string) (Overview, error)
}

type TopologyRepository interface {
	LoadSandboxSessionTopology(context.Context, string) (SessionTopology, bool, error)
	SaveSandboxSessionTopology(context.Context, SessionTopology) error
}

type TopologyFactsRepository interface {
	LoadSandboxTopologyFacts(context.Context, string) ([]Entity, []Relation, []Finding, error)
}
