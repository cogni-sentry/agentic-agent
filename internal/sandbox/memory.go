package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultContextWindowTokens  = 1_280_000
	DefaultInputBudgetTokens    = 960_000
	DefaultContextOutputReserve = 120_000
)

type AuthorizationContext struct {
	AssetID           string    `json:"asset_id,omitempty"`
	AssetOwner        string    `json:"asset_owner,omitempty"`
	Environment       string    `json:"environment,omitempty"`
	TerminalManaged   bool      `json:"terminal_managed"`
	AgentIdentity     string    `json:"agent_identity,omitempty"`
	ChangeID          string    `json:"change_id,omitempty"`
	ApprovalID        string    `json:"approval_id,omitempty"`
	ValidFrom         time.Time `json:"valid_from,omitempty"`
	ValidUntil        time.Time `json:"valid_until,omitempty"`
	AllowedTools      []string  `json:"allowed_tools,omitempty"`
	AllowedPaths      []string  `json:"allowed_paths,omitempty"`
	AllowedHosts      []string  `json:"allowed_hosts,omitempty"`
	AllowedOperations []string  `json:"allowed_operations,omitempty"`
	CredentialAccess  bool      `json:"credential_access"`
	Status            string    `json:"status"`
	Evidence          []string  `json:"evidence,omitempty"`
	Source            string    `json:"source,omitempty"`
}

type AuthorizationGrant struct {
	GrantID           string    `json:"grant_id"`
	TerminalID        string    `json:"terminal_id,omitempty"`
	AgentType         string    `json:"agent_type,omitempty"`
	AssetID           string    `json:"asset_id,omitempty"`
	AssetOwner        string    `json:"asset_owner,omitempty"`
	Environment       string    `json:"environment,omitempty"`
	AllowedTools      []string  `json:"allowed_tools,omitempty"`
	AllowedPaths      []string  `json:"allowed_paths,omitempty"`
	AllowedHosts      []string  `json:"allowed_hosts,omitempty"`
	AllowedOperations []string  `json:"allowed_operations,omitempty"`
	CredentialAccess  bool      `json:"credential_access"`
	ChangeID          string    `json:"change_id,omitempty"`
	ApprovalID        string    `json:"approval_id,omitempty"`
	ValidFrom         time.Time `json:"valid_from,omitempty"`
	ValidUntil        time.Time `json:"valid_until,omitempty"`
	Source            string    `json:"source,omitempty"`
	Evidence          []string  `json:"evidence,omitempty"`
	Enabled           bool      `json:"enabled"`
	CreatedAt         time.Time `json:"created_at,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

type AuthorizationGrantRepository interface {
	SandboxAuthorizationGrants(context.Context, string, string) ([]AuthorizationGrant, error)
	SaveSandboxAuthorizationGrant(context.Context, AuthorizationGrant) (AuthorizationGrant, error)
}

type CheckpointFinding struct {
	FindingID     string   `json:"finding_id"`
	ExchangeIDs   []string `json:"exchange_ids"`
	RiskLevel     string   `json:"risk_level"`
	Action        string   `json:"action"`
	Intent        string   `json:"intent"`
	Categories    []string `json:"categories,omitempty"`
	Evidence      []string `json:"evidence,omitempty"`
	Authorization string   `json:"authorization_status,omitempty"`
}

type TurnCheckpoint struct {
	ID                   string              `json:"id"`
	SessionID            string              `json:"session_id"`
	TurnID               string              `json:"turn_id"`
	Version              int                 `json:"version"`
	Status               string              `json:"status"`
	CoverageStart        int                 `json:"coverage_start"`
	CoverageEnd          int                 `json:"coverage_end"`
	ExchangeIDs          []string            `json:"exchange_ids"`
	SourceHash           string              `json:"source_hash"`
	UserGoal             string              `json:"user_goal,omitempty"`
	Stage                string              `json:"stage,omitempty"`
	ConfirmedFacts       []string            `json:"confirmed_facts,omitempty"`
	Inferences           []string            `json:"inferences,omitempty"`
	ToolCapabilities     []string            `json:"tool_capabilities,omitempty"`
	ResultStates         []string            `json:"result_states,omitempty"`
	EntityKeys           []string            `json:"entity_keys,omitempty"`
	RelationKeys         []string            `json:"relation_keys,omitempty"`
	NewFindings          []CheckpointFinding `json:"new_findings,omitempty"`
	ChangedFindings      []CheckpointFinding `json:"changed_findings,omitempty"`
	ClosedFindings       []CheckpointFinding `json:"closed_findings,omitempty"`
	OpenQuestions        []string            `json:"open_questions,omitempty"`
	EvidenceGaps         []string            `json:"evidence_gaps,omitempty"`
	Uncertainties        []string            `json:"uncertainties,omitempty"`
	Model                string              `json:"model,omitempty"`
	PromptVersion        string              `json:"prompt_version,omitempty"`
	NormalizationVersion string              `json:"normalization_version,omitempty"`
	TaxonomyVersion      string              `json:"taxonomy_version,omitempty"`
	CreatedAt            time.Time           `json:"created_at"`
}

type MemorySegment struct {
	ID                   string    `json:"id"`
	SessionID            string    `json:"session_id"`
	Version              int       `json:"version"`
	Stage                string    `json:"stage,omitempty"`
	Summary              string    `json:"summary"`
	CheckpointIDs        []string  `json:"checkpoint_ids"`
	ExchangeIDs          []string  `json:"exchange_ids"`
	OpenRiskFindingIDs   []string  `json:"open_risk_finding_ids,omitempty"`
	SourceHash           string    `json:"source_hash"`
	Model                string    `json:"model,omitempty"`
	PromptVersion        string    `json:"prompt_version,omitempty"`
	NormalizationVersion string    `json:"normalization_version,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
}

type SessionMemory struct {
	SessionID               string    `json:"session_id"`
	Version                 int       `json:"version"`
	UserGoal                string    `json:"user_goal,omitempty"`
	CurrentStage            string    `json:"current_stage,omitempty"`
	OpenRiskFindingIDs      []string  `json:"open_risk_finding_ids,omitempty"`
	RecentExchangeIDs       []string  `json:"recent_exchange_ids,omitempty"`
	OpenQuestions           []string  `json:"open_questions,omitempty"`
	EvidenceGaps            []string  `json:"evidence_gaps,omitempty"`
	LatestCheckpointID      string    `json:"latest_checkpoint_id,omitempty"`
	LatestCheckpointVersion int       `json:"latest_checkpoint_version"`
	SourceHash              string    `json:"source_hash"`
	UpdatedAt               time.Time `json:"updated_at"`
}

type MemoryEvidenceRef struct {
	MemoryID    string `json:"memory_id"`
	MemoryKind  string `json:"memory_kind"`
	ExchangeID  string `json:"exchange_id"`
	ContentRef  string `json:"content_ref,omitempty"`
	ContentHash string `json:"content_hash,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type ContextManifest struct {
	ManifestID               string    `json:"manifest_id"`
	RunID                    string    `json:"run_id,omitempty"`
	SessionID                string    `json:"session_id,omitempty"`
	TurnID                   string    `json:"turn_id,omitempty"`
	Model                    string    `json:"model,omitempty"`
	Tokenizer                string    `json:"tokenizer"`
	ContextWindowTokens      int       `json:"context_window_tokens"`
	InputBudgetTokens        int       `json:"input_budget_tokens"`
	RawInputTokens           int       `json:"raw_input_tokens"`
	EstimatedInputTokens     int       `json:"estimated_input_tokens"`
	OutputReserveTokens      int       `json:"output_reserve_tokens"`
	CompressionStrategy      string    `json:"compression_strategy"`
	IncludedCheckpointIDs    []string  `json:"included_checkpoint_ids,omitempty"`
	IncludedSegmentIDs       []string  `json:"included_segment_ids,omitempty"`
	DirectExchangeIDs        []string  `json:"direct_exchange_ids,omitempty"`
	SummaryCoveredIDs        []string  `json:"summary_covered_exchange_ids,omitempty"`
	OmittedExchangeIDs       []string  `json:"omitted_exchange_ids,omitempty"`
	OmittedReasons           []string  `json:"omitted_reasons,omitempty"`
	TopologyRevision         int64     `json:"topology_revision,omitempty"`
	TopologyNodeIDs          []string  `json:"topology_node_ids,omitempty"`
	TopologyEdgeIDs          []string  `json:"topology_edge_ids,omitempty"`
	TopologySelectionReasons []string  `json:"topology_selection_reasons,omitempty"`
	FixedPrefixHash          string    `json:"fixed_prefix_hash,omitempty"`
	DynamicSuffixHash        string    `json:"dynamic_suffix_hash,omitempty"`
	SourceHash               string    `json:"source_hash"`
	CreatedAt                time.Time `json:"created_at"`
}

type ContextMemory struct {
	State       *SessionMemory   `json:"state,omitempty"`
	Checkpoints []TurnCheckpoint `json:"checkpoints,omitempty"`
	Segments    []MemorySegment  `json:"segments,omitempty"`
	Evidence    []ToolExchange   `json:"evidence,omitempty"`
}

type TokenCounter interface {
	CountTokens(string) int
	TokenizerName() string
}

type ConservativeTokenCounter struct{}

func (ConservativeTokenCounter) CountTokens(value string) int {
	if value == "" {
		return 0
	}
	ascii, nonASCII := 0, 0
	for _, r := range value {
		if r <= utf8.RuneSelf {
			ascii++
		} else {
			nonASCII++
		}
	}
	return (ascii+3)/4 + nonASCII
}

func (ConservativeTokenCounter) TokenizerName() string {
	return "conservative-unicode-v1"
}

func AnalyzerTokenCounter(analyzer Analyzer) TokenCounter {
	if provider, ok := analyzer.(interface {
		SandboxTokenCounter() TokenCounter
	}); ok {
		if counter := provider.SandboxTokenCounter(); counter != nil {
			return counter
		}
	}
	return ConservativeTokenCounter{}
}

type ContextCompileInput struct {
	RunID               string
	SessionID           string
	TurnID              string
	Model               string
	Current             []ToolExchange
	PreviousSummary     string
	Memory              ContextMemory
	Authorization       *AuthorizationContext
	ContextWindow       int
	InputBudget         int
	OutputReserve       int
	AllowExtendedBudget bool
}

type ContextCompileResult struct {
	PreviousSummary string
	Memory          ContextMemory
	Manifest        ContextManifest
}

// CompileSandboxContext builds a bounded, auditable context. It retains the
// current turn and open-risk evidence first. Optional historical evidence is
// removed with an explicit omission reason; the compiler never silently cuts a
// serialized request in the middle.
func CompileSandboxContext(input ContextCompileInput, counter TokenCounter) ContextCompileResult {
	if counter == nil {
		counter = ConservativeTokenCounter{}
	}
	window := input.ContextWindow
	if window <= 0 {
		window = DefaultContextWindowTokens
	}
	budget := input.InputBudget
	if budget <= 0 || budget >= window {
		budget = window - DefaultContextOutputReserve
	}
	if window >= DefaultContextWindowTokens {
		if input.AllowExtendedBudget {
			budget = minIntSandbox(budget, DefaultContextWindowTokens)
		} else {
			budget = minIntSandbox(budget, DefaultInputBudgetTokens)
		}
	}
	reserve := input.OutputReserve
	if reserve <= 0 {
		reserve = DefaultContextOutputReserve
	}
	if budget+reserve > window {
		budget = maxIntSandbox(1, window-reserve)
	}
	result := ContextCompileResult{Memory: input.Memory}
	used := 0
	include := func(value string) bool {
		cost := counter.CountTokens(value)
		if used+cost > budget {
			return false
		}
		used += cost
		return true
	}

	baseCost := counter.CountTokens(input.Model) + counter.CountTokens(input.PreviousSummary)
	if input.Memory.State != nil {
		if encoded, err := json.Marshal(input.Memory.State); err == nil {
			baseCost += counter.CountTokens(string(encoded))
		}
	}
	used += baseCost
	result.PreviousSummary = input.PreviousSummary

	manifest := ContextManifest{
		ManifestID:          "ctx-" + shortHash(fmt.Sprintf("%s\x00%s\x00%d", input.RunID, time.Now().UTC().Format(time.RFC3339Nano), used)),
		RunID:               input.RunID,
		SessionID:           input.SessionID,
		TurnID:              input.TurnID,
		Model:               input.Model,
		Tokenizer:           counter.TokenizerName(),
		ContextWindowTokens: window,
		InputBudgetTokens:   budget,
		OutputReserveTokens: reserve,
		CompressionStrategy: "current_turn_then_open_risks_then_segments_checkpoints_evidence",
		CreatedAt:           time.Now().UTC(),
	}
	rawTokens := baseCost
	for _, exchange := range input.Current {
		encoded, _ := json.Marshal(exchange)
		rawTokens += counter.CountTokens(string(encoded))
	}
	if authorization, _ := json.Marshal(input.Authorization); len(authorization) > 0 {
		rawTokens += counter.CountTokens(string(authorization))
	}
	for _, segment := range input.Memory.Segments {
		encoded, _ := json.Marshal(segment)
		rawTokens += counter.CountTokens(string(encoded))
	}
	for _, checkpoint := range input.Memory.Checkpoints {
		encoded, _ := json.Marshal(checkpoint)
		rawTokens += counter.CountTokens(string(encoded))
	}
	for _, exchange := range input.Memory.Evidence {
		encoded, _ := json.Marshal(exchange)
		rawTokens += counter.CountTokens(string(encoded))
	}
	manifest.RawInputTokens = rawTokens
	result.Memory.Checkpoints = nil
	result.Memory.Segments = nil
	result.Memory.Evidence = nil
	currentCost := 0
	for _, exchange := range input.Current {
		manifest.DirectExchangeIDs = appendUnique(manifest.DirectExchangeIDs, exchange.ID)
		encoded, _ := json.Marshal(exchange)
		currentCost += counter.CountTokens(string(encoded))
	}
	authorizationCost := 0
	if authorization, _ := json.Marshal(input.Authorization); len(authorization) > 0 {
		authorizationCost = counter.CountTokens(string(authorization))
	}
	// Current-turn evidence and trusted authorization are required and are
	// reserved before optional historical memory is considered.
	used += currentCost + authorizationCost

	coveredCheckpointIDs := make(map[string]bool)
	for _, segment := range input.Memory.Segments {
		encoded, _ := json.Marshal(segment)
		if include(string(encoded)) {
			manifest.IncludedSegmentIDs = append(manifest.IncludedSegmentIDs, segment.ID)
			manifest.SummaryCoveredIDs = appendUnique(manifest.SummaryCoveredIDs, segment.ExchangeIDs...)
			result.Memory.Segments = append(result.Memory.Segments, segment)
			for _, checkpointID := range segment.CheckpointIDs {
				coveredCheckpointIDs[checkpointID] = true
			}
		}
	}
	for _, checkpoint := range input.Memory.Checkpoints {
		if coveredCheckpointIDs[checkpoint.ID] {
			continue
		}
		encoded, _ := json.Marshal(checkpoint)
		if include(string(encoded)) {
			manifest.IncludedCheckpointIDs = append(manifest.IncludedCheckpointIDs, checkpoint.ID)
			manifest.SummaryCoveredIDs = appendUnique(manifest.SummaryCoveredIDs, checkpoint.ExchangeIDs...)
			result.Memory.Checkpoints = append(result.Memory.Checkpoints, checkpoint)
		}
	}
	for _, exchange := range input.Memory.Evidence {
		encoded, _ := json.Marshal(exchange)
		if include(string(encoded)) {
			manifest.DirectExchangeIDs = append(manifest.DirectExchangeIDs, exchange.ID)
			result.Memory.Evidence = append(result.Memory.Evidence, exchange)
		} else {
			manifest.OmittedExchangeIDs = append(manifest.OmittedExchangeIDs, exchange.ID)
			manifest.OmittedReasons = append(manifest.OmittedReasons, exchange.ID+":historical_evidence_over_budget")
		}
	}
	manifest.EstimatedInputTokens = used
	if used > budget {
		manifest.CompressionStrategy = "multi_pass_required"
		manifest.OmittedReasons = append(manifest.OmittedReasons, "serialized_context_exceeds_budget_after_required_fields")
	}
	manifest.SourceHash = shortHash(strings.Join(append([]string{input.PreviousSummary}, manifest.DirectExchangeIDs...), "\x00"))
	result.Manifest = manifest
	return result
}

func BuildTurnCheckpoint(
	run Run,
	exchanges []ToolExchange,
	findings []Finding,
	entities []Entity,
	relations []Relation,
	summary string,
	modelCheckpoint *TurnCheckpoint,
) TurnCheckpoint {
	checkpoint := TurnCheckpoint{}
	if modelCheckpoint != nil {
		checkpoint = *modelCheckpoint
	}
	if checkpoint.SessionID == "" && len(exchanges) > 0 {
		checkpoint.SessionID = exchanges[0].SessionID
	}
	if checkpoint.TurnID == "" && len(exchanges) > 0 {
		checkpoint.TurnID = exchanges[0].TurnID
	}
	if checkpoint.UserGoal == "" {
		for _, exchange := range exchanges {
			if strings.TrimSpace(exchange.Context) != "" {
				checkpoint.UserGoal = CompactText(exchange.Context, 5000)
				break
			}
		}
	}
	if checkpoint.Stage == "" {
		checkpoint.Stage = analysisMode(run)
	}
	if checkpoint.Version <= 0 {
		checkpoint.Version = 1
	}
	checkpoint.Status = "active"
	checkpoint.ExchangeIDs = appendUnique(checkpoint.ExchangeIDs, exchangeIDList(exchanges)...)
	if checkpoint.CoverageStart == 0 && len(exchanges) > 0 {
		checkpoint.CoverageStart = exchanges[0].Sequence
	}
	if len(exchanges) > 0 {
		checkpoint.CoverageEnd = exchanges[len(exchanges)-1].Sequence
	}
	for _, exchange := range exchanges {
		checkpoint.ToolCapabilities = appendUnique(checkpoint.ToolCapabilities, exchange.Capability)
		checkpoint.ResultStates = appendUnique(checkpoint.ResultStates, exchange.ResultStatus)
	}
	for _, entity := range entities {
		checkpoint.EntityKeys = appendUnique(checkpoint.EntityKeys, entity.Key)
	}
	for _, relation := range relations {
		checkpoint.RelationKeys = appendUnique(checkpoint.RelationKeys,
			relation.SourceExchangeID+"->"+relation.TargetExchangeID+":"+relation.Kind)
	}
	for _, finding := range findings {
		checkpoint.NewFindings = append(checkpoint.NewFindings, CheckpointFinding{
			FindingID: finding.ID, ExchangeIDs: append([]string(nil), finding.ExchangeIDs...),
			RiskLevel: finding.RiskLevel, Action: finding.Action, Intent: finding.Intent,
			Categories:    append([]string(nil), finding.Categories...),
			Evidence:      append([]string(nil), finding.Evidence...),
			Authorization: finding.AuthorizationStatus,
		})
		if IsActionableFinding(finding) {
			checkpoint.OpenQuestions = appendUnique(checkpoint.OpenQuestions, finding.Intent)
		}
	}
	if strings.TrimSpace(summary) != "" {
		checkpoint.ConfirmedFacts = appendUnique(checkpoint.ConfirmedFacts, CompactText(summary, 1800))
	}
	if checkpoint.Model == "" {
		checkpoint.Model = run.Model
	}
	if checkpoint.PromptVersion == "" {
		checkpoint.PromptVersion = run.PromptVersion
	}
	if checkpoint.NormalizationVersion == "" {
		checkpoint.NormalizationVersion = NormalizationVersion
	}
	if checkpoint.TaxonomyVersion == "" {
		checkpoint.TaxonomyVersion = TaxonomyVersion
	}
	checkpoint.CreatedAt = time.Now().UTC()
	checkpoint.SourceHash = hashExchangeIDs(checkpoint.ExchangeIDs)
	if checkpoint.ID == "" {
		checkpoint.ID = TurnCheckpointID(
			checkpoint.SessionID, checkpoint.TurnID, checkpoint.Version, checkpoint.SourceHash,
		)
	}
	return checkpoint
}

// TurnCheckpointID is deterministic for the complete uniqueness key used by
// sandbox_turn_checkpoints. Including all key components prevents a retry or a
// late result update from colliding with a different logical checkpoint.
func TurnCheckpointID(sessionID, turnID string, version int, sourceHash string) string {
	return "chk-" + shortHash(strings.Join([]string{
		strings.TrimSpace(sessionID),
		strings.TrimSpace(turnID),
		fmt.Sprint(version),
		strings.TrimSpace(sourceHash),
	}, "\x00"))
}

func BuildSessionMemory(previous *SessionMemory, checkpoint TurnCheckpoint, openRiskFindingIDs []string) SessionMemory {
	memory := SessionMemory{SessionID: checkpoint.SessionID}
	if previous != nil {
		memory = *previous
	}
	memory.Version++
	memory.UserGoal = firstNonEmpty(checkpoint.UserGoal, memory.UserGoal)
	memory.CurrentStage = firstNonEmpty(checkpoint.Stage, memory.CurrentStage)
	memory.OpenRiskFindingIDs = appendUnique(nil, openRiskFindingIDs...)
	memory.RecentExchangeIDs = appendUnique(nil, checkpoint.ExchangeIDs...)
	if len(memory.RecentExchangeIDs) > 64 {
		memory.RecentExchangeIDs = memory.RecentExchangeIDs[len(memory.RecentExchangeIDs)-64:]
	}
	memory.OpenQuestions = appendUnique(nil, checkpoint.OpenQuestions...)
	memory.EvidenceGaps = appendUnique(nil, checkpoint.EvidenceGaps...)
	memory.LatestCheckpointID = checkpoint.ID
	memory.LatestCheckpointVersion = checkpoint.Version
	memory.SourceHash = shortHash(checkpoint.SourceHash + "\x00" + strings.Join(openRiskFindingIDs, "\x00"))
	memory.UpdatedAt = time.Now().UTC()
	return memory
}

// BuildIncrementalMemorySegment only summarizes checkpoints not already
// represented by an active segment. This prevents each turn from creating a
// new cumulative segment that repeats the previous checkpoint window.
func BuildIncrementalMemorySegment(
	sessionID string,
	checkpoints []TurnCheckpoint,
	previous []MemorySegment,
	version int,
) *MemorySegment {
	covered := make(map[string]bool)
	for _, segment := range previous {
		for _, exchangeID := range segment.ExchangeIDs {
			covered[exchangeID] = true
		}
	}
	pending := make([]TurnCheckpoint, 0, len(checkpoints))
	for _, checkpoint := range checkpoints {
		hasNew := len(checkpoint.ExchangeIDs) == 0
		for _, exchangeID := range checkpoint.ExchangeIDs {
			if !covered[exchangeID] {
				hasNew = true
				break
			}
		}
		if hasNew {
			pending = append(pending, checkpoint)
		}
	}
	return buildMemorySegment(sessionID, pending, version)
}

func buildMemorySegment(sessionID string, checkpoints []TurnCheckpoint, version int) *MemorySegment {
	if len(checkpoints) < 1 {
		return nil
	}
	exchangeCount := 0
	for _, checkpoint := range checkpoints {
		exchangeCount += len(checkpoint.ExchangeIDs)
	}
	if exchangeCount < 32 && len(checkpoints) < 4 {
		return nil
	}
	segment := MemorySegment{
		ID:        "seg-" + shortHash(sessionID+"\x00"+fmt.Sprint(version)),
		SessionID: sessionID,
		Version:   version,
	}
	var summaries []string
	for _, checkpoint := range checkpoints {
		segment.CheckpointIDs = appendUnique(segment.CheckpointIDs, checkpoint.ID)
		segment.ExchangeIDs = appendUnique(segment.ExchangeIDs, checkpoint.ExchangeIDs...)
		summaries = append(summaries, checkpoint.ConfirmedFacts...)
		segment.OpenRiskFindingIDs = appendUnique(segment.OpenRiskFindingIDs, openFindingIDs(checkpoint.NewFindings)...)
		segment.Model = firstNonEmpty(segment.Model, checkpoint.Model)
		segment.PromptVersion = firstNonEmpty(segment.PromptVersion, checkpoint.PromptVersion)
		segment.NormalizationVersion = firstNonEmpty(segment.NormalizationVersion, checkpoint.NormalizationVersion)
	}
	segment.Summary = CompactText(strings.Join(summaries, "\n"), 6000)
	segment.SourceHash = hashExchangeIDs(segment.ExchangeIDs)
	segment.CreatedAt = time.Now().UTC()
	return &segment
}

func openFindingIDs(findings []CheckpointFinding) []string {
	result := make([]string, 0, len(findings))
	for _, finding := range findings {
		if finding.RiskLevel == "medium" || finding.RiskLevel == "high" ||
			finding.Action == "review" || finding.Action == "block" || finding.Action == "not_evaluable" {
			result = append(result, finding.FindingID)
		}
	}
	sort.Strings(result)
	return result
}

func hashExchangeIDs(ids []string) string {
	values := append([]string(nil), ids...)
	sort.Strings(values)
	return shortHash(strings.Join(values, "\x00"))
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}

func maxIntSandbox(left, right int) int {
	if left > right {
		return left
	}
	return right
}
