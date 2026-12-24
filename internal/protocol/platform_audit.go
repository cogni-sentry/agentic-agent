package protocol

import "time"

const PathPlatformAuditResults = "/agenticguard/api/ai-audit/results"

type PlatformAuditEvidence struct {
	MessageID    string `json:"message_id,omitempty"`
	ToolUseID    string `json:"tool_use_id,omitempty"`
	SourceKind   string `json:"source_kind,omitempty"`
	Role         string `json:"role,omitempty"`
	Event        string `json:"event,omitempty"`
	ToolName     string `json:"tool_name,omitempty"`
	RuleID       string `json:"rule_id,omitempty"`
	Start        int    `json:"evidence_start,omitempty"`
	End          int    `json:"evidence_end,omitempty"`
	Quote        string `json:"quote,omitempty"`
	EvidenceHash string `json:"evidence_hash,omitempty"`
	QuoteHash    string `json:"quote_hash,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
}

// PlatformAuditFinding is the structured management-platform finding,
// including the evidence used to verify its concrete reason.
type PlatformAuditFinding struct {
	Category      string                  `json:"category"`
	Severity      string                  `json:"severity"`
	Confidence    float64                 `json:"confidence,omitempty"`
	Reason        string                  `json:"reason,omitempty"`
	MessageID     string                  `json:"message_id,omitempty"`
	ToolUseID     string                  `json:"tool_use_id,omitempty"`
	SourceKind    string                  `json:"source_kind,omitempty"`
	EvidenceStart int                     `json:"evidence_start,omitempty"`
	EvidenceEnd   int                     `json:"evidence_end,omitempty"`
	EvidenceHash  string                  `json:"evidence_hash,omitempty"`
	EvidenceRefs  []PlatformAuditEvidence `json:"evidence_refs,omitempty"`
}

// PlatformAuditResult lets the local terminal explain a completed management
// platform review and retain the concrete finding reasons for display.
type PlatformAuditResult struct {
	ID              string                  `json:"id"`
	JobID           string                  `json:"job_id,omitempty"`
	FlowID          string                  `json:"flow_id,omitempty"`
	Direction       string                  `json:"direction,omitempty"`
	RiskLevel       string                  `json:"risk_level,omitempty"`
	Action          string                  `json:"action,omitempty"`
	DecisionAction  string                  `json:"decision_action,omitempty"`
	Passed          bool                    `json:"passed"`
	Categories      []string                `json:"categories,omitempty"`
	Reason          string                  `json:"reason,omitempty"`
	Model           string                  `json:"model,omitempty"`
	CoverageStatus  string                  `json:"coverage_status,omitempty"`
	CoverageReasons []string                `json:"coverage_reasons,omitempty"`
	Error           string                  `json:"error,omitempty"`
	Findings        []PlatformAuditFinding  `json:"findings,omitempty"`
	Evidence        []PlatformAuditEvidence `json:"evidence,omitempty"`
	AuditedAt       time.Time               `json:"audited_at"`
}

type PlatformAuditResultsResponse struct {
	Items       []PlatformAuditResult `json:"items"`
	GeneratedAt time.Time             `json:"generated_at"`
}
