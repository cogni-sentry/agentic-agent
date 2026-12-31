package protocol

import (
	"time"

	"agentic-agent/internal/aimatch"
)

const (
	PathAIAudit      = "/internal/guard/ai-audit"
	PathAICapture    = "/internal/guard/ai-capture"
	PathAIMatchRules = "/internal/guard/ai-match-rules"

	HeaderAICaptureID        = "X-AgenticGuard-AI-Capture-ID"
	HeaderAICaptureDirection = "X-AgenticGuard-AI-Capture-Direction"
	HeaderAICaptureSHA256    = "X-AgenticGuard-AI-Capture-SHA256"
	HeaderAICaptureTotal     = "X-AgenticGuard-AI-Capture-Total"
	HeaderAICaptureOffset    = "X-AgenticGuard-AI-Capture-Offset"

	AIAuditPhaseRequest  = "request"
	AIAuditPhaseResponse = "response"

	AIAuditDecisionAllow = "allow"
	AIAuditDecisionBlock = "block"
)

// AIAuditReport submits plaintext AI traffic to the management gateway for an
// enforcement decision. The gateway must only return an allow/block decision;
// it must never proxy or echo the reported model message.
type AIAuditReport struct {
	Version int    `json:"version"`
	Phase   string `json:"phase"`

	ReportID            string              `json:"report_id"`
	RequestID           string              `json:"request_id"`
	FlowID              string              `json:"flow_id,omitempty"`
	ChatSessionID       string              `json:"chat_session_id,omitempty"`
	SupersedesSessionID string              `json:"supersedes_session_id,omitempty"`
	ProviderSessionID   string              `json:"provider_session_id,omitempty"`
	CaptureSource       string              `json:"capture_source,omitempty"`
	ObservedAt          time.Time           `json:"observed_at,omitempty"`
	TargetScheme        string              `json:"target_scheme,omitempty"`
	TargetHost          string              `json:"target_host"`
	Destination         string              `json:"destination,omitempty"`
	Method              string              `json:"method"`
	URL                 string              `json:"url"`
	AIProvider          string              `json:"ai_provider,omitempty"`
	AIProtocol          string              `json:"ai_protocol,omitempty"`
	RequestHeaders      map[string][]string `json:"request_headers,omitempty"`
	RequestBody         []byte              `json:"request_body,omitempty"`
	RequestBodyBytes    int64               `json:"request_body_bytes"`
	RequestTruncated    bool                `json:"request_truncated,omitempty"`
	RequestIncremental  bool                `json:"request_incremental,omitempty"`
	RequestMessageCount int                 `json:"request_message_count,omitempty"`
	RequestMessageIDs   []string            `json:"request_message_ids,omitempty"`
	RequestCaptureID    string              `json:"request_capture_id,omitempty"`
	ResponseStatusCode  int                 `json:"response_status_code,omitempty"`
	ResponseHeaders     map[string][]string `json:"response_headers,omitempty"`
	ResponseBody        []byte              `json:"response_body,omitempty"`
	ResponseBodyBytes   int64               `json:"response_body_bytes"`
	ResponseTruncated   bool                `json:"response_truncated,omitempty"`
	// ResponseSemanticIncomplete distinguishes a byte-complete capture whose
	// event stream lacks a provider completion signal from ordinary preview or
	// transport truncation. Platform coverage and regex reuse must honor both.
	ResponseSemanticIncomplete bool             `json:"response_semantic_incomplete,omitempty"`
	ResponseMessageIDs         []string         `json:"response_message_ids,omitempty"`
	ResponseCaptureID          string           `json:"response_capture_id,omitempty"`
	AIRegexResults             []aimatch.Result `json:"ai_regex_results,omitempty"`

	// CaptureFile is populated only inside Guard. The full body is uploaded
	// as a verified capture before this report references its ID.
	RequestCaptureFile    string              `json:"-"`
	RequestCaptureBytes   int64               `json:"-"`
	ResponseCaptureFile   string              `json:"-"`
	ResponseCaptureBytes  int64               `json:"-"`
	RequestCaptureSHA256  string              `json:"-"`
	ResponseCaptureSHA256 string              `json:"-"`
	LocalMetadata         map[string][]string `json:"-"`
	LocalStateKey         string              `json:"-"`
	LocalMessageIDs       []string            `json:"-"`
	OutboxRecovery        bool                `json:"-"`
}

type AICaptureReceipt struct {
	CaptureID string `json:"capture_id"`
	Direction string `json:"direction"`
	Bytes     int64  `json:"bytes"`
	Offset    int64  `json:"offset"`
	Total     int64  `json:"total"`
	Complete  bool   `json:"complete,omitempty"`
	SHA256    string `json:"sha256"`
}

// AIAuditDecisionResponse is intentionally limited to the enforcement result.
type AIAuditDecisionResponse struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	ReportID string `json:"report_id,omitempty"`
	Mode     string `json:"mode,omitempty"`
}
