package protocol

import "time"

const (
	PathExternalAccessObservations = "/agenticguard/api/external-access/observations"
	PathExternalAccessPolicy       = "/agenticguard/api/external-access/policy"
)

// ExternalAccessObservation is bounded routing metadata only. It never carries
// request or response bodies, headers, query parameters or credentials.
type ExternalAccessObservation struct {
	ID             string    `json:"id"`
	AgentID        string    `json:"agent_id"`
	AgentName      string    `json:"agent_name"`
	Host           string    `json:"host"`
	Method         string    `json:"method"`
	APIPath        string    `json:"api_path"`
	Action         string    `json:"action"`
	RuleID         string    `json:"rule_id,omitempty"`
	DecisionSource string    `json:"decision_source"`
	RequestCount   uint64    `json:"request_count"`
	RequestBytes   int64     `json:"request_bytes"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

type ExternalAccessObservationBatch struct {
	TerminalID   string                      `json:"terminal_id"`
	GeneratedAt  time.Time                   `json:"generated_at"`
	Observations []ExternalAccessObservation `json:"observations"`
}
