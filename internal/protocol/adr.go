package protocol

import "time"

const (
	PathADRBatchUpload     = "/agenticguard/api/adr/batches"
	PathRuntimeBatchUpload = "/agenticguard/api/runtime/batches"

	HeaderADRBatchID           = "X-AgenticGuard-ADR-Batch-ID"
	HeaderADREventCount        = "X-AgenticGuard-ADR-Event-Count"
	HeaderADRStartedAt         = "X-AgenticGuard-ADR-Started-At"
	HeaderADREndedAt           = "X-AgenticGuard-ADR-Ended-At"
	HeaderADRUncompressedBytes = "X-AgenticGuard-ADR-Uncompressed-Bytes"
	HeaderADRSHA256            = "X-AgenticGuard-ADR-SHA256"
	HeaderADRHost              = "X-AgenticGuard-ADR-Host"
	HeaderRuntimeCollector     = "X-AgenticGuard-Runtime-Collector"
	HeaderRuntimePlatform      = "X-AgenticGuard-Runtime-Platform"
	HeaderRuntimeVersion       = "X-AgenticGuard-Runtime-Version"
)

const (
	ADRBatchStatusQueued   = "queued"
	ADRBatchStatusPending  = "pending"
	ADRBatchStatusStored   = "stored"
	ADRBatchStatusConsumed = "consumed"
)

// ADRBatchMetadata travels with one zstd-compressed JSONL event window.
type ADRBatchMetadata struct {
	BatchID           string    `json:"batch_id"`
	TerminalID        string    `json:"terminal_id"`
	AppID             string    `json:"app_id,omitempty"`
	TeamID            string    `json:"team_id,omitempty"`
	Host              string    `json:"host,omitempty"`
	Collector         string    `json:"collector,omitempty"`
	Platform          string    `json:"platform,omitempty"`
	CollectorVersion  string    `json:"collector_version,omitempty"`
	EventCount        int       `json:"event_count"`
	UncompressedBytes int64     `json:"uncompressed_bytes"`
	CompressedBytes   int64     `json:"compressed_bytes"`
	SHA256            string    `json:"sha256"`
	StartedAt         time.Time `json:"started_at"`
	EndedAt           time.Time `json:"ended_at"`
	ReceivedAt        time.Time `json:"received_at,omitempty"`
	Status            string    `json:"status,omitempty"`
}

type ADRBatchReceipt struct {
	BatchID   string `json:"batch_id"`
	Status    string `json:"status"`
	Events    int    `json:"events"`
	Duplicate bool   `json:"duplicate,omitempty"`
}

// ADRBatchRecord is the persisted representation reserved for the future
// runtime detection engine. Payload remains zstd-compressed.
type ADRBatchRecord struct {
	ADRBatchMetadata
	Payload []byte `json:"payload,omitempty"`
}

// ADRDetectionAlert is the management-platform representation of a rule hit
// emitted by the embedded intrusion-dect component.
type ADRDetectionAlert struct {
	AlertID     string    `json:"alert_id"`
	BatchID     string    `json:"batch_id"`
	TerminalID  string    `json:"terminal_id"`
	EventIndex  int       `json:"event_index"`
	RuleID      string    `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	AlertType   string    `json:"alert_type"`
	RiskLevel   string    `json:"risk_level"`
	Action      string    `json:"action"`
	Description string    `json:"description"`
	AttackStage string    `json:"attack_stage,omitempty"`
	AttackID    string    `json:"attack_id,omitempty"`
	Evidence    []string  `json:"evidence,omitempty"`
	Payload     []byte    `json:"payload,omitempty"`
	OccurredAt  time.Time `json:"occurred_at"`
	ReceivedAt  time.Time `json:"received_at"`
}
