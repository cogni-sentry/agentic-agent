package runtimecapture

import (
	"context"
	"errors"
	"time"

	"agentic-agent/internal/protocol"
)

const DefaultBatchDuration = 5 * time.Second

var (
	ErrDisabled           = errors.New("runtime capture is disabled")
	ErrUnavailable        = errors.New("runtime capture is unavailable")
	ErrManagementRequired = errors.New("runtime capture requires a configured management platform")
)

// Remote uploads one compressed runtime-event batch through the Guard
// management channel. ADR and Sysmon share the same platform ingestion path.
type Remote interface {
	UploadADRBatch(context.Context, protocol.ADRBatchMetadata, string) (protocol.ADRBatchReceipt, error)
}

// Snapshot is the platform-neutral state exposed by every endpoint runtime
// collector. Legacy ADR fields remain for API and desktop compatibility.
type Snapshot struct {
	Collector                string    `json:"collector"`
	Platform                 string    `json:"platform"`
	CollectorVersion         string    `json:"collector_version,omitempty"`
	Enabled                  bool      `json:"enabled"`
	CaptureScope             string    `json:"capture_scope,omitempty"`
	CgroupPath               string    `json:"cgroup_path,omitempty"`
	LocalEnabled             bool      `json:"local_enabled"`
	GatewayPolicyEnabled     bool      `json:"gateway_policy_enabled"`
	GatewayPolicyRequired    bool      `json:"gateway_policy_required"`
	Running                  bool      `json:"running"`
	State                    string    `json:"state"`
	BatchDurationMS          int64     `json:"batch_duration_ms"`
	Batches                  uint64    `json:"batches"`
	UploadedBatches          uint64    `json:"uploaded_batches"`
	EmptyBatches             uint64    `json:"empty_batches"`
	LastEventCount           int       `json:"last_event_count"`
	LastCompressedBytes      int64     `json:"last_compressed_bytes"`
	LastUncompressedBytes    int64     `json:"last_uncompressed_bytes"`
	LastBatchAt              time.Time `json:"last_batch_at,omitempty"`
	LastUploadAt             time.Time `json:"last_upload_at,omitempty"`
	NextBatchAt              time.Time `json:"next_batch_at,omitempty"`
	LastError                string    `json:"last_error,omitempty"`
	CollectorBinaryAvailable bool      `json:"collector_binary_available"`
	CollectorConfigAvailable bool      `json:"collector_config_available"`
	SelectedProcesses        int       `json:"selected_processes"`
	SelectedPIDs             []int     `json:"selected_pids,omitempty"`
	BackendState             string    `json:"backend_state,omitempty"`
	ServiceName              string    `json:"service_name,omitempty"`
	ServicePath              string    `json:"service_path,omitempty"`
	ServiceInstalled         bool      `json:"service_installed,omitempty"`
	ServiceRunning           bool      `json:"service_running,omitempty"`
	ServiceManaged           bool      `json:"service_managed,omitempty"`
	ConfigPath               string    `json:"config_path,omitempty"`
	OperatingSystemVersion   string    `json:"operating_system_version,omitempty"`
	Compatibility            string    `json:"compatibility,omitempty"`
	EventRecordID            uint64    `json:"event_record_id,omitempty"`
}

// Controller is implemented by the Linux ADR manager and Windows Sysmon
// manager. Guard lifecycle, local controls and platform policy all use this
// contract.
type Controller interface {
	Start(context.Context)
	Stop()
	Snapshot() Snapshot
	SetEnabled(bool) error
	SetGatewayPolicy(enabled, required bool) error
}

// UnavailableController keeps Guard and the management UI functional on
// platforms without a runtime collector.
type UnavailableController struct {
	Platform string
	Reason   string
}

func (c UnavailableController) Start(context.Context) {}
func (c UnavailableController) Stop()                 {}

func (c UnavailableController) SetEnabled(enabled bool) error {
	if enabled {
		return ErrUnavailable
	}
	return nil
}

func (c UnavailableController) SetGatewayPolicy(bool, bool) error {
	return nil
}

func (c UnavailableController) Snapshot() Snapshot {
	reason := c.Reason
	if reason == "" {
		reason = "runtime capture is not supported on " + c.Platform
	}
	return Snapshot{
		Collector: "unavailable",
		Platform:  c.Platform,
		State:     "unavailable",
		LastError: reason,
	}
}
