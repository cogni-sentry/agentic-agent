package protocol

import "time"

const PathNetworkSessionBatch = "/agenticguard/api/network-sessions/batch"

// TerminalNetworkSession is privacy-bounded metadata for a completed,
// content-confirmed non-AI network session. Request bodies, response bodies,
// credentials and raw socket payloads are intentionally absent.
type TerminalNetworkSession struct {
	ReportID                 string    `json:"report_id"`
	TerminalID               string    `json:"terminal_id"`
	AppID                    string    `json:"app_id,omitempty"`
	TeamID                   string    `json:"team_id,omitempty"`
	ProcessName              string    `json:"process_name,omitempty"`
	ProcessPath              string    `json:"process_path,omitempty"`
	Host                     string    `json:"host,omitempty"`
	Destination              string    `json:"destination,omitempty"`
	DestinationIP            string    `json:"destination_ip,omitempty"`
	Port                     int       `json:"port,omitempty"`
	Protocol                 string    `json:"protocol,omitempty"`
	Mode                     string    `json:"mode,omitempty"`
	TLSInspection            string    `json:"tls_inspection,omitempty"`
	TLSInspectionReason      string    `json:"tls_inspection_reason,omitempty"`
	Method                   string    `json:"method,omitempty"`
	TrafficClass             string    `json:"traffic_class"`
	ClassificationConfidence string    `json:"classification_confidence,omitempty"`
	ClassificationReason     string    `json:"classification_reason,omitempty"`
	Route                    string    `json:"route,omitempty"`
	State                    string    `json:"state"`
	StatusCode               int       `json:"status_code,omitempty"`
	RequestBytes             int64     `json:"request_bytes,omitempty"`
	ResponseBytes            int64     `json:"response_bytes,omitempty"`
	StartedAt                time.Time `json:"started_at"`
	UpdatedAt                time.Time `json:"updated_at"`
	EndedAt                  time.Time `json:"ended_at,omitempty"`
}

type TerminalNetworkSessionBatch struct {
	TerminalID  string                   `json:"terminal_id"`
	AppID       string                   `json:"app_id,omitempty"`
	TeamID      string                   `json:"team_id,omitempty"`
	GeneratedAt time.Time                `json:"generated_at"`
	Sessions    []TerminalNetworkSession `json:"sessions"`
}
