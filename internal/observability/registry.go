package observability

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxNetworkSessions = 2000

type TerminalMetadata struct {
	TerminalID            string
	AppID                 string
	TeamID                string
	ProcessPath           string
	RemoteAddress         string
	AppliedPolicyRevision string
	Capabilities          []string
}

type TerminalTag struct {
	TagID string `json:"tag_id"`
	Name  string `json:"name"`
	Color string `json:"color,omitempty"`
}

type Terminal struct {
	TerminalID            string        `json:"terminal_id"`
	AppID                 string        `json:"app_id,omitempty"`
	TeamID                string        `json:"team_id,omitempty"`
	ProcessPath           string        `json:"process_path,omitempty"`
	RemoteAddress         string        `json:"remote_address,omitempty"`
	AppliedPolicyRevision string        `json:"applied_policy_revision,omitempty"`
	Capabilities          []string      `json:"capabilities,omitempty"`
	Online                bool          `json:"online"`
	FirstSeen             time.Time     `json:"first_seen"`
	LastHeartbeat         time.Time     `json:"last_heartbeat"`
	HeartbeatCount        uint64        `json:"heartbeat_count"`
	AgeSeconds            float64       `json:"age_seconds"`
	Tags                  []TerminalTag `json:"tags,omitempty"`
}

type TerminalRegistry struct {
	mu          sync.RWMutex
	onlineFor   time.Duration
	entries     map[string]*Terminal
	persistence Persistence
}

type Persistence interface {
	SaveTerminal(Terminal) error
	DeleteTerminals([]string) (int64, error)
	SaveNetworkSession(NetworkSession) error
	DeleteNetworkSessions([]string) (int64, error)
}

func NewTerminalRegistry(onlineFor time.Duration) *TerminalRegistry {
	if onlineFor <= 0 {
		onlineFor = 7 * time.Second
	}
	return &TerminalRegistry{
		onlineFor: onlineFor,
		entries:   make(map[string]*Terminal),
	}
}

func (r *TerminalRegistry) SetPersistence(persistence Persistence) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persistence = persistence
}

func (r *TerminalRegistry) Heartbeat(metadata TerminalMetadata) {
	if r == nil || metadata.TerminalID == "" {
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	terminal := r.entries[metadata.TerminalID]
	if terminal == nil {
		terminal = &Terminal{
			TerminalID: metadata.TerminalID,
			FirstSeen:  now,
		}
		r.entries[metadata.TerminalID] = terminal
	}
	terminal.AppID = metadata.AppID
	terminal.TeamID = metadata.TeamID
	terminal.ProcessPath = metadata.ProcessPath
	terminal.RemoteAddress = metadata.RemoteAddress
	terminal.AppliedPolicyRevision = metadata.AppliedPolicyRevision
	terminal.Capabilities = normalizeCapabilities(metadata.Capabilities)
	terminal.LastHeartbeat = now
	terminal.HeartbeatCount++
	terminal.Online = true
	terminal.AgeSeconds = 0
	if r.persistence != nil {
		_ = r.persistence.SaveTerminal(*terminal)
	}
}

func normalizeCapabilities(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func (r *TerminalRegistry) Restore(terminals []Terminal) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make(map[string]*Terminal, len(terminals))
	for _, terminal := range terminals {
		copied := terminal
		r.entries[copied.TerminalID] = &copied
	}
}

func (r *TerminalRegistry) Snapshot() []Terminal {
	if r == nil {
		return nil
	}
	now := time.Now().UTC()
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]Terminal, 0, len(r.entries))
	for _, entry := range r.entries {
		terminal := *entry
		age := now.Sub(terminal.LastHeartbeat)
		if age < 0 {
			age = 0
		}
		terminal.Online = age <= r.onlineFor
		terminal.AgeSeconds = age.Seconds()
		result = append(result, terminal)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].LastHeartbeat.After(result[j].LastHeartbeat)
	})
	return result
}

func (r *TerminalRegistry) Delete(ids []string) (int, error) {
	if r == nil || len(ids) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	existing := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := r.entries[id]; ok {
			existing = append(existing, id)
		}
	}
	if len(existing) == 0 {
		return 0, nil
	}
	if r.persistence != nil {
		if _, err := r.persistence.DeleteTerminals(existing); err != nil {
			return 0, err
		}
	}
	for _, id := range existing {
		delete(r.entries, id)
	}
	return len(existing), nil
}

type NetworkState string

const (
	NetworkStateNew    NetworkState = "new"
	NetworkStateOpen   NetworkState = "open"
	NetworkStateClosed NetworkState = "closed"
)

type NetworkMetadata struct {
	FlowID            string
	TerminalID        string
	AppID             string
	ProcessPath       string
	Target            string
	Protocol          string
	Method            string
	Source            string
	Destination       string
	TransportProtocol string
	RelayPath         string
}

type NetworkSession struct {
	NetworkSessionID   string                   `json:"network_session_id"`
	FlowID             string                   `json:"flow_id"`
	TerminalID         string                   `json:"terminal_id,omitempty"`
	AppID              string                   `json:"app_id,omitempty"`
	ProcessPath        string                   `json:"process_path,omitempty"`
	Source             string                   `json:"source,omitempty"`
	SourceAddress      string                   `json:"source_address,omitempty"`
	SourcePort         int                      `json:"source_port,omitempty"`
	Destination        string                   `json:"destination,omitempty"`
	DestinationAddress string                   `json:"destination_address,omitempty"`
	DestinationPort    int                      `json:"destination_port,omitempty"`
	TransportProtocol  string                   `json:"transport_protocol,omitempty"`
	RelayPath          string                   `json:"relay_path,omitempty"`
	NetworkTupleKey    string                   `json:"network_tuple_key,omitempty"`
	Target             string                   `json:"target"`
	Protocol           string                   `json:"protocol"`
	Method             string                   `json:"method,omitempty"`
	State              NetworkState             `json:"state"`
	RequestCount       uint64                   `json:"request_count"`
	RequestBytes       int64                    `json:"request_bytes"`
	ResponseBytes      int64                    `json:"response_bytes"`
	ErrorCount         uint64                   `json:"error_count"`
	LastStatusCode     int                      `json:"last_status_code,omitempty"`
	StartedAt          time.Time                `json:"started_at"`
	LastActivity       time.Time                `json:"last_activity"`
	ClosedAt           *time.Time               `json:"closed_at,omitempty"`
	HTTPTransactions   []NetworkHTTPTransaction `json:"http_transactions,omitempty"`
}

type NetworkHTTPTransaction struct {
	Method               string              `json:"method"`
	Path                 string              `json:"path"`
	Query                string              `json:"query,omitempty"`
	StatusCode           int                 `json:"status_code"`
	RequestHeaders       map[string][]string `json:"request_headers,omitempty"`
	ResponseHeaders      map[string][]string `json:"response_headers,omitempty"`
	RequestPreview       string              `json:"request_preview,omitempty"`
	ResponsePreview      string              `json:"response_preview,omitempty"`
	ResponseBytes        int64               `json:"response_bytes,omitempty"`
	ContentType          string              `json:"content_type,omitempty"`
	TrafficClass         string              `json:"traffic_class"`
	Classification       string              `json:"classification_reason"`
	PreviewTruncated     bool                `json:"preview_truncated,omitempty"`
	CaptureMode          string              `json:"capture_mode,omitempty"`
	RequestPreviewError  string              `json:"request_preview_error,omitempty"`
	ResponsePreviewError string              `json:"response_preview_error,omitempty"`
	ObservedAt           time.Time           `json:"observed_at"`
}

type NetworkRegistry struct {
	mu          sync.RWMutex
	sequence    uint64
	entries     map[string]*NetworkSession
	persistence Persistence
}

func NewNetworkRegistry() *NetworkRegistry {
	return &NetworkRegistry{entries: make(map[string]*NetworkSession)}
}

func (r *NetworkRegistry) SetPersistence(persistence Persistence) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persistence = persistence
}

func (r *NetworkRegistry) Begin(metadata NetworkMetadata) string {
	if r == nil {
		return ""
	}
	now := time.Now().UTC()
	sequence := atomic.AddUint64(&r.sequence, 1)
	id := fmt.Sprintf("net-%d-%d", now.UnixNano(), sequence)
	sourceAddress, sourcePort := splitNetworkEndpoint(metadata.Source)
	destination := strings.TrimSpace(metadata.Destination)
	if destination == "" {
		destination = metadata.Target
	}
	destinationAddress, destinationPort := splitNetworkEndpoint(destination)
	transportProtocol := strings.ToLower(strings.TrimSpace(metadata.TransportProtocol))
	if transportProtocol == "" {
		transportProtocol = "tcp"
	}
	session := &NetworkSession{
		NetworkSessionID:   id,
		FlowID:             metadata.FlowID,
		TerminalID:         metadata.TerminalID,
		AppID:              metadata.AppID,
		ProcessPath:        metadata.ProcessPath,
		Source:             strings.TrimSpace(metadata.Source),
		SourceAddress:      sourceAddress,
		SourcePort:         sourcePort,
		Destination:        destination,
		DestinationAddress: destinationAddress,
		DestinationPort:    destinationPort,
		TransportProtocol:  transportProtocol,
		RelayPath:          strings.TrimSpace(metadata.RelayPath),
		Target:             metadata.Target,
		Protocol:           metadata.Protocol,
		Method:             metadata.Method,
		State:              NetworkStateOpen,
		StartedAt:          now,
		LastActivity:       now,
	}
	session.NetworkTupleKey = NetworkTupleKey(*session)
	r.mu.Lock()
	r.pruneLocked()
	r.entries[id] = session
	if r.persistence != nil {
		_ = r.persistence.SaveNetworkSession(*session)
	}
	r.mu.Unlock()
	return id
}

// NetworkTupleKey returns the canonical network five-tuple used to collapse
// repeated observations of the same connection. An empty key means an endpoint
// was not reported and identities must not be merged.
func NetworkTupleKey(session NetworkSession) string {
	transport := strings.ToLower(strings.TrimSpace(session.TransportProtocol))
	sourceAddress := normalizeNetworkAddress(session.SourceAddress)
	destinationAddress := normalizeNetworkAddress(session.DestinationAddress)
	if transport == "" || sourceAddress == "" || session.SourcePort <= 0 ||
		destinationAddress == "" || session.DestinationPort <= 0 {
		return ""
	}
	return fmt.Sprintf(
		"%s|%s|%d|%s|%d",
		transport,
		sourceAddress,
		session.SourcePort,
		destinationAddress,
		session.DestinationPort,
	)
}

func splitNetworkEndpoint(value string) (string, int) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0
	}
	host, portText, err := net.SplitHostPort(value)
	if err == nil {
		port, parseErr := strconv.Atoi(portText)
		if parseErr == nil && port > 0 && port <= 65535 {
			return normalizeNetworkAddress(host), port
		}
		return normalizeNetworkAddress(host), 0
	}
	return normalizeNetworkAddress(value), 0
}

func normalizeNetworkAddress(value string) string {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.Trim(value, "[]"))), ".")
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	return value
}

func (r *NetworkRegistry) Touch(id string) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	session := r.entries[id]
	if session == nil {
		return
	}
	session.RequestCount++
	session.LastActivity = time.Now().UTC()
	if r.persistence != nil {
		_ = r.persistence.SaveNetworkSession(*session)
	}
}

func (r *NetworkRegistry) RecordOutcome(id string, statusCode int, requestBytes, responseBytes int64) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	session := r.entries[id]
	if session == nil {
		return
	}
	session.RequestBytes += requestBytes
	session.ResponseBytes += responseBytes
	session.LastStatusCode = statusCode
	if statusCode == 0 || statusCode >= 400 {
		session.ErrorCount++
	}
	session.LastActivity = time.Now().UTC()
	if r.persistence != nil {
		_ = r.persistence.SaveNetworkSession(*session)
	}
}

func (r *NetworkRegistry) RecordHTTP(id string, transaction NetworkHTTPTransaction) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	session := r.entries[id]
	if session == nil {
		return
	}
	transaction.ObservedAt = transaction.ObservedAt.UTC()
	session.HTTPTransactions = append(session.HTTPTransactions, transaction)
	const maxTransactions = 8
	if overflow := len(session.HTTPTransactions) - maxTransactions; overflow > 0 {
		session.HTTPTransactions = append(
			[]NetworkHTTPTransaction(nil),
			session.HTTPTransactions[overflow:]...,
		)
	}
	session.LastActivity = maxTime(session.LastActivity, transaction.ObservedAt)
	if r.persistence != nil {
		_ = r.persistence.SaveNetworkSession(*session)
	}
}

func (r *NetworkRegistry) End(id string) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	session := r.entries[id]
	if session == nil {
		return
	}
	now := time.Now().UTC()
	session.State = NetworkStateClosed
	session.LastActivity = now
	session.ClosedAt = &now
	if r.persistence != nil {
		_ = r.persistence.SaveNetworkSession(*session)
	}
}

func (r *NetworkRegistry) Restore(sessions []NetworkSession) {
	if r == nil {
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make(map[string]*NetworkSession, len(sessions))
	for _, session := range sessions {
		copied := session
		if copied.State == NetworkStateOpen {
			copied.State = NetworkStateClosed
			copied.ClosedAt = &now
			copied.LastActivity = now
			if r.persistence != nil {
				_ = r.persistence.SaveNetworkSession(copied)
			}
		}
		r.entries[copied.NetworkSessionID] = &copied
	}
}

func (r *NetworkRegistry) Delete(ids []string) (int, error) {
	if r == nil || len(ids) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var existing []string
	for _, id := range ids {
		session := r.entries[id]
		if session == nil {
			continue
		}
		if session.State == NetworkStateOpen {
			return 0, fmt.Errorf("network session %q is active", id)
		}
		existing = append(existing, id)
	}
	if len(existing) == 0 {
		return 0, nil
	}
	if r.persistence != nil {
		if _, err := r.persistence.DeleteNetworkSessions(existing); err != nil {
			return 0, err
		}
	}
	for _, id := range existing {
		delete(r.entries, id)
	}
	return len(existing), nil
}

func (r *NetworkRegistry) Snapshot() []NetworkSession {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]NetworkSession, 0, len(r.entries))
	for _, entry := range r.entries {
		session := *entry
		session.HTTPTransactions = append(
			[]NetworkHTTPTransaction(nil), entry.HTTPTransactions...,
		)
		if session.ClosedAt != nil {
			closedAt := *session.ClosedAt
			session.ClosedAt = &closedAt
		}
		result = append(result, session)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].StartedAt.After(result[j].StartedAt)
	})
	return result
}

func maxTime(left, right time.Time) time.Time {
	if right.After(left) {
		return right
	}
	return left
}

func (r *NetworkRegistry) pruneLocked() {
	if len(r.entries) < maxNetworkSessions {
		return
	}
	var oldestID string
	var oldest time.Time
	for id, session := range r.entries {
		if session.State != NetworkStateClosed {
			continue
		}
		if oldestID == "" || session.StartedAt.Before(oldest) {
			oldestID = id
			oldest = session.StartedAt
		}
	}
	if oldestID != "" {
		delete(r.entries, oldestID)
	}
}
