package flows

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type State string

const (
	StateNew        State = "new"
	StateInProgress State = "in_progress"
	StateCompleted  State = "completed"

	maxHistoryEntries    = 100
	persistenceDebounce  = 100 * time.Millisecond
	persistenceRetryWait = time.Second
	maxAPIsPerFlow       = 64
	maxAPIEventsPerFlow  = 256
	maxAIUsageEvents     = 2048
	maxUserAgentsPerFlow = 32
	maxUserAgentLength   = 256
)

type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionBlock Decision = "block"
)

type FlowMetadata struct {
	FlowID      string
	TerminalID  string
	AppID       string
	TeamID      string
	ProcessPath string
	Method      string
	Host        string
	Path        string
	UserAgent   string
}

type Transition struct {
	State State     `json:"state"`
	At    time.Time `json:"at"`
}

type DecisionTransition struct {
	Decision Decision  `json:"decision"`
	Source   string    `json:"source"`
	Reason   string    `json:"reason,omitempty"`
	At       time.Time `json:"at"`
}

type SessionView struct {
	ChatSessionID    string               `json:"chat_session_id"`
	StreamType       string               `json:"stream_type,omitempty"`
	LatestPrompt     string               `json:"latest_prompt,omitempty"`
	LatestResponse   string               `json:"latest_response,omitempty"`
	StreamMessages   int                  `json:"stream_message_count"`
	State            State                `json:"state"`
	Decision         Decision             `json:"decision"`
	DecisionSource   string               `json:"decision_source"`
	DecisionReason   string               `json:"decision_reason,omitempty"`
	ActiveRequests   int                  `json:"active_requests"`
	RequestCount     int                  `json:"request_count"`
	RequestBytes     int64                `json:"request_bytes"`
	ResponseBytes    int64                `json:"response_bytes"`
	ErrorCount       int                  `json:"error_count"`
	BlockedCount     int                  `json:"blocked_count"`
	LastStatusCode   int                  `json:"last_status_code,omitempty"`
	TotalLatencyMS   int64                `json:"total_latency_ms"`
	AverageLatencyMS float64              `json:"average_latency_ms"`
	CreatedAt        time.Time            `json:"created_at"`
	UpdatedAt        time.Time            `json:"updated_at"`
	Transitions      []Transition         `json:"transitions"`
	DecisionHistory  []DecisionTransition `json:"decision_history"`
}

type APIEndpointSummary struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Count  int    `json:"count"`
}

// APIEndpointEvent retains a bounded request timeline for behavioural
// classification. It contains no payload or credentials.
type APIEndpointEvent struct {
	At        time.Time `json:"at"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	UserAgent string    `json:"user_agent,omitempty"`
}

type ToolCallObservation struct {
	ChatSessionID string
	CallID        string
	Name          string
	Event         string
	Bytes         int
	IsError       bool
}

type ToolCallSummary struct {
	ChatSessionID  string    `json:"chat_session_id,omitempty"`
	CallID         string    `json:"call_id"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	ArgumentsBytes int       `json:"arguments_bytes"`
	ResultBytes    int       `json:"result_bytes"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type AIUsageObservation struct {
	ID               string
	ObservedAt       time.Time
	Model            string
	PromptTokens     int
	CompletionTokens int
	CachedTokens     int
	ReasoningTokens  int
	TotalTokens      int
	Reported         bool
	Estimated        bool
}

// AIUsageEvent records one upstream usage observation at its own timestamp.
// Refreshing a stream with the same ID updates the observation instead of
// counting the cumulative snapshot again.
type AIUsageEvent struct {
	ID               string    `json:"id"`
	ObservedAt       time.Time `json:"observed_at"`
	Model            string    `json:"model,omitempty"`
	Calls            int       `json:"calls"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	CachedTokens     int       `json:"cached_tokens"`
	ReasoningTokens  int       `json:"reasoning_tokens"`
	TotalTokens      int       `json:"total_tokens"`
	Reported         bool      `json:"reported"`
	Estimated        bool      `json:"estimated"`
}

type AIModelUsage struct {
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	ReportedCalls    int    `json:"reported_calls"`
	CachedCalls      int    `json:"cached_calls"`
	PromptTokens     int64  `json:"prompt_tokens"`
	CompletionTokens int64  `json:"completion_tokens"`
	CachedTokens     int64  `json:"cached_tokens"`
	ReasoningTokens  int64  `json:"reasoning_tokens"`
	TotalTokens      int64  `json:"total_tokens"`
	EstimatedCalls   int    `json:"estimated_calls"`
	EstimatedTokens  int64  `json:"estimated_tokens"`
}

type AIUsageSummary struct {
	Calls            int            `json:"calls"`
	ReportedCalls    int            `json:"reported_calls"`
	CachedCalls      int            `json:"cached_calls"`
	PromptTokens     int64          `json:"prompt_tokens"`
	CompletionTokens int64          `json:"completion_tokens"`
	CachedTokens     int64          `json:"cached_tokens"`
	ReasoningTokens  int64          `json:"reasoning_tokens"`
	TotalTokens      int64          `json:"total_tokens"`
	EstimatedCalls   int            `json:"estimated_calls"`
	EstimatedTokens  int64          `json:"estimated_tokens"`
	Models           []AIModelUsage `json:"models,omitempty"`
}

type FlowView struct {
	FlowID               string               `json:"flow_id"`
	TerminalID           string               `json:"terminal_id,omitempty"`
	AppID                string               `json:"app_id,omitempty"`
	TeamID               string               `json:"team_id,omitempty"`
	ProcessPath          string               `json:"process_path,omitempty"`
	State                State                `json:"state"`
	ActiveRequests       int                  `json:"active_requests"`
	RequestCount         int                  `json:"request_count"`
	ConversationRequests int                  `json:"conversation_request_count,omitempty"`
	NetworkOnlyRequests  int                  `json:"network_only_request_count,omitempty"`
	RequestBytes         int64                `json:"request_bytes"`
	ResponseBytes        int64                `json:"response_bytes"`
	ErrorCount           int                  `json:"error_count"`
	BlockedCount         int                  `json:"blocked_count"`
	LastStatusCode       int                  `json:"last_status_code,omitempty"`
	TotalLatencyMS       int64                `json:"total_latency_ms"`
	AverageLatencyMS     float64              `json:"average_latency_ms"`
	NetworkSessionCount  int                  `json:"network_session_count"`
	OpenNetworkSessions  int                  `json:"open_network_sessions"`
	NetworkSessionIDs    []string             `json:"network_session_ids,omitempty"`
	Protocols            []string             `json:"protocols,omitempty"`
	Targets              []string             `json:"targets,omitempty"`
	SNIHosts             []string             `json:"sni_hosts,omitempty"`
	APIs                 []APIEndpointSummary `json:"apis,omitempty"`
	APICallEvents        []APIEndpointEvent   `json:"api_call_events,omitempty"`
	UserAgents           []CallerLabel        `json:"user_agents,omitempty"`
	BrowserRequests      int                  `json:"browser_requests,omitempty"`
	ToolCalls            []ToolCallSummary    `json:"tool_calls,omitempty"`
	AIUsage              *AIUsageSummary      `json:"ai_usage,omitempty"`
	AIUsageEvents        []AIUsageEvent       `json:"ai_usage_events,omitempty"`
	NetworkState         string               `json:"network_state"`
	FirstNetworkAt       time.Time            `json:"first_network_at,omitempty"`
	LastNetworkAt        time.Time            `json:"last_network_at,omitempty"`
	CreatedAt            time.Time            `json:"created_at"`
	UpdatedAt            time.Time            `json:"updated_at"`
	Transitions          []Transition         `json:"transitions"`
	Sessions             []SessionView        `json:"sessions"`
}

// HasAIMessageSession reports whether a flow contains evidence of an actual
// AI conversation. Network-only requests and empty WebSocket handshakes are
// transport activity, not message sessions.
func HasAIMessageSession(flow FlowView) bool {
	hasSession := false
	for _, session := range flow.Sessions {
		hasSession = true
		isWebSocket := strings.EqualFold(strings.TrimSpace(session.StreamType), "WebSocket") ||
			strings.HasPrefix(strings.ToLower(strings.TrimSpace(session.ChatSessionID)), "ws-")
		if isWebSocket {
			if session.StreamMessages > 0 ||
				strings.TrimSpace(session.LatestPrompt) != "" ||
				strings.TrimSpace(session.LatestResponse) != "" {
				return true
			}
			continue
		}
		if session.RequestCount > 0 || session.StreamMessages > 0 ||
			strings.TrimSpace(session.LatestPrompt) != "" ||
			strings.TrimSpace(session.LatestResponse) != "" {
			return true
		}
	}
	if hasSession {
		return false
	}
	return flow.ConversationRequests > 0
}

type CallerLabel struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type AggregateStats struct {
	ActiveFlows      int
	FlowCount        int
	SessionCount     int
	BlockedSessions  int
	RequestCount     int
	RequestBytes     int64
	ResponseBytes    int64
	ErrorCount       int
	TotalLatencyMS   int64
	NetworkCount     int
	OpenNetworkCount int
}

type flowEntry struct {
	metadata             FlowMetadata
	state                State
	activeRequests       int
	requestCount         int
	conversationRequests int
	networkOnlyRequests  int
	requestBytes         int64
	responseBytes        int64
	errorCount           int
	blockedCount         int
	lastStatusCode       int
	totalLatencyMS       int64
	networkIDs           map[string]bool
	openNetworks         map[string]bool
	protocols            map[string]bool
	targets              map[string]bool
	sniHosts             map[string]bool
	apiCounts            map[apiEndpointKey]int
	apiCallEvents        []APIEndpointEvent
	toolCalls            map[string]*toolCallEntry
	aiModels             map[string]*AIModelUsage
	aiUsageCalls         int
	aiReportedCalls      int
	aiCachedCalls        int
	aiPromptTokens       int64
	aiCompletionTokens   int64
	aiCachedTokens       int64
	aiReasoningTokens    int64
	aiTotalTokens        int64
	aiEstimatedCalls     int
	aiEstimatedTokens    int64
	aiUsageEvents        []AIUsageEvent
	aiUsageEventIndex    map[string]int
	userAgents           map[string]int
	browserRequests      int
	firstNetworkAt       time.Time
	lastNetworkAt        time.Time
	createdAt            time.Time
	updatedAt            time.Time
	transitions          []Transition
	sessions             map[string]*sessionEntry
}

type toolCallEntry struct {
	ChatSessionID  string
	CallID         string
	Name           string
	Requested      bool
	HasResult      bool
	IsError        bool
	ArgumentsBytes int
	ResultBytes    int
	UpdatedAt      time.Time
}

type apiEndpointKey struct {
	Method string
	Host   string
	Path   string
}

type sessionEntry struct {
	id             string
	streamType     string
	latestPrompt   string
	latestResponse string
	streamMessages int
	state          State
	decision       Decision
	decisionSource string
	decisionReason string
	activeRequests int
	requestCount   int
	requestBytes   int64
	responseBytes  int64
	errorCount     int
	blockedCount   int
	lastStatusCode int
	totalLatencyMS int64
	createdAt      time.Time
	updatedAt      time.Time
	transitions    []Transition
	decisions      []DecisionTransition
}

type Manager struct {
	mu                sync.RWMutex
	flows             map[string]*flowEntry
	sessionAliases    map[string]map[string]string
	revision          uint64
	summariesRevision uint64
	summariesCache    []FlowView
	behaviorRevision  uint64
	behaviorCache     []FlowView
	statsRevision     uint64
	statsCache        AggregateStats
	persistence       Persistence
	persistenceError  string
	dirtyFlows        map[string]bool
	persistWriteMu    sync.Mutex
	persistWake       chan struct{}
	persistStop       chan struct{}
	persistDone       chan struct{}
	closeOnce         sync.Once
}

type Persistence interface {
	SaveFlow(FlowView) error
	DeleteFlows([]string) (int64, error)
	DeleteChatSessions(string, []string) (int64, error)
}

func NewManager() *Manager {
	manager := &Manager{
		flows:          make(map[string]*flowEntry),
		sessionAliases: make(map[string]map[string]string),
		dirtyFlows:     make(map[string]bool),
		persistWake:    make(chan struct{}, 1),
		persistStop:    make(chan struct{}),
		persistDone:    make(chan struct{}),
	}
	go manager.runPersistence()
	return manager
}

func (m *Manager) SetPersistence(persistence Persistence) {
	m.persistWriteMu.Lock()
	defer m.persistWriteMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persistence = persistence
	if persistence != nil {
		for flowID := range m.flows {
			m.dirtyFlows[flowID] = true
		}
		m.signalPersistenceLocked()
	}
}

func (m *Manager) PersistenceError() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.persistenceError
}

// FlushPersistence writes all dirty flow snapshots and returns the most recent
// persistence error. Normal request handling does not wait for disk I/O.
func (m *Manager) FlushPersistence() error {
	if m == nil {
		return nil
	}
	m.persistDirty()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.persistenceError == "" {
		return nil
	}
	return errors.New(m.persistenceError)
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		close(m.persistStop)
		<-m.persistDone
	})
	return m.FlushPersistence()
}

func (m *Manager) runPersistence() {
	defer close(m.persistDone)
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	for {
		select {
		case <-m.persistWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(persistenceDebounce)
		case <-timer.C:
			m.persistDirty()
		case <-m.persistStop:
			return
		}
	}
}

func (m *Manager) persistDirty() {
	if m == nil {
		return
	}
	m.persistWriteMu.Lock()
	defer m.persistWriteMu.Unlock()

	for {
		m.mu.Lock()
		if m.persistence == nil || len(m.dirtyFlows) == 0 {
			m.mu.Unlock()
			return
		}
		views := make([]FlowView, 0, len(m.dirtyFlows))
		for flowID := range m.dirtyFlows {
			if flow := m.flows[flowID]; flow != nil {
				view := flowView(*flow)
				if HasAIMessageSession(view) {
					views = append(views, view)
				}
			}
			delete(m.dirtyFlows, flowID)
		}
		m.mu.Unlock()

		var persistErr error
		for _, view := range views {
			if err := m.persistence.SaveFlow(view); err != nil {
				persistErr = err
				break
			}
		}
		m.mu.Lock()
		if persistErr != nil {
			m.persistenceError = persistErr.Error()
			for _, view := range views {
				m.dirtyFlows[view.FlowID] = true
			}
			m.signalPersistenceLocked()
		} else {
			m.persistenceError = ""
		}
		m.mu.Unlock()
		if persistErr != nil {
			time.Sleep(persistenceRetryWait)
			return
		}
	}
}

func (m *Manager) signalPersistenceLocked() {
	select {
	case m.persistWake <- struct{}{}:
	default:
	}
}

// Revision identifies the current Flow/session state. Callers can cache
// derived aggregates and reuse them until the revision changes.
func (m *Manager) Revision() uint64 {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revision
}

func (m *Manager) bumpRevisionLocked() {
	m.revision++
}

// BeginRequest updates flow and session state and returns the effective
// decision. A session without an external conclusion defaults to allow.
func (m *Manager) BeginRequest(metadata FlowMetadata, chatSessionID string) Decision {
	return m.beginRequest(metadata, chatSessionID, true)
}

// BeginNetworkRequest records domain-level request activity without creating
// an endpoint timeline entry or a chat session. The gateway uses this for
// requests whose payload is not an LLM message pair, while BeginNetwork keeps
// the destination, byte counts and first/last network timestamps available for
// domain usage tracking.
func (m *Manager) BeginNetworkRequest(metadata FlowMetadata) Decision {
	return m.beginRequest(metadata, "", false)
}

func (m *Manager) beginRequest(
	metadata FlowMetadata,
	chatSessionID string,
	recordEndpoint bool,
) Decision {
	if m == nil || metadata.FlowID == "" {
		return DecisionAllow
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	flow := m.flows[metadata.FlowID]
	if flow == nil {
		flow = &flowEntry{
			metadata:     metadata,
			state:        StateNew,
			createdAt:    now,
			updatedAt:    now,
			transitions:  []Transition{{State: StateNew, At: now}},
			sessions:     make(map[string]*sessionEntry),
			networkIDs:   make(map[string]bool),
			openNetworks: make(map[string]bool),
			protocols:    make(map[string]bool),
			targets:      make(map[string]bool),
			sniHosts:     make(map[string]bool),
			apiCounts:    make(map[apiEndpointKey]int),
			toolCalls:    make(map[string]*toolCallEntry),
			aiModels:     make(map[string]*AIModelUsage),
			userAgents:   make(map[string]int),
		}
		m.flows[metadata.FlowID] = flow
	}
	flow.activeRequests++
	flow.requestCount++
	if recordEndpoint {
		flow.conversationRequests++
		recordFlowAPI(flow, metadata)
	} else {
		flow.networkOnlyRequests++
	}
	flow.updatedAt = now
	setFlowState(flow, StateInProgress, now)
	m.bumpRevisionLocked()

	if chatSessionID == "" {
		m.persistFlowLocked(flow)
		return DecisionAllow
	}
	session := flow.sessions[chatSessionID]
	if session == nil {
		session = &sessionEntry{
			id:             chatSessionID,
			state:          StateNew,
			decision:       DecisionAllow,
			decisionSource: "default",
			decisionReason: "default allow",
			createdAt:      now,
			updatedAt:      now,
			transitions:    []Transition{{State: StateNew, At: now}},
			decisions: []DecisionTransition{{
				Decision: DecisionAllow,
				Source:   "default",
				Reason:   "default allow",
				At:       now,
			}},
		}
		flow.sessions[chatSessionID] = session
	}
	session.activeRequests++
	session.requestCount++
	session.updatedAt = now
	setSessionState(session, StateInProgress, now)
	m.persistFlowLocked(flow)
	return session.decision
}

func (m *Manager) EndRequest(flowID, chatSessionID string) {
	if m == nil || flowID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	flow := m.flows[flowID]
	if flow == nil {
		return
	}
	if flow.activeRequests > 0 {
		flow.activeRequests--
	}
	flow.updatedAt = now
	if flow.activeRequests == 0 && len(flow.openNetworks) == 0 {
		setFlowState(flow, StateCompleted, now)
	}
	m.bumpRevisionLocked()
	if chatSessionID == "" {
		m.persistFlowLocked(flow)
		return
	}
	session := flow.sessions[chatSessionID]
	if session == nil {
		if targetID := m.sessionAliases[flowID][chatSessionID]; targetID != "" {
			session = flow.sessions[targetID]
			delete(m.sessionAliases[flowID], chatSessionID)
			if len(m.sessionAliases[flowID]) == 0 {
				delete(m.sessionAliases, flowID)
			}
		}
	}
	if session == nil {
		m.persistFlowLocked(flow)
		return
	}
	if session.activeRequests > 0 {
		session.activeRequests--
	}
	session.updatedAt = now
	if session.activeRequests == 0 {
		setSessionState(session, StateCompleted, now)
	}
	m.persistFlowLocked(flow)
}

type NetworkObservation struct {
	NetworkSessionID string
	Target           string
	Protocol         string
	Metadata         FlowMetadata
	Time             time.Time
}

func (m *Manager) BeginNetwork(observation NetworkObservation) {
	if m == nil || observation.Metadata.FlowID == "" || observation.NetworkSessionID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := observation.Time.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	flow := m.flows[observation.Metadata.FlowID]
	if flow == nil {
		flow = &flowEntry{
			metadata:     observation.Metadata,
			state:        StateNew,
			createdAt:    now,
			updatedAt:    now,
			transitions:  []Transition{{State: StateNew, At: now}},
			sessions:     make(map[string]*sessionEntry),
			networkIDs:   make(map[string]bool),
			openNetworks: make(map[string]bool),
			protocols:    make(map[string]bool),
			targets:      make(map[string]bool),
			sniHosts:     make(map[string]bool),
			apiCounts:    make(map[apiEndpointKey]int),
			toolCalls:    make(map[string]*toolCallEntry),
			aiModels:     make(map[string]*AIModelUsage),
			userAgents:   make(map[string]int),
		}
		m.flows[observation.Metadata.FlowID] = flow
	}
	ensureFlowNetworkMaps(flow)
	flow.networkIDs[observation.NetworkSessionID] = true
	flow.openNetworks[observation.NetworkSessionID] = true
	if observation.Protocol != "" {
		flow.protocols[observation.Protocol] = true
	}
	if observation.Target != "" {
		flow.targets[observation.Target] = true
	}
	if flow.firstNetworkAt.IsZero() {
		flow.firstNetworkAt = now
	}
	flow.lastNetworkAt = now
	flow.updatedAt = now
	setFlowState(flow, StateInProgress, now)
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
}

// RecordTarget adds a host observed for an existing flow, such as the TLS SNI
// of a CONNECT tunnel whose CONNECT authority was a bare IP. It deliberately
// does not change request or byte counters; those belong to RecordOutcome.
func (m *Manager) RecordTarget(flowID, target string) bool {
	return m.recordTarget(flowID, target, false)
}

// RecordSNI records a TLS ClientHello server name without changing request or
// byte counters. The explicit provenance lets the platform expose a domain
// timeline that distinguishes SNI-recovered hosts from plain targets.
func (m *Manager) RecordSNI(flowID, target string) bool {
	return m.recordTarget(flowID, target, true)
}

func (m *Manager) recordTarget(flowID, target string, sni bool) bool {
	if m == nil {
		return false
	}
	flowID = strings.TrimSpace(flowID)
	target = strings.TrimSpace(target)
	if flowID == "" || target == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return false
	}
	ensureFlowNetworkMaps(flow)
	changed := !flow.targets[target]
	flow.targets[target] = true
	if sni && !flow.sniHosts[target] {
		flow.sniHosts[target] = true
		changed = true
	}
	if !changed {
		return false
	}
	now := time.Now().UTC()
	if flow.firstNetworkAt.IsZero() {
		flow.firstNetworkAt = now
	}
	flow.lastNetworkAt = now
	flow.updatedAt = now
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	return true
}

func (m *Manager) EndNetwork(flowID, networkSessionID string) {
	if m == nil || flowID == "" || networkSessionID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return
	}
	ensureFlowNetworkMaps(flow)
	delete(flow.openNetworks, networkSessionID)
	now := time.Now().UTC()
	flow.updatedAt = now
	flow.lastNetworkAt = now
	if flow.activeRequests == 0 && len(flow.openNetworks) == 0 {
		setFlowState(flow, StateCompleted, now)
	}
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
}

func (m *Manager) RecordTools(flowID string, observations []ToolCallObservation) {
	if m == nil || flowID == "" || len(observations) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return
	}
	ensureFlowNetworkMaps(flow)
	now := time.Now().UTC()
	for _, observation := range observations {
		key := toolCallKey(observation.ChatSessionID, observation.CallID)
		if key == "" {
			continue
		}
		entry := flow.toolCalls[key]
		if entry == nil {
			entry = &toolCallEntry{
				ChatSessionID: observation.ChatSessionID,
				CallID:        observation.CallID,
				Name:          strings.TrimSpace(observation.Name),
			}
			flow.toolCalls[key] = entry
		}
		if entry.Name == "" {
			entry.Name = strings.TrimSpace(observation.Name)
		}
		switch observation.Event {
		case "tool_use", "function_call":
			if !entry.Requested {
				entry.Requested = true
				entry.ArgumentsBytes = observation.Bytes
			}
		case "tool_result", "function_result":
			entry.HasResult = true
			entry.IsError = observation.IsError
			entry.ResultBytes = observation.Bytes
		}
		entry.UpdatedAt = now
	}
	flow.updatedAt = now
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
}

func (m *Manager) RecordAIUsage(flowID string, observation AIUsageObservation) {
	if m == nil || strings.TrimSpace(flowID) == "" {
		return
	}
	model := strings.TrimSpace(observation.Model)
	if model == "" {
		model = "unknown"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return
	}
	ensureFlowNetworkMaps(flow)
	now := time.Now().UTC()
	observedAt := observation.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = now
	}
	id := strings.TrimSpace(observation.ID)
	if id == "" {
		id = fmt.Sprintf("usage-%d-%d", observedAt.UnixNano(), len(flow.aiUsageEvents))
	}
	event := AIUsageEvent{
		ID: id, ObservedAt: observedAt, Model: model, Calls: 1,
		PromptTokens: observation.PromptTokens, CompletionTokens: observation.CompletionTokens,
		CachedTokens: observation.CachedTokens, ReasoningTokens: observation.ReasoningTokens,
		TotalTokens: observation.TotalTokens, Reported: observation.Reported,
		Estimated: observation.Estimated,
	}
	if index, exists := flow.aiUsageEventIndex[id]; exists && index < len(flow.aiUsageEvents) {
		addAIUsageEvent(flow, flow.aiUsageEvents[index], -1)
		flow.aiUsageEvents[index] = event
	} else {
		for len(flow.aiUsageEvents) >= maxAIUsageEvents {
			flow.aiUsageEvents = flow.aiUsageEvents[1:]
			flow.aiUsageEventIndex = make(map[string]int, len(flow.aiUsageEvents))
			for index, item := range flow.aiUsageEvents {
				flow.aiUsageEventIndex[item.ID] = index
			}
		}
		flow.aiUsageEventIndex[id] = len(flow.aiUsageEvents)
		flow.aiUsageEvents = append(flow.aiUsageEvents, event)
	}
	addAIUsageEvent(flow, event, 1)
	flow.updatedAt = now
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
}

func addAIUsageEvent(flow *flowEntry, event AIUsageEvent, sign int) {
	if flow == nil {
		return
	}
	calls := max(1, event.Calls)
	flow.aiUsageCalls += sign * calls
	if event.Reported {
		flow.aiReportedCalls += sign * calls
		if event.CachedTokens > 0 {
			flow.aiCachedCalls += sign * calls
		}
		flow.aiPromptTokens += int64(sign * event.PromptTokens)
		flow.aiCompletionTokens += int64(sign * event.CompletionTokens)
		flow.aiCachedTokens += int64(sign * event.CachedTokens)
		flow.aiReasoningTokens += int64(sign * event.ReasoningTokens)
		flow.aiTotalTokens += int64(sign * event.TotalTokens)
	}
	if event.Estimated {
		flow.aiEstimatedCalls += sign * calls
		flow.aiEstimatedTokens += int64(sign * event.TotalTokens)
	}
	item := flow.aiModels[event.Model]
	if item == nil {
		item = &AIModelUsage{Model: event.Model}
		flow.aiModels[event.Model] = item
	}
	item.Calls += sign * calls
	if event.Reported {
		item.ReportedCalls += sign * calls
		if event.CachedTokens > 0 {
			item.CachedCalls += sign * calls
		}
		item.PromptTokens += int64(sign * event.PromptTokens)
		item.CompletionTokens += int64(sign * event.CompletionTokens)
		item.CachedTokens += int64(sign * event.CachedTokens)
		item.ReasoningTokens += int64(sign * event.ReasoningTokens)
		item.TotalTokens += int64(sign * event.TotalTokens)
	}
	if event.Estimated {
		item.EstimatedCalls += sign * calls
		item.EstimatedTokens += int64(sign * event.TotalTokens)
	}
}

func (m *Manager) AttachSession(flowID, chatSessionID, source string, observedAt time.Time) bool {
	if m == nil || flowID == "" || chatSessionID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return false
	}
	if _, exists := flow.sessions[chatSessionID]; exists {
		return false
	}
	now := observedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if source == "" {
		source = "observed"
	}
	flow.sessions[chatSessionID] = &sessionEntry{
		id:             chatSessionID,
		state:          StateCompleted,
		decision:       DecisionAllow,
		decisionSource: "default",
		decisionReason: "default allow",
		requestCount:   1,
		createdAt:      now,
		updatedAt:      now,
		transitions: []Transition{
			{State: StateNew, At: now},
			{State: StateInProgress, At: now},
			{State: StateCompleted, At: now},
		},
		decisions: []DecisionTransition{{
			Decision: DecisionAllow,
			Source:   "default",
			Reason:   "default allow; session identified by " + source,
			At:       now,
		}},
	}
	flow.updatedAt = now
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	return true
}

// ReassignSession merges a temporary or inferred session into the provider
// session once the real identifier is observed. This keeps one logical
// conversation from appearing as both a temporary flow session and its final
// provider session.
func (m *Manager) ReassignSession(flowID, fromSessionID, toSessionID string) bool {
	if m == nil {
		return false
	}
	flowID = strings.TrimSpace(flowID)
	fromSessionID = strings.TrimSpace(fromSessionID)
	toSessionID = strings.TrimSpace(toSessionID)
	if flowID == "" || fromSessionID == "" || toSessionID == "" || fromSessionID == toSessionID {
		return false
	}
	m.mu.Lock()
	flow := m.flows[flowID]
	if flow == nil {
		m.mu.Unlock()
		return false
	}
	source := flow.sessions[fromSessionID]
	if source == nil {
		m.mu.Unlock()
		return false
	}
	now := time.Now().UTC()
	target := flow.sessions[toSessionID]
	if target == nil {
		cloned := *source
		cloned.id = toSessionID
		cloned.transitions = append([]Transition(nil), source.transitions...)
		cloned.decisions = append([]DecisionTransition(nil), source.decisions...)
		target = &cloned
		flow.sessions[toSessionID] = target
	} else {
		sourceNewer := source.updatedAt.After(target.updatedAt)
		target.requestCount += source.requestCount
		target.requestBytes += source.requestBytes
		target.responseBytes += source.responseBytes
		target.errorCount += source.errorCount
		target.blockedCount += source.blockedCount
		target.activeRequests += source.activeRequests
		target.totalLatencyMS += source.totalLatencyMS
		if source.createdAt.Before(target.createdAt) || target.createdAt.IsZero() {
			target.createdAt = source.createdAt
		}
		if sourceNewer {
			target.updatedAt = source.updatedAt
			target.lastStatusCode = source.lastStatusCode
		}
		if source.latestPrompt != "" &&
			(sourceNewer || target.latestPrompt == "") {
			target.latestPrompt = source.latestPrompt
		}
		if source.latestResponse != "" &&
			(sourceNewer || target.latestResponse == "") {
			target.latestResponse = source.latestResponse
		}
		if source.streamMessages > target.streamMessages {
			target.streamMessages = source.streamMessages
		}
		if source.streamType != "" {
			target.streamType = source.streamType
		}
		if source.decision == DecisionBlock {
			target.decision = source.decision
			target.decisionSource = source.decisionSource
			target.decisionReason = source.decisionReason
		}
		target.transitions = append(target.transitions, source.transitions...)
		target.decisions = append(target.decisions, source.decisions...)
		if len(target.transitions) > maxHistoryEntries {
			target.transitions = append([]Transition(nil), target.transitions[len(target.transitions)-maxHistoryEntries:]...)
		}
		if len(target.decisions) > maxHistoryEntries {
			target.decisions = append([]DecisionTransition(nil), target.decisions[len(target.decisions)-maxHistoryEntries:]...)
		}
		if source.state != StateCompleted {
			target.state = source.state
		}
	}
	target.updatedAt = now
	delete(flow.sessions, fromSessionID)
	if m.sessionAliases[flowID] == nil {
		m.sessionAliases[flowID] = make(map[string]string)
	}
	m.sessionAliases[flowID][fromSessionID] = toSessionID
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	persistence := m.persistence
	m.mu.Unlock()
	if persistence != nil {
		_, _ = persistence.DeleteChatSessions(flowID, []string{fromSessionID})
	}
	return true
}

func (m *Manager) SetSessionStream(
	flowID string,
	chatSessionID string,
	streamType string,
	latestPrompt string,
	latestResponse string,
	streamMessages int,
) bool {
	if m == nil || flowID == "" || chatSessionID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return false
	}
	session := flow.sessions[chatSessionID]
	if session == nil {
		return false
	}
	streamType = strings.TrimSpace(streamType)
	latestPrompt = strings.TrimSpace(latestPrompt)
	latestResponse = strings.TrimSpace(latestResponse)
	if streamMessages < session.streamMessages {
		streamMessages = session.streamMessages
	}
	if session.streamType == streamType &&
		session.latestPrompt == latestPrompt &&
		session.latestResponse == latestResponse &&
		session.streamMessages == streamMessages {
		return false
	}
	session.streamType = streamType
	session.latestPrompt = latestPrompt
	session.latestResponse = latestResponse
	session.streamMessages = streamMessages
	session.updatedAt = time.Now().UTC()
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	return true
}

type RequestOutcome struct {
	StatusCode    int
	RequestBytes  int64
	ResponseBytes int64
	ElapsedMS     int64
	UpstreamError bool
}

func (m *Manager) RecordOutcome(flowID, chatSessionID string, outcome RequestOutcome) {
	if m == nil || flowID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return
	}
	now := time.Now().UTC()
	recordOutcome(&flow.requestBytes, &flow.responseBytes, &flow.errorCount, &flow.blockedCount,
		&flow.lastStatusCode, &flow.totalLatencyMS, outcome)
	flow.updatedAt = now
	m.bumpRevisionLocked()
	if chatSessionID == "" {
		m.persistFlowLocked(flow)
		return
	}
	session := flow.sessions[chatSessionID]
	if session == nil {
		m.persistFlowLocked(flow)
		return
	}
	recordOutcome(&session.requestBytes, &session.responseBytes, &session.errorCount, &session.blockedCount,
		&session.lastStatusCode, &session.totalLatencyMS, outcome)
	session.updatedAt = now
	m.persistFlowLocked(flow)
}

func recordOutcome(
	requestBytes, responseBytes *int64,
	errorCount, blockedCount, lastStatusCode *int,
	totalLatencyMS *int64,
	outcome RequestOutcome,
) {
	*requestBytes += outcome.RequestBytes
	*responseBytes += outcome.ResponseBytes
	*totalLatencyMS += outcome.ElapsedMS
	*lastStatusCode = outcome.StatusCode
	if outcome.UpstreamError || outcome.StatusCode == 0 || outcome.StatusCode >= 400 {
		(*errorCount)++
	}
	if outcome.StatusCode == 403 {
		(*blockedCount)++
	}
}

func (m *Manager) Conclude(
	flowID string,
	chatSessionID string,
	decision Decision,
	reason string,
	source string,
) (SessionView, error) {
	if m == nil {
		return SessionView{}, errors.New("flow manager is unavailable")
	}
	decision = Decision(strings.ToLower(strings.TrimSpace(string(decision))))
	if decision != DecisionAllow && decision != DecisionBlock {
		return SessionView{}, fmt.Errorf("unsupported decision %q", decision)
	}
	if source == "" {
		source = "external"
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	flow := m.flows[flowID]
	if flow == nil {
		return SessionView{}, fmt.Errorf("flow %q not found", flowID)
	}
	session := flow.sessions[chatSessionID]
	if session == nil {
		return SessionView{}, fmt.Errorf("chat session %q not found in flow %q", chatSessionID, flowID)
	}
	now := time.Now().UTC()
	session.decision = decision
	session.decisionSource = source
	session.decisionReason = reason
	session.updatedAt = now
	session.decisions = appendBoundedDecision(session.decisions, DecisionTransition{
		Decision: decision,
		Source:   source,
		Reason:   reason,
		At:       now,
	})
	flow.updatedAt = now
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	return sessionView(*session), nil
}

func (m *Manager) DeleteFlows(flowIDs []string) (int, error) {
	if m == nil || len(flowIDs) == 0 {
		return 0, nil
	}
	m.persistWriteMu.Lock()
	defer m.persistWriteMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	var existing []string
	for _, flowID := range flowIDs {
		flow := m.flows[flowID]
		if flow == nil {
			continue
		}
		if flow.activeRequests > 0 || len(flow.openNetworks) > 0 || flow.state != StateCompleted {
			return 0, fmt.Errorf("flow %q is active", flowID)
		}
		for _, session := range flow.sessions {
			if session.activeRequests > 0 {
				return 0, fmt.Errorf("flow %q has active chat sessions", flowID)
			}
		}
		existing = append(existing, flowID)
	}
	if len(existing) == 0 {
		return 0, nil
	}
	if m.persistence != nil {
		if _, err := m.persistence.DeleteFlows(existing); err != nil {
			m.persistenceError = err.Error()
			return 0, err
		}
		for _, flowID := range existing {
			delete(m.dirtyFlows, flowID)
		}
	}
	for _, flowID := range existing {
		delete(m.flows, flowID)
	}
	m.bumpRevisionLocked()
	return len(existing), nil
}

func (m *Manager) DeleteSessions(flowID string, chatSessionIDs []string) (int, error) {
	if m == nil || flowID == "" || len(chatSessionIDs) == 0 {
		return 0, nil
	}
	m.persistWriteMu.Lock()
	defer m.persistWriteMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	flow := m.flows[flowID]
	if flow == nil {
		return 0, nil
	}
	if flow.activeRequests > 0 {
		return 0, fmt.Errorf("flow %q is active", flowID)
	}
	var existing []string
	for _, sessionID := range chatSessionIDs {
		session := flow.sessions[sessionID]
		if session == nil {
			continue
		}
		if session.activeRequests > 0 {
			return 0, fmt.Errorf("chat session %q is active", sessionID)
		}
		existing = append(existing, sessionID)
	}
	if len(existing) == 0 {
		return 0, nil
	}
	if m.persistence != nil {
		if _, err := m.persistence.DeleteChatSessions(flowID, existing); err != nil {
			m.persistenceError = err.Error()
			return 0, err
		}
	}
	for _, sessionID := range existing {
		delete(flow.sessions, sessionID)
	}
	flow.updatedAt = time.Now().UTC()
	m.bumpRevisionLocked()
	m.persistFlowLocked(flow)
	return len(existing), nil
}

func (m *Manager) Restore(views []FlowView) {
	if m == nil {
		return
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flows = make(map[string]*flowEntry, len(views))
	for _, view := range views {
		recovered := false
		flow := &flowEntry{
			metadata: FlowMetadata{
				FlowID:      view.FlowID,
				TerminalID:  view.TerminalID,
				AppID:       view.AppID,
				TeamID:      view.TeamID,
				ProcessPath: view.ProcessPath,
			},
			state:                view.State,
			activeRequests:       view.ActiveRequests,
			requestCount:         view.RequestCount,
			conversationRequests: view.ConversationRequests,
			networkOnlyRequests:  view.NetworkOnlyRequests,
			requestBytes:         view.RequestBytes,
			responseBytes:        view.ResponseBytes,
			errorCount:           view.ErrorCount,
			blockedCount:         view.BlockedCount,
			lastStatusCode:       view.LastStatusCode,
			totalLatencyMS:       view.TotalLatencyMS,
			firstNetworkAt:       view.FirstNetworkAt,
			lastNetworkAt:        view.LastNetworkAt,
			createdAt:            view.CreatedAt,
			updatedAt:            view.UpdatedAt,
			transitions:          append([]Transition(nil), view.Transitions...),
			sessions:             make(map[string]*sessionEntry, len(view.Sessions)),
			networkIDs:           make(map[string]bool),
			openNetworks:         make(map[string]bool),
			protocols:            make(map[string]bool),
			targets:              make(map[string]bool),
			sniHosts:             make(map[string]bool),
			apiCounts:            make(map[apiEndpointKey]int),
			toolCalls:            make(map[string]*toolCallEntry),
			aiModels:             make(map[string]*AIModelUsage),
			aiUsageEventIndex:    make(map[string]int),
			userAgents:           make(map[string]int),
		}
		if view.AIUsage != nil {
			flow.aiUsageCalls = view.AIUsage.Calls
			flow.aiReportedCalls = view.AIUsage.ReportedCalls
			flow.aiCachedCalls = view.AIUsage.CachedCalls
			flow.aiPromptTokens = view.AIUsage.PromptTokens
			flow.aiCompletionTokens = view.AIUsage.CompletionTokens
			flow.aiCachedTokens = view.AIUsage.CachedTokens
			flow.aiReasoningTokens = view.AIUsage.ReasoningTokens
			flow.aiTotalTokens = view.AIUsage.TotalTokens
			flow.aiEstimatedCalls = view.AIUsage.EstimatedCalls
			flow.aiEstimatedTokens = view.AIUsage.EstimatedTokens
			for _, item := range view.AIUsage.Models {
				value := item
				flow.aiModels[item.Model] = &value
			}
		}
		for _, event := range view.AIUsageEvents {
			if strings.TrimSpace(event.ID) == "" {
				continue
			}
			if len(flow.aiUsageEvents) >= maxAIUsageEvents {
				break
			}
			flow.aiUsageEventIndex[event.ID] = len(flow.aiUsageEvents)
			flow.aiUsageEvents = append(flow.aiUsageEvents, event)
		}
		for _, id := range view.NetworkSessionIDs {
			flow.networkIDs[id] = true
		}
		for _, protocol := range view.Protocols {
			flow.protocols[protocol] = true
		}
		for _, target := range view.Targets {
			flow.targets[target] = true
		}
		for _, target := range view.SNIHosts {
			if flow.sniHosts == nil {
				flow.sniHosts = make(map[string]bool)
			}
			flow.sniHosts[target] = true
		}
		for _, endpoint := range view.APIs {
			if endpoint.Method == "" || endpoint.Host == "" || endpoint.Path == "" ||
				endpoint.Count <= 0 {
				continue
			}
			key := apiEndpointKey{
				Method: strings.ToUpper(endpoint.Method),
				Host:   endpoint.Host,
				Path:   endpoint.Path,
			}
			flow.apiCounts[key] = endpoint.Count
		}
		for _, event := range view.APICallEvents {
			if event.Method == "" || event.Host == "" || event.Path == "" {
				continue
			}
			if len(flow.apiCallEvents) >= maxAPIEventsPerFlow {
				break
			}
			event.Method = strings.ToUpper(strings.TrimSpace(event.Method))
			flow.apiCallEvents = append(flow.apiCallEvents, event)
		}
		for _, caller := range view.UserAgents {
			if strings.TrimSpace(caller.Value) == "" || caller.Count <= 0 {
				continue
			}
			flow.userAgents[caller.Value] = caller.Count
		}
		flow.browserRequests = view.BrowserRequests
		for _, toolCall := range view.ToolCalls {
			key := toolCallKey(toolCall.ChatSessionID, toolCall.CallID)
			if key == "" {
				continue
			}
			status := toolCall.Status
			flow.toolCalls[key] = &toolCallEntry{
				ChatSessionID: toolCall.ChatSessionID,
				CallID:        toolCall.CallID, Name: toolCall.Name,
				Requested: true, HasResult: status == "success" || status == "error",
				IsError: status == "error", ArgumentsBytes: toolCall.ArgumentsBytes,
				ResultBytes: toolCall.ResultBytes, UpdatedAt: toolCall.UpdatedAt,
			}
		}
		if flow.createdAt.IsZero() {
			flow.createdAt = now
		}
		if flow.activeRequests > 0 || view.OpenNetworkSessions > 0 {
			flow.activeRequests = 0
			setFlowState(flow, StateCompleted, now)
			recovered = true
		}
		for _, sessionView := range view.Sessions {
			session := &sessionEntry{
				id:             sessionView.ChatSessionID,
				streamType:     sessionView.StreamType,
				latestPrompt:   sessionView.LatestPrompt,
				latestResponse: sessionView.LatestResponse,
				streamMessages: sessionView.StreamMessages,
				state:          sessionView.State,
				decision:       sessionView.Decision,
				decisionSource: sessionView.DecisionSource,
				decisionReason: sessionView.DecisionReason,
				activeRequests: sessionView.ActiveRequests,
				requestCount:   sessionView.RequestCount,
				requestBytes:   sessionView.RequestBytes,
				responseBytes:  sessionView.ResponseBytes,
				errorCount:     sessionView.ErrorCount,
				blockedCount:   sessionView.BlockedCount,
				lastStatusCode: sessionView.LastStatusCode,
				totalLatencyMS: sessionView.TotalLatencyMS,
				createdAt:      sessionView.CreatedAt,
				updatedAt:      sessionView.UpdatedAt,
				transitions:    append([]Transition(nil), sessionView.Transitions...),
				decisions:      append([]DecisionTransition(nil), sessionView.DecisionHistory...),
			}
			if session.activeRequests > 0 {
				session.activeRequests = 0
				setSessionState(session, StateCompleted, now)
				recovered = true
			}
			flow.sessions[session.id] = session
		}
		m.flows[flow.metadata.FlowID] = flow
		if recovered {
			m.persistFlowLocked(flow)
		}
	}
	m.bumpRevisionLocked()
}

func (m *Manager) persistFlowLocked(flow *flowEntry) {
	if m.persistence == nil || flow == nil {
		return
	}
	m.dirtyFlows[flow.metadata.FlowID] = true
	m.signalPersistenceLocked()
}

func (m *Manager) Flows() []FlowView {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]FlowView, 0, len(m.flows))
	for _, flow := range m.flows {
		result = append(result, buildFlowView(*flow, true))
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].FlowID < result[j].FlowID
	})
	return result
}

// Summaries returns lightweight Flow views for list and aggregate APIs.
// Per-flow transition and decision histories remain available through Flow.
func (m *Manager) Summaries() []FlowView {
	result, _ := m.SummarySnapshot()
	return result
}

// SummarySnapshot returns lightweight Flow views and the revision they were
// built from. Derived Web aggregates can be cached against this revision.
func (m *Manager) SummarySnapshot() ([]FlowView, uint64) {
	if m == nil {
		return nil, 0
	}
	m.mu.RLock()
	if m.summariesCache != nil && m.summariesRevision == m.revision {
		result := append([]FlowView(nil), m.summariesCache...)
		revision := m.revision
		m.mu.RUnlock()
		return result, revision
	}
	revision := m.revision
	result := make([]FlowView, 0, len(m.flows))
	for _, flow := range m.flows {
		result = append(result, buildFlowViewWithEvidence(*flow, false, false))
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].FlowID < result[j].FlowID
	})
	m.mu.RUnlock()
	m.mu.Lock()
	if m.revision == revision {
		m.summariesCache = result
		m.summariesRevision = revision
	}
	m.mu.Unlock()
	return append([]FlowView(nil), result...), revision
}

// BehaviorSummaries returns the lightweight flow view plus the bounded API
// timeline needed for network behaviour analysis. Generic list and control
// endpoints should keep using Summaries so they do not serialize timelines.
func (m *Manager) BehaviorSummaries() []FlowView {
	result, _ := m.BehaviorSnapshot()
	return result
}

// BehaviorSnapshot returns the cached behavior summaries together with the
// revision that produced them. A caller can compare the revision after a
// second read to determine whether a derived snapshot is still current.
func (m *Manager) BehaviorSnapshot() ([]FlowView, uint64) {
	if m == nil {
		return nil, 0
	}
	m.mu.RLock()
	if m.behaviorCache != nil && m.behaviorRevision == m.revision {
		result := append([]FlowView(nil), m.behaviorCache...)
		revision := m.revision
		m.mu.RUnlock()
		return result, revision
	}
	revision := m.revision
	result := make([]FlowView, 0, len(m.flows))
	for _, flow := range m.flows {
		result = append(result, buildFlowViewWithEvidence(*flow, false, true))
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].FlowID < result[j].FlowID
	})
	m.mu.RUnlock()
	m.mu.Lock()
	if m.revision == revision {
		m.behaviorCache = result
		m.behaviorRevision = revision
	}
	m.mu.Unlock()
	return append([]FlowView(nil), result...), revision
}

func (m *Manager) Stats() AggregateStats {
	if m == nil {
		return AggregateStats{}
	}
	m.mu.RLock()
	if m.statsRevision == m.revision {
		stats := m.statsCache
		m.mu.RUnlock()
		return stats
	}
	revision := m.revision
	stats := AggregateStats{FlowCount: len(m.flows)}
	sessions := make(map[string]bool)
	blocked := make(map[string]bool)
	for _, flow := range m.flows {
		if flow.state != StateCompleted {
			stats.ActiveFlows++
		}
		stats.RequestCount += flow.requestCount
		stats.RequestBytes += flow.requestBytes
		stats.ResponseBytes += flow.responseBytes
		stats.ErrorCount += flow.errorCount
		stats.TotalLatencyMS += flow.totalLatencyMS
		stats.NetworkCount += len(flow.networkIDs)
		stats.OpenNetworkCount += len(flow.openNetworks)
		for sessionID, session := range flow.sessions {
			sessions[sessionID] = true
			if session.decision == DecisionBlock {
				blocked[sessionID] = true
			}
		}
	}
	stats.SessionCount = len(sessions)
	stats.BlockedSessions = len(blocked)
	m.mu.RUnlock()
	m.mu.Lock()
	if m.revision == revision {
		m.statsCache = stats
		m.statsRevision = revision
	}
	m.mu.Unlock()
	return stats
}

func (m *Manager) Flow(flowID string) (FlowView, bool) {
	if m == nil {
		return FlowView{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	flow, ok := m.flows[flowID]
	if !ok {
		return FlowView{}, false
	}
	return buildFlowView(*flow, true), true
}

func setFlowState(flow *flowEntry, state State, now time.Time) {
	if flow.state == state {
		return
	}
	flow.state = state
	flow.transitions = appendBoundedTransition(flow.transitions, Transition{State: state, At: now})
}

func setSessionState(session *sessionEntry, state State, now time.Time) {
	if session.state == state {
		return
	}
	session.state = state
	session.transitions = appendBoundedTransition(session.transitions, Transition{State: state, At: now})
}

func appendBoundedTransition(history []Transition, transition Transition) []Transition {
	if len(history) >= maxHistoryEntries {
		copy(history, history[len(history)-maxHistoryEntries+1:])
		history = history[:maxHistoryEntries-1]
	}
	return append(history, transition)
}

func appendBoundedDecision(history []DecisionTransition, transition DecisionTransition) []DecisionTransition {
	if len(history) >= maxHistoryEntries {
		copy(history, history[len(history)-maxHistoryEntries+1:])
		history = history[:maxHistoryEntries-1]
	}
	return append(history, transition)
}

func flowView(flow flowEntry) FlowView {
	return buildFlowView(flow, true)
}

func buildFlowView(flow flowEntry, includeHistory bool) FlowView {
	return buildFlowViewWithEvidence(flow, includeHistory, true)
}

func buildFlowViewWithEvidence(flow flowEntry, includeHistory, includeEvents bool) FlowView {
	sessions := make([]SessionView, 0, len(flow.sessions))
	for _, session := range flow.sessions {
		if includeHistory {
			sessions = append(sessions, sessionView(*session))
		} else {
			sessions = append(sessions, sessionSummaryView(*session))
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].ChatSessionID < sessions[j].ChatSessionID
	})
	var transitions []Transition
	if includeHistory {
		transitions = append([]Transition(nil), flow.transitions...)
	}
	view := FlowView{
		FlowID:               flow.metadata.FlowID,
		TerminalID:           flow.metadata.TerminalID,
		AppID:                flow.metadata.AppID,
		TeamID:               flow.metadata.TeamID,
		ProcessPath:          flow.metadata.ProcessPath,
		State:                flow.state,
		ActiveRequests:       flow.activeRequests,
		RequestCount:         flow.requestCount,
		ConversationRequests: flow.conversationRequests,
		NetworkOnlyRequests:  flow.networkOnlyRequests,
		RequestBytes:         flow.requestBytes,
		ResponseBytes:        flow.responseBytes,
		ErrorCount:           flow.errorCount,
		BlockedCount:         flow.blockedCount,
		LastStatusCode:       flow.lastStatusCode,
		TotalLatencyMS:       flow.totalLatencyMS,
		AverageLatencyMS:     averageLatency(flow.totalLatencyMS, flow.requestCount),
		NetworkSessionCount:  len(flow.networkIDs),
		OpenNetworkSessions:  len(flow.openNetworks),
		NetworkSessionIDs:    sortedKeys(flow.networkIDs),
		Protocols:            sortedKeys(flow.protocols),
		Targets:              sortedKeys(flow.targets),
		SNIHosts:             sortedKeys(flow.sniHosts),
		APIs:                 apiEndpointViews(flow.apiCounts),
		UserAgents:           callerLabelViews(flow.userAgents),
		BrowserRequests:      flow.browserRequests,
		ToolCalls:            toolCallViews(flow.toolCalls),
		AIUsage:              aiUsageSummary(&flow),
		NetworkState:         networkState(&flow),
		FirstNetworkAt:       flow.firstNetworkAt,
		LastNetworkAt:        flow.lastNetworkAt,
		CreatedAt:            flow.createdAt,
		UpdatedAt:            flow.updatedAt,
		Transitions:          transitions,
		Sessions:             sessions,
	}
	if includeEvents {
		view.APICallEvents = append([]APIEndpointEvent(nil), flow.apiCallEvents...)
		view.AIUsageEvents = append([]AIUsageEvent(nil), flow.aiUsageEvents...)
	}
	return view
}

func sessionSummaryView(session sessionEntry) SessionView {
	return SessionView{
		ChatSessionID:    session.id,
		StreamType:       session.streamType,
		LatestPrompt:     session.latestPrompt,
		LatestResponse:   session.latestResponse,
		StreamMessages:   session.streamMessages,
		State:            session.state,
		Decision:         session.decision,
		DecisionSource:   session.decisionSource,
		DecisionReason:   session.decisionReason,
		ActiveRequests:   session.activeRequests,
		RequestCount:     session.requestCount,
		RequestBytes:     session.requestBytes,
		ResponseBytes:    session.responseBytes,
		ErrorCount:       session.errorCount,
		BlockedCount:     session.blockedCount,
		LastStatusCode:   session.lastStatusCode,
		TotalLatencyMS:   session.totalLatencyMS,
		AverageLatencyMS: averageLatency(session.totalLatencyMS, session.requestCount),
		CreatedAt:        session.createdAt,
		UpdatedAt:        session.updatedAt,
	}
}

func sessionView(session sessionEntry) SessionView {
	return SessionView{
		ChatSessionID:    session.id,
		StreamType:       session.streamType,
		LatestPrompt:     session.latestPrompt,
		LatestResponse:   session.latestResponse,
		StreamMessages:   session.streamMessages,
		State:            session.state,
		Decision:         session.decision,
		DecisionSource:   session.decisionSource,
		DecisionReason:   session.decisionReason,
		ActiveRequests:   session.activeRequests,
		RequestCount:     session.requestCount,
		RequestBytes:     session.requestBytes,
		ResponseBytes:    session.responseBytes,
		ErrorCount:       session.errorCount,
		BlockedCount:     session.blockedCount,
		LastStatusCode:   session.lastStatusCode,
		TotalLatencyMS:   session.totalLatencyMS,
		AverageLatencyMS: averageLatency(session.totalLatencyMS, session.requestCount),
		CreatedAt:        session.createdAt,
		UpdatedAt:        session.updatedAt,
		Transitions:      append([]Transition(nil), session.transitions...),
		DecisionHistory:  append([]DecisionTransition(nil), session.decisions...),
	}
}

func averageLatency(totalMS int64, requestCount int) float64 {
	if requestCount == 0 {
		return 0
	}
	return float64(totalMS) / float64(requestCount)
}

func ensureFlowNetworkMaps(flow *flowEntry) {
	if flow.networkIDs == nil {
		flow.networkIDs = make(map[string]bool)
	}
	if flow.openNetworks == nil {
		flow.openNetworks = make(map[string]bool)
	}
	if flow.protocols == nil {
		flow.protocols = make(map[string]bool)
	}
	if flow.targets == nil {
		flow.targets = make(map[string]bool)
	}
	if flow.apiCounts == nil {
		flow.apiCounts = make(map[apiEndpointKey]int)
	}
	if flow.userAgents == nil {
		flow.userAgents = make(map[string]int)
	}
	if flow.toolCalls == nil {
		flow.toolCalls = make(map[string]*toolCallEntry)
	}
	if flow.aiModels == nil {
		flow.aiModels = make(map[string]*AIModelUsage)
	}
	if flow.aiUsageEventIndex == nil {
		flow.aiUsageEventIndex = make(map[string]int)
	}
}

func recordFlowAPI(flow *flowEntry, metadata FlowMetadata) {
	method := strings.ToUpper(strings.TrimSpace(metadata.Method))
	host := strings.TrimSpace(metadata.Host)
	path := strings.TrimSpace(metadata.Path)
	if flow == nil || method == "" || method == http.MethodConnect ||
		host == "" || path == "" {
		return
	}
	if flow.apiCounts == nil {
		flow.apiCounts = make(map[apiEndpointKey]int)
	}
	key := apiEndpointKey{Method: method, Host: host, Path: path}
	if _, exists := flow.apiCounts[key]; !exists &&
		len(flow.apiCounts) >= maxAPIsPerFlow {
		return
	}
	flow.apiCounts[key]++
	userAgent := strings.TrimSpace(metadata.UserAgent)
	if len(userAgent) > maxUserAgentLength {
		userAgent = userAgent[:maxUserAgentLength]
	}
	if userAgent != "" && (flow.userAgents[userAgent] > 0 || len(flow.userAgents) < maxUserAgentsPerFlow) {
		flow.userAgents[userAgent]++
	}
	if isBrowserUserAgent(userAgent) {
		flow.browserRequests++
	}
	if len(flow.apiCallEvents) >= maxAPIEventsPerFlow {
		copy(flow.apiCallEvents, flow.apiCallEvents[len(flow.apiCallEvents)-maxAPIEventsPerFlow+1:])
		flow.apiCallEvents = flow.apiCallEvents[:maxAPIEventsPerFlow-1]
	}
	flow.apiCallEvents = append(flow.apiCallEvents, APIEndpointEvent{
		At: time.Now().UTC(), Method: method, Host: host, Path: path,
		UserAgent: userAgent,
	})
}

func apiEndpointViews(counts map[apiEndpointKey]int) []APIEndpointSummary {
	if len(counts) == 0 {
		return nil
	}
	result := make([]APIEndpointSummary, 0, len(counts))
	for key, count := range counts {
		result = append(result, APIEndpointSummary{
			Method: key.Method,
			Host:   key.Host,
			Path:   key.Path,
			Count:  count,
		})
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].Count != result[right].Count {
			return result[left].Count > result[right].Count
		}
		if result[left].Host != result[right].Host {
			return result[left].Host < result[right].Host
		}
		if result[left].Path != result[right].Path {
			return result[left].Path < result[right].Path
		}
		return result[left].Method < result[right].Method
	})
	return result
}

func callerLabelViews(counts map[string]int) []CallerLabel {
	if len(counts) == 0 {
		return nil
	}
	result := make([]CallerLabel, 0, len(counts))
	for value, count := range counts {
		result = append(result, CallerLabel{Value: value, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count != result[j].Count {
			return result[i].Count > result[j].Count
		}
		return result[i].Value < result[j].Value
	})
	return result
}

var browserUserAgent = regexp.MustCompile(`(?i)^Mozilla/5\.0 \(`)
var automationUserAgent = regexp.MustCompile(`(?i)bot\b|crawler|spider|headless|python|curl|node|axios|okhttp|go-http`)

func isBrowserUserAgent(value string) bool {
	return browserUserAgent.MatchString(strings.TrimSpace(value)) &&
		!automationUserAgent.MatchString(strings.TrimSpace(value))
}

func toolCallKey(chatSessionID, callID string) string {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return ""
	}
	return strings.TrimSpace(chatSessionID) + "\x00" + callID
}

func aiUsageSummary(flow *flowEntry) *AIUsageSummary {
	if flow == nil || flow.aiUsageCalls == 0 {
		return nil
	}
	models := make([]AIModelUsage, 0, len(flow.aiModels))
	for _, item := range flow.aiModels {
		if item != nil {
			models = append(models, *item)
		}
	}
	sort.Slice(models, func(i, j int) bool {
		if models[i].TotalTokens == models[j].TotalTokens {
			return models[i].Calls > models[j].Calls
		}
		return models[i].TotalTokens > models[j].TotalTokens
	})
	return &AIUsageSummary{
		Calls: flow.aiUsageCalls, ReportedCalls: flow.aiReportedCalls,
		CachedCalls: flow.aiCachedCalls, PromptTokens: flow.aiPromptTokens,
		CompletionTokens: flow.aiCompletionTokens, CachedTokens: flow.aiCachedTokens,
		ReasoningTokens: flow.aiReasoningTokens, TotalTokens: flow.aiTotalTokens,
		EstimatedCalls: flow.aiEstimatedCalls, EstimatedTokens: flow.aiEstimatedTokens,
		Models: models,
	}
}

func toolCallViews(entries map[string]*toolCallEntry) []ToolCallSummary {
	if len(entries) == 0 {
		return nil
	}
	result := make([]ToolCallSummary, 0, len(entries))
	for _, entry := range entries {
		if entry == nil || !entry.Requested {
			continue
		}
		status := "pending"
		if entry.HasResult {
			status = "success"
			if entry.IsError {
				status = "error"
			}
		}
		result = append(result, ToolCallSummary{
			ChatSessionID:  entry.ChatSessionID,
			CallID:         entry.CallID,
			Name:           entry.Name,
			Status:         status,
			ArgumentsBytes: entry.ArgumentsBytes,
			ResultBytes:    entry.ResultBytes,
			UpdatedAt:      entry.UpdatedAt,
		})
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].UpdatedAt.After(result[right].UpdatedAt)
	})
	return result
}

func sortedKeys(values map[string]bool) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func networkState(flow *flowEntry) string {
	if len(flow.openNetworks) > 0 {
		return "open"
	}
	if len(flow.networkIDs) > 0 {
		return "closed"
	}
	return ""
}
