// Package sessionstate defines the durable state shared by gateway request
// capture and sandbox tool-pair projection.
package sessionstate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/securityaudit"
)

const (
	DefaultRetentionDays             = 3
	DefaultRetention                 = DefaultRetentionDays * 24 * time.Hour
	PendingWait                      = 30 * time.Minute
	DefaultHistoricalImportThreshold = 20
)

type ResponseState struct {
	Identity string `json:"identity"`
	Content  string `json:"content"`
}

type PendingToolCall struct {
	SessionID       string                `json:"session_id"`
	CallID          string                `json:"call_id"`
	ToolName        string                `json:"tool_name"`
	CallExchangeID  string                `json:"call_exchange_id"`
	FlowID          string                `json:"flow_id,omitempty"`
	TerminalID      string                `json:"terminal_id,omitempty"`
	AppID           string                `json:"app_id,omitempty"`
	AgentType       string                `json:"agent_type,omitempty"`
	Domain          string                `json:"domain,omitempty"`
	Arguments       string                `json:"arguments,omitempty"`
	ArgumentsHash   string                `json:"arguments_hash"`
	CallSequence    int                   `json:"call_sequence"`
	Message         securityaudit.Message `json:"message"`
	FirstSeenAt     time.Time             `json:"first_seen_at"`
	LastSeenAt      time.Time             `json:"last_seen_at"`
	WaitDeadline    time.Time             `json:"wait_deadline"`
	ContentVersion  int                   `json:"content_version"`
	NormalizationID string                `json:"normalization_version"`
}

type ToolPair struct {
	SessionID        string    `json:"session_id"`
	CallID           string    `json:"call_id"`
	TurnID           string    `json:"turn_id"`
	CallExchangeID   string    `json:"call_exchange_id"`
	ResultExchangeID string    `json:"result_exchange_id,omitempty"`
	FlowID           string    `json:"flow_id,omitempty"`
	TerminalID       string    `json:"terminal_id,omitempty"`
	AppID            string    `json:"app_id,omitempty"`
	AgentType        string    `json:"agent_type,omitempty"`
	Domain           string    `json:"domain,omitempty"`
	ToolName         string    `json:"tool_name"`
	Arguments        string    `json:"arguments,omitempty"`
	Result           string    `json:"result,omitempty"`
	ResultStatus     string    `json:"result_status,omitempty"`
	PairStatus       string    `json:"pair_status"`
	PairReason       string    `json:"pair_reason,omitempty"`
	Origin           string    `json:"origin"`
	ArgumentsHash    string    `json:"arguments_hash"`
	ResultHash       string    `json:"result_hash,omitempty"`
	ContentVersion   int       `json:"content_version"`
	Sequence         int       `json:"sequence"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	LastSeenAt       time.Time `json:"last_seen_at"`
	ResultReceived   time.Time `json:"result_received_at,omitempty"`
	WaitDeadline     time.Time `json:"wait_deadline,omitempty"`
}

type TriggerEvent struct {
	Type           string    `json:"type"`
	SessionID      string    `json:"session_id"`
	TurnID         string    `json:"turn_id,omitempty"`
	ExchangeID     string    `json:"exchange_id,omitempty"`
	IdempotencyKey string    `json:"idempotency_key"`
	Priority       int       `json:"priority"`
	AvailableAt    time.Time `json:"available_at"`
	ImmediateDone  bool      `json:"-"`
}

type Snapshot struct {
	SessionID               string                  `json:"session_id"`
	FlowID                  string                  `json:"flow_id,omitempty"`
	TerminalID              string                  `json:"terminal_id,omitempty"`
	AppID                   string                  `json:"app_id,omitempty"`
	AgentType               string                  `json:"agent_type,omitempty"`
	Domain                  string                  `json:"domain,omitempty"`
	ConversationVersion     int64                   `json:"conversation_version"`
	LastRequestHash         string                  `json:"last_request_hash"`
	LastRequestFingerprints []string                `json:"last_request_fingerprints"`
	LastRequestMessages     []securityaudit.Message `json:"last_request_messages"`
	LastResponseKey         string                  `json:"last_response_key,omitempty"`
	LastResponseHash        string                  `json:"last_response_hash"`
	LastResponseStates      []ResponseState         `json:"last_response_states"`
	LastResponseMessages    []securityaudit.Message `json:"last_response_messages"`
	LastExchangeID          string                  `json:"last_exchange_id,omitempty"`
	Pending                 []PendingToolCall       `json:"pending_tool_calls"`
	Pairs                   []ToolPair              `json:"tool_pairs"`
	ChangedPairs            []ToolPair              `json:"changed_pairs,omitempty"`
	Events                  []TriggerEvent          `json:"trigger_events,omitempty"`
	InitialImport           bool                    `json:"initial_import"`
	FirstSeenAt             time.Time               `json:"first_seen_at"`
	LastSeenAt              time.Time               `json:"last_seen_at"`
	ExpiresAt               time.Time               `json:"expires_at"`
}

type CleanupResult struct {
	Candidates          int `json:"candidates"`
	ExpiredWithPending  int `json:"expired_with_pending"`
	DeletedStates       int `json:"deleted_states"`
	DeletedPendingCalls int `json:"deleted_pending_calls"`
}

type Repository interface {
	LoadSecuritySessionState(context.Context, string) (Snapshot, bool, error)
	SaveSecuritySessionState(context.Context, Snapshot) error
	CleanupSecuritySessionState(context.Context, time.Time, time.Duration) (CleanupResult, error)
}

// MessageFingerprint is stable across retries and ignores transport-only
// fields. It intentionally includes enough role/event/tool identity to keep
// repeated text in independent model calls distinct.
func MessageFingerprint(message securityaudit.Message) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		message.Role, message.Event, message.ToolUseID, message.ToolName,
		message.Content,
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func MessageFingerprints(messages []securityaudit.Message) []string {
	result := make([]string, 0, len(messages))
	for _, message := range messages {
		result = append(result, MessageFingerprint(message))
	}
	return result
}

func ContentHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func EqualFingerprints(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func CommonFingerprintPrefix(left, right []string) int {
	limit := min(len(left), len(right))
	for index := 0; index < limit; index++ {
		if left[index] != right[index] {
			return index
		}
	}
	return limit
}

func ResponseStates(messages []securityaudit.Message) []ResponseState {
	result := make([]ResponseState, 0, len(messages))
	for _, message := range messages {
		result = append(result, ResponseState{
			Identity: MessageFingerprint(message),
			Content:  message.Role + "\x00" + message.Event + "\x00" + message.Content,
		})
	}
	return result
}

func EqualResponseStates(left, right []ResponseState) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// Observe folds a complete request/response exchange into existing state.
// Pairing is exact and scoped by session plus provider call ID.
func Observe(
	previous Snapshot,
	request, response []securityaudit.Message,
	exchangeID string,
	now time.Time,
) Snapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	next := previous
	next.InitialImport = previous.FirstSeenAt.IsZero() &&
		len(previous.Pairs) == 0 && len(previous.Pending) == 0
	if next.FirstSeenAt.IsZero() {
		next.FirstSeenAt = now
	}
	next.LastSeenAt = now
	next.ExpiresAt = now.Add(DefaultRetention)
	next.LastExchangeID = firstNonEmpty(exchangeID, next.LastExchangeID)
	next.LastRequestFingerprints = MessageFingerprints(request)
	next.LastRequestMessages = cloneMessages(request)
	next.LastResponseKey = firstNonEmpty(exchangeID, next.LastResponseKey)
	next.LastResponseStates = ResponseStates(response)
	next.LastResponseMessages = cloneMessages(response)
	next.LastRequestHash = hashMessages(next.LastRequestFingerprints)
	next.LastResponseHash = hashResponseStates(next.LastResponseStates)

	pending := make(map[string]PendingToolCall, len(next.Pending))
	for _, call := range next.Pending {
		if strings.TrimSpace(call.CallID) != "" {
			pending[pairKey(call.SessionID, call.CallID)] = call
		}
	}
	pairs := make(map[string]ToolPair, len(next.Pairs))
	for _, pair := range next.Pairs {
		if strings.TrimSpace(pair.CallID) != "" {
			pairs[pairKey(pair.SessionID, pair.CallID)] = pair
		}
	}

	type event struct {
		message    securityaudit.Message
		exchangeID string
		sequence   int
	}
	events := make([]event, 0, len(request)+len(response))
	for index, message := range request {
		events = append(events, event{message: message, exchangeID: exchangeID, sequence: index})
	}
	for index, message := range response {
		events = append(events, event{
			message: message, exchangeID: firstNonEmpty(message.ExchangeID, exchangeID),
			sequence: len(request) + index,
		})
	}

	calls := make(map[string]event)
	results := make(map[string]event)
	for _, item := range events {
		if strings.TrimSpace(item.message.ToolUseID) == "" {
			continue
		}
		key := pairKey(next.SessionID, item.message.ToolUseID)
		switch normalizeEvent(item.message.Event) {
		case "call":
			calls[key] = item
		case "result":
			results[key] = item
		}
	}

	changed := make(map[string]ToolPair)
	contentUpdatedTurns := make(map[string]bool)
	for key, item := range calls {
		message := item.message
		argumentsHash := ContentHash(message.Content)
		existingPair, hasPair := pairs[key]
		if hasPair && existingPair.ArgumentsHash == argumentsHash {
			continue
		}
		if hasPair && existingPair.PairStatus == "orphan" && existingPair.ResultHash != "" {
			pair := completePair(
				next, existingPair, message,
				securityaudit.Message{
					Role: "tool", Event: "tool_result",
					ToolUseID: existingPair.CallID, Content: existingPair.Result,
					ExchangeID: existingPair.ResultExchangeID,
				},
				item.exchangeID, existingPair.ResultExchangeID, argumentsHash,
				max(1, existingPair.ContentVersion+1), existingPair.FirstSeenAt, now,
			)
			pair.Origin = "payload_repair"
			pairs[key] = pair
			changed[key] = pair
			delete(pending, key)
			continue
		}
		version := 1
		firstSeen := now
		if hasPair {
			version = existingPair.ContentVersion
			firstSeen = existingPair.FirstSeenAt
			if existingPair.PairStatus == "paired" && existingPair.ArgumentsHash != argumentsHash {
				version++
				contentUpdatedTurns[existingPair.TurnID] = true
			}
		}
		if existing, ok := pending[key]; ok {
			version = max(version, existing.ContentVersion)
			firstSeen = existing.FirstSeenAt
			if result, resultFound := results[key]; resultFound {
				callMessage := existing.Message
				callMessage.ExchangeID = firstNonEmpty(
					callMessage.ExchangeID, existing.CallExchangeID,
				)
				pair := completePair(
					next, existingPair, callMessage, result.message,
					existing.CallExchangeID, result.exchangeID, existing.ArgumentsHash,
					version+1, firstSeen, now,
				)
				pair.ToolName = firstNonEmpty(pair.ToolName, existing.ToolName)
				pairs[key] = pair
				changed[key] = pair
				delete(pending, key)
				continue
			}
		}
		if result, ok := results[key]; ok {
			pair := completePair(
				next, existingPair, message, result.message, item.exchangeID,
				result.exchangeID, argumentsHash, version+1, firstSeen, now,
			)
			pairs[key] = pair
			changed[key] = pair
			delete(pending, key)
			continue
		}
		pending[key] = PendingToolCall{
			SessionID: next.SessionID, CallID: message.ToolUseID,
			ToolName: message.ToolName, CallExchangeID: firstNonEmpty(item.exchangeID, exchangeID),
			FlowID: next.FlowID, TerminalID: next.TerminalID, AppID: next.AppID,
			AgentType: next.AgentType, Domain: next.Domain, Arguments: message.Content,
			ArgumentsHash: argumentsHash, CallSequence: item.sequence, Message: message,
			FirstSeenAt: firstSeen, LastSeenAt: now, WaitDeadline: firstSeen.Add(PendingWait),
			ContentVersion: max(1, version),
		}
	}

	for key, item := range results {
		if _, changedPair := changed[key]; changedPair {
			continue
		}
		call, hasCall := pending[key]
		pair, hasPair := pairs[key]
		if hasPair && pair.PairStatus == "paired" && pair.ResultHash == ContentHash(item.message.Content) {
			continue
		}
		if hasCall {
			version := max(1, call.ContentVersion+1)
			completed := completePair(
				next, pair, call.Message, item.message, call.CallExchangeID,
				item.exchangeID, call.ArgumentsHash, version, call.FirstSeenAt, now,
			)
			completed.ToolName = firstNonEmpty(completed.ToolName, call.ToolName)
			pairs[key] = completed
			changed[key] = completed
			delete(pending, key)
			continue
		}
		if hasPair && pair.CallExchangeID != "" {
			if pair.PairStatus == "paired" &&
				pair.ResultHash != ContentHash(item.message.Content) {
				contentUpdatedTurns[pair.TurnID] = true
			}
			version := max(1, pair.ContentVersion+1)
			pair.Result = item.message.Content
			pair.ResultExchangeID = item.exchangeID
			pair.ResultHash = ContentHash(item.message.Content)
			pair.ResultStatus = ResultStatus(item.message.Content)
			pair.PairStatus = "paired"
			pair.PairReason = ""
			pair.Origin = "cross_exchange"
			pair.ContentVersion = version
			pair.ResultReceived = now
			pair.LastSeenAt = now
			pairs[key] = pair
			changed[key] = pair
			continue
		}
		if hasPair && pair.PairStatus == "orphan" && pair.ResultHash == ContentHash(item.message.Content) {
			continue
		}
		version := 1
		if hasPair {
			version = max(version, pair.ContentVersion+1)
		}
		orphan := ToolPair{
			SessionID: next.SessionID, CallID: item.message.ToolUseID,
			ResultExchangeID: item.exchangeID, FlowID: next.FlowID,
			TerminalID: next.TerminalID, AppID: next.AppID, AgentType: next.AgentType,
			Domain: next.Domain, ToolName: item.message.ToolName,
			Result: item.message.Content, ResultStatus: ResultStatus(item.message.Content),
			PairStatus: "orphan", PairReason: "result_only",
			Origin: "provider", ResultHash: ContentHash(item.message.Content),
			ContentVersion: version, Sequence: item.sequence, FirstSeenAt: now,
			LastSeenAt: now, ResultReceived: now,
		}
		pairs[key] = orphan
		changed[key] = orphan
	}

	// A prior pending call remains collecting until its exact result arrives.
	next.Pending = make([]PendingToolCall, 0, len(pending))
	for _, call := range pending {
		call.LastSeenAt = now
		next.Pending = append(next.Pending, call)
	}
	sort.Slice(next.Pending, func(i, j int) bool {
		if next.Pending[i].CallExchangeID != next.Pending[j].CallExchangeID {
			return next.Pending[i].CallExchangeID < next.Pending[j].CallExchangeID
		}
		return next.Pending[i].CallID < next.Pending[j].CallID
	})
	next.Pairs = make([]ToolPair, 0, len(pairs))
	for _, pair := range pairs {
		next.Pairs = append(next.Pairs, pair)
	}
	sort.Slice(next.Pairs, func(i, j int) bool {
		if next.Pairs[i].TurnID != next.Pairs[j].TurnID {
			return next.Pairs[i].TurnID < next.Pairs[j].TurnID
		}
		return next.Pairs[i].CallID < next.Pairs[j].CallID
	})
	next.ChangedPairs = make([]ToolPair, 0, len(changed))
	for _, pair := range changed {
		next.ChangedPairs = append(next.ChangedPairs, pair)
	}
	sort.Slice(next.ChangedPairs, func(i, j int) bool {
		if next.ChangedPairs[i].TurnID != next.ChangedPairs[j].TurnID {
			return next.ChangedPairs[i].TurnID < next.ChangedPairs[j].TurnID
		}
		return next.ChangedPairs[i].CallID < next.ChangedPairs[j].CallID
	})
	if next.InitialImport && len(next.ChangedPairs) > DefaultHistoricalImportThreshold {
		for index := range next.ChangedPairs {
			next.ChangedPairs[index].Origin = "historical_import"
		}
		for index := range next.Pairs {
			if next.Pairs[index].Origin == "same_exchange" ||
				next.Pairs[index].Origin == "cross_exchange" {
				next.Pairs[index].Origin = "historical_import"
			}
		}
	}
	next.Events = triggerEvents(next, now)
	if strings.TrimSpace(exchangeID) != "" {
		next.Events = append(next.Events, TriggerEvent{
			Type: "model_exchange_completed", SessionID: next.SessionID,
			ExchangeID: exchangeID, Priority: 90, AvailableAt: now,
			IdempotencyKey: "model_exchange:" + next.SessionID + ":" + exchangeID,
			ImmediateDone:  true,
		})
	}
	for turnID := range contentUpdatedTurns {
		if turnID == "" {
			continue
		}
		version := 0
		for _, pair := range next.Pairs {
			if pair.TurnID == turnID {
				version = max(version, pair.ContentVersion)
			}
		}
		next.Events = append(next.Events, TriggerEvent{
			Type: "turn_content_updated", SessionID: next.SessionID,
			TurnID: turnID, Priority: 80, AvailableAt: now,
			IdempotencyKey: "turn_content:" + next.SessionID + ":" +
				turnID + ":" + strconv.Itoa(version),
		})
	}
	sort.Slice(next.Events, func(i, j int) bool {
		if next.Events[i].Priority != next.Events[j].Priority {
			return next.Events[i].Priority > next.Events[j].Priority
		}
		return next.Events[i].IdempotencyKey < next.Events[j].IdempotencyKey
	})
	return next
}

func completePair(
	snapshot Snapshot,
	existing ToolPair,
	call, result securityaudit.Message,
	callExchangeID, resultExchangeID, argumentsHash string,
	version int,
	firstSeen, now time.Time,
) ToolPair {
	if firstSeen.IsZero() {
		firstSeen = now
	}
	origin := "cross_exchange"
	if strings.TrimSpace(call.ExchangeID) == strings.TrimSpace(result.ExchangeID) &&
		strings.TrimSpace(call.ExchangeID) != "" {
		origin = "same_exchange"
	}
	if existing.Origin == "payload_repair" {
		origin = "payload_repair"
	}
	return ToolPair{
		SessionID: snapshot.SessionID, CallID: call.ToolUseID,
		TurnID:           firstNonEmpty(call.ExchangeID, existing.TurnID, callExchangeID),
		CallExchangeID:   firstNonEmpty(call.ExchangeID, callExchangeID, existing.CallExchangeID),
		ResultExchangeID: firstNonEmpty(result.ExchangeID, resultExchangeID),
		FlowID:           firstNonEmpty(existing.FlowID, snapshot.FlowID),
		TerminalID:       firstNonEmpty(existing.TerminalID, snapshot.TerminalID),
		AppID:            firstNonEmpty(existing.AppID, snapshot.AppID),
		AgentType:        firstNonEmpty(existing.AgentType, snapshot.AgentType),
		Domain:           firstNonEmpty(existing.Domain, snapshot.Domain),
		ToolName:         firstNonEmpty(call.ToolName, existing.ToolName),
		Arguments:        call.Content, Result: result.Content,
		ResultStatus: ResultStatus(result.Content),
		PairStatus:   "paired", Origin: origin,
		ArgumentsHash: argumentsHash, ResultHash: ContentHash(result.Content),
		ContentVersion: max(1, version), Sequence: existing.Sequence,
		FirstSeenAt: firstSeen, LastSeenAt: now, ResultReceived: now,
		WaitDeadline: firstSeen.Add(PendingWait),
	}
}

func triggerEvents(snapshot Snapshot, now time.Time) []TriggerEvent {
	events := make([]TriggerEvent, 0, len(snapshot.ChangedPairs)+1)
	for _, pair := range snapshot.ChangedPairs {
		priority := 40
		switch pair.PairStatus {
		case "paired":
			priority = 60
		case "orphan":
			priority = 50
		}
		events = append(events, TriggerEvent{
			Type: "tool_pair_completed", SessionID: pair.SessionID,
			TurnID: pair.TurnID, ExchangeID: pair.ResultExchangeID,
			IdempotencyKey: strings.Join([]string{
				"tool_pair", pair.SessionID, pair.CallID,
				pair.ArgumentsHash, pair.ResultHash, pair.PairStatus,
				strconv.Itoa(pair.ContentVersion),
			}, ":"),
			Priority: priority, AvailableAt: now,
		})
	}
	turnStatus := make(map[string]string)
	for _, pair := range snapshot.Pairs {
		status := turnStatus[pair.TurnID]
		if status == "incomplete" {
			continue
		}
		if pair.PairStatus != "paired" {
			turnStatus[pair.TurnID] = "incomplete"
		} else if status == "" {
			turnStatus[pair.TurnID] = "ready"
		}
	}
	for _, call := range snapshot.Pending {
		turnStatus[call.CallExchangeID] = "collecting"
	}
	for turnID, status := range turnStatus {
		if status == "collecting" {
			continue
		}
		events = append(events, TriggerEvent{
			Type: "turn_" + status, SessionID: snapshot.SessionID, TurnID: turnID,
			IdempotencyKey: "turn:" + snapshot.SessionID + ":" + turnID + ":" + status,
			Priority:       70, AvailableAt: now,
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].Priority != events[j].Priority {
			return events[i].Priority > events[j].Priority
		}
		return events[i].IdempotencyKey < events[j].IdempotencyKey
	})
	return events
}

func ResultStatus(content string) string {
	lower := strings.ToLower(content)
	switch {
	case strings.Contains(lower, "unavailable"), strings.Contains(lower, "content unavailable"):
		return "unavailable"
	case strings.Contains(lower, "timed out"), strings.Contains(lower, "timeout"):
		return "timeout"
	case strings.Contains(lower, "permission denied"), strings.Contains(lower, "forbidden"):
		return "denied"
	case strings.Contains(lower, "error"), strings.Contains(lower, "failed"):
		return "error"
	case strings.TrimSpace(content) == "":
		return "empty"
	default:
		return "completed"
	}
}

func normalizeEvent(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "tool_use", "tool_call", "tool_calls", "function_call":
		return "call"
	case "tool_result", "function_result", "tool_output", "function_output",
		"tool_response", "function_response", "tool_use_result",
		"function_call_output", "function_response_snake":
		return "result"
	default:
		return ""
	}
}

func pairKey(sessionID, callID string) string {
	return strings.TrimSpace(sessionID) + "\x00" + strings.TrimSpace(callID)
}

func hashMessages(fingerprints []string) string {
	return ContentHash(strings.Join(fingerprints, "\x00"))
}

func hashResponseStates(states []ResponseState) string {
	values := make([]string, 0, len(states))
	for _, state := range states {
		values = append(values, state.Identity+"\x01"+state.Content)
	}
	return ContentHash(strings.Join(values, "\x00"))
}

func cloneMessages(messages []securityaudit.Message) []securityaudit.Message {
	return append([]securityaudit.Message(nil), messages...)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
