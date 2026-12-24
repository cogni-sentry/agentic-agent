package platformstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

// canonicalSandboxExchanges reads the tool facts captured from complete model
// request/response exchanges. These rows are independent of the bounded model
// audit window and are therefore authoritative over derived audit snapshots.
func (s *Store) canonicalSandboxExchanges(
	_ context.Context,
	start, end time.Time,
) ([]sandbox.ToolExchange, error) {
	result := make([]sandbox.ToolExchange, 0)
	rows, err := s.db.Query(`
		SELECT chat_session_id,call_id,turn_id,call_exchange_id,result_exchange_id,
			flow_id,terminal_id,app_id,agent_type,domain,tool_name,arguments,result,
			result_status,pair_status,pair_reason,origin,arguments_hash,result_hash,
			content_version,sequence,first_seen_at,last_seen_at,result_received_at,
			pending_deadline
		FROM security_session_tool_pairs
		WHERE last_seen_at>=? AND last_seen_at<=?
		ORDER BY chat_session_id,turn_id,sequence,call_id`, start.UTC(), end.UTC())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var value canonicalSessionPair
		var resultReceived, deadline sql.NullTime
		if err := rows.Scan(
			&value.SessionID, &value.CallID, &value.TurnID, &value.CallExchangeID,
			&value.ResultExchangeID, &value.FlowID, &value.TerminalID,
			&value.AppID, &value.AgentType, &value.Domain, &value.ToolName,
			&value.Arguments, &value.Result, &value.ResultStatus,
			&value.PairStatus, &value.PairReason, &value.Origin,
			&value.ArgumentsHash, &value.ResultHash, &value.ContentVersion,
			&value.Sequence, &value.FirstSeenAt, &value.LastSeenAt,
			&resultReceived, &deadline,
		); err != nil {
			rows.Close()
			return nil, err
		}
		if resultReceived.Valid {
			value.ResultReceivedAt = resultReceived.Time.UTC()
		}
		if deadline.Valid {
			value.PendingDeadline = deadline.Time.UTC()
		}
		result = append(result, canonicalToolExchange(value))
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = s.db.Query(`
		SELECT chat_session_id,call_id,call_exchange_id,flow_id,terminal_id,
			app_id,agent_type,domain,tool_name,arguments,arguments_hash,
			content_version,call_sequence,first_seen_at,last_seen_at,wait_deadline
		FROM security_session_pending_tool_calls
		WHERE last_seen_at>=? AND last_seen_at<=?
		ORDER BY chat_session_id,call_exchange_id,call_sequence,call_id`,
		start.UTC(), end.UTC())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		value := canonicalSessionPair{PairStatus: "pending", ResultStatus: "pending"}
		if err := rows.Scan(
			&value.SessionID, &value.CallID, &value.CallExchangeID, &value.FlowID,
			&value.TerminalID, &value.AppID, &value.AgentType, &value.Domain,
			&value.ToolName, &value.Arguments, &value.ArgumentsHash,
			&value.ContentVersion, &value.Sequence, &value.FirstSeenAt,
			&value.LastSeenAt, &value.PendingDeadline,
		); err != nil {
			rows.Close()
			return nil, err
		}
		value.TurnID = value.CallExchangeID
		value.Origin = "pending_call"
		result = append(result, canonicalToolExchange(value))
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return result, nil
}

type canonicalSessionPair struct {
	SessionID        string
	CallID           string
	TurnID           string
	CallExchangeID   string
	ResultExchangeID string
	FlowID           string
	TerminalID       string
	AppID            string
	AgentType        string
	Domain           string
	ToolName         string
	Arguments        string
	Result           string
	ResultStatus     string
	PairStatus       string
	PairReason       string
	Origin           string
	ArgumentsHash    string
	ResultHash       string
	ContentVersion   int
	Sequence         int
	FirstSeenAt      time.Time
	LastSeenAt       time.Time
	ResultReceivedAt time.Time
	PendingDeadline  time.Time
}

func canonicalToolExchange(value canonicalSessionPair) sandbox.ToolExchange {
	argumentsMeta := sandbox.InspectContent(value.Arguments, value.ArgumentsHash, "")
	resultMeta := sandbox.InspectContent(value.Result, value.ResultHash, "")
	capability := sandbox.CapabilityFor(value.ToolName)
	known := sandbox.KnownTool(value.ToolName)
	disposition := sandbox.AnalysisDispositionFor(value.PairStatus, capability, known)
	contentVersion := max(1, value.ContentVersion)
	identity := strings.Join([]string{
		value.SessionID, value.CallID, value.CallExchangeID, value.ResultExchangeID,
		value.ArgumentsHash, value.ResultHash, value.PairStatus, strconv.Itoa(contentVersion),
	}, "\x00")
	sum := sha256.Sum256([]byte(identity))
	contentType := argumentsMeta.Type
	contentSize := argumentsMeta.Size
	contentRef := argumentsMeta.Reference
	if value.Result != "" || resultMeta.Hash != "" {
		contentType = resultMeta.Type
		contentSize = resultMeta.Size
		contentRef = resultMeta.Reference
	}
	coverage := sandbox.CoverageRawAnalyzed
	if value.PairStatus == "pending" {
		coverage = sandbox.CoverageRetrievedAsEvidence
	} else if value.PairStatus == "orphan" {
		coverage = sandbox.CoverageResultUnavailable
	}
	exchange := sandbox.ToolExchange{
		ID:        "session-pair-" + hex.EncodeToString(sum[:12]),
		SessionID: value.SessionID, FlowID: value.FlowID,
		TerminalID: value.TerminalID, AppID: value.AppID,
		AgentType: value.AgentType, Domain: value.Domain,
		TurnID: value.TurnID, CallID: value.CallID, CallIDSource: "provider",
		SourceEventType: "tool_use", EventType: string(sandbox.EventKindCall),
		OriginalToolName: value.ToolName, CanonicalToolName: sandbox.CanonicalToolName(value.ToolName),
		ToolName: value.ToolName, Capability: capability.Category,
		AssetKind: firstNonEmptyStore(capability.Category, "tool"),
		Arguments: value.Arguments, Result: value.Result,
		ResultStatus: value.ResultStatus, PairStatus: value.PairStatus,
		Sequence: value.Sequence, Fingerprint: hex.EncodeToString(sum[:]),
		ArgumentsRawHash: firstNonEmptyStore(value.ArgumentsHash, argumentsMeta.Hash),
		ResultRawHash:    firstNonEmptyStore(value.ResultHash, resultMeta.Hash),
		ContentType:      contentType, ContentSize: contentSize, ContentRef: contentRef,
		NormalizationVersion: sandbox.NormalizationVersion,
		AnalysisDisposition:  string(disposition), CoverageStatus: string(coverage),
		SourceUpdatedAt: value.LastSeenAt, FirstSeenAt: value.FirstSeenAt,
		LastSeenAt: value.LastSeenAt, ResultReceivedAt: value.ResultReceivedAt,
		PendingDeadline: value.PendingDeadline,
	}
	sandbox.ApplyResultDimensions(&exchange)
	return exchange
}

func mergeCanonicalSandboxExchanges(
	derived, canonical []sandbox.ToolExchange,
) []sandbox.ToolExchange {
	canonicalKeys := make(map[string]bool, len(canonical))
	byID := make(map[string]sandbox.ToolExchange, len(derived)+len(canonical))
	for _, exchange := range canonical {
		key := exchange.SessionID + "\x00" + exchange.CallID
		if exchange.CallID != "" {
			canonicalKeys[key] = true
		}
		byID[exchange.ID] = exchange
	}
	for _, exchange := range derived {
		if exchange.CallID != "" &&
			canonicalKeys[exchange.SessionID+"\x00"+exchange.CallID] {
			continue
		}
		byID[exchange.ID] = exchange
	}
	result := make([]sandbox.ToolExchange, 0, len(byID))
	for _, exchange := range byID {
		result = append(result, exchange)
	}
	return result
}
