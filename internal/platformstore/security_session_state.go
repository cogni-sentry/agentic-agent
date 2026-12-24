package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
	"agentic-agent/internal/sessionstate"
)

func (s *Store) LoadSecuritySessionState(
	_ context.Context,
	sessionID string,
) (sessionstate.Snapshot, bool, error) {
	sessionID = strings.TrimSpace(sessionID)
	if s == nil || s.db == nil || sessionID == "" {
		return sessionstate.Snapshot{}, false, nil
	}
	var snapshot sessionstate.Snapshot
	var requestFingerprints, requestMessages string
	var responseStates, responseMessages string
	var firstSeen, lastSeen, expires time.Time
	err := s.db.QueryRow(`
		SELECT chat_session_id,flow_id,terminal_id,app_id,agent_type,domain,
			conversation_version,last_request_hash,last_request_fingerprints_json,
			last_request_messages_json,last_response_key,last_response_hash,
			last_response_states_json,last_response_messages_json,last_exchange_id,
			first_seen_at,last_seen_at,expires_at
		FROM security_session_state
		WHERE chat_session_id=? AND expires_at>=?`, sessionID, time.Now().UTC()).Scan(
		&snapshot.SessionID, &snapshot.FlowID, &snapshot.TerminalID,
		&snapshot.AppID, &snapshot.AgentType, &snapshot.Domain,
		&snapshot.ConversationVersion, &snapshot.LastRequestHash,
		&requestFingerprints, &requestMessages, &snapshot.LastResponseKey,
		&snapshot.LastResponseHash, &responseStates, &responseMessages,
		&snapshot.LastExchangeID, &firstSeen, &lastSeen, &expires,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return sessionstate.Snapshot{}, false, nil
	}
	if err != nil {
		return sessionstate.Snapshot{}, false, err
	}
	snapshot.FirstSeenAt = firstSeen.UTC()
	snapshot.LastSeenAt = lastSeen.UTC()
	snapshot.ExpiresAt = expires.UTC()
	if err := json.Unmarshal([]byte(requestFingerprints), &snapshot.LastRequestFingerprints); err != nil {
		return sessionstate.Snapshot{}, false, fmt.Errorf("decode session request fingerprints: %w", err)
	}
	if err := json.Unmarshal([]byte(requestMessages), &snapshot.LastRequestMessages); err != nil {
		return sessionstate.Snapshot{}, false, fmt.Errorf("decode session request messages: %w", err)
	}
	if err := json.Unmarshal([]byte(responseStates), &snapshot.LastResponseStates); err != nil {
		return sessionstate.Snapshot{}, false, fmt.Errorf("decode session response states: %w", err)
	}
	if err := json.Unmarshal([]byte(responseMessages), &snapshot.LastResponseMessages); err != nil {
		return sessionstate.Snapshot{}, false, fmt.Errorf("decode session response messages: %w", err)
	}

	rows, err := s.db.Query(`
		SELECT call_id,tool_name,call_exchange_id,flow_id,terminal_id,app_id,
			agent_type,domain,arguments,arguments_hash,call_sequence,message_json,
			content_version,normalization_version,wait_deadline,first_seen_at,last_seen_at
		FROM security_session_pending_tool_calls
		WHERE chat_session_id=?
		ORDER BY call_exchange_id,call_sequence,call_id`, sessionID)
	if err != nil {
		return sessionstate.Snapshot{}, false, err
	}
	for rows.Next() {
		var call sessionstate.PendingToolCall
		var messageJSON string
		if err := rows.Scan(
			&call.CallID, &call.ToolName, &call.CallExchangeID, &call.FlowID,
			&call.TerminalID, &call.AppID, &call.AgentType, &call.Domain,
			&call.Arguments, &call.ArgumentsHash, &call.CallSequence,
			&messageJSON, &call.ContentVersion, &call.NormalizationID,
			&call.WaitDeadline, &call.FirstSeenAt, &call.LastSeenAt,
		); err != nil {
			rows.Close()
			return sessionstate.Snapshot{}, false, err
		}
		call.SessionID = sessionID
		if err := json.Unmarshal([]byte(messageJSON), &call.Message); err != nil {
			rows.Close()
			return sessionstate.Snapshot{}, false, fmt.Errorf("decode pending tool message: %w", err)
		}
		snapshot.Pending = append(snapshot.Pending, call)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return sessionstate.Snapshot{}, false, err
	}
	rows.Close()

	rows, err = s.db.Query(`
		SELECT call_id,turn_id,call_exchange_id,result_exchange_id,flow_id,
			terminal_id,app_id,agent_type,domain,tool_name,arguments,result,
			result_status,pair_status,pair_reason,origin,arguments_hash,
			result_hash,content_version,sequence,first_seen_at,last_seen_at,
			result_received_at,pending_deadline
		FROM security_session_tool_pairs
		WHERE chat_session_id=?
		ORDER BY turn_id,sequence,call_id`, sessionID)
	if err != nil {
		return sessionstate.Snapshot{}, false, err
	}
	for rows.Next() {
		var pair sessionstate.ToolPair
		var resultReceived, pendingDeadline sql.NullTime
		if err := rows.Scan(
			&pair.CallID, &pair.TurnID, &pair.CallExchangeID,
			&pair.ResultExchangeID, &pair.FlowID, &pair.TerminalID,
			&pair.AppID, &pair.AgentType, &pair.Domain, &pair.ToolName,
			&pair.Arguments, &pair.Result, &pair.ResultStatus,
			&pair.PairStatus, &pair.PairReason, &pair.Origin,
			&pair.ArgumentsHash, &pair.ResultHash, &pair.ContentVersion,
			&pair.Sequence, &pair.FirstSeenAt, &pair.LastSeenAt,
			&resultReceived, &pendingDeadline,
		); err != nil {
			rows.Close()
			return sessionstate.Snapshot{}, false, err
		}
		pair.SessionID = sessionID
		if resultReceived.Valid {
			pair.ResultReceived = resultReceived.Time.UTC()
		}
		if pendingDeadline.Valid {
			pair.WaitDeadline = pendingDeadline.Time.UTC()
		}
		snapshot.Pairs = append(snapshot.Pairs, pair)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return sessionstate.Snapshot{}, false, err
	}
	rows.Close()
	return snapshot, true, nil
}

func (s *Store) SaveSecuritySessionState(
	ctx context.Context,
	snapshot sessionstate.Snapshot,
) error {
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		err = s.saveSecuritySessionStateOnce(ctx, snapshot)
		if err == nil || !isRetryablePostgresTransaction(err) {
			return err
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func (s *Store) saveSecuritySessionStateOnce(
	ctx context.Context,
	snapshot sessionstate.Snapshot,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	sessionID := strings.TrimSpace(snapshot.SessionID)
	if sessionID == "" {
		return errors.New("security session ID is required")
	}
	now := time.Now().UTC()
	if snapshot.FirstSeenAt.IsZero() {
		snapshot.FirstSeenAt = now
	}
	if snapshot.LastSeenAt.IsZero() {
		snapshot.LastSeenAt = now
	}
	if snapshot.ExpiresAt.IsZero() || snapshot.ExpiresAt.Before(snapshot.LastSeenAt) {
		snapshot.ExpiresAt = snapshot.LastSeenAt.Add(sessionstate.DefaultRetention)
	}
	normalizeSecuritySessionIdentity(&snapshot)
	requestFingerprints, _ := json.Marshal(snapshot.LastRequestFingerprints)
	requestMessages, _ := json.Marshal(snapshot.LastRequestMessages)
	responseStates, _ := json.Marshal(snapshot.LastResponseStates)
	responseMessages, _ := json.Marshal(snapshot.LastResponseMessages)

	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	// Turn projection and sandbox completion both write sandbox_turns and the
	// trigger outbox. Serialize all writers by session before touching either
	// table so concurrent same-Turn IDs cannot form a cross-session lock cycle.
	if err := lockSandboxSessionTx(transaction, sessionID); err != nil {
		return fmt.Errorf("lock security session state: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO security_session_state(
			chat_session_id,flow_id,terminal_id,app_id,agent_type,domain,
			conversation_version,last_request_hash,last_request_fingerprints_json,
			last_request_messages_json,last_response_key,last_response_hash,
			last_response_states_json,last_response_messages_json,last_exchange_id,
			pending_tool_count,first_seen_at,last_seen_at,expires_at
		) VALUES(?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(chat_session_id) DO UPDATE SET
			flow_id=excluded.flow_id,
			terminal_id=excluded.terminal_id,
			app_id=excluded.app_id,
			agent_type=excluded.agent_type,
			domain=excluded.domain,
			conversation_version=security_session_state.conversation_version+
				CASE WHEN security_session_state.last_exchange_id<>excluded.last_exchange_id
					THEN 1 ELSE 0 END,
			last_request_hash=excluded.last_request_hash,
			last_request_fingerprints_json=excluded.last_request_fingerprints_json,
			last_request_messages_json=excluded.last_request_messages_json,
			last_response_key=excluded.last_response_key,
			last_response_hash=excluded.last_response_hash,
			last_response_states_json=excluded.last_response_states_json,
			last_response_messages_json=excluded.last_response_messages_json,
			last_exchange_id=excluded.last_exchange_id,
			pending_tool_count=excluded.pending_tool_count,
			first_seen_at=LEAST(security_session_state.first_seen_at,excluded.first_seen_at),
			last_seen_at=GREATEST(security_session_state.last_seen_at,excluded.last_seen_at),
			expires_at=GREATEST(security_session_state.expires_at,excluded.expires_at)`,
		sessionID, safePostgresText(snapshot.FlowID), safePostgresText(snapshot.TerminalID),
		safePostgresText(snapshot.AppID), safePostgresText(snapshot.AgentType),
		safePostgresText(snapshot.Domain), safePostgresText(snapshot.LastRequestHash),
		string(requestFingerprints), string(requestMessages),
		safePostgresText(snapshot.LastResponseKey), safePostgresText(snapshot.LastResponseHash),
		string(responseStates), string(responseMessages),
		safePostgresText(snapshot.LastExchangeID), len(snapshot.Pending),
		snapshot.FirstSeenAt.UTC(), snapshot.LastSeenAt.UTC(), snapshot.ExpiresAt.UTC(),
	); err != nil {
		return fmt.Errorf("upsert security session state: %w", err)
	}
	if err := reconcileSecuritySessionIdentityTx(transaction, snapshot); err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		DELETE FROM security_session_pending_tool_calls WHERE chat_session_id=?`,
		sessionID,
	); err != nil {
		return fmt.Errorf("replace pending tool calls: %w", err)
	}
	for _, call := range snapshot.Pending {
		messageJSON, _ := json.Marshal(call.Message)
		if _, err := transaction.Exec(`
			INSERT INTO security_session_pending_tool_calls(
				chat_session_id,call_id,tool_name,call_exchange_id,flow_id,
				terminal_id,app_id,agent_type,domain,arguments,arguments_hash,
				call_sequence,message_json,content_version,normalization_version,
				state,wait_deadline,first_seen_at,last_seen_at,expires_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'awaiting_result',?,?,?,?)`,
			sessionID, safePostgresText(call.CallID), safePostgresText(call.ToolName),
			safePostgresText(call.CallExchangeID), safePostgresText(call.FlowID),
			safePostgresText(call.TerminalID), safePostgresText(call.AppID),
			safePostgresText(call.AgentType), safePostgresText(call.Domain),
			safePostgresText(call.Arguments), safePostgresText(call.ArgumentsHash),
			call.CallSequence, string(messageJSON), max(1, call.ContentVersion),
			safePostgresText(call.NormalizationID), nullableTime(call.WaitDeadline),
			call.FirstSeenAt.UTC(), call.LastSeenAt.UTC(), snapshot.ExpiresAt.UTC(),
		); err != nil {
			return fmt.Errorf("upsert pending tool call %s: %w", call.CallID, err)
		}
	}

	changed := make(map[string]sessionstate.ToolPair, len(snapshot.ChangedPairs))
	for _, pair := range snapshot.ChangedPairs {
		changed[pair.CallID] = pair
	}
	for _, pair := range snapshot.Pairs {
		if _, err := transaction.Exec(`
			INSERT INTO security_session_tool_pairs(
				chat_session_id,call_id,turn_id,call_exchange_id,result_exchange_id,
				flow_id,terminal_id,app_id,agent_type,domain,tool_name,
				arguments,result,result_status,pair_status,pair_reason,origin,
				arguments_hash,result_hash,content_version,sequence,
				first_seen_at,last_seen_at,result_received_at,pending_deadline,expires_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(chat_session_id,call_id) DO UPDATE SET
				turn_id=excluded.turn_id,
				call_exchange_id=excluded.call_exchange_id,
				result_exchange_id=excluded.result_exchange_id,
				flow_id=excluded.flow_id,
				terminal_id=excluded.terminal_id,
				app_id=excluded.app_id,
				agent_type=excluded.agent_type,
				domain=excluded.domain,
				tool_name=excluded.tool_name,
				arguments=excluded.arguments,
				result=excluded.result,
				result_status=excluded.result_status,
				pair_status=excluded.pair_status,
				pair_reason=excluded.pair_reason,
				origin=excluded.origin,
				arguments_hash=excluded.arguments_hash,
				result_hash=excluded.result_hash,
				content_version=excluded.content_version,
				sequence=excluded.sequence,
				first_seen_at=excluded.first_seen_at,
				last_seen_at=excluded.last_seen_at,
				result_received_at=excluded.result_received_at,
				pending_deadline=excluded.pending_deadline,
				expires_at=excluded.expires_at`,
			sessionID, safePostgresText(pair.CallID), safePostgresText(pair.TurnID),
			safePostgresText(pair.CallExchangeID), safePostgresText(pair.ResultExchangeID),
			safePostgresText(pair.FlowID), safePostgresText(pair.TerminalID),
			safePostgresText(pair.AppID), safePostgresText(pair.AgentType),
			safePostgresText(pair.Domain), safePostgresText(pair.ToolName),
			safePostgresText(pair.Arguments), safePostgresText(pair.Result),
			safePostgresText(pair.ResultStatus), safePostgresText(pair.PairStatus),
			safePostgresText(pair.PairReason), safePostgresText(pair.Origin),
			safePostgresText(pair.ArgumentsHash), safePostgresText(pair.ResultHash),
			max(1, pair.ContentVersion), pair.Sequence,
			pair.FirstSeenAt.UTC(), pair.LastSeenAt.UTC(),
			nullableTime(pair.ResultReceived), nullableTime(pair.WaitDeadline),
			snapshot.ExpiresAt.UTC(),
		); err != nil {
			return fmt.Errorf("upsert security session tool pair %s: %w", pair.CallID, err)
		}
	}
	if !snapshot.InitialImport {
		for _, pair := range changed {
			event := sessionstate.TriggerEvent{
				Type: "tool_pair_completed", SessionID: sessionID,
				TurnID: pair.TurnID, ExchangeID: pair.ResultExchangeID,
				IdempotencyKey: strings.Join([]string{
					"tool_pair", sessionID, pair.CallID, pair.ArgumentsHash,
					pair.ResultHash, pair.PairStatus, fmt.Sprint(pair.ContentVersion),
				}, ":"),
				Priority: 60, AvailableAt: now,
			}
			if err := insertSandboxTriggerTx(transaction, event, now, "pending"); err != nil {
				return err
			}
		}
		for _, event := range snapshot.Events {
			if event.Type == "tool_pair_completed" {
				continue
			}
			status := "pending"
			if event.ImmediateDone {
				status = "done"
			}
			if err := insertSandboxTriggerTx(transaction, event, now, status); err != nil {
				return err
			}
		}
	}
	if err := syncSecuritySessionTurnsTx(transaction, snapshot); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return err
	}
	// Canonical pair rows carry their current last_seen_at. Reprojecting the
	// entire conversation history for every request repeatedly rewrites old
	// tool events and can hold transaction-id locks for minutes on long
	// sessions. A small overlap is sufficient to include the changed pending
	// call and its newly observed result.
	projectionStart := snapshot.LastSeenAt.Add(-2 * time.Minute)
	if _, err := s.TrySyncToolExchanges(
		ctx, projectionStart, snapshot.LastSeenAt.Add(time.Second),
	); err != nil {
		return fmt.Errorf("project security session tool pairs: %w", err)
	}
	return nil
}

func normalizeSecuritySessionIdentity(snapshot *sessionstate.Snapshot) {
	if snapshot == nil {
		return
	}
	apply := func(target *sessionstate.ToolPair) {
		if target == nil {
			return
		}
		if value := strings.TrimSpace(snapshot.AgentType); value != "" {
			target.AgentType = value
		}
		if value := strings.TrimSpace(snapshot.AppID); value != "" {
			target.AppID = value
		}
		if value := strings.TrimSpace(snapshot.TerminalID); value != "" {
			target.TerminalID = value
		}
		if value := strings.TrimSpace(snapshot.Domain); value != "" {
			target.Domain = value
		}
	}
	for index := range snapshot.Pending {
		pending := &snapshot.Pending[index]
		if value := strings.TrimSpace(snapshot.AgentType); value != "" {
			pending.AgentType = value
		}
		if value := strings.TrimSpace(snapshot.AppID); value != "" {
			pending.AppID = value
		}
		if value := strings.TrimSpace(snapshot.TerminalID); value != "" {
			pending.TerminalID = value
		}
		if value := strings.TrimSpace(snapshot.Domain); value != "" {
			pending.Domain = value
		}
	}
	for index := range snapshot.Pairs {
		apply(&snapshot.Pairs[index])
	}
	for index := range snapshot.ChangedPairs {
		apply(&snapshot.ChangedPairs[index])
	}
}

// reconcileSecuritySessionIdentityTx keeps every projection of one chat
// session on the same current identity. A conversation can move between web AI,
// code agents, or multi-model harnesses while retaining the provider session ID;
// historical tool rows must follow that safe superset identity instead of
// leaving stale provider-only labels in the sandbox and audit views.
func reconcileSecuritySessionIdentityTx(
	transaction *platformTx,
	snapshot sessionstate.Snapshot,
) error {
	sessionID := strings.TrimSpace(snapshot.SessionID)
	if sessionID == "" {
		return nil
	}
	terminalID := strings.TrimSpace(snapshot.TerminalID)
	appID := strings.TrimSpace(snapshot.AppID)
	agentType := strings.TrimSpace(snapshot.AgentType)
	if terminalID == "" && appID == "" && agentType == "" {
		return nil
	}
	updateIdentity := func(table, sessionColumn string, hasAppID bool) error {
		statement := `UPDATE ` + table + ` SET
			terminal_id=CASE WHEN ?<>'' THEN ? ELSE terminal_id END,
			agent_type=CASE WHEN ?<>'' THEN ? ELSE agent_type END`
		arguments := []any{terminalID, terminalID, agentType, agentType}
		if hasAppID {
			statement += `,
				app_id=CASE WHEN ?<>'' THEN ? ELSE app_id END`
			arguments = append(arguments, appID, appID)
		}
		statement += ` WHERE ` + sessionColumn + `=?`
		arguments = append(arguments, sessionID)
		if _, err := transaction.Exec(statement, arguments...); err != nil {
			return fmt.Errorf("reconcile security session identity in %s: %w", table, err)
		}
		return nil
	}
	for _, target := range []struct {
		table   string
		session string
		hasApp  bool
	}{
		{"security_audit_results", "chat_session_id", true},
		{"security_session_pending_tool_calls", "chat_session_id", true},
		{"security_session_tool_pairs", "chat_session_id", true},
		{"sandbox_tool_exchanges", "source_session_id", true},
		{"sandbox_tool_events", "source_session_id", true},
		{"sandbox_analysis_findings", "source_session_id", false},
		{"sandbox_alert_events", "source_session_id", false},
	} {
		if err := updateIdentity(target.table, target.session, target.hasApp); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileSecuritySessionIdentities repairs rows projected before a session
// switched between web AI, code-agent, or multi-model providers. It is
// idempotent and runs during store startup after historical projections exist.
func (s *Store) ReconcileSecuritySessionIdentities(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	targets := []struct {
		table   string
		session string
		hasApp  bool
	}{
		{"security_audit_results", "chat_session_id", true},
		{"security_session_pending_tool_calls", "chat_session_id", true},
		{"security_session_tool_pairs", "chat_session_id", true},
		{"sandbox_tool_exchanges", "source_session_id", true},
		{"sandbox_tool_events", "source_session_id", true},
		{"sandbox_analysis_findings", "source_session_id", false},
		{"sandbox_alert_events", "source_session_id", false},
	}
	for _, target := range targets {
		statement := `
			UPDATE ` + target.table + ` target SET
				terminal_id=CASE WHEN state.terminal_id<>'' THEN state.terminal_id ELSE target.terminal_id END,
				agent_type=CASE WHEN state.agent_type<>'' THEN state.agent_type ELSE target.agent_type END`
		if target.hasApp {
			statement += `,
				app_id=CASE WHEN state.app_id<>'' THEN state.app_id ELSE target.app_id END`
		}
		statement += `
			FROM security_session_state state
			WHERE target.` + target.session + `=state.chat_session_id
			  AND (
				(state.agent_type<>'' AND target.agent_type IS DISTINCT FROM state.agent_type)
				OR (state.terminal_id<>'' AND target.terminal_id IS DISTINCT FROM state.terminal_id)
				`
		if target.hasApp {
			statement += `OR (state.app_id<>'' AND target.app_id IS DISTINCT FROM state.app_id)
				`
		}
		statement += `)`
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("reconcile persisted security identities in %s: %w", target.table, err)
		}
	}
	return nil
}

func insertSandboxTriggerTx(
	transaction *platformTx,
	event sessionstate.TriggerEvent,
	now time.Time,
	status string,
) error {
	if transaction == nil || strings.TrimSpace(event.IdempotencyKey) == "" {
		return nil
	}
	if event.AvailableAt.IsZero() {
		event.AvailableAt = now
	}
	if status == "" {
		status = "pending"
	}
	eventID := "outbox-" + sessionstate.ContentHash(event.IdempotencyKey)[:24]
	_, err := transaction.Exec(`
		INSERT INTO sandbox_trigger_outbox(
			event_id,event_type,chat_session_id,turn_id,exchange_id,
			idempotency_key,status,priority,available_at,expires_at,created_at,updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(idempotency_key) DO UPDATE SET
			priority=GREATEST(sandbox_trigger_outbox.priority,excluded.priority),
			available_at=LEAST(sandbox_trigger_outbox.available_at,excluded.available_at),
			expires_at=GREATEST(sandbox_trigger_outbox.expires_at,excluded.expires_at),
			updated_at=excluded.updated_at`,
		eventID, safePostgresText(event.Type), safePostgresText(event.SessionID),
		safePostgresText(event.TurnID), safePostgresText(event.ExchangeID),
		safePostgresText(event.IdempotencyKey), status, event.Priority,
		event.AvailableAt.UTC(),
		now.Add(sessionstate.DefaultRetention), now, now,
	)
	return err
}

func syncSecuritySessionTurnsTx(
	transaction *platformTx,
	snapshot sessionstate.Snapshot,
) error {
	type turnAggregate struct {
		status              sandbox.TurnStatus
		exchangeCount       int
		pairedCount         int
		pendingCount        int
		orphanCount         int
		unavailableCount    int
		firstSeen, lastSeen time.Time
		contentVersion      int
		sessionID, turnID   string
		autoEligible        bool
	}
	changedTurns := make(map[string]bool, len(snapshot.ChangedPairs))
	for _, pair := range snapshot.ChangedPairs {
		turnID := firstNonEmptyStore(pair.TurnID, pair.CallExchangeID)
		if turnID != "" {
			changedTurns[snapshot.SessionID+"\x00"+turnID] = true
		}
	}
	turns := make(map[string]*turnAggregate)
	for _, pair := range snapshot.Pairs {
		turnID := strings.TrimSpace(pair.TurnID)
		if turnID == "" {
			turnID = strings.TrimSpace(pair.CallExchangeID)
		}
		if turnID == "" {
			continue
		}
		turn := turns[turnID]
		if turn == nil {
			turn = &turnAggregate{
				sessionID: snapshot.SessionID, turnID: turnID,
				status: sandbox.TurnReady, contentVersion: 1,
				firstSeen: pair.FirstSeenAt, lastSeen: pair.LastSeenAt,
				autoEligible: false,
			}
			turns[turnID] = turn
		}
		turn.exchangeCount++
		if pair.FirstSeenAt.Before(turn.firstSeen) || turn.firstSeen.IsZero() {
			turn.firstSeen = pair.FirstSeenAt
		}
		if pair.LastSeenAt.After(turn.lastSeen) {
			turn.lastSeen = pair.LastSeenAt
		}
		switch pair.PairStatus {
		case "paired":
			turn.pairedCount++
		case "orphan", "expired", "rejected":
			turn.unavailableCount++
			if pair.PairStatus == "orphan" {
				turn.orphanCount++
			}
			turn.status = sandbox.TurnIncomplete
		default:
			turn.pendingCount++
			turn.status = sandbox.TurnCollecting
		}
		if pair.Origin != "historical_import" {
			turn.autoEligible = true
		}
	}
	for _, call := range snapshot.Pending {
		turnID := strings.TrimSpace(call.CallExchangeID)
		if turnID == "" {
			continue
		}
		turn := turns[turnID]
		if turn == nil {
			turn = &turnAggregate{
				sessionID: snapshot.SessionID, turnID: turnID,
				status: sandbox.TurnCollecting, contentVersion: 1,
				firstSeen: call.FirstSeenAt, lastSeen: call.LastSeenAt,
				autoEligible: true,
			}
			turns[turnID] = turn
		}
		turn.pendingCount++
		turn.exchangeCount++
		turn.status = sandbox.TurnCollecting
		if call.FirstSeenAt.Before(turn.firstSeen) || turn.firstSeen.IsZero() {
			turn.firstSeen = call.FirstSeenAt
		}
		if call.LastSeenAt.After(turn.lastSeen) {
			turn.lastSeen = call.LastSeenAt
		}
	}
	ordered := make([]*turnAggregate, 0, len(turns))
	for _, turn := range turns {
		ordered = append(ordered, turn)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].turnID < ordered[j].turnID })
	for _, turn := range ordered {
		var previousStatus, previousRunID string
		var previousCounts [5]int
		var previousContentVersion int
		err := transaction.QueryRow(`
			SELECT status,run_id,exchange_count,paired_count,pending_count,
				orphan_count,unavailable_count,content_version
			FROM sandbox_turns
			WHERE source_session_id=? AND turn_id=?`,
			turn.sessionID, turn.turnID,
		).Scan(
			&previousStatus, &previousRunID, &previousCounts[0], &previousCounts[1],
			&previousCounts[2], &previousCounts[3], &previousCounts[4],
			&previousContentVersion,
		)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		changed := errors.Is(err, sql.ErrNoRows) ||
			previousCounts[0] != turn.exchangeCount ||
			previousCounts[1] != turn.pairedCount ||
			previousCounts[2] != turn.pendingCount ||
			previousCounts[3] != turn.orphanCount ||
			previousCounts[4] != turn.unavailableCount
		if changedTurns[turn.sessionID+"\x00"+turn.turnID] {
			turn.contentVersion = max(turn.contentVersion, previousContentVersion+1)
			changed = true
		} else {
			turn.contentVersion = max(turn.contentVersion, previousContentVersion)
		}
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_turns(
				source_session_id,turn_id,status,content_version,
				exchange_count,paired_count,pending_count,orphan_count,
				unavailable_count,first_seen_at,last_seen_at,completed_at,auto_eligible
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(source_session_id,turn_id) DO UPDATE SET
				status=excluded.status,
				content_version=GREATEST(
					sandbox_turns.content_version+
						CASE WHEN sandbox_turns.exchange_count<>excluded.exchange_count
							OR sandbox_turns.paired_count<>excluded.paired_count
							OR sandbox_turns.pending_count<>excluded.pending_count
							OR sandbox_turns.orphan_count<>excluded.orphan_count
							OR sandbox_turns.unavailable_count<>excluded.unavailable_count
						THEN 1 ELSE 0 END,
					excluded.content_version
				),
				run_id=CASE WHEN sandbox_turns.exchange_count<>excluded.exchange_count
						OR sandbox_turns.paired_count<>excluded.paired_count
						OR sandbox_turns.pending_count<>excluded.pending_count
						OR sandbox_turns.orphan_count<>excluded.orphan_count
						OR sandbox_turns.unavailable_count<>excluded.unavailable_count
						OR excluded.content_version>sandbox_turns.content_version
					THEN '' ELSE sandbox_turns.run_id END,
				exchange_count=excluded.exchange_count,
				paired_count=excluded.paired_count,
				pending_count=excluded.pending_count,
				orphan_count=excluded.orphan_count,
				unavailable_count=excluded.unavailable_count,
				first_seen_at=LEAST(sandbox_turns.first_seen_at,excluded.first_seen_at),
				last_seen_at=GREATEST(sandbox_turns.last_seen_at,excluded.last_seen_at),
				completed_at=excluded.completed_at,
				auto_eligible=excluded.auto_eligible`,
			turn.sessionID, turn.turnID, string(turn.status),
			turn.contentVersion, turn.exchangeCount, turn.pairedCount,
			turn.pendingCount, turn.orphanCount, turn.unavailableCount,
			turn.firstSeen.UTC(), turn.lastSeen.UTC(), nullableTime(turn.lastSeen),
			turn.autoEligible,
		); err != nil {
			return fmt.Errorf("upsert session turn %s: %w", turn.turnID, err)
		}
		if !snapshot.InitialImport && turn.autoEligible && changed &&
			(turn.status == sandbox.TurnReady || turn.status == sandbox.TurnIncomplete) {
			event := sessionstate.TriggerEvent{
				Type: "turn_" + string(turn.status), SessionID: turn.sessionID,
				TurnID: turn.turnID,
				IdempotencyKey: "turn:" + turn.sessionID + ":" + turn.turnID +
					":" + string(turn.status),
				Priority: 70, AvailableAt: snapshot.LastSeenAt,
			}
			if err := insertSandboxTriggerTx(
				transaction, event, snapshot.LastSeenAt, "pending",
			); err != nil {
				return err
			}
		}
		if changed && previousRunID != "" && previousStatus != string(turn.status) {
			// A content change supersedes the prior automatic claim. The stale
			// run remains an immutable audit record.
			_, _ = transaction.Exec(`
				UPDATE sandbox_turns SET run_id='' WHERE source_session_id=? AND turn_id=?`,
				turn.sessionID, turn.turnID,
			)
		}
	}
	return nil
}

func (s *Store) CleanupSecuritySessionState(
	_ context.Context,
	now time.Time,
	retention time.Duration,
) (sessionstate.CleanupResult, error) {
	if s == nil || s.db == nil {
		return sessionstate.CleanupResult{}, errors.New("platform store is closed")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if retention <= 0 {
		retention = sessionstate.DefaultRetention
	}
	cutoff := now.UTC().Add(-retention)
	transaction, err := s.db.Begin()
	if err != nil {
		return sessionstate.CleanupResult{}, err
	}
	defer transaction.Rollback()
	rows, err := transaction.Query(`
		SELECT s.chat_session_id,s.first_seen_at,s.last_seen_at,s.expires_at,
			(SELECT count(*) FROM security_session_pending_tool_calls p
			 WHERE p.chat_session_id=s.chat_session_id)
		FROM security_session_state s
		WHERE s.expires_at < ? AND s.last_seen_at < ?
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_trigger_outbox o
			WHERE o.chat_session_id=s.chat_session_id
			  AND o.status IN ('pending','processing','deferred','running')
			  AND (o.lease_until IS NULL OR o.lease_until>=?)
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_turns t
			JOIN sandbox_analysis_runs r ON r.scope_kind='turn' AND r.scope_value=t.turn_id
			WHERE t.source_session_id=s.chat_session_id
			  AND r.status IN ('queued','analyzing')
		  )
		ORDER BY s.expires_at,s.chat_session_id
		LIMIT 1000`, now.UTC(), cutoff, now.UTC())
	if err != nil {
		return sessionstate.CleanupResult{}, err
	}
	type candidate struct {
		sessionID                   string
		firstSeen, lastSeen, expiry time.Time
		pending                     int
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(
			&item.sessionID, &item.firstSeen, &item.lastSeen,
			&item.expiry, &item.pending,
		); err != nil {
			rows.Close()
			return sessionstate.CleanupResult{}, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return sessionstate.CleanupResult{}, err
	}
	rows.Close()
	result := sessionstate.CleanupResult{Candidates: len(candidates)}
	for _, item := range candidates {
		if item.pending > 0 {
			eventID := "session-cleanup-" + sessionstate.ContentHash(
				item.sessionID + "\x00" + item.expiry.UTC().Format(time.RFC3339Nano),
			)[:24]
			if _, err := transaction.Exec(`
				INSERT INTO security_session_cleanup_events(
					event_id,chat_session_id,reason,pending_tool_count,
					first_seen_at,last_seen_at,expires_at,created_at
				) VALUES(?,?,'session_state_expired_with_pending_tools',?,?,?,?,?)
				ON CONFLICT(event_id) DO NOTHING`,
				eventID, item.sessionID, item.pending, item.firstSeen.UTC(),
				item.lastSeen.UTC(), item.expiry.UTC(), now.UTC(),
			); err != nil {
				return sessionstate.CleanupResult{}, err
			}
			result.ExpiredWithPending++
		}
		tag, err := transaction.Exec(
			`DELETE FROM security_session_state WHERE chat_session_id=?`,
			item.sessionID,
		)
		if err != nil {
			return sessionstate.CleanupResult{}, err
		}
		if count, _ := tag.RowsAffected(); count > 0 {
			result.DeletedStates++
			result.DeletedPendingCalls += item.pending
		}
	}
	if _, err := transaction.Exec(`
		DELETE FROM sandbox_trigger_outbox
		WHERE expires_at<? AND status='done'`, now.UTC()); err != nil {
		return sessionstate.CleanupResult{}, err
	}
	if _, err := transaction.Exec(`
		DELETE FROM security_session_cleanup_events
		WHERE created_at<?`, now.UTC().Add(-30*24*time.Hour)); err != nil {
		return sessionstate.CleanupResult{}, err
	}
	if err := transaction.Commit(); err != nil {
		return sessionstate.CleanupResult{}, err
	}
	return result, nil
}

func (s *Store) ToolPairRepairCandidates(
	_ context.Context,
	limit int,
) ([]string, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(`
		SELECT chat_session_id FROM (
			SELECT source_session_id AS chat_session_id
			FROM sandbox_active_tool_exchanges
			WHERE pair_status IN ('orphan','orphan_no_call_id')
			UNION
			SELECT chat_session_id
			FROM security_session_tool_pairs
			WHERE pair_status='orphan'
		) candidates
		ORDER BY chat_session_id
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]string, 0)
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(sessionID) != "" {
			result = append(result, sessionID)
		}
	}
	return result, rows.Err()
}

func (s *Store) OrphanToolCallIDs(
	_ context.Context,
	sessionID string,
) ([]string, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`
		SELECT call_id FROM (
			SELECT call_id
			FROM sandbox_active_tool_exchanges
			WHERE source_session_id=?
			  AND pair_status IN ('orphan','orphan_no_call_id')
			UNION
			SELECT call_id
			FROM security_session_tool_pairs
			WHERE chat_session_id=? AND pair_status='orphan'
		) candidates
		WHERE call_id<>''
		ORDER BY call_id`, sessionID, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]string, 0)
	for rows.Next() {
		var callID string
		if err := rows.Scan(&callID); err != nil {
			return nil, err
		}
		result = append(result, callID)
	}
	return result, rows.Err()
}

// RunSecuritySessionRetention performs the session working-state cleanup on a
// fixed cadence. Audit results, findings, and alerts are not touched.
func RunSecuritySessionRetention(
	ctx context.Context,
	store *Store,
	interval time.Duration,
	retention time.Duration,
) {
	if store == nil {
		return
	}
	if interval <= 0 {
		interval = time.Hour
	}
	if retention <= 0 {
		retention = sessionstate.DefaultRetention
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			result, err := store.CleanupSecuritySessionState(ctx, now.UTC(), retention)
			if err != nil {
				log.Printf("security session state cleanup: %v", err)
				continue
			}
			if result.Candidates > 0 {
				log.Printf(
					"security session state cleanup candidates=%d expired_with_pending=%d deleted_states=%d deleted_pending=%d",
					result.Candidates, result.ExpiredWithPending,
					result.DeletedStates, result.DeletedPendingCalls,
				)
			}
		}
	}
}
