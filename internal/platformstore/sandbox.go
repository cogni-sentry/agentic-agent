package platformstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"

	"github.com/jackc/pgx/v5/pgconn"
)

type sandboxAuditSnapshot struct {
	AuditID    string
	ExchangeID string
	SessionID  string
	FlowID     string
	TerminalID string
	AppID      string
	AgentType  string
	Domain     string
	AuditedAt  time.Time
}

type sandboxMessage struct {
	Index         int
	Role          string
	Event         string
	ToolName      string
	ToolUseID     string
	Content       string
	ContentHash   string
	Encoding      string
	KeyVersion    string
	ContentRef    string
	ContentSize   int
	ContentType   string
	ContentLoaded bool
}

type sandboxTopologyMeta struct {
	Kind      string
	ToolName  string
	RiskLevel string
	RiskCount int
}

const sandboxExchangeColumns = `exchange_id, source_session_id, flow_id, terminal_id, app_id,
	agent_type, domain, turn_id, call_id, call_id_source, source_event_type,
	event_type, original_tool_name, canonical_tool_name, tool_name, capability,
	asset_kind, arguments, result, result_status, pair_status, context,
	relations_json, sequence, fingerprint, arguments_raw_hash, result_raw_hash,
	content_type, content_size, content_ref, normalization_version,
	normalization_warnings_json, analysis_disposition, coverage_status,
	source_updated_at, first_seen_at, last_seen_at, result_received_at,
	pending_deadline, analyzed_at, analysis_version, existing_risk, existing_findings`

const sandboxFindingColumns = `finding_id, run_id, exchange_id, exchange_fingerprint, source_session_id,
	terminal_id, agent_type, tool_name, exchange_ids_json, intent,
	capabilities_json, impact, harm, security_issues_json, categories_json,
	evidence_json, hypothesis, attack_entry, confidence, risk_level, action,
	recommended_action, authorization_status, authorization_evidence_json,
	taxonomy_version, enforcement_status, created_at`

func sandboxExchangeColumnsWithPrefix(prefix string) string {
	columns := strings.Split(sandboxExchangeColumns, ",")
	for index := range columns {
		columns[index] = prefix + "." + strings.TrimSpace(columns[index])
	}
	return strings.Join(columns, ", ")
}

func sandboxFindingColumnsWithPrefix(prefix string) string {
	columns := strings.Split(sandboxFindingColumns, ",")
	for index := range columns {
		columns[index] = prefix + "." + strings.TrimSpace(columns[index])
	}
	return strings.Join(columns, ", ")
}

// SyncToolExchanges folds cumulative audit snapshots into stable tool exchange
// versions. A changed call/result produces a new version instead of being
// silently overwritten.
func (s *Store) SyncToolExchanges(ctx context.Context, start, end time.Time) (int, error) {
	s.sandboxSyncMu.Lock()
	defer s.sandboxSyncMu.Unlock()
	return s.syncToolExchangesWithRetry(ctx, start, end)
}

// TrySyncToolExchanges is used by the request path. A background sync may
// already be projecting a wider window; in that case the request returns
// immediately and the durable session state is picked up by the next
// automatic sweep instead of waiting behind a large write transaction.
func (s *Store) TrySyncToolExchanges(ctx context.Context, start, end time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if !s.sandboxSyncMu.TryLock() {
		return 0, nil
	}
	defer s.sandboxSyncMu.Unlock()
	return s.syncToolExchangesWithRetry(ctx, start, end)
}

func (s *Store) syncToolExchangesWithRetry(ctx context.Context, start, end time.Time) (int, error) {
	var changed int
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		changed, err = s.syncToolExchanges(ctx, start, end)
		if err == nil || !isRetryablePostgresTransaction(err) || ctx.Err() != nil {
			return changed, err
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return changed, ctx.Err()
		case <-timer.C:
		}
	}
	return changed, err
}

func (s *Store) syncToolExchanges(ctx context.Context, start, end time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if start.IsZero() || end.IsZero() || !end.After(start) {
		return 0, errors.New("invalid sandbox exchange range")
	}
	rows, err := s.db.Query(`
		SELECT
			audit_id, job_id, chat_session_id, flow_id, terminal_id, app_id,
			agent_type, domain, audited_at
		FROM security_audit_results
		WHERE audited_at >= ? AND audited_at <= ?
		ORDER BY audited_at, audit_id`, start.UTC(), end.UTC())
	if err != nil {
		return 0, fmt.Errorf("select sandbox audit snapshots: %w", err)
	}
	defer rows.Close()
	var snapshots []sandboxAuditSnapshot
	for rows.Next() {
		var item sandboxAuditSnapshot
		if err := rows.Scan(
			&item.AuditID, &item.ExchangeID, &item.SessionID, &item.FlowID, &item.TerminalID,
			&item.AppID, &item.AgentType, &item.Domain, &item.AuditedAt,
		); err != nil {
			return 0, err
		}
		snapshots = append(snapshots, item)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	canonicalExchanges, err := s.canonicalSandboxExchanges(ctx, start, end)
	if err != nil {
		return 0, err
	}
	if len(snapshots) == 0 && len(canonicalExchanges) == 0 {
		return 0, nil
	}

	var exchanges []sandbox.ToolExchange
	var events []sandbox.NormalizedToolEvent
	if len(snapshots) > 0 {
		topology, err := s.sandboxTopologyBySession(ctx, snapshots)
		if err != nil {
			return 0, err
		}
		auditIDs := make([]string, 0, len(snapshots))
		for _, snapshot := range snapshots {
			auditIDs = append(auditIDs, snapshot.AuditID)
		}
		messagesByAudit, err := s.sandboxMessagesByAudit(ctx, auditIDs)
		if err != nil {
			return 0, err
		}
		records := make([]sandboxAuditRecord, 0, len(snapshots))
		for _, snapshot := range snapshots {
			records = append(records, sandboxAuditRecord{
				Snapshot: snapshot, Messages: messagesByAudit[snapshot.AuditID],
			})
		}
		normalized := normalizeSandboxWindow(records, topology)
		exchanges = append(exchanges, normalized.Exchanges...)
		events = append(events, normalized.Events...)
	}
	exchanges = mergeCanonicalSandboxExchanges(exchanges, canonicalExchanges)
	turns := deriveSandboxTurns(exchanges)
	sort.Slice(exchanges, func(i, j int) bool {
		if exchanges[i].SessionID != exchanges[j].SessionID {
			return exchanges[i].SessionID < exchanges[j].SessionID
		}
		if exchanges[i].TurnID != exchanges[j].TurnID {
			return exchanges[i].TurnID < exchanges[j].TurnID
		}
		if exchanges[i].Sequence != exchanges[j].Sequence {
			return exchanges[i].Sequence < exchanges[j].Sequence
		}
		return exchanges[i].ID < exchanges[j].ID
	})
	attachSandboxRelations(exchanges)
	if len(exchanges) == 0 {
		return 0, nil
	}

	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	if err := lockSandboxSessionsTx(transaction, exchanges); err != nil {
		return 0, err
	}
	changed := 0
	for _, event := range events {
		warnings, _ := json.Marshal(event.NormalizationWarnings)
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_tool_events(
				event_id, audit_id, message_index, source_session_id, flow_id,
				terminal_id, app_id, agent_type, domain, source_event_type,
				event_type, original_tool_name, canonical_tool_name, call_id,
				call_id_source, arguments_raw_hash, result_raw_hash, content_type,
				content_size, content_ref, result_status, pair_status,
				analysis_disposition, normalization_version,
				normalization_warnings_json, observed_at, created_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(audit_id, message_index) DO UPDATE SET
				source_event_type=excluded.source_event_type,
				event_type=excluded.event_type,
				original_tool_name=excluded.original_tool_name,
				canonical_tool_name=excluded.canonical_tool_name,
				call_id=excluded.call_id,
				call_id_source=excluded.call_id_source,
				arguments_raw_hash=excluded.arguments_raw_hash,
				result_raw_hash=excluded.result_raw_hash,
				content_type=excluded.content_type,
				content_size=excluded.content_size,
				content_ref=excluded.content_ref,
				result_status=excluded.result_status,
				pair_status=excluded.pair_status,
				analysis_disposition=excluded.analysis_disposition,
				normalization_warnings_json=excluded.normalization_warnings_json,
				observed_at=excluded.observed_at`,
			safePostgresText(event.ID), safePostgresText(event.AuditID), event.MessageIndex, safePostgresText(event.SessionID),
			safePostgresText(event.FlowID), safePostgresText(event.TerminalID), safePostgresText(event.AppID), safePostgresText(event.AgentType),
			safePostgresText(event.Domain), safePostgresText(event.SourceEventType), safePostgresText(event.EventType),
			safePostgresText(event.OriginalToolName), safePostgresText(event.CanonicalToolName), safePostgresText(event.CallID),
			safePostgresText(event.CallIDSource), safePostgresText(event.ArgumentsRawHash), safePostgresText(event.ResultRawHash),
			safePostgresText(event.ContentType), event.ContentSize, safePostgresText(event.ContentRef),
			safePostgresText(event.ResultStatus), safePostgresText(event.PairStatus), safePostgresText(event.AnalysisDisposition),
			safePostgresText(event.NormalizationVersion), safePostgresText(string(warnings)), event.ObservedAt.UTC(),
			event.CreatedAt.UTC(),
		); err != nil {
			return 0, fmt.Errorf("upsert sandbox tool event %s: %w", event.ID, err)
		}
	}
	for _, turn := range turns {
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_turns(
				source_session_id, turn_id, status, content_version,
				exchange_count, paired_count, pending_count, orphan_count,
				unavailable_count, first_seen_at, last_seen_at, completed_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(source_session_id, turn_id) DO UPDATE SET
				status=excluded.status,
				content_version=sandbox_turns.content_version + CASE
					WHEN sandbox_turns.exchange_count<>excluded.exchange_count
					  OR sandbox_turns.paired_count<>excluded.paired_count
					  OR sandbox_turns.pending_count<>excluded.pending_count
					  OR sandbox_turns.orphan_count<>excluded.orphan_count
					  OR sandbox_turns.unavailable_count<>excluded.unavailable_count
					THEN 1 ELSE 0 END,
				run_id=CASE
					WHEN sandbox_turns.exchange_count<>excluded.exchange_count
					  OR sandbox_turns.paired_count<>excluded.paired_count
					  OR sandbox_turns.pending_count<>excluded.pending_count
					  OR sandbox_turns.orphan_count<>excluded.orphan_count
					  OR sandbox_turns.unavailable_count<>excluded.unavailable_count
					THEN '' ELSE sandbox_turns.run_id END,
				exchange_count=excluded.exchange_count,
				paired_count=excluded.paired_count,
				pending_count=excluded.pending_count,
				orphan_count=excluded.orphan_count,
				unavailable_count=excluded.unavailable_count,
				last_seen_at=excluded.last_seen_at,
				completed_at=excluded.completed_at`,
			safePostgresText(turn.SessionID), safePostgresText(turn.TurnID), safePostgresText(string(turn.Status)), turn.ContentVersion,
			turn.ExchangeCount, turn.PairedCount, turn.PendingCount,
			turn.OrphanCount, turn.UnavailableCount, turn.FirstSeenAt.UTC(),
			turn.LastSeenAt.UTC(), nullableTime(turn.CompletedAt),
		); err != nil {
			return 0, fmt.Errorf("upsert sandbox turn %s/%s: %w", turn.SessionID, turn.TurnID, err)
		}
	}
	if err := lockSandboxExchangeCallKeysTx(transaction, exchanges); err != nil {
		return 0, fmt.Errorf("lock sandbox exchange call identities: %w", err)
	}
	type supersededExchange struct {
		oldID   string
		newID   string
		newTurn string
		session string
	}
	superseded := make([]supersededExchange, 0)
	for _, exchange := range exchanges {
		if strings.TrimSpace(exchange.CallID) == "" {
			continue
		}
		// A provider call ID is one logical exchange. When a pending exchange
		// later becomes paired its projection ID changes. Keep the old row until
		// the replacement exists so durable analysis references can be migrated
		// first. Deleting first leaves completed Findings without a visible Run
		// exchange and can also leave an empty Turn eligible for another run.
		rows, err := transaction.Query(`
			SELECT exchange_id
			FROM sandbox_tool_exchanges
			WHERE source_session_id=? AND call_id=? AND exchange_id<>?
			FOR UPDATE`,
			safePostgresText(exchange.SessionID), safePostgresText(exchange.CallID),
			safePostgresText(exchange.ID),
		)
		if err != nil {
			return 0, fmt.Errorf("find superseded sandbox exchange %s/%s: %w",
				exchange.SessionID, exchange.CallID, err)
		}
		for rows.Next() {
			var oldID string
			if err := rows.Scan(&oldID); err != nil {
				rows.Close()
				return 0, fmt.Errorf("scan superseded sandbox exchange %s/%s: %w",
					exchange.SessionID, exchange.CallID, err)
			}
			superseded = append(superseded, supersededExchange{
				oldID: oldID, newID: exchange.ID,
				newTurn: exchange.TurnID, session: exchange.SessionID,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, fmt.Errorf("read superseded sandbox exchange %s/%s: %w",
				exchange.SessionID, exchange.CallID, err)
		}
		rows.Close()
	}
	for _, exchange := range exchanges {
		relations, _ := json.Marshal(exchange.Relations)
		warnings, _ := json.Marshal(exchange.NormalizationWarnings)
		result, err := transaction.Exec(`
			INSERT INTO sandbox_tool_exchanges(
				exchange_id, source_session_id, flow_id, terminal_id, app_id,
				agent_type, domain, turn_id, call_id, tool_name, asset_kind,
				arguments, result, result_status, pair_status, context,
				relations_json, sequence, fingerprint, source_updated_at,
				first_seen_at, last_seen_at, existing_risk, existing_findings,
				call_id_source, source_event_type, event_type, original_tool_name,
				canonical_tool_name, capability, arguments_raw_hash, result_raw_hash,
				content_type, content_size, content_ref, normalization_version,
				normalization_warnings_json, analysis_disposition, coverage_status,
				result_received_at, pending_deadline
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(exchange_id) DO UPDATE SET
				flow_id=excluded.flow_id,
				terminal_id=excluded.terminal_id,
				app_id=excluded.app_id,
				agent_type=excluded.agent_type,
				domain=excluded.domain,
				tool_name=excluded.tool_name,
				asset_kind=excluded.asset_kind,
				arguments=excluded.arguments,
				result=excluded.result,
				result_status=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.result_status
					ELSE excluded.result_status END,
				pair_status=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.pair_status
					ELSE excluded.pair_status END,
				context=excluded.context,
				relations_json=excluded.relations_json,
				source_updated_at=excluded.source_updated_at,
				last_seen_at=excluded.last_seen_at,
				existing_risk=excluded.existing_risk,
				existing_findings=excluded.existing_findings,
				call_id_source=excluded.call_id_source,
				source_event_type=excluded.source_event_type,
				event_type=excluded.event_type,
				original_tool_name=excluded.original_tool_name,
				canonical_tool_name=excluded.canonical_tool_name,
				capability=excluded.capability,
				arguments_raw_hash=excluded.arguments_raw_hash,
				result_raw_hash=excluded.result_raw_hash,
				content_type=excluded.content_type,
				content_size=excluded.content_size,
				content_ref=excluded.content_ref,
				normalization_version=excluded.normalization_version,
				normalization_warnings_json=excluded.normalization_warnings_json,
				analysis_disposition=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.analysis_disposition
					ELSE excluded.analysis_disposition END,
				coverage_status=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.coverage_status
					ELSE excluded.coverage_status END,
				result_received_at=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.result_received_at
					ELSE excluded.result_received_at END,
				pending_deadline=CASE
					WHEN sandbox_tool_exchanges.pair_status='expired'
					  AND excluded.pair_status='pending'
					  AND excluded.result_received_at IS NULL
					THEN sandbox_tool_exchanges.pending_deadline
					ELSE excluded.pending_deadline END,
				analysis_version=CASE
					WHEN sandbox_tool_exchanges.fingerprint=excluded.fingerprint
					THEN sandbox_tool_exchanges.analysis_version ELSE '' END`,
			safePostgresText(exchange.ID), safePostgresText(exchange.SessionID), safePostgresText(exchange.FlowID), safePostgresText(exchange.TerminalID),
			safePostgresText(exchange.AppID), safePostgresText(exchange.AgentType), safePostgresText(exchange.Domain), safePostgresText(exchange.TurnID),
			safePostgresText(exchange.CallID), safePostgresText(exchange.ToolName), safePostgresText(exchange.AssetKind),
			safePostgresText(exchange.Arguments), safePostgresText(exchange.Result), safePostgresText(exchange.ResultStatus),
			safePostgresText(exchange.PairStatus), safePostgresText(exchange.Context), safePostgresText(string(relations)), exchange.Sequence,
			safePostgresText(exchange.Fingerprint), exchange.SourceUpdatedAt.UTC(),
			exchange.FirstSeenAt.UTC(), exchange.LastSeenAt.UTC(),
			safePostgresText(exchange.ExistingRisk), exchange.ExistingFindings,
			safePostgresText(exchange.CallIDSource), safePostgresText(exchange.SourceEventType), safePostgresText(exchange.EventType),
			safePostgresText(exchange.OriginalToolName), safePostgresText(exchange.CanonicalToolName), safePostgresText(exchange.Capability),
			safePostgresText(exchange.ArgumentsRawHash), safePostgresText(exchange.ResultRawHash), safePostgresText(exchange.ContentType),
			exchange.ContentSize, safePostgresText(exchange.ContentRef), safePostgresText(exchange.NormalizationVersion),
			safePostgresText(string(warnings)), safePostgresText(exchange.AnalysisDisposition), safePostgresText(exchange.CoverageStatus),
			nullableTime(exchange.ResultReceivedAt), nullableTime(exchange.PendingDeadline),
		)
		if err != nil {
			return 0, fmt.Errorf("upsert sandbox exchange %s: %w", exchange.ID, err)
		}
		count, _ := result.RowsAffected()
		changed += int(count)
	}
	for _, item := range superseded {
		if err := reparentSupersededSandboxExchangeTx(
			transaction, item.session, item.oldID, item.newID, item.newTurn,
		); err != nil {
			return 0, fmt.Errorf("migrate superseded sandbox exchange %s to %s: %w",
				item.oldID, item.newID, err)
		}
	}
	if err := reconcileSandboxTurnAggregatesTx(transaction, exchanges); err != nil {
		return 0, fmt.Errorf("reconcile sandbox turn aggregates: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	// Checkpoint construction can serialize very large turns. Keep it outside
	// the core exchange transaction so a slow late-memory projection cannot
	// hold sandbox_turns row locks and starve claim/scheduling queries.
	if err := s.syncLateTurnMemory(ctx, turns, exchanges); err != nil {
		return changed, fmt.Errorf("sync late sandbox turn memory: %w", err)
	}
	if err := s.syncThreatHuntEntities(ctx, exchanges); err != nil {
		return changed, fmt.Errorf("sync threat hunting correlation index: %w", err)
	}
	return changed, nil
}

func lockSandboxSessionsTx(transaction *platformTx, exchanges []sandbox.ToolExchange) error {
	sessions := make(map[string]struct{}, len(exchanges))
	for _, exchange := range exchanges {
		sessionID := strings.TrimSpace(exchange.SessionID)
		if sessionID != "" {
			sessions[sessionID] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(sessions))
	for sessionID := range sessions {
		ordered = append(ordered, sessionID)
	}
	sort.Strings(ordered)
	for _, sessionID := range ordered {
		if err := lockSandboxSessionTx(transaction, sessionID); err != nil {
			return fmt.Errorf("lock sandbox session %s: %w", sessionID, err)
		}
	}
	return nil
}

func lockSandboxSessionTx(transaction *platformTx, sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil
	}
	_, err := transaction.Exec(
		`SELECT pg_advisory_xact_lock(hashtextextended(?, 33792611))`,
		sessionID,
	)
	return err
}

func reconcileSandboxTurnAggregatesTx(transaction *platformTx, exchanges []sandbox.ToolExchange) error {
	keys := make(map[string]string)
	for _, exchange := range exchanges {
		key := exchange.SessionID + "\x00" + exchange.TurnID
		keys[key] = exchange.SessionID + "\x00" + exchange.TurnID
	}
	for _, value := range keys {
		sessionID, turnID, _ := strings.Cut(value, "\x00")
		var count, paired, pending, orphan, unavailable int
		var firstSeen, lastSeen sql.NullTime
		var contentHash string
		if err := transaction.QueryRow(`
			SELECT
				count(*),
				count(*) FILTER (WHERE pair_status='paired'),
				count(*) FILTER (WHERE pair_status='pending'),
				count(*) FILTER (WHERE pair_status LIKE 'orphan%'),
				count(*) FILTER (WHERE pair_status IN ('expired','unpaired_no_call_id','unavailable')),
				min(first_seen_at),
				max(last_seen_at),
				md5(coalesce(string_agg(exchange_id || ':' || fingerprint, '|' ORDER BY exchange_id), ''))
			FROM sandbox_tool_exchanges
			WHERE source_session_id=? AND turn_id=?`,
			sessionID, turnID,
		).Scan(&count, &paired, &pending, &orphan, &unavailable, &firstSeen, &lastSeen, &contentHash); err != nil {
			return err
		}
		if count == 0 || !firstSeen.Valid || !lastSeen.Valid {
			continue
		}
		status := sandbox.TurnReady
		var completedAt any
		if pending > 0 {
			status = sandbox.TurnCollecting
		} else if unavailable > 0 || orphan > 0 {
			status = sandbox.TurnIncomplete
			completedAt = lastSeen.Time.UTC()
		} else {
			completedAt = lastSeen.Time.UTC()
		}
		if _, err := transaction.Exec(`
			UPDATE sandbox_turns SET
				status=?,
				content_version=content_version + CASE WHEN content_hash<>? THEN 1 ELSE 0 END,
				content_hash=?,
				exchange_count=?,
				paired_count=?,
				pending_count=?,
				orphan_count=?,
				unavailable_count=?,
				first_seen_at=?,
				last_seen_at=?,
				completed_at=?
			WHERE source_session_id=? AND turn_id=?`,
			string(status), contentHash, contentHash, count, paired, pending,
			orphan, unavailable, firstSeen.Time.UTC(), lastSeen.Time.UTC(), completedAt,
			sessionID, turnID,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ReconcileSandboxTurnAggregates(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	_ = ctx
	_, err := s.db.Exec(`
		WITH aggregates AS (
			SELECT
				source_session_id, turn_id,
				count(*) AS exchange_count,
				count(*) FILTER (WHERE pair_status='paired') AS paired_count,
				count(*) FILTER (WHERE pair_status='pending') AS pending_count,
				count(*) FILTER (WHERE pair_status LIKE 'orphan%') AS orphan_count,
				count(*) FILTER (WHERE pair_status IN ('expired','unpaired_no_call_id','unavailable')) AS unavailable_count,
				min(first_seen_at) AS first_seen_at,
				max(last_seen_at) AS last_seen_at,
				md5(coalesce(string_agg(exchange_id || ':' || fingerprint, '|' ORDER BY exchange_id), '')) AS content_hash
			FROM sandbox_tool_exchanges
			GROUP BY source_session_id, turn_id
		)
		UPDATE sandbox_turns t SET
			status=CASE
				WHEN a.pending_count > 0 THEN 'collecting'
				WHEN a.unavailable_count > 0 OR a.orphan_count > 0 THEN 'incomplete'
				ELSE 'ready'
			END,
			content_version=t.content_version + CASE WHEN t.content_hash<>a.content_hash THEN 1 ELSE 0 END,
			content_hash=a.content_hash,
			exchange_count=a.exchange_count,
			paired_count=a.paired_count,
			pending_count=a.pending_count,
			orphan_count=a.orphan_count,
			unavailable_count=a.unavailable_count,
			first_seen_at=a.first_seen_at,
			last_seen_at=a.last_seen_at,
			completed_at=CASE WHEN a.pending_count > 0 THEN NULL ELSE a.last_seen_at END
		FROM aggregates a
		WHERE t.source_session_id=a.source_session_id AND t.turn_id=a.turn_id`)
	if err != nil {
		return fmt.Errorf("reconcile all sandbox turn aggregates: %w", err)
	}
	return nil
}

func (s *Store) sandboxMessages(ctx context.Context, auditID string) ([]sandboxMessage, error) {
	rows, err := s.db.Query(`
		SELECT m.message_index, m.role, m.event, m.tool_name, m.tool_use_id,
			m.content, m.content_hash, COALESCE(o.encoding, ''),
			COALESCE(o.key_version, ''), o.nonce, o.content, COALESCE(o.byte_length, 0)
		FROM security_audit_messages m
		LEFT JOIN security_audit_content_objects o ON o.object_hash=m.content_hash
		WHERE m.audit_id=?
		ORDER BY m.message_index`, auditID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []sandboxMessage
	for rows.Next() {
		var message sandboxMessage
		var contentHash, encoding, keyVersion string
		var nonce, encodedContent []byte
		var contentSize int
		if err := rows.Scan(
			&message.Index, &message.Role, &message.Event,
			&message.ToolName, &message.ToolUseID, &message.Content,
			&contentHash, &encoding, &keyVersion, &nonce, &encodedContent, &contentSize,
		); err != nil {
			return nil, err
		}
		message.ContentHash = contentHash
		message.Encoding = encoding
		message.KeyVersion = keyVersion
		message.ContentSize = contentSize
		message.ContentRef = contentHash
		if message.Content == "" && contentHash != "" {
			decoded, err := s.decodeContentObject(
				contentHash, encoding, keyVersion, nonce, encodedContent,
			)
			if err == nil {
				message.Content = decoded
				message.ContentLoaded = true
			}
		} else {
			message.ContentLoaded = true
		}
		message.Content = safePostgresText(message.Content)
		metadata := sandbox.InspectContent(message.Content, contentHash, message.ContentRef)
		message.ContentType = metadata.Type
		if message.ContentSize == 0 {
			message.ContentSize = metadata.Size
		}
		result = append(result, message)
	}
	return result, rows.Err()
}

func (s *Store) sandboxMessagesByAudit(
	ctx context.Context,
	auditIDs []string,
) (map[string][]sandboxMessage, error) {
	result := make(map[string][]sandboxMessage, len(auditIDs))
	const chunkSize = 500
	for offset := 0; offset < len(auditIDs); offset += chunkSize {
		end := min(offset+chunkSize, len(auditIDs))
		chunk := auditIDs[offset:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, 0, len(chunk))
		for _, auditID := range chunk {
			args = append(args, auditID)
		}
		rows, err := s.db.Query(`
			SELECT m.audit_id, m.message_index, m.role, m.event, m.tool_name,
				m.tool_use_id, m.content, m.content_hash,
				COALESCE(o.encoding, ''), COALESCE(o.key_version, ''),
				o.nonce, o.content, COALESCE(o.byte_length, 0)
			FROM security_audit_messages m
			LEFT JOIN security_audit_content_objects o ON o.object_hash=m.content_hash
			WHERE m.audit_id IN (`+placeholders+`)
			ORDER BY m.audit_id, m.message_index`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var auditID string
			var message sandboxMessage
			var contentHash, encoding, keyVersion string
			var nonce, encodedContent []byte
			var contentSize int
			if err := rows.Scan(
				&auditID, &message.Index, &message.Role, &message.Event,
				&message.ToolName, &message.ToolUseID, &message.Content,
				&contentHash, &encoding, &keyVersion, &nonce, &encodedContent, &contentSize,
			); err != nil {
				rows.Close()
				return nil, err
			}
			message.ContentHash = contentHash
			message.Encoding = encoding
			message.KeyVersion = keyVersion
			message.ContentSize = contentSize
			message.ContentRef = contentHash
			if message.Content == "" && contentHash != "" {
				decoded, decodeErr := s.decodeContentObject(
					contentHash, encoding, keyVersion, nonce, encodedContent,
				)
				if decodeErr == nil {
					message.Content = decoded
					message.ContentLoaded = true
				}
			} else {
				message.ContentLoaded = true
			}
			message.Content = safePostgresText(message.Content)
			metadata := sandbox.InspectContent(message.Content, contentHash, message.ContentRef)
			message.ContentType = metadata.Type
			if message.ContentSize == 0 {
				message.ContentSize = metadata.Size
			}
			result[auditID] = append(result[auditID], message)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return result, nil
}

func (s *Store) sandboxTopologyBySession(
	ctx context.Context,
	snapshots []sandboxAuditSnapshot,
) (map[string]map[string]sandboxTopologyMeta, error) {
	ids := make([]string, 0, len(snapshots))
	for _, snapshot := range snapshots {
		ids = appendUniqueStoreString(ids, snapshot.SessionID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	params := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := s.db.Query(`
		SELECT chat_session_id, call_id, kind, label, risk_level, risk_count
		FROM gateway_topology_tool_calls
		WHERE chat_session_id IN (`+params+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]map[string]sandboxTopologyMeta)
	for rows.Next() {
		var sessionID, callID, kind, label, risk string
		var riskCount int
		if err := rows.Scan(&sessionID, &callID, &kind, &label, &risk, &riskCount); err != nil {
			return nil, err
		}
		if result[sessionID] == nil {
			result[sessionID] = make(map[string]sandboxTopologyMeta)
		}
		result[sessionID][callID] = sandboxTopologyMeta{
			Kind: kind, ToolName: label, RiskLevel: risk, RiskCount: riskCount,
		}
	}
	return result, rows.Err()
}

func buildSandboxExchanges(
	snapshot sandboxAuditSnapshot,
	messages []sandboxMessage,
	topology map[string]sandboxTopologyMeta,
) []sandbox.ToolExchange {
	return normalizeSandboxWindow([]sandboxAuditRecord{{
		Snapshot: snapshot, Messages: messages,
	}}, map[string]map[string]sandboxTopologyMeta{
		snapshot.SessionID: topology,
	}).Exchanges
}

type sandboxSnapshotNormalization struct {
	Exchanges []sandbox.ToolExchange
	Events    []sandbox.NormalizedToolEvent
	Turns     []sandbox.TurnState
}

type sandboxAuditRecord struct {
	Snapshot sandboxAuditSnapshot
	Messages []sandboxMessage
}

type sandboxWindowEntry struct {
	Snapshot sandboxAuditSnapshot
	Message  sandboxMessage
	Order    int
}

type sandboxCallCandidate struct {
	Entry   sandboxWindowEntry
	Context string
	Key     string
}

// normalizeSandboxWindow derives tool pairs from every business model API
// exchange in the selected audit window. Tool calls and results may live in
// different exchanges, so pairing must not be restricted to the latest audit
// snapshot. Exact provider call IDs are authoritative; the exchange containing
// the call remains the stable owner of the resulting tool exchange.
func normalizeSandboxWindow(
	records []sandboxAuditRecord,
	topology map[string]map[string]sandboxTopologyMeta,
) sandboxSnapshotNormalization {
	orderedRecords := append([]sandboxAuditRecord(nil), records...)
	sort.SliceStable(orderedRecords, func(i, j int) bool {
		if orderedRecords[i].Snapshot.AuditedAt.Equal(orderedRecords[j].Snapshot.AuditedAt) {
			return orderedRecords[i].Snapshot.AuditID < orderedRecords[j].Snapshot.AuditID
		}
		return orderedRecords[i].Snapshot.AuditedAt.Before(orderedRecords[j].Snapshot.AuditedAt)
	})

	type sessionContext struct {
		user      string
		assistant string
	}
	contexts := make(map[string]*sessionContext)
	entries := make([]sandboxWindowEntry, 0)
	order := 0
	for _, record := range orderedRecords {
		messages := append([]sandboxMessage(nil), record.Messages...)
		sort.SliceStable(messages, func(i, j int) bool { return messages[i].Index < messages[j].Index })
		for _, message := range messages {
			entry := sandboxWindowEntry{
				Snapshot: record.Snapshot,
				Message:  message,
				Order:    order,
			}
			entries = append(entries, entry)
			order++
			context := contexts[record.Snapshot.SessionID]
			if context == nil {
				context = &sessionContext{}
				contexts[record.Snapshot.SessionID] = context
			}
			switch strings.ToLower(strings.TrimSpace(message.Role)) {
			case "user":
				if text := compactSandboxText(message.Content, 500); text != "" {
					context.user = text
				}
			case "assistant":
				if sandbox.NormalizeEvent(message.Event) == sandbox.EventKindContext {
					if text := compactSandboxText(message.Content, 500); text != "" {
						context.assistant = text
					}
				}
			}
		}
	}

	toolNames := make(map[string]string)
	for _, entry := range entries {
		if sandbox.NormalizeEvent(entry.Message.Event) == sandbox.EventKindCall {
			id := strings.TrimSpace(entry.Message.ToolUseID)
			if id != "" && strings.TrimSpace(entry.Message.ToolName) != "" {
				toolNames[entry.Snapshot.SessionID+"\x00"+id] = entry.Message.ToolName
			}
		}
	}

	callByKey := make(map[string]int)
	calls := make([]sandboxCallCandidate, 0)
	for _, entry := range entries {
		if sandbox.NormalizeEvent(entry.Message.Event) != sandbox.EventKindCall {
			continue
		}
		id := strings.TrimSpace(entry.Message.ToolUseID)
		argsHash := sandbox.InspectContent(
			entry.Message.Content, entry.Message.ContentHash, entry.Message.ContentRef,
		).Hash
		key := strings.Join([]string{
			entry.Snapshot.SessionID, id, argsHash,
		}, "\x00")
		if id == "" {
			key = strings.Join([]string{
				entry.Snapshot.SessionID, entry.Snapshot.AuditID,
				fmt.Sprintf("%d", entry.Message.Index), argsHash,
			}, "\x00")
		}
		if _, exists := callByKey[key]; exists {
			continue
		}
		context := contexts[entry.Snapshot.SessionID]
		callContext := ""
		if context != nil {
			callContext = compactSandboxText(strings.Join(
				nonEmptyStrings(context.user, context.assistant), "\n",
			), 1000)
		}
		callByKey[key] = len(calls)
		calls = append(calls, sandboxCallCandidate{
			Entry: entry, Context: callContext, Key: key,
		})
	}

	resultsByID := make(map[string]sandboxWindowEntry)
	resultByKey := make(map[string]sandboxWindowEntry)
	resultKeys := make([]string, 0)
	for _, entry := range entries {
		if sandbox.NormalizeEvent(entry.Message.Event) != sandbox.EventKindResult {
			continue
		}
		id := strings.TrimSpace(entry.Message.ToolUseID)
		resultHash := sandbox.InspectContent(
			entry.Message.Content, entry.Message.ContentHash, entry.Message.ContentRef,
		).Hash
		key := strings.Join([]string{
			entry.Snapshot.SessionID, id, resultHash,
		}, "\x00")
		if _, exists := resultByKey[key]; !exists {
			resultKeys = append(resultKeys, key)
		}
		if _, exists := resultByKey[key]; !exists {
			resultByKey[key] = entry
		}
	}
	for _, key := range resultKeys {
		entry := resultByKey[key]
		id := strings.TrimSpace(entry.Message.ToolUseID)
		if id == "" {
			continue
		}
		resultKey := entry.Snapshot.SessionID + "\x00" + id
		current, exists := resultsByID[resultKey]
		if !exists || entry.Snapshot.AuditedAt.After(current.Snapshot.AuditedAt) ||
			(entry.Snapshot.AuditedAt.Equal(current.Snapshot.AuditedAt) &&
				entry.Message.Index > current.Message.Index) {
			resultsByID[resultKey] = entry
		}
	}

	exchanges := make([]sandbox.ToolExchange, 0, len(calls)+len(resultKeys))
	events := make([]sandbox.NormalizedToolEvent, 0, len(calls)+len(resultKeys))
	usedResults := make(map[string]bool)
	for _, call := range calls {
		message := call.Entry.Message
		resultKey := call.Entry.Snapshot.SessionID + "\x00" + strings.TrimSpace(message.ToolUseID)
		result, hasResult := resultsByID[resultKey]
		if message.ToolUseID != "" && hasResult {
			for key, candidate := range resultByKey {
				if candidate.Snapshot.SessionID == call.Entry.Snapshot.SessionID &&
					strings.TrimSpace(candidate.Message.ToolUseID) ==
						strings.TrimSpace(message.ToolUseID) {
					usedResults[key] = true
				}
			}
		}
		originalToolName := strings.TrimSpace(message.ToolName)
		if originalToolName == "" {
			originalToolName = toolNames[call.Entry.Snapshot.SessionID+"\x00"+strings.TrimSpace(message.ToolUseID)]
		}
		meta := topology[call.Entry.Snapshot.SessionID][strings.TrimSpace(message.ToolUseID)]
		if originalToolName == "" {
			originalToolName = meta.ToolName
		}
		canonicalTool := sandbox.CanonicalToolName(originalToolName)
		capability := sandbox.CapabilityFor(originalToolName)
		normalizedCallID, callIDSource := sandbox.NormalizeCallID(
			strings.TrimSpace(message.ToolUseID),
			call.Entry.Snapshot.SessionID,
			call.Entry.Snapshot.AuditID,
			message.Index,
		)
		status := "pending"
		resultText := ""
		resultStatus := "unavailable"
		resultReceivedAt := time.Time{}
		contentType := message.ContentType
		contentSize := message.ContentSize
		contentRef := message.ContentRef
		warnings := append([]string(nil), sandbox.InspectContent(
			message.Content, message.ContentHash, message.ContentRef,
		).Warnings...)
		lastSeen := call.Entry.Snapshot.AuditedAt
		if hasResult {
			status = "paired"
			resultText = result.Message.Content
			resultStatus = sandbox.NormalizeResultStatus("", resultText)
			resultReceivedAt = result.Snapshot.AuditedAt
			contentType = firstNonEmptyStore(result.Message.ContentType, contentType)
			if result.Message.ContentSize > 0 {
				contentSize = result.Message.ContentSize
			}
			contentRef = firstNonEmptyStore(result.Message.ContentRef, contentRef)
			warnings = appendUniqueStoreString(warnings, sandbox.InspectContent(
				result.Message.Content, result.Message.ContentHash, result.Message.ContentRef,
			).Warnings...)
			if result.Snapshot.AuditedAt.After(lastSeen) {
				lastSeen = result.Snapshot.AuditedAt
			}
		} else if callIDSource != "provider" {
			status = "unpaired_no_call_id"
			warnings = appendUniqueStoreString(warnings, "missing_protocol_call_id")
		} else if time.Now().UTC().After(
			call.Entry.Snapshot.AuditedAt.Add(sandbox.DefaultStaleAfter),
		) {
			status = "expired"
			contentType = firstNonEmptyStore(contentType, expectedResultContentType(capability))
			warnings = appendUniqueStoreString(warnings, "tool_result_not_observed")
		}
		knownTool := sandbox.KnownTool(originalToolName)
		if !knownTool {
			warnings = appendUniqueStoreString(warnings, "unknown_tool_using_generic_analysis")
		}
		disposition := sandbox.AnalysisDispositionFor(status, capability, knownTool)
		exchange := sandboxExchange(sandboxExchangeInput{
			Snapshot: call.Entry.Snapshot, TurnID: sandboxSnapshotExchangeID(call.Entry.Snapshot),
			CallID: normalizedCallID, CallIDSource: callIDSource,
			SourceEventType: message.Event, EventType: string(sandbox.EventKindCall),
			OriginalToolName: originalToolName, CanonicalToolName: canonicalTool,
			Capability: capability.Category, Arguments: message.Content, Result: resultText,
			ResultStatus: resultStatus, PairStatus: status, Context: call.Context,
			Meta: meta, Sequence: call.Entry.Order, HasResult: hasResult,
			ArgumentsRawHash: message.ContentHash,
			ResultRawHash:    result.Message.ContentHash, ContentType: contentType,
			ContentSize: contentSize, ContentRef: contentRef,
			Warnings: warnings, Disposition: disposition,
			Coverage:         sandbox.CoverageFor(status, disposition),
			ResultReceivedAt: resultReceivedAt,
		})
		exchange.ID = sandboxBusinessExchangeID(
			call.Entry.Snapshot.SessionID, call.Key, message.ContentHash,
		)
		exchange.FirstSeenAt = call.Entry.Snapshot.AuditedAt
		exchange.SourceUpdatedAt = lastSeen
		exchange.LastSeenAt = lastSeen
		exchanges = append(exchanges, exchange)

		callEvent := normalizedCallEvent(
			call.Entry.Snapshot, message, normalizedCallID, callIDSource,
			status, disposition, warnings,
		)
		callEvent.ResultStatus = resultStatus
		if !hasResult {
			callEvent.ContentType = contentType
			callEvent.ContentSize = contentSize
			callEvent.ContentRef = contentRef
		}
		callEvent.ObservedAt = call.Entry.Snapshot.AuditedAt
		events = append(events, callEvent)
		if hasResult {
			resultEvent := normalizedResultEvent(
				result.Snapshot, result.Message,
				strings.TrimSpace(result.Message.ToolUseID),
				"paired", sandbox.DispositionAnalyze,
			)
			resultEvent.ObservedAt = result.Snapshot.AuditedAt
			events = append(events, resultEvent)
		}
	}

	for _, key := range resultKeys {
		if usedResults[key] {
			continue
		}
		result := resultByKey[key]
		message := result.Message
		originalToolName := strings.TrimSpace(message.ToolName)
		if originalToolName == "" {
			originalToolName = toolNames[result.Snapshot.SessionID+"\x00"+strings.TrimSpace(message.ToolUseID)]
		}
		capability := sandbox.CapabilityFor(originalToolName)
		pairStatus := "orphan"
		if strings.TrimSpace(message.ToolUseID) == "" {
			pairStatus = "orphan_no_call_id"
		}
		disposition := sandbox.AnalysisDispositionFor(
			pairStatus, capability, sandbox.KnownTool(originalToolName),
		)
		exchange := sandboxExchange(sandboxExchangeInput{
			Snapshot: result.Snapshot, TurnID: sandboxSnapshotExchangeID(result.Snapshot),
			CallID: strings.TrimSpace(message.ToolUseID), CallIDSource: "provider",
			SourceEventType: message.Event, EventType: string(sandbox.EventKindResult),
			OriginalToolName:  originalToolName,
			CanonicalToolName: sandbox.CanonicalToolName(originalToolName),
			Capability:        capability.Category, Result: message.Content,
			ResultStatus: sandbox.NormalizeResultStatus("", message.Content),
			PairStatus:   pairStatus, Meta: topology[result.Snapshot.SessionID][message.ToolUseID],
			Sequence: result.Order, HasResult: true, ResultRawHash: message.ContentHash,
			ContentType: message.ContentType, ContentSize: message.ContentSize,
			ContentRef: message.ContentRef,
			Warnings: sandbox.InspectContent(
				message.Content, message.ContentHash, message.ContentRef,
			).Warnings,
			Disposition: disposition, Coverage: sandbox.CoverageFor(pairStatus, disposition),
			ResultReceivedAt: result.Snapshot.AuditedAt,
		})
		exchange.ID = sandboxBusinessExchangeID(
			result.Snapshot.SessionID, key, message.ContentHash,
		)
		exchange.FirstSeenAt = result.Snapshot.AuditedAt
		exchange.LastSeenAt = result.Snapshot.AuditedAt
		exchanges = append(exchanges, exchange)

		resultEvent := normalizedResultEvent(
			result.Snapshot, message, message.ToolUseID, pairStatus, disposition,
		)
		resultEvent.ObservedAt = result.Snapshot.AuditedAt
		events = append(events, resultEvent)
	}
	for _, entry := range entries {
		kind := sandbox.NormalizeEvent(entry.Message.Event)
		if kind == sandbox.EventKindCall || kind == sandbox.EventKindResult {
			continue
		}
		if (kind == sandbox.EventKindUnknown && strings.TrimSpace(entry.Message.Event) != "") ||
			(strings.EqualFold(strings.TrimSpace(entry.Message.Role), "tool") &&
				(entry.Message.ToolName != "" || entry.Message.ToolUseID != "")) {
			event := normalizedUnknownEvent(entry.Snapshot, entry.Message, kind)
			event.ObservedAt = entry.Snapshot.AuditedAt
			events = append(events, event)
		}
	}

	sort.SliceStable(exchanges, func(i, j int) bool { return exchanges[i].Sequence < exchanges[j].Sequence })
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].ObservedAt.Equal(events[j].ObservedAt) {
			if events[i].AuditID != events[j].AuditID {
				return events[i].AuditID < events[j].AuditID
			}
			return events[i].MessageIndex < events[j].MessageIndex
		}
		return events[i].ObservedAt.Before(events[j].ObservedAt)
	})
	attachSandboxRelations(exchanges)
	return sandboxSnapshotNormalization{
		Exchanges: exchanges, Events: events, Turns: deriveSandboxTurns(exchanges),
	}
}

func sandboxBusinessExchangeID(sessionID, pairKey, contentHash string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		sessionID, pairKey, contentHash,
	}, "\x00")))
	return "sx-" + hex.EncodeToString(sum[:12])
}

func sandboxSnapshotExchangeID(snapshot sandboxAuditSnapshot) string {
	return firstNonEmptyStore(snapshot.ExchangeID, snapshot.AuditID)
}

// normalizeSandboxSnapshot is retained for legacy single-audit callers. Current
// synchronization must use normalizeSandboxWindow so a tool result can pair with
// a call from an earlier business API exchange.
func normalizeSandboxSnapshot(
	snapshot sandboxAuditSnapshot,
	messages []sandboxMessage,
	topology map[string]sandboxTopologyMeta,
) sandboxSnapshotNormalization {
	type callRecord struct {
		message     sandboxMessage
		turnID      string
		context     string
		blockLastAt int
	}
	results := make(map[string]sandboxMessage)
	resultMessages := make([]sandboxMessage, 0)
	events := make([]sandbox.NormalizedToolEvent, 0, len(messages))
	var calls []callRecord
	var lastUser, lastAssistant string
	callBlockStart := -10
	callBlockID := ""
	for _, message := range messages {
		kind := sandbox.NormalizeEvent(message.Event)
		if kind == sandbox.EventKindCall {
			if callBlockID == "" || message.Index != callBlockStart+1 {
				callBlockStart = message.Index
				callBlockID = fmt.Sprintf("%s-turn-%d", snapshot.SessionID, callBlockStart)
			} else {
				callBlockStart = message.Index
			}
			context := compactSandboxText(strings.Join(nonEmptyStrings(lastUser, lastAssistant), "\n"), 1000)
			calls = append(calls, callRecord{
				message: message, turnID: callBlockID, context: context, blockLastAt: message.Index,
			})
			continue
		}
		callBlockID = ""
		if kind == sandbox.EventKindResult {
			id := strings.TrimSpace(message.ToolUseID)
			if id != "" {
				results[id] = message
			}
			resultMessages = append(resultMessages, message)
			continue
		}
		if (kind == sandbox.EventKindUnknown && strings.TrimSpace(message.Event) != "") ||
			(strings.EqualFold(strings.TrimSpace(message.Role), "tool") &&
				(message.ToolName != "" || message.ToolUseID != "")) {
			events = append(events, normalizedUnknownEvent(snapshot, message, kind))
		}
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "user":
			if text := compactSandboxText(message.Content, 500); text != "" {
				lastUser = text
			}
		case "assistant":
			if kind == sandbox.EventKindContext {
				if text := compactSandboxText(message.Content, 500); text != "" {
					lastAssistant = text
				}
			}
		}
	}

	exchanges := make([]sandbox.ToolExchange, 0, len(calls)+len(results))
	calledIDs := make(map[string]bool, len(calls))
	usedResults := make(map[string]bool)
	for _, call := range calls {
		callID := strings.TrimSpace(call.message.ToolUseID)
		if callID != "" {
			calledIDs[callID] = true
		}
		result, hasResult := results[callID]
		if callID != "" && hasResult {
			usedResults[callID] = true
		}
		originalToolName := strings.TrimSpace(call.message.ToolName)
		meta := topology[callID]
		if originalToolName == "" {
			originalToolName = meta.ToolName
		}
		canonicalTool := sandbox.CanonicalToolName(originalToolName)
		capability := sandbox.CapabilityFor(originalToolName)
		callID, callIDSource := sandbox.NormalizeCallID(
			callID, snapshot.SessionID, call.turnID, call.message.Index,
		)
		status := "pending"
		resultText := ""
		resultStatus := "unavailable"
		resultReceivedAt := time.Time{}
		contentType := call.message.ContentType
		contentSize := call.message.ContentSize
		contentRef := call.message.ContentRef
		warnings := append([]string(nil), sandbox.InspectContent(
			call.message.Content, call.message.ContentHash, call.message.ContentRef,
		).Warnings...)
		if hasResult {
			status = "paired"
			resultText = result.Content
			resultStatus = sandbox.NormalizeResultStatus("", resultText)
			resultReceivedAt = snapshot.AuditedAt
			contentType = firstNonEmptyStore(result.ContentType, contentType)
			if result.ContentSize > 0 {
				contentSize = result.ContentSize
			}
			contentRef = firstNonEmptyStore(result.ContentRef, contentRef)
			warnings = appendUniqueStoreString(warnings, sandbox.InspectContent(
				result.Content, result.ContentHash, result.ContentRef,
			).Warnings...)
		} else {
			turnClosed := call.blockLastAt+1 < len(messages)
			if callIDSource != "provider" {
				status = "unpaired_no_call_id"
				warnings = appendUniqueStoreString(warnings, "missing_protocol_call_id")
			} else if turnClosed || !snapshot.AuditedAt.IsZero() {
				status = "expired"
				contentType = firstNonEmptyStore(contentType, expectedResultContentType(capability))
				warnings = appendUniqueStoreString(warnings, "tool_result_not_observed")
			}
		}
		knownTool := sandbox.KnownTool(originalToolName)
		if !knownTool {
			warnings = appendUniqueStoreString(warnings, "unknown_tool_using_generic_analysis")
		}
		disposition := sandbox.AnalysisDispositionFor(status, capability, knownTool)
		exchanges = append(exchanges, sandboxExchange(sandboxExchangeInput{
			Snapshot: snapshot, TurnID: call.turnID, CallID: callID,
			CallIDSource: callIDSource, SourceEventType: call.message.Event,
			EventType: string(sandbox.EventKindCall), OriginalToolName: originalToolName,
			CanonicalToolName: canonicalTool, Capability: capability.Category,
			Arguments: call.message.Content, Result: resultText,
			ResultStatus: resultStatus, PairStatus: status, Context: call.context,
			Meta: meta, Sequence: call.message.Index, HasResult: hasResult,
			ArgumentsRawHash: call.message.ContentHash,
			ResultRawHash:    result.ContentHash, ContentType: contentType,
			ContentSize: contentSize, ContentRef: contentRef,
			Warnings: warnings, Disposition: disposition,
			Coverage:         sandbox.CoverageFor(status, disposition),
			ResultReceivedAt: resultReceivedAt,
		}))
		callEvent := normalizedCallEvent(
			snapshot, call.message, callID, callIDSource, status, disposition, warnings,
		)
		callEvent.ResultStatus = resultStatus
		if !hasResult {
			callEvent.ContentType = contentType
			callEvent.ContentSize = contentSize
			callEvent.ContentRef = contentRef
		}
		events = append(events, callEvent)
	}
	for callID, result := range results {
		if usedResults[callID] {
			continue
		}
		originalToolName := strings.TrimSpace(result.ToolName)
		capability := sandbox.CapabilityFor(originalToolName)
		pairStatus := "orphan"
		if strings.TrimSpace(callID) == "" {
			pairStatus = "orphan_no_call_id"
		}
		disposition := sandbox.AnalysisDispositionFor(pairStatus, capability, sandbox.KnownTool(originalToolName))
		exchanges = append(exchanges, sandboxExchange(sandboxExchangeInput{
			Snapshot: snapshot, TurnID: fmt.Sprintf("%s-orphan-%d", snapshot.SessionID, result.Index),
			CallID: callID, CallIDSource: "provider", SourceEventType: result.Event,
			EventType: string(sandbox.EventKindResult), OriginalToolName: originalToolName,
			CanonicalToolName: sandbox.CanonicalToolName(originalToolName),
			Capability:        capability.Category, Result: result.Content,
			ResultStatus: sandbox.NormalizeResultStatus("", result.Content),
			PairStatus:   pairStatus, Meta: topology[callID], Sequence: result.Index,
			HasResult: true, ResultRawHash: result.ContentHash,
			ContentType: result.ContentType, ContentSize: result.ContentSize,
			ContentRef: result.ContentRef,
			Warnings: sandbox.InspectContent(
				result.Content, result.ContentHash, result.ContentRef,
			).Warnings,
			Disposition: disposition, Coverage: sandbox.CoverageFor(pairStatus, disposition),
			ResultReceivedAt: snapshot.AuditedAt,
		}))
		events = append(events, normalizedResultEvent(snapshot, result, callID, pairStatus, disposition))
	}
	for _, message := range resultMessages {
		id := strings.TrimSpace(message.ToolUseID)
		status := "orphan"
		disposition := sandbox.DispositionAnalyzeIncomplete
		if id == "" {
			status = "orphan_no_call_id"
			disposition = sandbox.DispositionRejected
		} else if calledIDs[id] {
			status = "paired"
			disposition = sandbox.DispositionAnalyze
		}
		events = append(events, normalizedResultEvent(
			snapshot, message, id, status, disposition,
		))
	}
	sort.SliceStable(exchanges, func(i, j int) bool { return exchanges[i].Sequence < exchanges[j].Sequence })
	sort.SliceStable(events, func(i, j int) bool { return events[i].MessageIndex < events[j].MessageIndex })
	return sandboxSnapshotNormalization{
		Exchanges: exchanges, Events: events, Turns: deriveSandboxTurns(exchanges),
	}
}

type sandboxExchangeInput struct {
	Snapshot          sandboxAuditSnapshot
	TurnID            string
	CallID            string
	CallIDSource      string
	SourceEventType   string
	EventType         string
	OriginalToolName  string
	CanonicalToolName string
	Capability        string
	Arguments         string
	Result            string
	ResultStatus      string
	PairStatus        string
	Context           string
	Meta              sandboxTopologyMeta
	Sequence          int
	HasResult         bool
	ArgumentsRawHash  string
	ResultRawHash     string
	ContentType       string
	ContentSize       int
	ContentRef        string
	Warnings          []string
	Disposition       sandbox.AnalysisDisposition
	Coverage          sandbox.CoverageStatus
	ResultReceivedAt  time.Time
}

func sandboxExchange(input sandboxExchangeInput) sandbox.ToolExchange {
	fingerprintPayload := strings.Join([]string{
		input.Snapshot.SessionID, input.TurnID, input.CallID,
		input.OriginalToolName, input.CanonicalToolName, input.Arguments,
		input.Result, input.ResultStatus, input.PairStatus, input.Context,
		string(input.Disposition), input.ContentType,
	}, "\x00")
	sum := sha256.Sum256([]byte(fingerprintPayload))
	fingerprint := hex.EncodeToString(sum[:])
	kind := input.Meta.Kind
	if kind == "" {
		kind = input.Capability
	}
	if kind == "" {
		kind = "tool"
	}
	argumentsHash := input.ArgumentsRawHash
	if argumentsHash == "" {
		argumentsHash = sandbox.InspectContent(input.Arguments, "", "").Hash
	}
	resultHash := input.ResultRawHash
	if resultHash == "" && input.Result != "" {
		resultHash = sandbox.InspectContent(input.Result, "", "").Hash
	}
	pendingDeadline := time.Time{}
	if input.PairStatus == "pending" {
		pendingDeadline = input.Snapshot.AuditedAt.Add(sandbox.DefaultStaleAfter)
	}
	exchange := sandbox.ToolExchange{
		ID:        "sx-" + hex.EncodeToString(sum[:12]),
		SessionID: input.Snapshot.SessionID, FlowID: input.Snapshot.FlowID,
		TerminalID: input.Snapshot.TerminalID, AppID: input.Snapshot.AppID,
		AgentType: input.Snapshot.AgentType, Domain: input.Snapshot.Domain,
		TurnID: input.TurnID, CallID: input.CallID, CallIDSource: input.CallIDSource,
		SourceEventType: input.SourceEventType, EventType: input.EventType,
		OriginalToolName: input.OriginalToolName, CanonicalToolName: input.CanonicalToolName,
		ToolName: input.OriginalToolName, Capability: input.Capability,
		AssetKind: kind, Arguments: input.Arguments, Result: input.Result,
		ResultStatus: input.ResultStatus, PairStatus: input.PairStatus,
		Context: input.Context, Sequence: input.Sequence, Fingerprint: fingerprint,
		ArgumentsRawHash: argumentsHash, ResultRawHash: resultHash,
		ContentType: input.ContentType, ContentSize: input.ContentSize,
		ContentRef: input.ContentRef, NormalizationVersion: sandbox.NormalizationVersion,
		NormalizationWarnings: append([]string(nil), input.Warnings...),
		AnalysisDisposition:   string(input.Disposition),
		CoverageStatus:        string(input.Coverage),
		SourceUpdatedAt:       input.Snapshot.AuditedAt, FirstSeenAt: input.Snapshot.AuditedAt,
		LastSeenAt: input.Snapshot.AuditedAt, ResultReceivedAt: input.ResultReceivedAt,
		PendingDeadline: pendingDeadline, ExistingRisk: input.Meta.RiskLevel,
		ExistingFindings: input.Meta.RiskCount,
	}
	sandbox.ApplyResultDimensions(&exchange)
	return exchange
}

func expectedResultContentType(capability sandbox.ToolCapability) string {
	for _, kind := range capability.ResultKinds {
		if kind != "text" && kind != "json" && kind != "error" && kind != "unavailable" {
			return kind
		}
	}
	return ""
}

func normalizedCallEvent(
	snapshot sandboxAuditSnapshot,
	message sandboxMessage,
	callID, callIDSource, pairStatus string,
	disposition sandbox.AnalysisDisposition,
	warnings []string,
) sandbox.NormalizedToolEvent {
	canonical := sandbox.CanonicalToolName(message.ToolName)
	metadata := sandbox.InspectContent(message.Content, message.ContentHash, message.ContentRef)
	return sandbox.NormalizedToolEvent{
		ID:      sandboxNormalizedEventID(snapshot.AuditID, message.Index),
		AuditID: snapshot.AuditID, MessageIndex: message.Index,
		SessionID: snapshot.SessionID, FlowID: snapshot.FlowID,
		TerminalID: snapshot.TerminalID, AppID: snapshot.AppID,
		AgentType: snapshot.AgentType, Domain: snapshot.Domain,
		SourceEventType: message.Event, EventType: string(sandbox.EventKindCall),
		OriginalToolName: message.ToolName, CanonicalToolName: canonical,
		CallID: callID, CallIDSource: callIDSource,
		ArgumentsRawHash: firstNonEmptyStore(message.ContentHash, metadata.Hash),
		ContentType:      metadata.Type, ContentSize: firstNonZeroStore(message.ContentSize, metadata.Size),
		ContentRef: metadata.Reference, PairStatus: pairStatus,
		AnalysisDisposition:   string(disposition),
		NormalizationVersion:  sandbox.NormalizationVersion,
		NormalizationWarnings: append([]string(nil), warnings...),
		ObservedAt:            snapshot.AuditedAt, CreatedAt: time.Now().UTC(),
	}
}

func normalizedResultEvent(
	snapshot sandboxAuditSnapshot,
	message sandboxMessage,
	callID, pairStatus string,
	disposition sandbox.AnalysisDisposition,
) sandbox.NormalizedToolEvent {
	metadata := sandbox.InspectContent(message.Content, message.ContentHash, message.ContentRef)
	return sandbox.NormalizedToolEvent{
		ID:      sandboxNormalizedEventID(snapshot.AuditID, message.Index),
		AuditID: snapshot.AuditID, MessageIndex: message.Index,
		SessionID: snapshot.SessionID, FlowID: snapshot.FlowID,
		TerminalID: snapshot.TerminalID, AppID: snapshot.AppID,
		AgentType: snapshot.AgentType, Domain: snapshot.Domain,
		SourceEventType: message.Event, EventType: string(sandbox.EventKindResult),
		OriginalToolName:  message.ToolName,
		CanonicalToolName: sandbox.CanonicalToolName(message.ToolName),
		CallID:            callID, CallIDSource: "provider",
		ResultRawHash: firstNonEmptyStore(message.ContentHash, metadata.Hash),
		ContentType:   metadata.Type, ContentSize: firstNonZeroStore(message.ContentSize, metadata.Size),
		ContentRef:   metadata.Reference,
		ResultStatus: sandbox.NormalizeResultStatus("", message.Content),
		PairStatus:   pairStatus, AnalysisDisposition: string(disposition),
		NormalizationVersion:  sandbox.NormalizationVersion,
		NormalizationWarnings: append([]string(nil), metadata.Warnings...),
		ObservedAt:            snapshot.AuditedAt, CreatedAt: time.Now().UTC(),
	}
}

func normalizedUnknownEvent(
	snapshot sandboxAuditSnapshot,
	message sandboxMessage,
	kind sandbox.EventKind,
) sandbox.NormalizedToolEvent {
	metadata := sandbox.InspectContent(message.Content, message.ContentHash, message.ContentRef)
	warnings := []string{"unrecognized_tool_event"}
	warnings = appendUniqueStoreString(warnings, metadata.Warnings...)
	return sandbox.NormalizedToolEvent{
		ID:      sandboxNormalizedEventID(snapshot.AuditID, message.Index),
		AuditID: snapshot.AuditID, MessageIndex: message.Index,
		SessionID: snapshot.SessionID, FlowID: snapshot.FlowID,
		TerminalID: snapshot.TerminalID, AppID: snapshot.AppID,
		AgentType: snapshot.AgentType, Domain: snapshot.Domain,
		SourceEventType: message.Event, EventType: string(kind),
		OriginalToolName:  message.ToolName,
		CanonicalToolName: sandbox.CanonicalToolName(message.ToolName),
		CallID:            strings.TrimSpace(message.ToolUseID),
		ContentType:       metadata.Type, ContentSize: firstNonZeroStore(message.ContentSize, metadata.Size),
		ContentRef: metadata.Reference, AnalysisDisposition: string(sandbox.DispositionRejected),
		NormalizationVersion:  sandbox.NormalizationVersion,
		NormalizationWarnings: warnings,
		ObservedAt:            snapshot.AuditedAt, CreatedAt: time.Now().UTC(),
	}
}

func sandboxNormalizedEventID(auditID string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", auditID, index)))
	return "tool-event-" + hex.EncodeToString(sum[:12])
}

func deriveSandboxTurns(exchanges []sandbox.ToolExchange) []sandbox.TurnState {
	byID := make(map[string]*sandbox.TurnState)
	for _, exchange := range exchanges {
		key := exchange.SessionID + "\x00" + exchange.TurnID
		turn := byID[key]
		if turn == nil {
			turn = &sandbox.TurnState{
				SessionID: exchange.SessionID, TurnID: exchange.TurnID,
				ContentVersion: 1, FirstSeenAt: exchange.FirstSeenAt,
				LastSeenAt: exchange.LastSeenAt,
			}
			byID[key] = turn
		}
		turn.ExchangeCount++
		if exchange.FirstSeenAt.Before(turn.FirstSeenAt) || turn.FirstSeenAt.IsZero() {
			turn.FirstSeenAt = exchange.FirstSeenAt
		}
		if exchange.LastSeenAt.After(turn.LastSeenAt) {
			turn.LastSeenAt = exchange.LastSeenAt
		}
		switch exchange.PairStatus {
		case "paired":
			turn.PairedCount++
		case "pending":
			turn.PendingCount++
		case "expired", "unpaired_no_call_id", "orphan", "orphan_no_call_id":
			turn.UnavailableCount++
			if exchange.PairStatus == "orphan" || exchange.PairStatus == "orphan_no_call_id" {
				turn.OrphanCount++
			}
		}
	}
	result := make([]sandbox.TurnState, 0, len(byID))
	for _, turn := range byID {
		switch {
		case turn.PendingCount > 0:
			turn.Status = sandbox.TurnCollecting
		case turn.UnavailableCount > 0 || turn.OrphanCount > 0:
			turn.Status = sandbox.TurnEvidenceMissing
			turn.CompletedAt = turn.LastSeenAt
		default:
			turn.Status = sandbox.TurnReady
			turn.CompletedAt = turn.LastSeenAt
		}
		result = append(result, *turn)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SessionID != result[j].SessionID {
			return result[i].SessionID < result[j].SessionID
		}
		return result[i].TurnID < result[j].TurnID
	})
	return result
}

func firstNonEmptyStore(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func firstNonZeroStore(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func attachSandboxRelations(exchanges []sandbox.ToolExchange) {
	for index := range exchanges {
		if index > 0 && exchanges[index-1].SessionID == exchanges[index].SessionID {
			exchanges[index].Relations = appendUniqueStoreString(
				exchanges[index].Relations, "previous_exchange",
			)
		}
		if index+1 < len(exchanges) && exchanges[index+1].SessionID == exchanges[index].SessionID {
			exchanges[index].Relations = appendUniqueStoreString(
				exchanges[index].Relations, "next_exchange",
			)
		}
		if exchanges[index].PairStatus == "paired" {
			exchanges[index].Relations = appendUniqueStoreString(
				exchanges[index].Relations, "call_has_result",
			)
		}
	}
}

func (s *Store) ToolExchanges(ctx context.Context, filter sandbox.ExchangeFilter) ([]sandbox.ToolExchange, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	where := []string{"last_seen_at >= ?", "last_seen_at <= ?"}
	args := []any{filter.Start.UTC(), filter.End.UTC()}
	if filter.TerminalID != "" {
		where = append(where, "terminal_id=?")
		args = append(args, filter.TerminalID)
	}
	if filter.AgentType != "" {
		where = append(where, "agent_type=?")
		args = append(args, filter.AgentType)
	}
	if filter.ToolName != "" {
		where = append(where, "lower(tool_name)=lower(?)")
		args = append(args, filter.ToolName)
	}
	if filter.SessionID != "" {
		where = append(where, "source_session_id=?")
		args = append(args, filter.SessionID)
	}
	if values := compactStoreValues(filter.SessionIDs); len(values) > 0 {
		where = append(where, "source_session_id IN ("+strings.TrimRight(strings.Repeat("?,", len(values)), ",")+")")
		for _, value := range values {
			args = append(args, value)
		}
	}
	if values := compactStoreValues(filter.TerminalIDs); len(values) > 0 {
		where = append(where, "terminal_id IN ("+strings.TrimRight(strings.Repeat("?,", len(values)), ",")+")")
		for _, value := range values {
			args = append(args, value)
		}
	}
	if values := compactStoreValues(filter.FlowIDs); len(values) > 0 {
		where = append(where, "flow_id IN ("+strings.TrimRight(strings.Repeat("?,", len(values)), ",")+")")
		for _, value := range values {
			args = append(args, value)
		}
	}
	if values := compactStoreValues(filter.TurnIDs); len(values) > 0 {
		where = append(where, "turn_id IN ("+strings.TrimRight(strings.Repeat("?,", len(values)), ",")+")")
		for _, value := range values {
			args = append(args, value)
		}
	}
	if filter.Domain != "" {
		where = append(where, "lower(domain)=lower(?)")
		args = append(args, filter.Domain)
	}
	if filter.PairStatus != "" {
		where = append(where, "pair_status=?")
		args = append(args, filter.PairStatus)
	}
	if filter.Query != "" {
		where = append(where, `(lower(source_session_id || ' ' || tool_name || ' ' || call_id || ' ' || arguments || ' ' || result) LIKE ?)`)
		args = append(args, "%"+strings.ToLower(filter.Query)+"%")
	}
	if len(filter.IDs) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(filter.IDs)), ",")
		where = append(where, "exchange_id IN ("+placeholders+")")
		for _, id := range filter.IDs {
			args = append(args, id)
		}
	}
	if filter.PendingOnly {
		where = append(where, "(analysis_version='' OR analysis_version<>?)")
		args = append(args, filter.Model)
	}
	if filter.UncoveredOnly {
		where = append(where, `NOT EXISTS (
			SELECT 1 FROM sandbox_run_exchanges covered
			JOIN sandbox_analysis_runs run ON run.run_id=covered.run_id
			WHERE covered.exchange_id=e.exchange_id
			  AND run.trigger IN ('realtime','threshold','scheduled')
		)`)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.Query(`
		SELECT `+sandboxExchangeColumns+`
		FROM sandbox_active_tool_exchanges e
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY last_seen_at DESC, source_session_id, sequence, exchange_id
		LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, fmt.Errorf("load sandbox exchanges: %w", err)
	}
	defer rows.Close()
	var result []sandbox.ToolExchange
	for rows.Next() {
		exchange, err := scanSandboxExchange(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, exchange)
	}
	return result, rows.Err()
}

func (s *Store) CreateSandboxRun(ctx context.Context, run sandbox.Run) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	categories, _ := json.Marshal(run.Categories)
	recall, _ := json.Marshal(run.Recall)
	seedEventIDs, _ := json.Marshal(run.SeedEventIDs)
	_, err := s.db.Exec(`
		INSERT INTO sandbox_analysis_runs(
			run_id, dedupe_key, trigger, status, scope_kind, scope_value, range_start,
			range_end, exchange_count, analyzed_exchange_count, finding_count,
			analysis_path, model_call_count, prompt_tokens, completion_tokens,
			cached_tokens, total_tokens, risk_level, action,
			summary, categories_json, model, prompt_version, taxonomy_version,
			normalization_version, trigger_reason, seed_event_ids_json, enforcement_status,
			verdict_conflict, detail_missing, recall_json, error,
			started_at, completed_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET
			dedupe_key=excluded.dedupe_key, status=excluded.status, exchange_count=excluded.exchange_count,
			analyzed_exchange_count=excluded.analyzed_exchange_count,
			finding_count=excluded.finding_count,
			analysis_path=excluded.analysis_path,
			model_call_count=excluded.model_call_count,
			prompt_tokens=excluded.prompt_tokens,
			completion_tokens=excluded.completion_tokens,
			cached_tokens=excluded.cached_tokens,
			total_tokens=excluded.total_tokens,
			risk_level=excluded.risk_level,
			action=excluded.action, summary=excluded.summary,
			categories_json=excluded.categories_json, model=excluded.model,
			prompt_version=excluded.prompt_version,
			taxonomy_version=excluded.taxonomy_version,
			normalization_version=excluded.normalization_version,
			trigger_reason=excluded.trigger_reason,
			seed_event_ids_json=excluded.seed_event_ids_json,
			enforcement_status=excluded.enforcement_status,
			verdict_conflict=excluded.verdict_conflict,
			detail_missing=excluded.detail_missing,
			recall_json=excluded.recall_json,
			error=excluded.error,
			started_at=excluded.started_at, completed_at=excluded.completed_at`,
		run.ID, run.DedupeKey, run.Trigger, run.Status, run.ScopeKind, run.ScopeValue,
		run.RangeStart.UTC(), run.RangeEnd.UTC(), run.ExchangeCount,
		run.AnalyzedCount, run.FindingCount, run.AnalysisPath, run.ModelCallCount,
		run.PromptTokens, run.CompletionTokens, run.CachedTokens, run.TotalTokens,
		run.RiskLevel, run.Action, safePostgresText(run.Summary),
		string(categories), run.Model, run.PromptVersion, run.TaxonomyVersion,
		run.NormalizationVersion, run.TriggerReason, string(seedEventIDs), run.EnforcementStatus,
		run.VerdictConflict, run.DetailMissing, safePostgresText(string(recall)),
		safePostgresText(run.Error),
		run.StartedAt.UTC(), nullableTime(run.CompletedAt),
	)
	return err
}

func (s *Store) ClaimSandboxRun(ctx context.Context, run sandbox.Run) (sandbox.Run, bool, error) {
	if s == nil || s.db == nil {
		return sandbox.Run{}, false, errors.New("platform store is closed")
	}
	if run.DedupeKey == "" {
		return run, true, s.CreateSandboxRun(ctx, run)
	}
	if _, err := s.db.Exec(`
		UPDATE sandbox_analysis_runs
		SET dedupe_key=dedupe_key || ':failed:' || run_id
		WHERE dedupe_key=? AND status='error'`,
		run.DedupeKey,
	); err != nil {
		return sandbox.Run{}, false, err
	}
	categories, _ := json.Marshal(run.Categories)
	recall, _ := json.Marshal(run.Recall)
	seedEventIDs, _ := json.Marshal(run.SeedEventIDs)
	result, err := s.db.Exec(`
		INSERT INTO sandbox_analysis_runs(
			run_id, dedupe_key, trigger, status, scope_kind, scope_value,
			range_start, range_end, exchange_count, analyzed_exchange_count, finding_count,
			analysis_path, model_call_count, prompt_tokens, completion_tokens,
			cached_tokens, total_tokens, risk_level,
			action, summary, categories_json, model, prompt_version, taxonomy_version,
			normalization_version, trigger_reason, seed_event_ids_json, enforcement_status,
			verdict_conflict, detail_missing, recall_json, error,
			started_at, completed_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO NOTHING`,
		run.ID, run.DedupeKey, run.Trigger, run.Status, run.ScopeKind, run.ScopeValue,
		run.RangeStart.UTC(), run.RangeEnd.UTC(), run.ExchangeCount,
		run.AnalyzedCount, run.FindingCount, run.AnalysisPath, run.ModelCallCount,
		run.PromptTokens, run.CompletionTokens, run.CachedTokens, run.TotalTokens,
		run.RiskLevel, run.Action, safePostgresText(run.Summary),
		string(categories), run.Model, run.PromptVersion, run.TaxonomyVersion,
		run.NormalizationVersion, run.TriggerReason, string(seedEventIDs), run.EnforcementStatus,
		run.VerdictConflict, run.DetailMissing, safePostgresText(string(recall)),
		safePostgresText(run.Error),
		run.StartedAt.UTC(), nullableTime(run.CompletedAt),
	)
	if err != nil {
		return sandbox.Run{}, false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return sandbox.Run{}, false, err
	}
	if affected == 1 {
		return run, true, nil
	}
	var existingID, existingStatus string
	var existingExchangeCount, existingAnalyzedCount int
	if err := s.db.QueryRow(`
		SELECT run_id, status, exchange_count, analyzed_exchange_count
		FROM sandbox_analysis_runs
		WHERE dedupe_key=? AND status <> 'error'
		ORDER BY started_at DESC LIMIT 1`, run.DedupeKey,
	).Scan(
		&existingID, &existingStatus, &existingExchangeCount, &existingAnalyzedCount,
	); err != nil {
		return sandbox.Run{}, false, err
	}
	if (existingStatus == string(sandbox.RunStatusCompleted) ||
		existingStatus == string(sandbox.RunStatusPartial)) &&
		run.ExchangeCount > 0 &&
		(existingExchangeCount == 0 ||
			existingAnalyzedCount < existingExchangeCount) {
		// A terminal run that filtered every referenced exchange did not cover
		// the Turn. Releasing its dedupe key lets a bounded retry write a new
		// immutable attempt instead of leaving the Turn permanently deduplicated.
		result, err := s.db.Exec(`
			UPDATE sandbox_analysis_runs
			SET dedupe_key=dedupe_key || ':uncovered:' || run_id
			WHERE run_id=?`, existingID,
		)
		if err != nil {
			return sandbox.Run{}, false, err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return sandbox.Run{}, false, err
		} else if affected == 1 {
			return s.ClaimSandboxRun(ctx, run)
		}
	}
	run.ID = existingID
	return run, false, nil
}

func (s *Store) SaveSandboxAnalysis(
	ctx context.Context,
	run sandbox.Run,
	findings []sandbox.Finding,
	entities []sandbox.Entity,
	relations []sandbox.Relation,
	analyzedIDs []string,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = s.saveSandboxAnalysis(ctx, run, findings, entities, relations, analyzedIDs)
		if err == nil || !isRetryablePostgresTransaction(err) || ctx.Err() != nil {
			return err
		}
		delay := time.Duration(attempt+1) * 100 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func (s *Store) saveSandboxAnalysis(
	ctx context.Context,
	run sandbox.Run,
	findings []sandbox.Finding,
	entities []sandbox.Entity,
	relations []sandbox.Relation,
	analyzedIDs []string,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	if err := lockSandboxSessionsForExchangeIDsTx(transaction, analyzedIDs); err != nil {
		return err
	}
	lockedAnalyzedIDs, err := lockExistingSandboxExchangeIDsTx(transaction, analyzedIDs)
	if err != nil {
		return err
	}
	filteredDetailCount := len(analyzedIDs) - len(lockedAnalyzedIDs)
	analyzedIDs = lockedAnalyzedIDs
	categories := marshalSandboxArray(run.Categories)
	recall, _ := json.Marshal(run.Recall)
	seedEventIDs := marshalSandboxArray(run.SeedEventIDs)
	if _, err := transaction.Exec(`
		UPDATE sandbox_analysis_runs SET
			status=?, exchange_count=?, analyzed_exchange_count=?,
			finding_count=?, analysis_path=?, model_call_count=?,
			prompt_tokens=?, completion_tokens=?, cached_tokens=?, total_tokens=?,
			risk_level=?,
			action=?, summary=?, categories_json=?, model=?,
			prompt_version=?, error=?, started_at=?, completed_at=?,
			taxonomy_version=?, normalization_version=?, trigger_reason=?,
			seed_event_ids_json=?,
			enforcement_status=?, verdict_conflict=?, detail_missing=?, recall_json=?
		WHERE run_id=?`,
		run.Status, run.ExchangeCount, run.AnalyzedCount,
		run.FindingCount, run.AnalysisPath, run.ModelCallCount,
		run.PromptTokens, run.CompletionTokens, run.CachedTokens, run.TotalTokens,
		run.RiskLevel,
		run.Action, safePostgresText(run.Summary), string(categories), run.Model,
		run.PromptVersion, safePostgresText(run.Error), run.StartedAt.UTC(),
		nullableTime(run.CompletedAt), run.TaxonomyVersion,
		run.NormalizationVersion, run.TriggerReason, string(seedEventIDs), run.EnforcementStatus,
		run.VerdictConflict, run.DetailMissing, safePostgresText(string(recall)), run.ID,
	); err != nil {
		return err
	}
	if _, err := transaction.Exec(`DELETE FROM sandbox_analysis_findings WHERE run_id=?`, run.ID); err != nil {
		return err
	}
	if _, err := transaction.Exec(`DELETE FROM sandbox_analysis_relations WHERE run_id=?`, run.ID); err != nil {
		return err
	}
	if _, err := transaction.Exec(`DELETE FROM sandbox_analysis_entities WHERE run_id=?`, run.ID); err != nil {
		return err
	}
	for _, finding := range findings {
		exchangeIDs := marshalSandboxArray(finding.ExchangeIDs)
		capabilities := marshalSandboxArray(finding.Capabilities)
		issues := marshalSandboxArray(finding.SecurityIssues)
		findingCategories := marshalSandboxArray(finding.Categories)
		evidence := marshalSandboxArray(finding.Evidence)
		authorizationEvidence := marshalSandboxArray(finding.AuthorizationEvidence)
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_analysis_findings(
				finding_id, run_id, exchange_id, exchange_fingerprint,
				source_session_id, terminal_id,
				agent_type, tool_name, exchange_ids_json, intent,
				capabilities_json, impact, harm, security_issues_json,
				categories_json, evidence_json, hypothesis, attack_entry, confidence,
				risk_level, action, recommended_action, authorization_status,
				authorization_evidence_json, taxonomy_version, enforcement_status,
				created_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			finding.ID, finding.RunID, finding.ExchangeID, finding.ExchangeFingerprint,
			finding.SessionID,
			finding.TerminalID, finding.AgentType, finding.ToolName,
			string(exchangeIDs), safePostgresText(finding.Intent), string(capabilities),
			safePostgresText(finding.Impact), safePostgresText(finding.Harm),
			string(issues), string(findingCategories),
			string(evidence), safePostgresText(finding.Hypothesis),
			safePostgresText(finding.AttackEntry), finding.Confidence,
			finding.RiskLevel, finding.Action, finding.RecommendedAction,
			finding.AuthorizationStatus, string(authorizationEvidence),
			finding.TaxonomyVersion, finding.EnforcementStatus, finding.CreatedAt.UTC(),
		); err != nil {
			return err
		}
		if sandbox.IsAlertableFinding(finding) {
			if err := upsertSandboxAlertTx(transaction, run, finding); err != nil {
				return err
			}
		}
	}
	for _, relation := range relations {
		evidence, _ := json.Marshal(relation.Evidence)
		result, err := transaction.Exec(`
			INSERT INTO sandbox_analysis_relations(
				relation_id, run_id, source_exchange_id, target_exchange_id,
				source_entity_key, target_entity_key,
				kind, confidence, reason, evidence_json, inferred_by, created_at
			) SELECT ?,?,?,?,?,?,?,?,?,?,?,?
			WHERE (?='' OR EXISTS (
				SELECT 1 FROM sandbox_tool_exchanges WHERE exchange_id=?
			))
			  AND (?='' OR EXISTS (
				SELECT 1 FROM sandbox_tool_exchanges WHERE exchange_id=?
			))`,
			relation.ID, relation.RunID, relation.SourceExchangeID,
			relation.TargetExchangeID, relation.SourceEntityKey,
			relation.TargetEntityKey, relation.Kind, relation.Confidence,
			safePostgresText(relation.Reason), string(evidence), relation.InferredBy,
			relation.CreatedAt.UTC(), relation.SourceExchangeID, relation.SourceExchangeID,
			relation.TargetExchangeID, relation.TargetExchangeID,
		)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			filteredDetailCount++
		}
	}
	for _, entity := range entities {
		evidence, _ := json.Marshal(entity.Evidence)
		if strings.TrimSpace(entity.ExchangeID) == "" {
			filteredDetailCount++
			continue
		}
		result, err := transaction.Exec(`
			INSERT INTO sandbox_analysis_entities(
				entity_id, run_id, exchange_id, entity_kind, entity_key,
				label, confidence, evidence_json, inferred_by, created_at
			) SELECT ?,?,?,?,?,?,?,?,?,?
			WHERE EXISTS (
				SELECT 1 FROM sandbox_tool_exchanges WHERE exchange_id=?
			)`,
			entity.ID, entity.RunID, entity.ExchangeID, entity.Kind,
			entity.Key, safePostgresText(entity.Label), entity.Confidence, string(evidence),
			entity.InferredBy, entity.CreatedAt.UTC(), entity.ExchangeID,
		)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			filteredDetailCount++
		}
	}
	if filteredDetailCount > 0 {
		if _, err := transaction.Exec(`
			UPDATE sandbox_analysis_runs
			SET status=CASE WHEN status='completed' THEN 'partial' ELSE status END,
				detail_missing=TRUE,
				error=CASE
					WHEN error='' THEN ?
					ELSE error || '; ' || ?
				END
			WHERE run_id=?`,
			fmt.Sprintf("filtered %d invalid sandbox exchange references", filteredDetailCount),
			fmt.Sprintf("filtered %d invalid sandbox exchange references", filteredDetailCount),
			run.ID,
		); err != nil {
			return err
		}
	}
	if len(analyzedIDs) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(analyzedIDs)), ",")
		for _, id := range analyzedIDs {
			if _, err := transaction.Exec(`
				INSERT INTO sandbox_run_exchanges(run_id, exchange_id)
				VALUES(?,?) ON CONFLICT DO NOTHING`, run.ID, id); err != nil {
				return err
			}
		}
		args := []any{run.Model + ":" + run.PromptVersion, nullableTime(run.CompletedAt)}
		for _, id := range analyzedIDs {
			args = append(args, id)
		}
		if _, err := transaction.Exec(`
			UPDATE sandbox_tool_exchanges
			SET analysis_version=?, analyzed_at=?
			WHERE exchange_id IN (`+placeholders+`)`, args...); err != nil {
			return err
		}
	}
	var actualFindings, actualAnalyzed int
	if err := transaction.QueryRow(`
		SELECT
			(SELECT count(*) FROM sandbox_analysis_findings WHERE run_id=?),
			(SELECT count(*) FROM sandbox_run_exchanges WHERE run_id=?)`,
		run.ID, run.ID,
	).Scan(&actualFindings, &actualAnalyzed); err != nil {
		return err
	}
	if _, err := transaction.Exec(`
		UPDATE sandbox_analysis_runs
		SET finding_count=?, analyzed_exchange_count=?
		WHERE run_id=?`, actualFindings, actualAnalyzed, run.ID); err != nil {
		return err
	}
	if run.ScopeKind == "turn" && strings.TrimSpace(run.ScopeValue) != "" &&
		(run.Status == sandbox.RunStatusCompleted || run.Status == sandbox.RunStatusPartial) {
		sessionID := ""
		claimCurrent := false
		if err := transaction.QueryRow(`
			SELECT t.source_session_id,
				t.content_version=t.run_content_version AND t.run_id=?
			FROM sandbox_turns t
			WHERE t.turn_id=?
			ORDER BY t.last_seen_at DESC LIMIT 1`, run.ID, run.ScopeValue,
		).Scan(&sessionID, &claimCurrent); err == nil && sessionID != "" && claimCurrent {
			var remaining bool
			if err := transaction.QueryRow(`
				SELECT EXISTS (
					SELECT 1
					FROM sandbox_tool_exchanges exchange
					WHERE exchange.source_session_id=?
					  AND exchange.turn_id=?
					  AND NOT EXISTS (
						SELECT 1
						FROM sandbox_run_exchanges run_exchange
						JOIN sandbox_analysis_runs direct_run
						  ON direct_run.run_id=run_exchange.run_id
						WHERE run_exchange.exchange_id=exchange.exchange_id
						  AND direct_run.trigger IN ('realtime','threshold','scheduled')
					  )
				)`, sessionID, run.ScopeValue,
			).Scan(&remaining); err != nil {
				return err
			}
			if remaining {
				// Large Turns are analyzed in bounded exchange chunks. Release
				// the Turn claim after each completed chunk so the same session
				// can pick up the next uncovered chunk without monopolizing a
				// worker for the full stream lifetime.
				if _, err := transaction.Exec(`
					UPDATE sandbox_turns
					SET run_id='', run_content_version=0,
						run_count=CASE WHEN ? THEN GREATEST(0, run_count-1) ELSE run_count END
					WHERE source_session_id=? AND turn_id=? AND run_id=?`,
					run.Status == sandbox.RunStatusCompleted,
					sessionID, run.ScopeValue, run.ID,
				); err != nil {
					return err
				}
			} else if _, err := transaction.Exec(`
				UPDATE sandbox_turns SET run_id=?, run_count=GREATEST(run_count,1)
				WHERE source_session_id=? AND turn_id=? AND (run_id='' OR run_id=?)`,
				run.ID, sessionID, run.ScopeValue, run.ID,
			); err != nil {
				return err
			}
			if _, err := transaction.Exec(`
				UPDATE sandbox_trigger_outbox
				SET status='done',updated_at=?,lease_owner='',lease_until=NULL
				WHERE chat_session_id=? AND turn_id=?
				  AND status IN ('pending','processing','deferred')`,
				time.Now().UTC(), sessionID, run.ScopeValue,
			); err != nil {
				return err
			}
		}
	}
	if err := s.refreshSandboxPosture(transaction, run); err != nil {
		return err
	}
	return transaction.Commit()
}

func lockSandboxSessionsForExchangeIDsTx(transaction *platformTx, exchangeIDs []string) error {
	if len(exchangeIDs) == 0 {
		return nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(exchangeIDs)), ",")
	args := make([]any, 0, len(exchangeIDs))
	for _, exchangeID := range exchangeIDs {
		args = append(args, exchangeID)
	}
	rows, err := transaction.Query(`
		SELECT DISTINCT source_session_id
		FROM sandbox_tool_exchanges
		WHERE exchange_id IN (`+placeholders+`)
		  AND source_session_id<>''
		ORDER BY source_session_id`, args...)
	if err != nil {
		return fmt.Errorf("load sandbox sessions for analysis lock: %w", err)
	}
	var sessions []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return err
		}
		sessions = append(sessions, sessionID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, sessionID := range sessions {
		if _, err := transaction.Exec(
			`SELECT pg_advisory_xact_lock(hashtextextended(?, 33792611))`,
			sessionID,
		); err != nil {
			return fmt.Errorf("lock sandbox analysis session %s: %w", sessionID, err)
		}
	}
	return nil
}

func isRetryablePostgresTransaction(err error) bool {
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) {
		return false
	}
	return postgresError.Code == "40P01" || postgresError.Code == "40001"
}

func (s *Store) refreshSandboxPosture(tx *platformTx, run sandbox.Run) error {
	if run.CompletedAt.IsZero() {
		return nil
	}
	bucketStart := run.CompletedAt.UTC().Truncate(time.Hour)
	bucketEnd := bucketStart.Add(time.Hour)
	var exchangeCount, runCount, findingCount, high, medium, low, review, block, notEvaluable int
	if err := tx.QueryRow(`
		SELECT
			COALESCE(sum(exchange_count),0), count(*), COALESCE(sum(finding_count),0),
			COALESCE(sum(CASE WHEN risk_level='high' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN risk_level='low' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='review' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='block' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='not_evaluable' THEN 1 ELSE 0 END),0)
		FROM sandbox_analysis_runs
		WHERE completed_at >= ? AND completed_at < ?`,
		bucketStart, bucketEnd,
	).Scan(&exchangeCount, &runCount, &findingCount, &high, &medium, &low, &review, &block, &notEvaluable); err != nil {
		return err
	}
	point := sandbox.PosturePoint{
		Start: bucketStart, End: bucketEnd, Exchanges: exchangeCount,
		Runs: runCount, Findings: findingCount, High: high, Medium: medium,
		Low: low, Review: review, Block: block, NotEvaluable: notEvaluable,
	}
	payload, _ := json.Marshal(point)
	snapshotID := "posture-" + bucketStart.Format("20060102T15")
	_, err := tx.Exec(`
		INSERT INTO sandbox_posture_snapshots(
			snapshot_id, bucket_start, bucket_end, scope_kind, scope_value,
			exchange_count, run_count, finding_count, high_count, medium_count,
			low_count, review_count, block_count, not_evaluable_count,
			payload, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(snapshot_id) DO UPDATE SET
			exchange_count=excluded.exchange_count, run_count=excluded.run_count,
			finding_count=excluded.finding_count, high_count=excluded.high_count,
			medium_count=excluded.medium_count, low_count=excluded.low_count,
			review_count=excluded.review_count, block_count=excluded.block_count,
			not_evaluable_count=excluded.not_evaluable_count,
			payload=excluded.payload, updated_at=excluded.updated_at`,
		snapshotID, bucketStart, bucketEnd, "platform", "",
		exchangeCount, runCount, findingCount, high, medium, low,
		review, block, notEvaluable, payload, time.Now().UTC(),
	)
	return err
}

func (s *Store) SandboxRuns(ctx context.Context, filter sandbox.RunFilter) (sandbox.RunsPage, error) {
	if s == nil || s.db == nil {
		return sandbox.RunsPage{}, errors.New("platform store is closed")
	}
	page, pageSize := filter.Page, filter.PageSize
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	where := []string{"1=1"}
	args := []any{}
	if filter.Status != "" {
		where = append(where, "r.status=?")
		args = append(args, filter.Status)
	}
	if !filter.Start.IsZero() {
		where = append(where, "r.started_at>=?")
		args = append(args, filter.Start)
	}
	if !filter.End.IsZero() {
		where = append(where, "r.started_at<=?")
		args = append(args, filter.End)
	}
	if triggers := splitSandboxTriggers(filter.Trigger); len(triggers) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(triggers)), ",")
		where = append(where, "r.trigger IN ("+placeholders+")")
		for _, trigger := range triggers {
			args = append(args, trigger)
		}
	}
	if filter.ExcludeEmptyBaseline ||
		strings.Contains(strings.ToLower(filter.Trigger), sandbox.TriggerHunt) {
		where = append(where, `NOT (lower(r.trigger_reason) LIKE 'scheduled:%'
			AND r.exchange_count=0 AND r.finding_count=0)`)
	}
	exchangeFilter := func(column, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		where = append(where, `EXISTS (
			SELECT 1 FROM sandbox_run_exchanges re
			JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
			WHERE re.run_id=r.run_id AND lower(e.`+column+`)=lower(?)
		)`)
		args = append(args, value)
	}
	if sessionID := strings.TrimSpace(filter.Session); sessionID != "" {
		// Turn runs are associated with their session before analysis writes
		// run_exchanges. Include both the Turn claim and session-scoped runs so
		// queued/analyzing work remains visible through the session API.
		where = append(where, `(
			(r.scope_kind='session' AND r.scope_value=?)
			OR EXISTS (
				SELECT 1 FROM sandbox_turns turn
				WHERE turn.run_id=r.run_id
				  AND turn.source_session_id=?
			)
			OR EXISTS (
				SELECT 1 FROM sandbox_run_exchanges re
				JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
				WHERE re.run_id=r.run_id AND e.source_session_id=?
			)
		)`)
		args = append(args, sessionID, sessionID, sessionID)
	}
	exchangeFilter("terminal_id", filter.Terminal)
	exchangeFilter("agent_type", filter.Agent)
	exchangeFilter("tool_name", filter.Tool)
	if filter.Risk != "" {
		where = append(where, "lower(r.risk_level)=lower(?)")
		args = append(args, filter.Risk)
	}
	if filter.Action != "" {
		where = append(where, "lower(r.action)=lower(?)")
		args = append(args, filter.Action)
	}
	if filter.Category != "" {
		where = append(where, `EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(
				CASE WHEN jsonb_typeof(r.categories_json::jsonb)='array'
					THEN r.categories_json::jsonb ELSE '[]'::jsonb END
			) category
			WHERE category=?
		)`)
		args = append(args, filter.Category)
	}
	if filter.State != "" {
		where = append(where, `EXISTS (
			SELECT 1 FROM sandbox_analysis_findings finding
			JOIN sandbox_alert_occurrences occurrence ON occurrence.finding_id=finding.finding_id
			JOIN sandbox_alert_events alert ON alert.alert_id=occurrence.alert_id
			WHERE finding.run_id=r.run_id AND lower(alert.status)=lower(?)
		)`)
		args = append(args, filter.State)
	}
	if filter.Query != "" {
		query := "%" + strings.ToLower(filter.Query) + "%"
		where = append(where, `(lower(r.run_id || ' ' || r.trigger || ' ' || r.scope_kind || ' ' ||
			r.scope_value || ' ' || r.summary || ' ' || r.model || ' ' || r.prompt_version || ' ' || r.error) LIKE ?
			OR EXISTS (
				SELECT 1 FROM sandbox_run_exchanges re
				JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
				WHERE re.run_id=r.run_id AND lower(
					e.source_session_id || ' ' || e.terminal_id || ' ' || e.app_id || ' ' ||
					e.agent_type || ' ' || e.domain || ' ' || e.tool_name || ' ' || e.turn_id
				) LIKE ?
			))`)
		args = append(args, query, query)
	}
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM sandbox_analysis_runs r WHERE `+strings.Join(where, " AND "), args...).Scan(&total); err != nil {
		return sandbox.RunsPage{}, err
	}
	rows, err := s.db.Query(`
		SELECT r.run_id, r.trigger, r.status, r.scope_kind, r.scope_value, r.range_start,
			r.range_end, r.exchange_count, r.analyzed_exchange_count, r.finding_count,
			r.analysis_path, r.model_call_count, r.prompt_tokens, r.completion_tokens,
			r.cached_tokens, r.total_tokens, r.risk_level, r.action,
			r.summary, r.categories_json, r.model, r.prompt_version, r.error,
			r.started_at, r.completed_at, r.taxonomy_version, r.normalization_version,
			r.trigger_reason, r.seed_event_ids_json, r.enforcement_status,
			r.verdict_conflict, r.detail_missing, r.recall_json
		FROM sandbox_analysis_runs r
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY r.started_at DESC LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return sandbox.RunsPage{}, err
	}
	defer rows.Close()
	items := make([]sandbox.Run, 0, pageSize)
	for rows.Next() {
		run, err := scanSandboxRun(rows)
		if err != nil {
			return sandbox.RunsPage{}, err
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		return sandbox.RunsPage{}, err
	}
	if err := s.populateSandboxRunIdentities(ctx, items); err != nil {
		return sandbox.RunsPage{}, err
	}
	return sandbox.RunsPage{
		Items: items, Total: total, Page: page, PageSize: pageSize,
		Pages: (total + pageSize - 1) / pageSize,
	}, nil
}

func (s *Store) populateSandboxRunIdentities(ctx context.Context, runs []sandbox.Run) error {
	if s == nil || s.db == nil || len(runs) == 0 {
		return nil
	}
	_ = ctx
	indexes := make(map[string]int, len(runs))
	ids := make([]any, 0, len(runs))
	for index := range runs {
		indexes[runs[index].ID] = index
		ids = append(ids, runs[index].ID)
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	rows, err := s.db.Query(`
		SELECT re.run_id, e.source_session_id, e.terminal_id, e.app_id,
			e.agent_type, e.domain
		FROM sandbox_run_exchanges re
		JOIN sandbox_tool_exchanges e ON e.exchange_id=re.exchange_id
		WHERE re.run_id IN (`+placeholders+`)
		ORDER BY re.run_id, e.sequence, e.exchange_id`, ids...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var runID, sessionID, terminalID, appID, agentType, domain string
		if err := rows.Scan(&runID, &sessionID, &terminalID, &appID, &agentType, &domain); err != nil {
			return err
		}
		index, ok := indexes[runID]
		if !ok {
			continue
		}
		identity := &runs[index].Identity
		identity.SessionIDs = appendUniqueStoreString(identity.SessionIDs, sessionID)
		identity.TerminalIDs = appendUniqueStoreString(identity.TerminalIDs, terminalID)
		identity.AppIDs = appendUniqueStoreString(identity.AppIDs, appID)
		identity.AgentTypes = appendUniqueStoreString(identity.AgentTypes, agentType)
		identity.Domains = appendUniqueStoreString(identity.Domains, domain)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for index := range runs {
		sortSandboxRunIdentity(&runs[index].Identity)
	}
	return nil
}

func sortSandboxRunIdentity(identity *sandbox.RunIdentity) {
	if identity == nil {
		return
	}
	sort.Strings(identity.SessionIDs)
	sort.Strings(identity.TerminalIDs)
	sort.Strings(identity.AppIDs)
	sort.Strings(identity.AgentTypes)
	sort.Strings(identity.Domains)
}

func splitSandboxTriggers(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			result = appendUniqueStoreString(result, part)
		}
	}
	sort.Strings(result)
	return result
}

func sandboxTriggerFilter(alias, value string) (string, []any) {
	triggers := splitSandboxTriggers(value)
	if len(triggers) == 0 {
		return "", nil
	}
	column := "trigger"
	if alias != "" {
		column = alias + ".trigger"
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(triggers)), ",")
	args := make([]any, 0, len(triggers))
	for _, trigger := range triggers {
		args = append(args, trigger)
	}
	return " AND " + column + " IN (" + placeholders + ")", args
}

func (s *Store) LoadSandboxRun(ctx context.Context, id string) (sandbox.RunDetail, bool, error) {
	return s.LoadSandboxRunScope(ctx, id, sandbox.RunScope{})
}

func (s *Store) LoadSandboxRunScope(
	ctx context.Context,
	id string,
	scope sandbox.RunScope,
) (sandbox.RunDetail, bool, error) {
	if s == nil || s.db == nil {
		return sandbox.RunDetail{}, false, errors.New("platform store is closed")
	}
	sessionID := strings.TrimSpace(scope.SessionID)
	terminalID := strings.TrimSpace(scope.TerminalID)
	entityKind := strings.TrimSpace(scope.Kind)
	row := s.db.QueryRow(`
		SELECT run_id, trigger, status, scope_kind, scope_value, range_start,
			range_end, exchange_count, analyzed_exchange_count, finding_count,
			analysis_path, model_call_count, prompt_tokens, completion_tokens,
			cached_tokens, total_tokens, risk_level, action,
			summary, categories_json, model, prompt_version, error,
			started_at, completed_at, taxonomy_version, normalization_version,
			trigger_reason, seed_event_ids_json, enforcement_status,
			verdict_conflict, detail_missing, recall_json
		FROM sandbox_analysis_runs WHERE run_id=?`, id)
	run, err := scanSandboxRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.RunDetail{}, false, nil
	}
	if err != nil {
		return sandbox.RunDetail{}, false, err
	}
	exchangeRows, err := s.db.Query(`
		SELECT `+sandboxExchangeColumnsWithPrefix("e")+`
		FROM sandbox_tool_exchanges e
		JOIN sandbox_run_exchanges re ON re.exchange_id=e.exchange_id
		WHERE re.run_id=?
			AND (?='' OR e.source_session_id=?)
			AND (?='' OR e.terminal_id=?)
		ORDER BY e.sequence`, id, sessionID, sessionID, terminalID, terminalID)
	if err != nil {
		return sandbox.RunDetail{}, false, err
	}
	exchanges := make([]sandbox.ToolExchange, 0)
	for exchangeRows.Next() {
		exchange, err := scanSandboxExchange(exchangeRows)
		if err != nil {
			exchangeRows.Close()
			return sandbox.RunDetail{}, false, err
		}
		exchanges = append(exchanges, exchange)
	}
	exchangeRows.Close()
	scopedExchanges := make(map[string]bool, len(exchanges))
	for _, exchange := range exchanges {
		scopedExchanges[exchange.ID] = true
	}
	if run.AnalyzedCount == 0 && len(exchanges) > 0 {
		// Backfill the display value for runs persisted before the dedicated
		// analyzed-count column existed.
		run.AnalyzedCount = len(exchanges)
	}
	findingRows, err := s.db.Query(`
		SELECT `+sandboxFindingColumns+`
		FROM sandbox_analysis_findings WHERE run_id=? ORDER BY created_at, finding_id`, id)
	if err != nil {
		return sandbox.RunDetail{}, false, err
	}
	findings := make([]sandbox.Finding, 0)
	for findingRows.Next() {
		var finding sandbox.Finding
		var exchangeIDs, capabilities, issues, categories, evidence, authorizationEvidence string
		if err := findingRows.Scan(
			&finding.ID, &finding.RunID, &finding.ExchangeID, &finding.ExchangeFingerprint,
			&finding.SessionID, &finding.TerminalID, &finding.AgentType,
			&finding.ToolName, &exchangeIDs, &finding.Intent,
			&capabilities, &finding.Impact, &finding.Harm, &issues,
			&categories, &evidence, &finding.Hypothesis, &finding.AttackEntry, &finding.Confidence,
			&finding.RiskLevel, &finding.Action, &finding.RecommendedAction,
			&finding.AuthorizationStatus, &authorizationEvidence,
			&finding.TaxonomyVersion, &finding.EnforcementStatus, &finding.CreatedAt,
		); err != nil {
			return sandbox.RunDetail{}, false, err
		}
		_ = json.Unmarshal([]byte(exchangeIDs), &finding.ExchangeIDs)
		_ = json.Unmarshal([]byte(capabilities), &finding.Capabilities)
		_ = json.Unmarshal([]byte(issues), &finding.SecurityIssues)
		_ = json.Unmarshal([]byte(categories), &finding.Categories)
		_ = json.Unmarshal([]byte(evidence), &finding.Evidence)
		_ = json.Unmarshal([]byte(authorizationEvidence), &finding.AuthorizationEvidence)
		finding.EvidenceOrigin = finding.AttackEntry
		if findingTouchesExchanges(finding, scopedExchanges) {
			findings = append(findings, finding)
		}
	}
	if err := findingRows.Err(); err != nil {
		findingRows.Close()
		return sandbox.RunDetail{}, false, err
	}
	findingRows.Close()
	entityRows, err := s.db.Query(`
		SELECT entity_id, run_id, exchange_id, entity_kind, entity_key,
			label, confidence, evidence_json, inferred_by, created_at
		FROM sandbox_analysis_entities
		WHERE run_id=? ORDER BY created_at, entity_id`, id)
	if err != nil {
		return sandbox.RunDetail{}, false, err
	}
	defer entityRows.Close()
	entities := make([]sandbox.Entity, 0)
	for entityRows.Next() {
		var entity sandbox.Entity
		var evidence string
		if err := entityRows.Scan(
			&entity.ID, &entity.RunID, &entity.ExchangeID, &entity.Kind,
			&entity.Key, &entity.Label, &entity.Confidence, &evidence,
			&entity.InferredBy, &entity.CreatedAt,
		); err != nil {
			return sandbox.RunDetail{}, false, err
		}
		_ = json.Unmarshal([]byte(evidence), &entity.Evidence)
		if scopedExchanges[entity.ExchangeID] && (entityKind == "" || entity.Kind == entityKind) {
			entities = append(entities, entity)
		}
	}
	if err := entityRows.Err(); err != nil {
		return sandbox.RunDetail{}, false, err
	}
	entityRows.Close()
	if entityKind != "" {
		kindExchanges := make(map[string]bool)
		for _, entity := range entities {
			if entity.Kind == entityKind {
				kindExchanges[entity.ExchangeID] = true
			}
		}
		filteredExchanges := make([]sandbox.ToolExchange, 0, len(exchanges))
		for _, exchange := range exchanges {
			if kindExchanges[exchange.ID] {
				filteredExchanges = append(filteredExchanges, exchange)
			}
		}
		exchanges = filteredExchanges
		scopedExchanges = kindExchanges
		filteredFindings := findings[:0]
		for _, finding := range findings {
			if findingTouchesExchanges(finding, scopedExchanges) {
				filteredFindings = append(filteredFindings, finding)
			}
		}
		findings = filteredFindings
	}
	if sessionID != "" || terminalID != "" || entityKind != "" {
		for index := range exchanges {
			exchanges[index].Arguments = ""
			exchanges[index].Result = ""
		}
	}
	run.Identity = sandboxRunIdentityFromExchanges(exchanges)
	relationRows, err := s.db.Query(`
		SELECT relation_id, run_id, source_exchange_id, target_exchange_id,
			source_entity_key, target_entity_key,
			kind, confidence, reason, evidence_json, inferred_by, created_at
		FROM sandbox_analysis_relations
		WHERE run_id=? ORDER BY created_at, relation_id`, id)
	if err != nil {
		return sandbox.RunDetail{}, false, err
	}
	defer relationRows.Close()
	relations := make([]sandbox.Relation, 0)
	for relationRows.Next() {
		var relation sandbox.Relation
		var evidence string
		if err := relationRows.Scan(
			&relation.ID, &relation.RunID, &relation.SourceExchangeID,
			&relation.TargetExchangeID, &relation.SourceEntityKey,
			&relation.TargetEntityKey, &relation.Kind, &relation.Confidence,
			&relation.Reason, &evidence, &relation.InferredBy, &relation.CreatedAt,
		); err != nil {
			return sandbox.RunDetail{}, false, err
		}
		_ = json.Unmarshal([]byte(evidence), &relation.Evidence)
		if scopedExchanges[relation.SourceExchangeID] && scopedExchanges[relation.TargetExchangeID] {
			relations = append(relations, relation)
		}
	}
	return sandbox.RunDetail{
		Run: run, Exchanges: exchanges, Findings: findings,
		Entities: entities, Relations: relations,
	}, true, relationRows.Err()
}

func findingTouchesExchanges(finding sandbox.Finding, exchanges map[string]bool) bool {
	if exchanges[finding.ExchangeID] {
		return true
	}
	for _, exchangeID := range finding.ExchangeIDs {
		if exchanges[exchangeID] {
			return true
		}
	}
	return false
}

func sandboxRunIdentityFromExchanges(exchanges []sandbox.ToolExchange) sandbox.RunIdentity {
	var identity sandbox.RunIdentity
	for _, exchange := range exchanges {
		identity.SessionIDs = appendUniqueStoreString(identity.SessionIDs, exchange.SessionID)
		identity.TerminalIDs = appendUniqueStoreString(identity.TerminalIDs, exchange.TerminalID)
		identity.AppIDs = appendUniqueStoreString(identity.AppIDs, exchange.AppID)
		identity.AgentTypes = appendUniqueStoreString(identity.AgentTypes, exchange.AgentType)
		identity.Domains = appendUniqueStoreString(identity.Domains, exchange.Domain)
	}
	sortSandboxRunIdentity(&identity)
	return identity
}

func (s *Store) SandboxOverview(
	ctx context.Context,
	query sandbox.OverviewQuery,
	model string,
) (sandbox.Overview, error) {
	if s == nil || s.db == nil {
		return sandbox.Overview{}, errors.New("platform store is closed")
	}
	result := sandbox.Overview{
		RangeStart: query.Start, RangeEnd: query.End,
		SnapshotAsOf: query.End, Stale: false, Model: model,
		Status: "ready", RecentRuns: []sandbox.Run{}, RecentFindings: []sandbox.Finding{},
		Posture: []sandbox.PosturePoint{}, ByTool: []sandbox.CountItem{},
		ByTerminal: []sandbox.CountItem{}, ByAgent: []sandbox.CountItem{},
		ByCategory: []sandbox.CountItem{}, TerminalOptions: []string{},
		AgentOptions: []string{}, ToolOptions: []string{}, SessionOptions: []string{},
		DomainOptions: []string{},
	}
	runsTrigger, runsTriggerArgs := sandboxTriggerFilter("", query.Trigger)
	if strings.Contains(strings.ToLower(query.Trigger), sandbox.TriggerHunt) {
		runsTrigger += ` AND NOT (lower(trigger_reason) LIKE 'scheduled:%'
			AND exchange_count=0 AND finding_count=0)`
	}
	if err := s.db.QueryRow(`
		SELECT
			count(*) FILTER (WHERE status='queued'),
			count(*) FILTER (WHERE status='analyzing'),
			count(*) FILTER (WHERE status='completed'),
			count(*) FILTER (WHERE status='partial'),
			count(*) FILTER (WHERE status='error'),
			COALESCE(sum(exchange_count),0),
			COALESCE(sum(finding_count),0)
		FROM sandbox_analysis_runs
		WHERE started_at >= ? AND started_at <= ?`+runsTrigger,
		append([]any{query.Start.UTC(), query.End.UTC()}, runsTriggerArgs...)...,
	).Scan(
		&result.QueuedRuns, &result.AnalyzingRuns, &result.CompletedRuns,
		&result.PartialRuns, &result.FailedRuns, &result.ExchangeCount,
		&result.FindingCount,
	); err != nil {
		return sandbox.Overview{}, err
	}
	var latestStatus string
	var latestError string
	err := s.db.QueryRow(`
		SELECT status, COALESCE(error,'')
		FROM sandbox_analysis_runs
		WHERE started_at >= ? AND started_at <= ?`+runsTrigger+`
		ORDER BY started_at DESC, run_id DESC
		LIMIT 1`,
		append([]any{query.Start.UTC(), query.End.UTC()}, runsTriggerArgs...)...,
	).Scan(&latestStatus, &latestError)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return sandbox.Overview{}, err
	}
	result.LastError = latestError
	findingsTrigger, findingsTriggerArgs := sandboxTriggerFilter("r", query.Trigger)
	if err := s.db.QueryRow(`
		SELECT
			count(*),
			count(*) FILTER (WHERE (
				f.risk_level='high' OR
				(f.risk_level='medium' AND (
					lower(f.authorization_status)='unauthorized' OR f.confidence>=0.8
				))
			) AND f.action IN ('review','block')),
			count(*) FILTER (WHERE f.risk_level='high' AND f.action IN ('review','block')),
			count(*) FILTER (WHERE f.risk_level='medium'
				AND (lower(f.authorization_status)='unauthorized' OR f.confidence>=0.8)
				AND f.action IN ('review','block')),
			count(*) FILTER (WHERE f.action='review' AND (
				f.risk_level='high' OR
				(f.risk_level='medium' AND (
					lower(f.authorization_status)='unauthorized' OR f.confidence>=0.8
				))
			)),
			count(*) FILTER (WHERE f.action='block' AND f.risk_level='high'),
			count(*) FILTER (WHERE f.action='not_evaluable')
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		WHERE f.created_at >= ? AND f.created_at <= ?`+findingsTrigger+`
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_alert_events seed
			WHERE r.trigger='hunt'
			  AND seed.alert_id=regexp_replace(
				regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
			  )
			  AND seed.representative_finding_id=f.finding_id
		  )
		  AND NOT (
			r.trigger='hunt' AND r.trigger_reason LIKE 'alert:sandbox:sandbox:%'
			AND EXISTS (
				SELECT 1
				FROM sandbox_alert_events seed
				JOIN sandbox_analysis_findings seed_finding
				  ON seed_finding.finding_id=seed.representative_finding_id
				WHERE seed.alert_id=regexp_replace(
						regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
					)
				  AND seed_finding.source_session_id=f.source_session_id
				  AND seed_finding.terminal_id=f.terminal_id
				  AND seed_finding.tool_name=f.tool_name
				  AND seed_finding.risk_level=f.risk_level
				  AND seed_finding.action=f.action
				  AND seed_finding.categories_json=f.categories_json
			)
		  )`,
		append([]any{query.Start.UTC(), query.End.UTC()}, findingsTriggerArgs...)...,
	).Scan(
		&result.FindingCount, &result.RiskFindingCount, &result.High, &result.Medium,
		&result.Review, &result.Block, &result.NotEvaluable,
	); err != nil {
		return sandbox.Overview{}, err
	}
	if strings.Contains(strings.ToLower(query.Trigger), sandbox.TriggerRealtime) {
		if err := s.db.QueryRow(`
			SELECT count(*) FROM sandbox_active_tool_exchanges e
			WHERE e.last_seen_at >= ? AND e.last_seen_at <= ?
			  AND NOT EXISTS (
				SELECT 1 FROM sandbox_run_exchanges re
				JOIN sandbox_analysis_runs r ON r.run_id=re.run_id
				WHERE re.exchange_id=e.exchange_id
				  AND r.trigger IN ('realtime','threshold','scheduled')
			  )`,
			query.Start.UTC(), query.End.UTC(),
		).Scan(&result.PendingExchanges); err != nil {
			return sandbox.Overview{}, err
		}
	}
	_ = s.db.QueryRow(`
		SELECT count(DISTINCT re.exchange_id)
		FROM sandbox_run_exchanges re
		JOIN sandbox_analysis_runs r ON r.run_id=re.run_id
		WHERE r.started_at >= ? AND r.started_at <= ?`+runsTrigger,
		append([]any{query.Start.UTC(), query.End.UTC()}, runsTriggerArgs...)...,
	).Scan(&result.ExchangeCount)
	_ = s.db.QueryRow(`
		SELECT count(DISTINCT re.exchange_id)
		FROM sandbox_run_exchanges re
		JOIN sandbox_analysis_runs r ON r.run_id=re.run_id
		WHERE r.started_at >= ? AND r.started_at <= ?`+runsTrigger,
		append([]any{query.Start.UTC(), query.End.UTC()}, runsTriggerArgs...)...,
	).Scan(&result.AnalyzedExchangeCount)
	var riskExchanges int
	_ = s.db.QueryRow(`
		SELECT count(DISTINCT re.exchange_id)
		FROM sandbox_run_exchanges re
		JOIN sandbox_analysis_runs r ON r.run_id=re.run_id
		WHERE r.started_at >= ? AND r.started_at <= ?`+runsTrigger+`
		  AND EXISTS (
			SELECT 1
			FROM sandbox_analysis_findings f
			WHERE f.run_id=re.run_id
			  AND (f.risk_level IN ('medium','high')
			    OR f.action IN ('review','block','not_evaluable'))
			  AND (
				f.exchange_id=re.exchange_id
				OR EXISTS (
					SELECT 1
					FROM jsonb_array_elements_text(
						CASE WHEN jsonb_typeof(f.exchange_ids_json::jsonb)='array'
							THEN f.exchange_ids_json::jsonb ELSE '[]'::jsonb END
					) finding_exchange
					WHERE finding_exchange=re.exchange_id
				)
			  )
		  )`,
		append([]any{query.Start.UTC(), query.End.UTC()}, runsTriggerArgs...)...,
	).Scan(&riskExchanges)
	result.ObservationCount = max(0, result.AnalyzedExchangeCount-riskExchanges)
	if result.AnalyzingRuns > 0 || result.QueuedRuns > 0 {
		result.Status = "analyzing"
	} else if latestStatus == sandbox.RunStatusError {
		result.Status = "degraded"
	}
	runs, err := s.SandboxRuns(ctx, sandbox.RunFilter{Page: 1, PageSize: 8, Trigger: query.Trigger})
	if err == nil {
		result.RecentRuns = runs.Items
	}
	findingRows, err := s.db.Query(`
		SELECT `+sandboxFindingColumnsWithPrefix("f")+`
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		WHERE f.created_at >= ? AND f.created_at <= ?
		  AND (f.risk_level IN ('medium','high') OR f.action IN ('review','block','not_evaluable'))
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_alert_events seed
			WHERE r.trigger='hunt'
			  AND seed.alert_id=regexp_replace(
				regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
			  )
			  AND seed.representative_finding_id=f.finding_id
		  )
		  AND NOT (
			r.trigger='hunt' AND r.trigger_reason LIKE 'alert:sandbox:sandbox:%'
			AND EXISTS (
				SELECT 1
				FROM sandbox_alert_events seed
				JOIN sandbox_analysis_findings seed_finding
				  ON seed_finding.finding_id=seed.representative_finding_id
				WHERE seed.alert_id=regexp_replace(
						regexp_replace(r.trigger_reason,'^alert:',''),'^sandbox:',''
					)
				  AND seed_finding.source_session_id=f.source_session_id
				  AND seed_finding.terminal_id=f.terminal_id
				  AND seed_finding.tool_name=f.tool_name
				  AND seed_finding.risk_level=f.risk_level
				  AND seed_finding.action=f.action
				  AND seed_finding.categories_json=f.categories_json
			)
		  )`+
		findingsTrigger+`
		ORDER BY f.created_at DESC LIMIT 20`,
		append([]any{query.Start.UTC(), query.End.UTC()}, findingsTriggerArgs...)...)
	if err != nil {
		return sandbox.Overview{}, err
	}
	defer findingRows.Close()
	for findingRows.Next() {
		finding, scanErr := scanSandboxFinding(findingRows)
		if scanErr != nil {
			return sandbox.Overview{}, scanErr
		}
		result.RecentFindings = append(result.RecentFindings, finding)
	}
	if err := findingRows.Err(); err != nil {
		return sandbox.Overview{}, err
	}
	result.Posture, _ = s.sandboxPosture(ctx, query.Start, query.End, query.Trigger)
	result.ByTool, _ = s.sandboxCounts(ctx, "tool_name", query.Start, query.End, query.Trigger)
	result.ByTerminal, _ = s.sandboxCounts(ctx, "terminal_id", query.Start, query.End, query.Trigger)
	result.ByAgent, _ = s.sandboxCounts(ctx, "agent_type", query.Start, query.End, query.Trigger)
	result.ByCategory, _ = s.sandboxCategoryCounts(ctx, query.Start, query.End, query.Trigger)
	result.TerminalOptions, _ = s.sandboxExchangeOptions(ctx, "terminal_id", query.Start, query.End)
	result.AgentOptions, _ = s.sandboxExchangeOptions(ctx, "agent_type", query.Start, query.End)
	result.ToolOptions, _ = s.sandboxExchangeOptions(ctx, "tool_name", query.Start, query.End)
	result.SessionOptions, _ = s.sandboxExchangeOptions(ctx, "session", query.Start, query.End)
	result.DomainOptions, _ = s.sandboxExchangeOptions(ctx, "domain", query.Start, query.End)
	return result, nil
}

func (s *Store) sandboxPosture(ctx context.Context, start, end time.Time, trigger string) ([]sandbox.PosturePoint, error) {
	triggerSQL, triggerArgs := sandboxTriggerFilter("", trigger)
	if strings.Contains(strings.ToLower(trigger), sandbox.TriggerHunt) {
		triggerSQL += ` AND NOT (lower(trigger_reason) LIKE 'scheduled:%'
			AND exchange_count=0 AND finding_count=0)`
	}
	rows, err := s.db.Query(`
		SELECT date_trunc('hour', started_at) AS bucket,
			COALESCE(sum(exchange_count),0),
			count(*), COALESCE(sum(finding_count),0),
			COALESCE(sum(CASE WHEN risk_level='high' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN risk_level='low' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='review' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='block' THEN 1 ELSE 0 END),0),
			COALESCE(sum(CASE WHEN action='not_evaluable' THEN 1 ELSE 0 END),0)
		FROM sandbox_analysis_runs
		WHERE started_at >= ? AND started_at < ?`+triggerSQL+`
		GROUP BY 1 ORDER BY 1`,
		append([]any{start.UTC(), end.UTC()}, triggerArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []sandbox.PosturePoint
	for rows.Next() {
		var point sandbox.PosturePoint
		if err := rows.Scan(
			&point.Start, &point.Exchanges, &point.Runs, &point.Findings,
			&point.High, &point.Medium, &point.Low, &point.Review,
			&point.Block, &point.NotEvaluable,
		); err != nil {
			return nil, err
		}
		point.End = point.Start.Add(time.Hour)
		result = append(result, point)
	}
	return result, rows.Err()
}

func (s *Store) sandboxCounts(ctx context.Context, column string, start, end time.Time, trigger string) ([]sandbox.CountItem, error) {
	if column != "tool_name" && column != "terminal_id" && column != "agent_type" && column != "domain" {
		return nil, errors.New("invalid sandbox count column")
	}
	triggerSQL, triggerArgs := sandboxTriggerFilter("r", trigger)
	rows, err := s.db.Query(`
		SELECT COALESCE(NULLIF(`+column+`,''),'未知'), count(*)
		FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		WHERE f.created_at >= ? AND f.created_at <= ?
		  AND (f.risk_level IN ('medium','high') OR f.action IN ('review','block','not_evaluable'))`+
		triggerSQL+`
		GROUP BY 1 ORDER BY 2 DESC LIMIT 20`,
		append([]any{start.UTC(), end.UTC()}, triggerArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []sandbox.CountItem
	for rows.Next() {
		var item sandbox.CountItem
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) sandboxExchangeOptions(ctx context.Context, column string, start, end time.Time) ([]string, error) {
	if column == "session" {
		column = "source_session_id"
	}
	if column != "tool_name" && column != "terminal_id" && column != "agent_type" {
		if column != "source_session_id" {
			return nil, errors.New("invalid sandbox option column")
		}
	}
	rows, err := s.db.Query(`
		SELECT DISTINCT `+column+`
		FROM sandbox_active_tool_exchanges
		WHERE last_seen_at >= ? AND last_seen_at <= ? AND `+column+`<>''
		ORDER BY `+column+` LIMIT 100`, start.UTC(), end.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]string, 0)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func (s *Store) sandboxCategoryCounts(ctx context.Context, start, end time.Time, trigger string) ([]sandbox.CountItem, error) {
	triggerSQL, triggerArgs := sandboxTriggerFilter("r", trigger)
	rows, err := s.db.Query(`
		SELECT f.categories_json FROM sandbox_analysis_findings f
		JOIN sandbox_analysis_runs r ON r.run_id=f.run_id
		WHERE f.created_at >= ? AND f.created_at <= ?
		  AND (f.risk_level IN ('medium','high') OR f.action IN ('review','block','not_evaluable'))`+
		triggerSQL,
		append([]any{start.UTC(), end.UTC()}, triggerArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var raw string
		var values []string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &values)
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				counts[value]++
			}
		}
	}
	result := make([]sandbox.CountItem, 0, len(counts))
	for name, count := range counts {
		result = append(result, sandbox.CountItem{Name: name, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count != result[j].Count {
			return result[i].Count > result[j].Count
		}
		return result[i].Name < result[j].Name
	})
	return result, rows.Err()
}

type sandboxScanner interface {
	Scan(...any) error
}

func scanSandboxRun(scanner sandboxScanner) (sandbox.Run, error) {
	var run sandbox.Run
	var categories, seedEventIDs, recall string
	var completedAt *time.Time
	if err := scanner.Scan(
		&run.ID, &run.Trigger, &run.Status, &run.ScopeKind, &run.ScopeValue,
		&run.RangeStart, &run.RangeEnd, &run.ExchangeCount, &run.AnalyzedCount, &run.FindingCount,
		&run.AnalysisPath, &run.ModelCallCount, &run.PromptTokens, &run.CompletionTokens,
		&run.CachedTokens, &run.TotalTokens, &run.RiskLevel, &run.Action,
		&run.Summary, &categories, &run.Model,
		&run.PromptVersion, &run.Error, &run.StartedAt, &completedAt,
		&run.TaxonomyVersion, &run.NormalizationVersion, &run.TriggerReason,
		&seedEventIDs, &run.EnforcementStatus, &run.VerdictConflict, &run.DetailMissing,
		&recall,
	); err != nil {
		return sandbox.Run{}, err
	}
	_ = json.Unmarshal([]byte(categories), &run.Categories)
	_ = json.Unmarshal([]byte(recall), &run.Recall)
	_ = json.Unmarshal([]byte(seedEventIDs), &run.SeedEventIDs)
	if completedAt != nil {
		run.CompletedAt = *completedAt
	}
	if run.SeedEventID == "" && strings.HasPrefix(run.TriggerReason, "alert:") {
		run.SeedEventID = strings.TrimSpace(strings.TrimPrefix(run.TriggerReason, "alert:"))
	}
	if run.Trigger == sandbox.TriggerHunt {
		run.NewFindingCount = run.FindingCount
		run.NoAdditionalRisk = run.FindingCount == 0
	}
	return run, nil
}

func scanSandboxExchange(scanner sandboxScanner) (sandbox.ToolExchange, error) {
	var exchange sandbox.ToolExchange
	var relations, warnings string
	var analyzedAt, resultReceivedAt, pendingDeadline *time.Time
	err := scanner.Scan(
		&exchange.ID, &exchange.SessionID, &exchange.FlowID,
		&exchange.TerminalID, &exchange.AppID, &exchange.AgentType,
		&exchange.Domain, &exchange.TurnID, &exchange.CallID,
		&exchange.CallIDSource, &exchange.SourceEventType, &exchange.EventType,
		&exchange.OriginalToolName, &exchange.CanonicalToolName, &exchange.ToolName,
		&exchange.Capability, &exchange.AssetKind, &exchange.Arguments,
		&exchange.Result, &exchange.ResultStatus, &exchange.PairStatus,
		&exchange.Context, &relations, &exchange.Sequence,
		&exchange.Fingerprint, &exchange.ArgumentsRawHash, &exchange.ResultRawHash,
		&exchange.ContentType, &exchange.ContentSize, &exchange.ContentRef,
		&exchange.NormalizationVersion, &warnings, &exchange.AnalysisDisposition,
		&exchange.CoverageStatus, &exchange.SourceUpdatedAt, &exchange.FirstSeenAt,
		&exchange.LastSeenAt, &resultReceivedAt, &pendingDeadline, &analyzedAt,
		&exchange.AnalysisVersion, &exchange.ExistingRisk, &exchange.ExistingFindings,
	)
	if err != nil {
		return sandbox.ToolExchange{}, err
	}
	_ = json.Unmarshal([]byte(relations), &exchange.Relations)
	_ = json.Unmarshal([]byte(warnings), &exchange.NormalizationWarnings)
	if resultReceivedAt != nil {
		exchange.ResultReceivedAt = *resultReceivedAt
	}
	if pendingDeadline != nil {
		exchange.PendingDeadline = *pendingDeadline
	}
	if analyzedAt != nil {
		exchange.AnalyzedAt = *analyzedAt
	}
	sandbox.ApplyResultDimensions(&exchange)
	return exchange, nil
}

func scanSandboxFinding(scanner sandboxScanner) (sandbox.Finding, error) {
	var finding sandbox.Finding
	var exchangeIDs, capabilities, issues, categories, evidence, authorizationEvidence string
	err := scanner.Scan(
		&finding.ID, &finding.RunID, &finding.ExchangeID, &finding.ExchangeFingerprint,
		&finding.SessionID, &finding.TerminalID, &finding.AgentType,
		&finding.ToolName, &exchangeIDs, &finding.Intent,
		&capabilities, &finding.Impact, &finding.Harm, &issues,
		&categories, &evidence, &finding.Hypothesis, &finding.AttackEntry, &finding.Confidence,
		&finding.RiskLevel, &finding.Action, &finding.RecommendedAction,
		&finding.AuthorizationStatus, &authorizationEvidence,
		&finding.TaxonomyVersion, &finding.EnforcementStatus, &finding.CreatedAt,
	)
	if err != nil {
		return sandbox.Finding{}, err
	}
	_ = json.Unmarshal([]byte(exchangeIDs), &finding.ExchangeIDs)
	_ = json.Unmarshal([]byte(capabilities), &finding.Capabilities)
	_ = json.Unmarshal([]byte(issues), &finding.SecurityIssues)
	_ = json.Unmarshal([]byte(categories), &finding.Categories)
	_ = json.Unmarshal([]byte(evidence), &finding.Evidence)
	_ = json.Unmarshal([]byte(authorizationEvidence), &finding.AuthorizationEvidence)
	finding.EvidenceOrigin = finding.AttackEntry
	return finding, nil
}

func compactSandboxText(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > limit {
		if limit <= 1 {
			return string(runes[:limit])
		}
		return string(runes[:limit-1]) + "…"
	}
	return value
}

func appendUniqueStoreString(values []string, candidates ...string) []string {
	seen := make(map[string]bool, len(values)+len(candidates))
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range candidates {
		if value != "" && !seen[value] {
			seen[value] = true
			values = append(values, value)
		}
	}
	return values
}

func compactStoreValues(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			result = appendUniqueStoreString(result, value)
		}
	}
	return result
}

func nonEmptyStrings(values ...string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			result = append(result, value)
		}
	}
	return result
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC()
}
