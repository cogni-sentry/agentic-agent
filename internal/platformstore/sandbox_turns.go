package platformstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

func (s *Store) SandboxTurns(ctx context.Context, filter sandbox.TurnFilter) ([]sandbox.TurnState, error) {
	where := []string{"last_seen_at >= ?", "last_seen_at <= ?"}
	args := []any{filter.Start.UTC(), filter.End.UTC()}
	if values := compactStoreValuesTurn(filter.Statuses); len(values) > 0 {
		where = append(where, "status IN ("+strings.TrimRight(strings.Repeat("?,", len(values)), ",")+")")
		for _, value := range values {
			args = append(args, value)
		}
	}
	if filter.UncoveredOnly {
		where = append(where, `EXISTS (
			SELECT 1 FROM sandbox_active_tool_exchanges exchange
			WHERE exchange.source_session_id=sandbox_turns.source_session_id
			  AND exchange.turn_id=sandbox_turns.turn_id
			  AND NOT EXISTS (
				SELECT 1 FROM sandbox_run_exchanges run_exchange
				JOIN sandbox_analysis_runs direct_run ON direct_run.run_id=run_exchange.run_id
				WHERE run_exchange.exchange_id=exchange.exchange_id
				  AND direct_run.trigger IN ('realtime','threshold','scheduled')
			  )
		)`)
	}
	if filter.UnclaimedOnly {
		where = append(where, "run_id=''", "auto_eligible=TRUE")
		where = append(where, `NOT EXISTS (
			SELECT 1
			FROM sandbox_turns active_turn
			JOIN sandbox_analysis_runs active_run ON active_run.run_id=active_turn.run_id
			WHERE active_turn.source_session_id=sandbox_turns.source_session_id
			  AND active_run.status IN ('queued','analyzing')
		)`)
	}
	if filter.AutoEligibleOnly {
		where = append(where, "auto_eligible=TRUE")
	}
	if filter.MaxRunCount > 0 {
		where = append(where, "run_count < ?")
		args = append(args, filter.MaxRunCount)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	now := time.Now().UTC()
	recentCutoff := now.Add(-5 * time.Minute)
	query := `
		SELECT source_session_id, turn_id, status, content_version,
			exchange_count, paired_count, pending_count, orphan_count,
			unavailable_count, first_seen_at, last_seen_at, completed_at,
			run_id, run_count
		FROM sandbox_turns
		WHERE ` + strings.Join(where, " AND ")
	if filter.OldestFirst {
		query += `
		ORDER BY first_seen_at ASC, last_seen_at ASC, source_session_id, turn_id
		LIMIT ?`
	} else {
		query += `
		ORDER BY
			CASE
				WHEN sandbox_turns.last_seen_at>=? THEN 8
				WHEN EXISTS (
					SELECT 1 FROM sandbox_trigger_outbox trigger
					WHERE trigger.turn_id=sandbox_turns.turn_id
					  AND trigger.chat_session_id=sandbox_turns.source_session_id
					  AND trigger.status IN ('pending','deferred')
					  AND trigger.created_at>=?
					  AND trigger.available_at<=now()
				) THEN 6
				WHEN EXISTS (
					SELECT 1 FROM sandbox_active_tool_exchanges prioritized
					WHERE prioritized.source_session_id=sandbox_turns.source_session_id
					  AND prioritized.turn_id=sandbox_turns.turn_id
					  AND prioritized.existing_risk IN ('medium','high')
				) THEN 3
				WHEN status='incomplete' THEN 2
				ELSE 1
			END DESC,
			last_seen_at DESC, source_session_id, turn_id
		LIMIT ?`
	}
	queryArgs := append([]any(nil), args...)
	if !filter.OldestFirst {
		queryArgs = append(queryArgs, recentCutoff, recentCutoff)
	}
	queryArgs = append(queryArgs, limit)
	rows, err := s.db.Query(query, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.TurnState, 0)
	for rows.Next() {
		var turn sandbox.TurnState
		var completedAt *time.Time
		if err := rows.Scan(
			&turn.SessionID, &turn.TurnID, &turn.Status, &turn.ContentVersion,
			&turn.ExchangeCount, &turn.PairedCount, &turn.PendingCount,
			&turn.OrphanCount, &turn.UnavailableCount, &turn.FirstSeenAt,
			&turn.LastSeenAt, &completedAt, &turn.RunID, &turn.RunCount,
		); err != nil {
			return nil, err
		}
		if completedAt != nil {
			turn.CompletedAt = *completedAt
		}
		result = append(result, turn)
	}
	return result, rows.Err()
}

// ReconcileCoveredSandboxTriggerOutbox closes trigger rows whose Turn content
// is already covered by an automatic analysis. A later content-version update
// can leave run_id empty even though no exchange remains uncovered; keeping
// those rows pending would make the health backlog and oldest-age gauges lie.
func (s *Store) ReconcileCoveredSandboxTriggerOutbox(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	rows, err := transaction.Query(`
		SELECT DISTINCT trigger.chat_session_id
		FROM sandbox_trigger_outbox trigger
		WHERE trigger.status IN ('pending','deferred')
		  AND EXISTS (
			SELECT 1
			FROM sandbox_turns turn
			WHERE turn.source_session_id=trigger.chat_session_id
			  AND turn.turn_id=trigger.turn_id
			  AND turn.status IN ('ready','incomplete')
			  AND (
				NOT turn.auto_eligible
				OR NOT EXISTS (
					SELECT 1
					FROM sandbox_active_tool_exchanges exchange
					WHERE exchange.source_session_id=turn.source_session_id
					  AND exchange.turn_id=turn.turn_id
					  AND NOT EXISTS (
						SELECT 1
						FROM sandbox_run_exchanges run_exchange
						JOIN sandbox_analysis_runs run
						  ON run.run_id=run_exchange.run_id
						WHERE run_exchange.exchange_id=exchange.exchange_id
						  AND run.trigger IN ('realtime','threshold','scheduled')
					  )
				  )
			  )
		  )
		ORDER BY trigger.chat_session_id`)
	if err != nil {
		return 0, err
	}
	var sessions []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return 0, err
		}
		sessions = append(sessions, sessionID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, sessionID := range sessions {
		if err := lockSandboxSessionTx(transaction, sessionID); err != nil {
			return 0, err
		}
	}
	result, err := transaction.Exec(`
		UPDATE sandbox_trigger_outbox trigger SET
			status='done',
			updated_at=?,
			lease_owner='',
			lease_until=NULL
		WHERE trigger.status IN ('pending','deferred')
		  AND EXISTS (
			SELECT 1
			FROM sandbox_turns turn
			WHERE turn.source_session_id=trigger.chat_session_id
			  AND turn.turn_id=trigger.turn_id
			  AND turn.status IN ('ready','incomplete')
			  AND (
				NOT turn.auto_eligible
				OR NOT EXISTS (
					SELECT 1
					FROM sandbox_active_tool_exchanges exchange
					WHERE exchange.source_session_id=turn.source_session_id
					  AND exchange.turn_id=turn.turn_id
					  AND NOT EXISTS (
						SELECT 1
						FROM sandbox_run_exchanges run_exchange
						JOIN sandbox_analysis_runs run
						  ON run.run_id=run_exchange.run_id
						WHERE run_exchange.exchange_id=exchange.exchange_id
						  AND run.trigger IN ('realtime','threshold','scheduled')
					  )
				  )
			  )
		  )`, now)
	if err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) ClaimSandboxTurn(
	ctx context.Context,
	sessionID, turnID, runID string,
) (bool, error) {
	result, err := s.db.Exec(`
		UPDATE sandbox_turns t
		SET run_id=?, run_content_version=content_version, run_count=run_count+1
		WHERE t.source_session_id=? AND t.turn_id=?
		  AND t.status IN ('ready','incomplete')
		  AND t.auto_eligible=TRUE
		  AND (
			t.run_id=''
			OR EXISTS (
				SELECT 1 FROM sandbox_active_tool_exchanges exchange
				WHERE exchange.source_session_id=t.source_session_id
				  AND exchange.turn_id=t.turn_id
				  AND NOT EXISTS (
					SELECT 1 FROM sandbox_run_exchanges run_exchange
					JOIN sandbox_analysis_runs direct_run ON direct_run.run_id=run_exchange.run_id
					WHERE run_exchange.exchange_id=exchange.exchange_id
					  AND direct_run.trigger IN ('realtime','threshold','scheduled')
				  )
			  )
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM sandbox_turns older_turn
			WHERE older_turn.source_session_id=t.source_session_id
			  AND older_turn.turn_id<>t.turn_id
			  AND older_turn.first_seen_at<t.first_seen_at
			  AND older_turn.first_seen_at<=now()-interval '30 seconds'
			  AND older_turn.status IN ('ready','incomplete')
			  AND older_turn.run_id='' AND older_turn.auto_eligible=TRUE
			  AND older_turn.run_count<5
			  AND EXISTS (
				SELECT 1 FROM sandbox_active_tool_exchanges older_exchange
				WHERE older_exchange.source_session_id=older_turn.source_session_id
				  AND older_exchange.turn_id=older_turn.turn_id
				  AND NOT EXISTS (
					SELECT 1
					FROM sandbox_run_exchanges older_run_exchange
					JOIN sandbox_analysis_runs older_run
					  ON older_run.run_id=older_run_exchange.run_id
					WHERE older_run_exchange.exchange_id=older_exchange.exchange_id
					  AND older_run.trigger IN ('realtime','threshold','scheduled')
				  )
			  )
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM sandbox_turns active_turn
			JOIN sandbox_analysis_runs active_run ON active_run.run_id=active_turn.run_id
			WHERE active_turn.source_session_id=t.source_session_id
			  AND active_run.status IN ('queued','analyzing')
		  )`,
		runID, sessionID, turnID,
	)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// ClaimSandboxTurns atomically claims the selected ordered Turn batch for one
// session. The scheduler selects the oldest eligible Turns first; this method
// verifies that no older uncovered Turn was skipped and updates the batch in
// one database round trip.
func (s *Store) ClaimSandboxTurns(
	ctx context.Context,
	sessionID, runID string,
	turnIDs []string,
) ([]string, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	turnIDs = compactStoreValues(turnIDs)
	if len(turnIDs) == 0 {
		return nil, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer transaction.Rollback()
	var locked bool
	if err := transaction.QueryRow(
		`SELECT pg_try_advisory_xact_lock(hashtextextended(?, 33792611))`,
		sessionID,
	).Scan(&locked); err != nil {
		return nil, err
	}
	if !locked {
		return nil, nil
	}

	placeholders := strings.TrimRight(strings.Repeat("?,", len(turnIDs)), ",")
	var active bool
	if err := transaction.QueryRow(`
		SELECT EXISTS (
			SELECT 1
			FROM sandbox_turns active_turn
			JOIN sandbox_analysis_runs active_run ON active_run.run_id=active_turn.run_id
			WHERE active_turn.source_session_id=?
			  AND active_run.status IN ('queued','analyzing')
		)`, sessionID).Scan(&active); err != nil {
		return nil, err
	}
	if active {
		return nil, nil
	}

	olderArgs := make([]any, 0, len(turnIDs)+1)
	olderArgs = append(olderArgs, sessionID)
	for _, turnID := range turnIDs {
		olderArgs = append(olderArgs, turnID)
	}
	var olderUnclaimed bool
	if err := transaction.QueryRow(`
		SELECT EXISTS (
			SELECT 1
			FROM sandbox_turns older_turn
			WHERE older_turn.source_session_id=?
			  AND older_turn.turn_id NOT IN (`+placeholders+`)
			  AND older_turn.status IN ('ready','incomplete')
			  AND older_turn.run_id=''
			  AND older_turn.auto_eligible=TRUE
			  AND older_turn.run_count<5
			  AND older_turn.first_seen_at<=now()-interval '30 seconds'
			  AND EXISTS (
				SELECT 1
				FROM sandbox_active_tool_exchanges older_exchange
				WHERE older_exchange.source_session_id=older_turn.source_session_id
				  AND older_exchange.turn_id=older_turn.turn_id
				  AND NOT EXISTS (
					SELECT 1
					FROM sandbox_run_exchanges older_run_exchange
					JOIN sandbox_analysis_runs older_run
					  ON older_run.run_id=older_run_exchange.run_id
					WHERE older_run_exchange.exchange_id=older_exchange.exchange_id
					  AND older_run.trigger IN ('realtime','threshold','scheduled')
				  )
			  )
		)`, olderArgs...).Scan(&olderUnclaimed); err != nil {
		return nil, err
	}
	if olderUnclaimed {
		return nil, nil
	}

	updateArgs := make([]any, 0, len(turnIDs)+2)
	updateArgs = append(updateArgs, runID, sessionID)
	for _, turnID := range turnIDs {
		updateArgs = append(updateArgs, turnID)
	}
	rows, err := transaction.Query(`
		UPDATE sandbox_turns t
		SET run_id=?, run_content_version=content_version, run_count=run_count+1
		WHERE t.source_session_id=? AND t.turn_id IN (`+placeholders+`)
		  AND t.status IN ('ready','incomplete')
		  AND t.auto_eligible=TRUE
		  AND t.run_count<5
		  AND t.run_id=''
		  AND EXISTS (
			SELECT 1
			FROM sandbox_active_tool_exchanges exchange
			WHERE exchange.source_session_id=t.source_session_id
			  AND exchange.turn_id=t.turn_id
			  AND NOT EXISTS (
				SELECT 1
				FROM sandbox_run_exchanges run_exchange
				JOIN sandbox_analysis_runs run ON run.run_id=run_exchange.run_id
				WHERE run_exchange.exchange_id=exchange.exchange_id
				  AND run.trigger IN ('realtime','threshold','scheduled')
			  )
		  )
		RETURNING t.turn_id`, updateArgs...)
	if err != nil {
		return nil, err
	}
	claimed := make([]string, 0, len(turnIDs))
	for rows.Next() {
		var turnID string
		if err := rows.Scan(&turnID); err != nil {
			rows.Close()
			return nil, err
		}
		claimed = append(claimed, turnID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if err := transaction.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

// RecoverStaleSandboxRuns closes runs that were accepted but never reached a
// terminal state. Releasing their Turn claims allows the scheduler to retry
// without waiting for a process restart.
func (s *Store) RecoverStaleSandboxRuns(ctx context.Context, before time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`
		UPDATE sandbox_analysis_runs
		SET status='error',
			error=CASE WHEN error='' THEN ? ELSE error || '; ' || ? END,
			completed_at=?
		WHERE status IN ('queued','analyzing')
		  AND started_at < ?`,
		"sandbox run exceeded watchdog timeout",
		"sandbox run exceeded watchdog timeout",
		time.Now().UTC(), before.UTC(),
	)
	if err != nil {
		return 0, err
	}
	count64, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`
		UPDATE sandbox_turns turn SET
			run_id='',
			run_content_version=0
		WHERE turn.run_id<>''
		  AND EXISTS (
			SELECT 1 FROM sandbox_analysis_runs run
			WHERE run.run_id=turn.run_id AND run.status='error'
			  AND run.error LIKE '%watchdog timeout%'
		  )`,
	); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(count64), nil
}

func (s *Store) ReleaseSandboxTurnClaim(
	ctx context.Context,
	sessionID, turnID, runID string,
) error {
	_, err := s.db.Exec(`
		UPDATE sandbox_turns
		SET run_id='', run_content_version=0, run_count=GREATEST(0, run_count-1)
		WHERE source_session_id=? AND turn_id=? AND run_id=?`,
		sessionID, turnID, runID,
	)
	return err
}

func compactStoreValuesTurn(values []sandbox.TurnStatus) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool)
	for _, value := range values {
		text := strings.TrimSpace(string(value))
		if text != "" && !seen[text] {
			seen[text] = true
			result = append(result, text)
		}
	}
	return result
}

func (s *Store) SandboxTurn(ctx context.Context, sessionID, turnID string) (sandbox.TurnState, bool, error) {
	var turn sandbox.TurnState
	var completedAt sql.NullTime
	err := s.db.QueryRow(`
		SELECT source_session_id, turn_id, status, content_version,
			exchange_count, paired_count, pending_count, orphan_count,
			unavailable_count, first_seen_at, last_seen_at, completed_at,
			run_id, run_count
		FROM sandbox_turns
		WHERE source_session_id=? AND turn_id=?`, sessionID, turnID,
	).Scan(
		&turn.SessionID, &turn.TurnID, &turn.Status, &turn.ContentVersion,
		&turn.ExchangeCount, &turn.PairedCount, &turn.PendingCount,
		&turn.OrphanCount, &turn.UnavailableCount, &turn.FirstSeenAt,
		&turn.LastSeenAt, &completedAt, &turn.RunID, &turn.RunCount,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return sandbox.TurnState{}, false, nil
	}
	if err != nil {
		return sandbox.TurnState{}, false, err
	}
	if completedAt.Valid {
		turn.CompletedAt = completedAt.Time
	}
	return turn, true, nil
}
