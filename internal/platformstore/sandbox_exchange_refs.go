package platformstore

import (
	"database/sql"
	"errors"
	"sort"
	"strings"

	"agentic-agent/internal/sandbox"
)

// reparentSupersededSandboxExchangeTx moves durable analysis references from
// an older projection of the same provider call to the canonical projection.
// This must run before the old exchange is deleted and after the replacement
// row exists, otherwise the foreign-key-backed run association is lost while
// the Finding remains, making completed analysis invisible through RunDetail.
func reparentSupersededSandboxExchangeTx(
	tx *platformTx,
	sessionID, oldExchangeID, newExchangeID, newTurnID string,
) error {
	oldExchangeID = strings.TrimSpace(oldExchangeID)
	newExchangeID = strings.TrimSpace(newExchangeID)
	newTurnID = strings.TrimSpace(newTurnID)
	if oldExchangeID == "" || newExchangeID == "" || oldExchangeID == newExchangeID {
		return nil
	}

	var oldTurnID string
	if err := tx.QueryRow(`
		SELECT turn_id
		FROM sandbox_tool_exchanges
		WHERE exchange_id=?`, oldExchangeID).Scan(&oldTurnID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}

	if _, err := tx.Exec(`
		INSERT INTO sandbox_run_exchanges(run_id, exchange_id)
		SELECT run_id, ?
		FROM sandbox_run_exchanges
		WHERE exchange_id=?
		ON CONFLICT DO NOTHING`, newExchangeID, oldExchangeID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM sandbox_run_exchanges WHERE exchange_id=?`, oldExchangeID); err != nil {
		return err
	}

	if newTurnID != "" {
		if _, err := tx.Exec(`
			UPDATE sandbox_analysis_runs run
			SET scope_value=?
			WHERE run.scope_kind='turn'
			  AND run.scope_value=?
			  AND EXISTS (
				SELECT 1 FROM sandbox_run_exchanges association
				WHERE association.run_id=run.run_id
				  AND association.exchange_id=?
			  )`, newTurnID, oldTurnID, newExchangeID); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(`
		UPDATE sandbox_analysis_findings
		SET exchange_id=?,
			exchange_ids_json=replace(exchange_ids_json, ?, ?)
		WHERE exchange_id=? OR exchange_ids_json LIKE ?`,
		newExchangeID,
		`"`+oldExchangeID+`"`, `"`+newExchangeID+`"`,
		oldExchangeID, `%"`+oldExchangeID+`"%`,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sandbox_analysis_entities
		SET exchange_id=?
		WHERE exchange_id=?`, newExchangeID, oldExchangeID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sandbox_analysis_relations
		SET source_exchange_id=CASE
				WHEN source_exchange_id=? THEN ? ELSE source_exchange_id END,
			target_exchange_id=CASE
				WHEN target_exchange_id=? THEN ? ELSE target_exchange_id END
		WHERE source_exchange_id=? OR target_exchange_id=?`,
		oldExchangeID, newExchangeID, oldExchangeID, newExchangeID,
		oldExchangeID, oldExchangeID,
	); err != nil {
		return err
	}
	// Threat-hunt entity rows are rebuilt for the replacement exchange after
	// the transaction commits. Let the foreign key remove the superseded rows.
	if _, err := tx.Exec(`
		DELETE FROM threat_hunt_event_entities WHERE exchange_id=?`, oldExchangeID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sandbox_memory_segments
		SET exchange_ids_json=replace(exchange_ids_json, ?, ?)
		WHERE exchange_ids_json LIKE ?`,
		`"`+oldExchangeID+`"`, `"`+newExchangeID+`"`,
		`%"`+oldExchangeID+`"%`,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sandbox_turn_checkpoints
		SET exchange_ids_json=replace(exchange_ids_json, ?, ?)
		WHERE exchange_ids_json LIKE ?`,
		`"`+oldExchangeID+`"`, `"`+newExchangeID+`"`,
		`%"`+oldExchangeID+`"%`,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO sandbox_memory_evidence_refs(
			memory_id, memory_kind, exchange_id,
			content_ref, content_hash, reason
		)
		SELECT memory_id, memory_kind, ?,
			content_ref, content_hash, reason
		FROM sandbox_memory_evidence_refs
		WHERE exchange_id=?
		ON CONFLICT DO NOTHING`, newExchangeID, oldExchangeID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM sandbox_memory_evidence_refs WHERE exchange_id=?`, oldExchangeID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM sandbox_tool_exchanges WHERE exchange_id=?`, oldExchangeID); err != nil {
		return err
	}

	if strings.TrimSpace(oldTurnID) == "" || oldTurnID == newTurnID {
		return nil
	}
	// A superseded call projection can leave a Turn id that no longer owns any
	// exchange. Remove its queue entry and empty in-flight run before deleting
	// the Turn; otherwise the scheduler can create a second, empty run.
	if _, err := tx.Exec(`
		DELETE FROM sandbox_trigger_outbox
		WHERE chat_session_id=? AND turn_id=?`, sessionID, oldTurnID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM sandbox_analysis_runs
		WHERE scope_kind='turn'
		  AND scope_value=?
		  AND status='queued'
		  AND finding_count=0
		  AND exchange_count=0`, oldTurnID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM sandbox_turns turn
		WHERE turn.source_session_id=?
		  AND turn.turn_id=?
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_tool_exchanges exchange
			WHERE exchange.source_session_id=turn.source_session_id
			  AND exchange.turn_id=turn.turn_id
		  )`, sessionID, oldTurnID); err != nil {
		return err
	}
	return nil
}

// lockExistingSandboxExchangeIDsTx returns the subset of exchange IDs that
// still exists and holds a key-share lock until the transaction commits. This
// prevents a concurrent superseded-row cleanup from deleting an exchange
// between validation and a dependent foreign-key insert.
func lockExistingSandboxExchangeIDsTx(
	tx *platformTx,
	ids []string,
) ([]string, error) {
	unique := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	sort.Strings(unique)
	valid := make([]string, 0, len(unique))
	for start := 0; start < len(unique); start += 500 {
		end := minIntStore(start+500, len(unique))
		batch := unique[start:end]
		query := `
			SELECT exchange_id
			FROM sandbox_tool_exchanges
			WHERE exchange_id IN (` + strings.TrimRight(strings.Repeat("?,", len(batch)), ",") + `)
			ORDER BY exchange_id
			FOR KEY SHARE`
		args := make([]any, 0, len(batch))
		for _, id := range batch {
			args = append(args, id)
		}
		rows, err := tx.Query(query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			valid = append(valid, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return valid, nil
}

func lockSandboxExchangeCallKeysTx(
	tx *platformTx,
	exchanges []sandbox.ToolExchange,
) error {
	keys := make([]string, 0, len(exchanges))
	seen := make(map[string]bool, len(exchanges))
	for _, exchange := range exchanges {
		if strings.TrimSpace(exchange.CallID) == "" {
			continue
		}
		key := exchange.SessionID + "\n" + exchange.CallID
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		var ignored any
		if err := tx.QueryRow(
			`SELECT pg_advisory_xact_lock(hashtextextended(?, 0))`,
			key,
		).Scan(&ignored); err != nil {
			return err
		}
	}
	return nil
}
