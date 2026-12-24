package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"agentic-agent/internal/sandbox"
)

func (s *Store) syncLateTurnMemory(
	ctx context.Context,
	turns []sandbox.TurnState,
	exchanges []sandbox.ToolExchange,
) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := syncLateTurnMemory(tx, turns, exchanges); err != nil {
		return err
	}
	return tx.Commit()
}

func syncLateTurnMemory(
	tx *platformTx,
	turns []sandbox.TurnState,
	exchanges []sandbox.ToolExchange,
) error {
	byTurn := make(map[string][]sandbox.ToolExchange)
	for _, exchange := range exchanges {
		key := exchange.SessionID + "\x00" + exchange.TurnID
		byTurn[key] = append(byTurn[key], exchange)
	}
	for _, turn := range turns {
		var version int
		var runID string
		if err := tx.QueryRow(`
			SELECT content_version, run_id FROM sandbox_turns
			WHERE source_session_id=? AND turn_id=?`,
			turn.SessionID, turn.TurnID,
		).Scan(&version, &runID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// A concurrent reconciliation can replace or remove a derived
				// Turn between projection and late-memory update. The exchange
				// transaction already committed, and the remaining Turns still
				// need their checkpoints; one stale Turn must not fail the whole
				// durable-session write.
				continue
			}
			return err
		}
		if runID == "" || version <= 1 {
			continue
		}
		values := byTurn[turn.SessionID+"\x00"+turn.TurnID]
		if len(values) == 0 {
			continue
		}
		checkpoint := sandbox.BuildTurnCheckpoint(
			sandbox.Run{ID: runID, Model: "deterministic-normalizer"},
			values, nil, nil, nil,
			"工具结果在初次分析后到达；已更新结构化 Turn 检查点，但不创建重复告警。",
			nil,
		)
		checkpoint.Status = "late_update"
		checkpoint.Version = version
		checkpoint.Model = "deterministic-normalizer"
		checkpoint.PromptVersion = sandbox.SandboxPromptVersion
		checkpoint.NormalizationVersion = sandbox.NormalizationVersion
		checkpoint.TaxonomyVersion = sandbox.TaxonomyVersion
		checkpoint.CreatedAt = time.Now().UTC()
		checkpoint.ID = sandbox.TurnCheckpointID(
			checkpoint.SessionID, checkpoint.TurnID, checkpoint.Version, checkpoint.SourceHash,
		)
		payload, _ := json.Marshal(checkpoint)
		exchangeIDs := marshalSandboxArray(checkpoint.ExchangeIDs)
		result, err := tx.Exec(`
			INSERT INTO sandbox_turn_checkpoints(
				checkpoint_id, source_session_id, turn_id, version, status,
				coverage_start, coverage_end, exchange_ids_json, source_hash,
				payload, model, prompt_version, normalization_version,
				taxonomy_version, created_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(source_session_id, turn_id, version) DO NOTHING`,
			checkpoint.ID, checkpoint.SessionID, checkpoint.TurnID, version,
			checkpoint.Status, checkpoint.CoverageStart, checkpoint.CoverageEnd,
			string(exchangeIDs), checkpoint.SourceHash, string(payload),
			checkpoint.Model, checkpoint.PromptVersion,
			checkpoint.NormalizationVersion, checkpoint.TaxonomyVersion,
			checkpoint.CreatedAt.UTC(),
		)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			continue
		}
		for _, exchange := range values {
			if _, err := tx.Exec(`
				INSERT INTO sandbox_memory_evidence_refs(
					memory_id, memory_kind, exchange_id, content_ref, content_hash, reason
				) VALUES(?,?,?,?,?,?)
				ON CONFLICT(memory_id, memory_kind, exchange_id) DO NOTHING`,
				checkpoint.ID, "checkpoint", exchange.ID, exchange.ContentRef,
				exchange.ResultRawHash, "late result update",
			); err != nil {
				return err
			}
		}
		if err := updateLateSessionMemory(tx, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func updateLateSessionMemory(tx *platformTx, checkpoint sandbox.TurnCheckpoint) error {
	var payload string
	state := sandbox.SessionMemory{SessionID: checkpoint.SessionID}
	err := tx.QueryRow(`
		SELECT payload FROM sandbox_session_memories WHERE source_session_id=? FOR UPDATE`,
		checkpoint.SessionID,
	).Scan(&payload)
	if err == nil {
		_ = json.Unmarshal([]byte(payload), &state)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	state.Version++
	state.RecentExchangeIDs = appendUniqueStoreString(state.RecentExchangeIDs, checkpoint.ExchangeIDs...)
	if len(state.RecentExchangeIDs) > 64 {
		state.RecentExchangeIDs = state.RecentExchangeIDs[len(state.RecentExchangeIDs)-64:]
	}
	state.LatestCheckpointID = checkpoint.ID
	state.LatestCheckpointVersion = checkpoint.Version
	state.SourceHash = checkpoint.SourceHash
	state.UpdatedAt = time.Now().UTC()
	encoded, _ := json.Marshal(state)
	_, err = tx.Exec(`
		INSERT INTO sandbox_session_memories(
			source_session_id, version, payload, source_hash, updated_at
		) VALUES(?,?,?,?,?)
		ON CONFLICT(source_session_id) DO UPDATE SET
			version=excluded.version,
			payload=excluded.payload,
			source_hash=excluded.source_hash,
			updated_at=excluded.updated_at`,
		state.SessionID, state.Version, string(encoded), state.SourceHash,
		state.UpdatedAt.UTC(),
	)
	return err
}
