package platformstore

import (
	"context"
	"time"

	"agentic-agent/internal/sandbox"
)

// BackfillMissingSandboxCheckpoints creates deterministic, explicitly marked
// checkpoints for historical analyzed turns that predate structured memory.
// It never overwrites an existing model-generated checkpoint.
func (s *Store) BackfillMissingSandboxCheckpoints(ctx context.Context) error {
	rows, err := s.db.Query(`
		SELECT t.source_session_id, t.turn_id, t.run_id
		FROM sandbox_turns t
		WHERE t.status IN ('ready','incomplete')
		  AND NOT EXISTS (
			SELECT 1 FROM sandbox_turn_checkpoints c
			WHERE c.source_session_id=t.source_session_id AND c.turn_id=t.turn_id
		  )
		ORDER BY t.last_seen_at`)
	if err != nil {
		return err
	}
	type pending struct {
		sessionID string
		turnID    string
		runID     string
	}
	var values []pending
	for rows.Next() {
		var item pending
		if err := rows.Scan(&item.sessionID, &item.turnID, &item.runID); err != nil {
			rows.Close()
			return err
		}
		values = append(values, item)
	}
	rows.Close()
	for _, item := range values {
		var detail sandbox.RunDetail
		if item.runID != "" {
			loaded, found, err := s.LoadSandboxRun(ctx, item.runID)
			if err != nil {
				return err
			}
			if found {
				detail = loaded
			}
		}
		exchanges, err := s.sandboxTurnExchanges(ctx, item.sessionID, item.turnID)
		if err != nil {
			return err
		}
		if len(exchanges) == 0 {
			continue
		}
		run := detail.Run
		if run.ID == "" {
			run.ID = "memory-backfill-" + item.turnID
			run.Model = "deterministic-checkpoint-backfill"
			run.PromptVersion = sandbox.SandboxPromptVersion
		}
		checkpoint := sandbox.BuildTurnCheckpoint(
			run, exchanges, detail.Findings, detail.Entities, detail.Relations,
			run.Summary, nil,
		)
		checkpoint.Status = "historical_backfill"
		if item.runID == "" {
			checkpoint.Status = "historical_unanalyzed"
		}
		checkpoint.Model = "deterministic-checkpoint-backfill"
		checkpoint.CreatedAt = time.Now().UTC()
		previous, _ := s.LoadSandboxMemory(ctx, item.sessionID, 4)
		var previousState *sandbox.SessionMemory
		if previous.State != nil {
			previousState = previous.State
		}
		var openRisks []string
		if previousState != nil {
			openRisks = append(openRisks, previousState.OpenRiskFindingIDs...)
		}
		for _, finding := range detail.Findings {
			if sandbox.IsActionableFinding(finding) {
				openRisks = appendUniqueStoreString(openRisks, finding.ID)
			}
		}
		state := sandbox.BuildSessionMemory(previousState, checkpoint, openRisks)
		if err := s.SaveSandboxMemory(
			ctx, detail.Run, checkpoint, state, nil,
			detail.Findings, exchanges, nil,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) sandboxTurnExchanges(
	ctx context.Context,
	sessionID, turnID string,
) ([]sandbox.ToolExchange, error) {
	rows, err := s.db.Query(`
		SELECT `+sandboxExchangeColumns+`
		FROM sandbox_tool_exchanges
		WHERE source_session_id=? AND turn_id=?
		ORDER BY sequence, exchange_id`, sessionID, turnID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.ToolExchange, 0)
	for rows.Next() {
		exchange, err := scanSandboxExchange(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, exchange)
	}
	return result, rows.Err()
}
