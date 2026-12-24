package telemetry

import (
	"fmt"
	"time"

	"agentic-agent/internal/proxypolicy"
)

type learnedFlowRecord struct {
	Target  proxypolicy.LearnedTrafficTarget
	LastHit time.Time
}

func (store *SQLiteDB) LoadLearnedFlowTargets(limit int) ([]learnedFlowRecord, error) {
	if store == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 10000
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(
		`SELECT host, target_ip, port, decision, confidence, reason,
		        expires_at, updated_at, last_hit_at
		   FROM learned_flow_targets_v2
		  ORDER BY last_hit_at DESC
		  LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]learnedFlowRecord, 0)
	for rows.Next() {
		var item learnedFlowRecord
		var expiresAt, updatedAt, lastHitAt string
		if err := rows.Scan(
			&item.Target.Host, &item.Target.TargetIP, &item.Target.Port,
			&item.Target.Decision, &item.Target.Confidence, &item.Target.Reason,
			&expiresAt, &updatedAt, &lastHitAt,
		); err != nil {
			return nil, err
		}
		item.Target.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
		if err != nil {
			return nil, err
		}
		item.Target.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
		if err != nil {
			return nil, err
		}
		item.LastHit, err = time.Parse(time.RFC3339Nano, lastHitAt)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (store *SQLiteDB) SaveLearnedFlowTarget(target proxypolicy.LearnedTrafficTarget, lastHit time.Time) error {
	if store == nil || target.Host == "" || target.TargetIP == "" || target.Port <= 0 {
		return nil
	}
	if lastHit.IsZero() {
		lastHit = time.Now().UTC()
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO learned_flow_targets_v2(
			host, target_ip, port, decision, confidence, reason,
			expires_at, updated_at, last_hit_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host, target_ip, port) DO UPDATE SET
			decision=excluded.decision,
			confidence=excluded.confidence, reason=excluded.reason,
			expires_at=excluded.expires_at, updated_at=excluded.updated_at,
			last_hit_at=excluded.last_hit_at`,
		target.Host, target.TargetIP, target.Port, target.Decision,
		target.Confidence, target.Reason,
		target.ExpiresAt.UTC().Format(time.RFC3339Nano),
		target.UpdatedAt.UTC().Format(time.RFC3339Nano),
		lastHit.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("save learned flow target: %w", err)
	}
	return nil
}

func (store *SQLiteDB) DeleteLearnedFlowTarget(host, targetIP string, port int) error {
	if store == nil || host == "" || targetIP == "" || port <= 0 {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`DELETE FROM learned_flow_targets_v2 WHERE host=? AND target_ip=? AND port=?`,
		host, targetIP, port,
	)
	return err
}

func (store *SQLiteDB) PruneLearnedFlowTargets(now time.Time, limit int) error {
	if store == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if limit <= 0 {
		limit = 10000
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, err := store.db.Exec(
		`DELETE FROM learned_flow_targets_v2 WHERE expires_at<=?`,
		now.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	_, err := store.db.Exec(
		`DELETE FROM learned_flow_targets_v2
		  WHERE rowid IN (
			SELECT rowid FROM learned_flow_targets_v2
			 ORDER BY last_hit_at DESC
			 LIMIT -1 OFFSET ?
		  )`,
		limit,
	)
	return err
}
