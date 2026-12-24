package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// StatSnapshot is a durable, asynchronously reconciled tally. It contains the
// counters used by high-frequency dashboards, never audit bodies or evidence.
type StatSnapshot struct {
	Scope      string    `json:"scope"`
	Revision   int64     `json:"revision"`
	ComputedAt time.Time `json:"computed_at"`
	Payload    []byte    `json:"payload"`
}

type StatSnapshotMeta struct {
	Revision   int64
	ComputedAt time.Time
}

func (s *Store) LoadStatSnapshot(scope string) (StatSnapshot, bool, error) {
	if s == nil || s.db == nil {
		return StatSnapshot{}, false, errors.New("platform store is closed")
	}
	var snapshot StatSnapshot
	var computedAt time.Time
	err := s.db.QueryRow(
		`SELECT scope, payload, revision, computed_at FROM gateway_stat_snapshots WHERE scope=?`,
		scope,
	).Scan(&snapshot.Scope, &snapshot.Payload, &snapshot.Revision, &computedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return StatSnapshot{}, false, nil
	}
	if err != nil {
		return StatSnapshot{}, false, fmt.Errorf("load stat snapshot %s: %w", scope, err)
	}
	snapshot.ComputedAt = computedAt
	return snapshot, true, nil
}

func (s *Store) SaveStatSnapshot(scope string, revision int64, payload any) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_stat_snapshots(scope, payload, revision, computed_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(scope) DO UPDATE SET
			payload=excluded.payload, revision=excluded.revision, computed_at=excluded.computed_at`,
		scope, encoded, revision, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) StatSnapshotRevision(scope string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	var revision int64
	err := s.db.QueryRow(
		`SELECT revision FROM gateway_stat_snapshots WHERE scope=?`, scope,
	).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return revision, err
}

// StatSnapshotMeta avoids transferring the potentially large payload for
// revision/freshness checks on every reconciler tick.
func (s *Store) StatSnapshotMeta(scope string) (StatSnapshotMeta, bool, error) {
	if s == nil || s.db == nil {
		return StatSnapshotMeta{}, false, errors.New("platform store is closed")
	}
	var meta StatSnapshotMeta
	err := s.db.QueryRow(
		`SELECT revision, computed_at FROM gateway_stat_snapshots WHERE scope=?`, scope,
	).Scan(&meta.Revision, &meta.ComputedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return StatSnapshotMeta{}, false, nil
	}
	if err != nil {
		return StatSnapshotMeta{}, false, fmt.Errorf("load stat snapshot metadata %s: %w", scope, err)
	}
	return meta, true, nil
}
