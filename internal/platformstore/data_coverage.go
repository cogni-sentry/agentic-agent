package platformstore

import (
	"database/sql"
	"errors"
	"time"
)

type ManagementDataCoverage struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

// ManagementDataCoverage reports the retained history represented by the
// management overview. It intentionally uses fact tables rather than process
// memory so the label remains accurate after restarts and retention runs.
func (s *Store) ManagementDataCoverage() (ManagementDataCoverage, error) {
	if s == nil || s.db == nil {
		return ManagementDataCoverage{}, errors.New("platform store is closed")
	}
	var coverage ManagementDataCoverage
	var since, until sql.NullTime
	if err := s.db.QueryRow(`
		WITH ranges AS (
			SELECT MIN(audited_at) AS first_seen, MAX(audited_at) AS last_seen
			FROM security_audit_results
			UNION ALL
			SELECT MIN(occurred_at), MAX(occurred_at)
			FROM gateway_adr_detection_alerts
			UNION ALL
			SELECT MIN(started_at), MAX(started_at)
			FROM sandbox_analysis_runs
			UNION ALL
			SELECT MIN(recorded_at), MAX(recorded_at)
			FROM llm_token_usage
			UNION ALL
			SELECT MIN(recorded_at), MAX(recorded_at)
			FROM gateway_ai_usage_events
		)
		SELECT MIN(first_seen), MAX(last_seen)
		FROM ranges`,
	).Scan(&since, &until); err != nil {
		return ManagementDataCoverage{}, err
	}
	now := time.Now().UTC()
	if since.Valid {
		coverage.Since = since.Time.UTC()
	} else {
		coverage.Since = now
	}
	if until.Valid {
		coverage.Until = until.Time.UTC()
	} else {
		coverage.Until = now
	}
	if coverage.Until.IsZero() || coverage.Until.After(time.Now().UTC()) {
		coverage.Until = time.Now().UTC()
	}
	return coverage, nil
}
