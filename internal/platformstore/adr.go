package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
)

// SaveADRBatch persists one compressed event window for asynchronous analysis.
// Batch IDs are idempotency keys; retries return duplicate=true.
func (s *Store) SaveADRBatch(batch protocol.ADRBatchRecord) (bool, error) {
	inserted, err := s.SaveADRBatches([]protocol.ADRBatchRecord{batch})
	if err != nil {
		return false, err
	}
	return inserted == 0, nil
}

// SaveADRBatches stores ADR windows with one transaction and bounded multi-row
// statements. The queue consumer uses this boundary so normal ingestion never
// issues one round trip per batch.
func (s *Store) SaveADRBatches(batches []protocol.ADRBatchRecord) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if len(batches) == 0 {
		return 0, nil
	}
	for index := range batches {
		batch := &batches[index]
		if batch.BatchID == "" || batch.TerminalID == "" || batch.EventCount <= 0 || len(batch.Payload) == 0 {
			return 0, fmt.Errorf("invalid ADR batch at index %d", index)
		}
		if batch.Status == "" {
			batch.Status = protocol.ADRBatchStatusPending
		}
		if batch.Collector == "" {
			batch.Collector = "adr"
		}
		if batch.Platform == "" {
			batch.Platform = "linux"
		}
		if batch.ReceivedAt.IsZero() {
			batch.ReceivedAt = time.Now().UTC()
		}
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	inserted := 0
	insertedIDSet := make(map[string]bool, len(batches))
	const columns = 17
	const chunkSize = 512
	for start := 0; start < len(batches); start += chunkSize {
		end := min(start+chunkSize, len(batches))
		args := make([]any, 0, (end-start)*columns)
		groups := make([]string, 0, end-start)
		for index := start; index < end; index++ {
			batch := batches[index]
			groups = append(groups, "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
			args = append(args,
				batch.BatchID, batch.TerminalID, batch.AppID, batch.TeamID, batch.Host,
				batch.Collector, batch.Platform, batch.CollectorVersion,
				batch.EventCount, batch.UncompressedBytes, batch.CompressedBytes,
				batch.SHA256, batch.StartedAt.UTC(), batch.EndedAt.UTC(),
				batch.ReceivedAt.UTC(), batch.Status, batch.Payload,
			)
		}
		rows, err := transaction.Query(
			`INSERT INTO gateway_adr_batches(
				batch_id, terminal_id, app_id, team_id, host, collector, platform,
				collector_version, event_count,
				uncompressed_bytes, compressed_bytes, sha256, started_at,
				ended_at, received_at, status, payload
			) VALUES `+strings.Join(groups, ",")+`
			ON CONFLICT(batch_id) DO NOTHING
			RETURNING batch_id`,
			args...,
		)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var batchID string
			if err := rows.Scan(&batchID); err != nil {
				rows.Close()
				return 0, err
			}
			insertedIDSet[batchID] = true
			inserted++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}
	}
	if inserted != len(batches) {
		ids := make([]string, 0, len(batches))
		for _, batch := range batches {
			ids = append(ids, batch.BatchID)
		}
		if err := validateExistingADRBatches(transaction, batches, ids); err != nil {
			return 0, err
		}
	}
	if inserted > 0 {
		insertedBatches := make([]protocol.ADRBatchRecord, 0, inserted)
		for _, batch := range batches {
			if insertedIDSet[batch.BatchID] {
				insertedBatches = append(insertedBatches, batch)
			}
		}
		if err := indexADRRuntimeBatches(transaction, insertedBatches); err != nil {
			return 0, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func validateExistingADRBatches(tx *platformTx, batches []protocol.ADRBatchRecord, ids []string) error {
	expected := make(map[string]protocol.ADRBatchRecord, len(batches))
	for _, batch := range batches {
		expected[batch.BatchID] = batch
	}
	const chunkSize = 1000
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		args := make([]any, 0, end-start)
		marks := make([]string, 0, end-start)
		for _, id := range ids[start:end] {
			marks = append(marks, "?")
			args = append(args, id)
		}
		rows, err := tx.Query(
			`SELECT batch_id, terminal_id, sha256 FROM gateway_adr_batches
			 WHERE batch_id IN (`+strings.Join(marks, ",")+`)`,
			args...,
		)
		if err != nil {
			return err
		}
		for rows.Next() {
			var batchID, terminalID, digest string
			if err := rows.Scan(&batchID, &terminalID, &digest); err != nil {
				rows.Close()
				return err
			}
			batch, ok := expected[batchID]
			if !ok || terminalID != batch.TerminalID || !strings.EqualFold(digest, batch.SHA256) {
				rows.Close()
				return fmt.Errorf("ADR batch ID %s already exists with different content", batchID)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	return nil
}

// PendingADRBatches is the stable hand-off boundary for the future runtime
// detection engine. Payloads remain zstd-compressed in storage.
func (s *Store) PendingADRBatches(limit int) ([]protocol.ADRBatchRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT batch_id, terminal_id, app_id, team_id, host, collector, platform,
		        collector_version, event_count,
		        uncompressed_bytes, compressed_bytes, sha256, started_at,
		        ended_at, received_at, status, payload
		 FROM gateway_adr_batches
		 WHERE status=?
		 ORDER BY received_at
		 LIMIT ?`,
		protocol.ADRBatchStatusPending, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []protocol.ADRBatchRecord
	for rows.Next() {
		var record protocol.ADRBatchRecord
		if err := rows.Scan(
			&record.BatchID, &record.TerminalID, &record.AppID, &record.TeamID,
			&record.Host, &record.Collector, &record.Platform, &record.CollectorVersion,
			&record.EventCount, &record.UncompressedBytes,
			&record.CompressedBytes, &record.SHA256, &record.StartedAt,
			&record.EndedAt, &record.ReceivedAt, &record.Status, &record.Payload,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

// ADRBatchesBetween returns stored runtime-event windows that overlap the
// requested time range. Payloads remain compressed so callers can decode them
// only when an operator-facing view needs the individual events.
func (s *Store) ADRBatchesBetween(start, end time.Time, limit int) ([]protocol.ADRBatchRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if start.IsZero() || end.IsZero() || !start.Before(end) {
		return nil, errors.New("invalid ADR batch time range")
	}
	if limit <= 0 || limit > 10000 {
		limit = 2000
	}
	rows, err := s.db.Query(
		`SELECT batch_id, terminal_id, app_id, team_id, host, collector, platform,
		        collector_version, event_count,
		        uncompressed_bytes, compressed_bytes, sha256, started_at,
		        ended_at, received_at, status, payload
		 FROM gateway_adr_batches
		 WHERE ended_at >= ? AND started_at <= ?
		 ORDER BY ended_at DESC
		 LIMIT ?`,
		start.UTC(), end.UTC(), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]protocol.ADRBatchRecord, 0)
	for rows.Next() {
		var record protocol.ADRBatchRecord
		if err := rows.Scan(
			&record.BatchID, &record.TerminalID, &record.AppID, &record.TeamID,
			&record.Host, &record.Collector, &record.Platform, &record.CollectorVersion,
			&record.EventCount, &record.UncompressedBytes,
			&record.CompressedBytes, &record.SHA256, &record.StartedAt,
			&record.EndedAt, &record.ReceivedAt, &record.Status, &record.Payload,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *Store) MarkADRBatchConsumed(batchID string) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	result, err := s.db.Exec(
		`UPDATE gateway_adr_batches SET status=? WHERE batch_id=? AND status=?`,
		protocol.ADRBatchStatusConsumed, batchID, protocol.ADRBatchStatusPending,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) ADRBatchStatus(batchID string) (protocol.ADRBatchMetadata, error) {
	if s == nil || s.db == nil {
		return protocol.ADRBatchMetadata{}, errors.New("platform store is closed")
	}
	var metadata protocol.ADRBatchMetadata
	err := s.db.QueryRow(
		`SELECT batch_id, terminal_id, app_id, team_id, host, collector, platform,
		        collector_version, event_count,
		        uncompressed_bytes, compressed_bytes, sha256, started_at,
		        ended_at, received_at, status
		 FROM gateway_adr_batches WHERE batch_id=?`,
		batchID,
	).Scan(
		&metadata.BatchID, &metadata.TerminalID, &metadata.AppID, &metadata.TeamID,
		&metadata.Host, &metadata.Collector, &metadata.Platform, &metadata.CollectorVersion,
		&metadata.EventCount, &metadata.UncompressedBytes,
		&metadata.CompressedBytes, &metadata.SHA256, &metadata.StartedAt,
		&metadata.EndedAt, &metadata.ReceivedAt, &metadata.Status,
	)
	if err != nil {
		return protocol.ADRBatchMetadata{}, fmt.Errorf("load ADR batch status: %w", err)
	}
	return metadata, nil
}

// SaveADRDetectionAlerts persists rule hits emitted by intrusion-dect. Alert
// IDs are stable hashes produced by the detection component.
func (s *Store) SaveADRDetectionAlerts(alerts []protocol.ADRDetectionAlert) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if len(alerts) == 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	for index := range alerts {
		alert := &alerts[index]
		if alert.AlertID == "" || alert.BatchID == "" || alert.TerminalID == "" || alert.RuleID == "" {
			return 0, fmt.Errorf("invalid ADR detection alert at index %d", index)
		}
		if alert.OccurredAt.IsZero() {
			alert.OccurredAt = now
		}
		if alert.ReceivedAt.IsZero() {
			alert.ReceivedAt = now
		}
		if len(alert.Payload) == 0 {
			alert.Payload = []byte(`{}`)
		}
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	inserted := 0
	const chunkSize = 512
	for start := 0; start < len(alerts); start += chunkSize {
		end := min(start+chunkSize, len(alerts))
		args := make([]any, 0, (end-start)*16)
		groups := make([]string, 0, end-start)
		for index := start; index < end; index++ {
			alert := alerts[index]
			evidence, err := json.Marshal(alert.Evidence)
			if err != nil {
				return 0, err
			}
			groups = append(groups, "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
			args = append(args,
				alert.AlertID, alert.BatchID, alert.TerminalID, alert.EventIndex,
				alert.RuleID, alert.RuleName, alert.AlertType, alert.RiskLevel,
				alert.Action, alert.Description, alert.AttackStage, alert.AttackID,
				evidence, alert.Payload, alert.OccurredAt.UTC(), alert.ReceivedAt.UTC(),
			)
		}
		result, err := transaction.Exec(
			`INSERT INTO gateway_adr_detection_alerts(
				alert_id, batch_id, terminal_id, event_index, rule_id, rule_name,
				alert_type, risk_level, action, description, attack_stage, attack_id,
				evidence_json, payload, occurred_at, received_at
			) VALUES `+strings.Join(groups, ",")+`
			ON CONFLICT(alert_id) DO NOTHING`,
			args...,
		)
		if err != nil {
			return 0, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		inserted += int(affected)
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func (s *Store) ADRDetectionAlerts(since time.Time, limit int) ([]protocol.ADRDetectionAlert, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-24 * time.Hour)
	}
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	rows, err := s.db.Query(
		`SELECT alert_id, batch_id, terminal_id, event_index, rule_id, rule_name,
		        alert_type, risk_level, action, description, attack_stage, attack_id,
		        evidence_json, payload, occurred_at, received_at
		 FROM gateway_adr_detection_alerts
		 WHERE occurred_at >= ?
		 ORDER BY occurred_at DESC LIMIT ?`,
		since.UTC(), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]protocol.ADRDetectionAlert, 0, limit)
	for rows.Next() {
		var alert protocol.ADRDetectionAlert
		var evidence string
		if err := rows.Scan(
			&alert.AlertID, &alert.BatchID, &alert.TerminalID, &alert.EventIndex,
			&alert.RuleID, &alert.RuleName, &alert.AlertType, &alert.RiskLevel,
			&alert.Action, &alert.Description, &alert.AttackStage, &alert.AttackID,
			&evidence, &alert.Payload, &alert.OccurredAt, &alert.ReceivedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(evidence), &alert.Evidence)
		result = append(result, alert)
	}
	return result, rows.Err()
}
