package platformstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
)

func (s *Store) LoadSkillScanPolicy(terminalID string) (protocol.SkillScanPolicy, error) {
	policy := protocol.SkillScanPolicy{
		TerminalID:       terminalID,
		AutoScan:         false,
		SyncIntervalSecs: 60,
	}
	var updated time.Time
	err := s.db.QueryRow(
		`SELECT auto_scan, updated_at FROM gateway_skill_scan_policies WHERE terminal_id=?`,
		terminalID,
	).Scan(&policy.AutoScan, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return policy, nil
	}
	if err != nil {
		return protocol.SkillScanPolicy{}, err
	}
	policy.Revision = skillPolicyRevision(terminalID, policy.AutoScan, updated.Format(time.RFC3339Nano))
	return policy, nil
}

func (s *Store) SaveSkillScanPolicy(terminalID string, autoScan bool) (protocol.SkillScanPolicy, error) {
	now := time.Now().UTC()
	value := autoScan
	if _, err := s.db.Exec(
		`INSERT INTO gateway_skill_scan_policies(terminal_id, auto_scan, updated_at)
		 VALUES(?,?,?)
		 ON CONFLICT(terminal_id) DO UPDATE SET
		   auto_scan=excluded.auto_scan, updated_at=excluded.updated_at`,
		terminalID, value, now.Format(time.RFC3339Nano),
	); err != nil {
		return protocol.SkillScanPolicy{}, err
	}
	return protocol.SkillScanPolicy{
		TerminalID: terminalID, AutoScan: autoScan, SyncIntervalSecs: 60,
		Revision: skillPolicyRevision(terminalID, autoScan, now.Format(time.RFC3339Nano)),
	}, nil
}

func (s *Store) LoadSkillScanRecord(terminalID, skillID string) (protocol.SkillScanResult, bool, error) {
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM gateway_skill_scan_records WHERE terminal_id=? AND skill_id=?`,
		terminalID, skillID,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.SkillScanResult{}, false, nil
	}
	if err != nil {
		return protocol.SkillScanResult{}, false, err
	}
	var result protocol.SkillScanResult
	if err := json.Unmarshal(payload, &result); err != nil {
		return protocol.SkillScanResult{}, false, err
	}
	return result, true, nil
}

func (s *Store) SaveSkillScanRecord(result protocol.SkillScanResult) error {
	if result.UpdatedAt.IsZero() {
		result.UpdatedAt = time.Now().UTC()
	}
	result.FindingCount = len(result.Findings)
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_skill_scan_records(
			terminal_id, skill_id, status, risk_level, payload, updated_at
		) VALUES(?,?,?,?,?,?)
		ON CONFLICT(terminal_id, skill_id) DO UPDATE SET
			status=excluded.status, risk_level=excluded.risk_level,
			payload=excluded.payload, updated_at=excluded.updated_at`,
		result.TerminalID, result.SkillID, result.Status, result.RiskLevel,
		payload, result.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadSkillScanRecords(terminalID string) ([]protocol.SkillScanResult, error) {
	query := `SELECT payload FROM gateway_skill_scan_records`
	args := []any{}
	if terminalID != "" {
		query += ` WHERE terminal_id=?`
		args = append(args, terminalID)
	}
	query += ` ORDER BY updated_at DESC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []protocol.SkillScanResult
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var result protocol.SkillScanResult
		if json.Unmarshal(payload, &result) == nil {
			results = append(results, result)
		}
	}
	return results, rows.Err()
}

func (s *Store) QueuedSkillScanCommands(terminalID string) ([]protocol.SkillScanCommand, error) {
	rows, err := s.db.Query(
		`SELECT skill_id, payload FROM gateway_skill_scan_records
		 WHERE terminal_id=? AND status IN ('queued','fetch_queued') ORDER BY updated_at`,
		terminalID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var commands []protocol.SkillScanCommand
	for rows.Next() {
		var skillID string
		var payload []byte
		if err := rows.Scan(&skillID, &payload); err != nil {
			return nil, err
		}
		var result protocol.SkillScanResult
		if json.Unmarshal(payload, &result) != nil {
			continue
		}
		requestedAt := time.Time{}
		if result.RequestedAt != nil {
			requestedAt = *result.RequestedAt
		}
		commands = append(commands, protocol.SkillScanCommand{
			SkillID: skillID, RequestID: skillID + "-" + requestedAt.Format("20060102150405"),
			Force:     result.RequestMode == protocol.SkillCommandScan || result.RequestMode == "",
			Mode:      firstNonEmptyStoreString(result.RequestMode, protocol.SkillCommandScan),
			CreatedAt: requestedAt,
		})
	}
	return commands, rows.Err()
}

func (s *Store) QueueSkillScans(results []protocol.SkillScanResult) error {
	return s.queueSkillRequests(results, protocol.SkillCommandScan)
}

func (s *Store) QueueSkillFetches(results []protocol.SkillScanResult) error {
	return s.queueSkillRequests(results, protocol.SkillCommandFetch)
}

func (s *Store) queueSkillRequests(results []protocol.SkillScanResult, mode string) error {
	now := time.Now().UTC()
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	for _, result := range results {
		result.RequestMode = mode
		if mode == protocol.SkillCommandFetch {
			result.Status = "fetch_queued"
		} else {
			result.Status = "queued"
		}
		result.RequestedAt = &now
		result.UpdatedAt = now
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_skill_scan_records(
				terminal_id, skill_id, status, risk_level, payload, updated_at
			) VALUES(?,?,?,?,?,?)
			ON CONFLICT(terminal_id, skill_id) DO UPDATE SET
				status='queued', payload=excluded.payload, updated_at=excluded.updated_at`,
			result.TerminalID, result.SkillID, result.Status, result.RiskLevel,
			payload, result.UpdatedAt.Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func firstNonEmptyStoreString(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func skillPolicyRevision(terminalID string, enabled bool, updated string) string {
	sum := sha256.Sum256([]byte(terminalID + "\x00" + boolString(enabled) + "\x00" + updated))
	return hex.EncodeToString(sum[:12])
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
