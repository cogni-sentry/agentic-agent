package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func (s *Store) SaveProxyPolicy(terminalID string, policy proxypolicy.Policy) error {
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" || !policy.Configured || policy.Revision == "" {
		return errors.New("configured proxy policy and terminal ID are required")
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_proxy_policies(terminal_id, revision, payload, updated_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(terminal_id) DO UPDATE SET
		     revision=excluded.revision,
		     payload=excluded.payload,
		     updated_at=excluded.updated_at`,
		terminalID,
		policy.Revision,
		encoded,
		policy.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadProxyPolicy(terminalID string) (proxypolicy.Policy, bool, error) {
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" {
		return proxypolicy.Policy{}, false, errors.New("terminal ID is required")
	}
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM gateway_proxy_policies WHERE terminal_id=?`,
		terminalID,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return proxypolicy.Policy{Configured: false}, false, nil
	}
	if err != nil {
		return proxypolicy.Policy{}, false, err
	}
	var policy proxypolicy.Policy
	if err := json.Unmarshal(payload, &policy); err != nil {
		return proxypolicy.Policy{}, false, err
	}
	return policy, true, nil
}

func (s *Store) DeleteProxyPolicy(terminalID string) error {
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" {
		return errors.New("terminal ID is required")
	}
	_, err := s.db.Exec(`DELETE FROM gateway_proxy_policies WHERE terminal_id=?`, terminalID)
	return err
}
