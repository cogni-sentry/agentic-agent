package platformstore

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	FindingStatusNew           = "new"
	FindingStatusAccepted      = "accepted"
	FindingStatusInvestigating = "investigating"
	FindingStatusRemediated    = "remediated"
	FindingStatusResolved      = "resolved"
	FindingStatusRiskAccepted  = "risk_accepted"
	FindingStatusFalsePositive = "false_positive"
	FindingStatusSuppressed    = "suppressed"
)

var (
	ErrInvalidFindingTransition = errors.New("invalid finding status transition")
	ErrInvalidFindingStatus     = errors.New("invalid finding status")
)

// FindingState is the durable operational state attached to a grouped audit
// finding. The audit result remains immutable evidence; this record captures
// ownership, SLA and the current remediation decision.
type FindingState struct {
	FindingID string     `json:"finding_id"`
	Status    string     `json:"status"`
	Owner     string     `json:"owner,omitempty"`
	DueAt     *time.Time `json:"due_at,omitempty"`
	Overdue   bool       `json:"overdue"`
	Note      string     `json:"note,omitempty"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
	UpdatedAt time.Time  `json:"updated_at,omitempty"`
}

type FindingEvent struct {
	ID         int64      `json:"id"`
	FindingID  string     `json:"finding_id"`
	FromStatus string     `json:"from_status,omitempty"`
	ToStatus   string     `json:"to_status"`
	Owner      string     `json:"owner,omitempty"`
	DueAt      *time.Time `json:"due_at,omitempty"`
	Note       string     `json:"note,omitempty"`
	Actor      string     `json:"actor"`
	CreatedAt  time.Time  `json:"created_at"`
}

type FindingDetail struct {
	State  FindingState   `json:"state"`
	Events []FindingEvent `json:"events"`
}

// FindingStates loads states for a bounded page. Missing rows intentionally
// fall back to the client's "new" state instead of creating a row for every
// historical audit.
func (s *Store) FindingStates(ids []string) (map[string]FindingState, error) {
	result := make(map[string]FindingState)
	if s == nil || s.db == nil {
		return result, errors.New("platform store is closed")
	}
	unique := make([]string, 0, len(ids))
	seen := make(map[string]bool)
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
		if len(unique) == 500 {
			break
		}
	}
	if len(unique) == 0 {
		return result, nil
	}
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for index, id := range unique {
		placeholders[index] = "?"
		args[index] = id
	}
	rows, err := s.db.Query(
		`SELECT finding_id, status, owner, due_at, note, created_at, updated_at
		 FROM gateway_finding_states WHERE finding_id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		state, err := scanFindingState(rows)
		if err != nil {
			return nil, err
		}
		result[state.FindingID] = state
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	missing := make([]string, 0, len(unique))
	for _, id := range unique {
		if _, found := result[id]; !found {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return result, nil
	}
	alertPlaceholders := make([]string, len(missing))
	alertArgs := make([]any, len(missing))
	for index, id := range missing {
		alertPlaceholders[index] = "?"
		alertArgs[index] = id
	}
	alertRows, err := s.db.Query(
		`SELECT alert_id, status, owner, sla_due_at, created_at, updated_at
		 FROM security_alert_events
		 WHERE alert_id IN (`+strings.Join(alertPlaceholders, ",")+`)`,
		alertArgs...,
	)
	if err != nil {
		return nil, err
	}
	defer alertRows.Close()
	now := time.Now().UTC()
	for alertRows.Next() {
		var state FindingState
		var due sql.NullTime
		if err := alertRows.Scan(
			&state.FindingID, &state.Status, &state.Owner, &due,
			&state.CreatedAt, &state.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if due.Valid {
			value := due.Time.UTC()
			state.DueAt = &value
		}
		state.Overdue = findingOverdue(state, now)
		result[state.FindingID] = state
	}
	return result, alertRows.Err()
}

func (s *Store) FindingDetail(findingID string) (FindingDetail, error) {
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return FindingDetail{}, errors.New("finding ID is required")
	}
	if s == nil || s.db == nil {
		return FindingDetail{}, errors.New("platform store is closed")
	}
	state := defaultFindingState(findingID)
	row := s.db.QueryRow(
		`SELECT finding_id, status, owner, due_at, note, created_at, updated_at
		 FROM gateway_finding_states WHERE finding_id=?`,
		findingID,
	)
	loaded, err := scanFindingState(row)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return FindingDetail{}, err
	}
	if err == nil {
		state = loaded
	}
	rows, err := s.db.Query(
		`SELECT event_id, finding_id, from_status, to_status, owner, due_at, note, actor, created_at
		 FROM gateway_finding_events WHERE finding_id=?
		 ORDER BY created_at DESC, event_id DESC LIMIT 200`,
		findingID,
	)
	if err != nil {
		return FindingDetail{}, err
	}
	defer rows.Close()
	events := make([]FindingEvent, 0)
	for rows.Next() {
		var event FindingEvent
		var due sql.NullTime
		if err := rows.Scan(
			&event.ID, &event.FindingID, &event.FromStatus, &event.ToStatus,
			&event.Owner, &due, &event.Note, &event.Actor, &event.CreatedAt,
		); err != nil {
			return FindingDetail{}, err
		}
		if due.Valid {
			value := due.Time.UTC()
			event.DueAt = &value
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return FindingDetail{}, err
	}
	return FindingDetail{State: state, Events: events}, nil
}

// SaveFindingState validates the transition while holding a row lock, then
// writes the state and an append-only event in the same transaction.
func (s *Store) SaveFindingState(next FindingState, actor string) (FindingState, error) {
	next.FindingID = strings.TrimSpace(next.FindingID)
	next.Status = normalizeFindingStatus(next.Status)
	next.Owner = strings.TrimSpace(next.Owner)
	next.Note = strings.TrimSpace(next.Note)
	actor = strings.TrimSpace(actor)
	if next.FindingID == "" {
		return FindingState{}, errors.New("finding ID is required")
	}
	if !validFindingStatus(next.Status) {
		return FindingState{}, ErrInvalidFindingStatus
	}
	if actor == "" {
		actor = "system"
	}
	if s == nil || s.db == nil {
		return FindingState{}, errors.New("platform store is closed")
	}
	now := time.Now().UTC()
	if next.DueAt != nil {
		value := next.DueAt.UTC()
		next.DueAt = &value
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return FindingState{}, err
	}
	defer transaction.Rollback()
	currentStatus := FindingStatusNew
	createdAt := now
	err = transaction.QueryRow(
		`SELECT status, created_at FROM gateway_finding_states WHERE finding_id=? FOR UPDATE`,
		next.FindingID,
	).Scan(&currentStatus, &createdAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return FindingState{}, err
	}
	if currentStatus == "" {
		currentStatus = FindingStatusNew
	}
	if !findingTransitionAllowed(currentStatus, next.Status) {
		return FindingState{}, fmt.Errorf("%w: %s to %s", ErrInvalidFindingTransition, currentStatus, next.Status)
	}
	next.FindingID = strings.TrimSpace(next.FindingID)
	next.Status = normalizeFindingStatus(next.Status)
	next.CreatedAt = createdAt.UTC()
	next.UpdatedAt = now
	if _, err := transaction.Exec(
		`INSERT INTO gateway_finding_states(
			finding_id, status, owner, due_at, note, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(finding_id) DO UPDATE SET
			status=excluded.status,
			owner=excluded.owner,
			due_at=excluded.due_at,
			note=excluded.note,
			updated_at=excluded.updated_at`,
		next.FindingID, next.Status, safePostgresText(next.Owner), next.DueAt,
		safePostgresText(next.Note), next.CreatedAt, next.UpdatedAt,
	); err != nil {
		return FindingState{}, err
	}
	if _, err := transaction.Exec(
		`INSERT INTO gateway_finding_events(
			finding_id, from_status, to_status, owner, due_at, note, actor, created_at
		) VALUES(?,?,?,?,?,?,?,?)`,
		next.FindingID, currentStatus, next.Status, safePostgresText(next.Owner),
		next.DueAt, safePostgresText(next.Note), safePostgresText(actor), now,
	); err != nil {
		return FindingState{}, err
	}
	resolution := ""
	switch next.Status {
	case FindingStatusFalsePositive, FindingStatusResolved, FindingStatusRiskAccepted,
		FindingStatusSuppressed:
		resolution = next.Status
	}
	if _, err := transaction.Exec(
		`UPDATE security_alert_events SET
			status=?, owner=?, sla_due_at=?, resolution=?, resolution_reason=?, updated_at=?
		 WHERE alert_id=?`,
		next.Status, safePostgresText(next.Owner), next.DueAt, resolution,
		safePostgresText(next.Note), now, next.FindingID,
	); err != nil {
		return FindingState{}, err
	}
	var canonicalIncidentID string
	_ = transaction.QueryRow(
		`SELECT canonical_incident_id FROM security_alert_events WHERE alert_id=?`,
		next.FindingID,
	).Scan(&canonicalIncidentID)
	if canonicalIncidentID == "" {
		_ = transaction.QueryRow(
			`SELECT canonical_incident_id FROM sandbox_alert_events WHERE alert_id=?`,
			next.FindingID,
		).Scan(&canonicalIncidentID)
	}
	if canonicalIncidentID != "" {
		if _, err := transaction.Exec(
			`UPDATE security_alert_events SET
				status=?, owner=?, sla_due_at=?, resolution=?, resolution_reason=?, updated_at=?
			 WHERE canonical_incident_id=?`,
			next.Status, safePostgresText(next.Owner), next.DueAt, resolution,
			safePostgresText(next.Note), now, canonicalIncidentID,
		); err != nil {
			return FindingState{}, err
		}
		if _, err := transaction.Exec(
			`UPDATE sandbox_alert_events SET
				status=?, owner=?, due_at=?, note=?, updated_at=?
			 WHERE canonical_incident_id=?`,
			next.Status, safePostgresText(next.Owner), next.DueAt,
			safePostgresText(next.Note), now, canonicalIncidentID,
		); err != nil {
			return FindingState{}, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return FindingState{}, err
	}
	next.Overdue = findingOverdue(next, now)
	return next, nil
}

func defaultFindingState(id string) FindingState {
	now := time.Now().UTC()
	return FindingState{
		FindingID: strings.TrimSpace(id),
		Status:    FindingStatusNew,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

type findingScanner interface {
	Scan(dest ...any) error
}

func scanFindingState(scanner findingScanner) (FindingState, error) {
	var state FindingState
	var due sql.NullTime
	if err := scanner.Scan(
		&state.FindingID, &state.Status, &state.Owner, &due,
		&state.Note, &state.CreatedAt, &state.UpdatedAt,
	); err != nil {
		return FindingState{}, err
	}
	if due.Valid {
		value := due.Time.UTC()
		state.DueAt = &value
	}
	state.CreatedAt = state.CreatedAt.UTC()
	state.UpdatedAt = state.UpdatedAt.UTC()
	state.Overdue = findingOverdue(state, time.Now().UTC())
	return state, nil
}

func findingOverdue(state FindingState, now time.Time) bool {
	if state.DueAt == nil || state.Status == FindingStatusResolved ||
		state.Status == FindingStatusRiskAccepted || state.Status == FindingStatusFalsePositive {
		return false
	}
	return state.DueAt.Before(now)
}

func normalizeFindingStatus(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func validFindingStatus(value string) bool {
	switch normalizeFindingStatus(value) {
	case FindingStatusNew, FindingStatusAccepted, FindingStatusInvestigating,
		FindingStatusRemediated, FindingStatusResolved, FindingStatusRiskAccepted,
		FindingStatusFalsePositive, FindingStatusSuppressed:
		return true
	default:
		return false
	}
}

func findingTransitionAllowed(from, to string) bool {
	from = normalizeFindingStatus(from)
	to = normalizeFindingStatus(to)
	if from == "" {
		from = FindingStatusNew
	}
	if from == to {
		return true
	}
	allowed := map[string]map[string]bool{
		FindingStatusNew: {
			FindingStatusAccepted: true, FindingStatusInvestigating: true,
			FindingStatusResolved: true, FindingStatusRiskAccepted: true,
			FindingStatusFalsePositive: true, FindingStatusSuppressed: true,
		},
		FindingStatusAccepted: {
			FindingStatusInvestigating: true, FindingStatusRemediated: true,
			FindingStatusResolved: true, FindingStatusRiskAccepted: true,
			FindingStatusFalsePositive: true, FindingStatusSuppressed: true,
		},
		FindingStatusInvestigating: {
			FindingStatusRemediated: true, FindingStatusResolved: true,
			FindingStatusRiskAccepted: true, FindingStatusFalsePositive: true,
			FindingStatusSuppressed: true,
		},
		FindingStatusRemediated: {
			FindingStatusInvestigating: true, FindingStatusResolved: true,
			FindingStatusRiskAccepted: true, FindingStatusFalsePositive: true,
			FindingStatusSuppressed: true,
		},
		FindingStatusResolved:      {FindingStatusInvestigating: true, FindingStatusSuppressed: true},
		FindingStatusRiskAccepted:  {FindingStatusInvestigating: true, FindingStatusSuppressed: true},
		FindingStatusFalsePositive: {FindingStatusInvestigating: true, FindingStatusSuppressed: true},
		FindingStatusSuppressed:    {FindingStatusInvestigating: true},
	}
	return allowed[from][to]
}

// FindingStatuses keeps API validation and UI option ordering aligned.
func FindingStatuses() []string {
	values := []string{
		FindingStatusNew, FindingStatusAccepted, FindingStatusInvestigating,
		FindingStatusRemediated, FindingStatusResolved, FindingStatusRiskAccepted,
		FindingStatusFalsePositive, FindingStatusSuppressed,
	}
	sort.Strings(values)
	return values
}
