package platformstore

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/observability"
)

var (
	ErrTerminalTagExists   = errors.New("terminal tag already exists")
	ErrTerminalTagNotFound = errors.New("terminal tag not found")
)

type TerminalTag struct {
	TagID         string    `json:"tag_id"`
	Name          string    `json:"name"`
	Description   string    `json:"description,omitempty"`
	Color         string    `json:"color"`
	TerminalCount int       `json:"terminal_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (s *Store) ListTerminalTags(query string) ([]TerminalTag, error) {
	query = strings.TrimSpace(query)
	pattern := "%" + strings.ToLower(query) + "%"
	rows, err := s.db.Query(
		`SELECT t.tag_id, t.name, t.description, t.color, t.created_at, t.updated_at,
		        COUNT(a.terminal_id)
		   FROM gateway_terminal_tags t
		   LEFT JOIN gateway_terminal_tag_assignments a ON a.tag_id=t.tag_id
		  WHERE ?='' OR lower(t.name) LIKE ? OR lower(t.description) LIKE ?
		  GROUP BY t.tag_id, t.name, t.description, t.color, t.created_at, t.updated_at
		  ORDER BY lower(t.name), t.tag_id`,
		query, pattern, pattern,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []TerminalTag
	for rows.Next() {
		var item TerminalTag
		if err := rows.Scan(
			&item.TagID, &item.Name, &item.Description, &item.Color,
			&item.CreatedAt, &item.UpdatedAt, &item.TerminalCount,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) TerminalTag(tagID string) (TerminalTag, bool, error) {
	tagID = strings.TrimSpace(tagID)
	if tagID == "" {
		return TerminalTag{}, false, nil
	}
	var item TerminalTag
	err := s.db.QueryRow(
		`SELECT t.tag_id, t.name, t.description, t.color, t.created_at, t.updated_at,
		        COUNT(a.terminal_id)
		   FROM gateway_terminal_tags t
		   LEFT JOIN gateway_terminal_tag_assignments a ON a.tag_id=t.tag_id
		  WHERE t.tag_id=?
		  GROUP BY t.tag_id, t.name, t.description, t.color, t.created_at, t.updated_at`,
		tagID,
	).Scan(
		&item.TagID, &item.Name, &item.Description, &item.Color,
		&item.CreatedAt, &item.UpdatedAt, &item.TerminalCount,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TerminalTag{}, false, nil
	}
	if err != nil {
		return TerminalTag{}, false, err
	}
	return item, true, nil
}

func (s *Store) CreateTerminalTag(name, description, color string) (TerminalTag, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	color = strings.TrimSpace(color)
	tagID, err := newTerminalTagID()
	if err != nil {
		return TerminalTag{}, err
	}
	now := time.Now().UTC()
	_, err = s.db.Exec(
		`INSERT INTO gateway_terminal_tags(tag_id, name, description, color, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?)`,
		tagID, name, description, color, now, now,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return TerminalTag{}, ErrTerminalTagExists
		}
		return TerminalTag{}, err
	}
	return TerminalTag{
		TagID: tagID, Name: name, Description: description, Color: color,
		CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (s *Store) UpdateTerminalTag(tagID, name, description, color string) (TerminalTag, error) {
	tagID = strings.TrimSpace(tagID)
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	color = strings.TrimSpace(color)
	now := time.Now().UTC()
	result, err := s.db.Exec(
		`UPDATE gateway_terminal_tags
		    SET name=?, description=?, color=?, updated_at=?
		  WHERE tag_id=?`,
		name, description, color, now, tagID,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return TerminalTag{}, ErrTerminalTagExists
		}
		return TerminalTag{}, err
	}
	updated, _ := result.RowsAffected()
	if updated == 0 {
		return TerminalTag{}, ErrTerminalTagNotFound
	}
	item, found, err := s.TerminalTag(tagID)
	if err != nil {
		return TerminalTag{}, err
	}
	if !found {
		return TerminalTag{}, ErrTerminalTagNotFound
	}
	return item, nil
}

func (s *Store) DeleteTerminalTag(tagID string) error {
	result, err := s.db.Exec(`DELETE FROM gateway_terminal_tags WHERE tag_id=?`, strings.TrimSpace(tagID))
	if err != nil {
		return err
	}
	deleted, _ := result.RowsAffected()
	if deleted == 0 {
		return ErrTerminalTagNotFound
	}
	return nil
}

// AssignTerminalTags applies an additive, removal, or replacement operation
// atomically. Tag definitions remain independent from heartbeat payloads.
func (s *Store) AssignTerminalTags(terminalIDs, tagIDs []string, action string) (int, error) {
	terminalIDs = uniqueNonEmpty(terminalIDs)
	tagIDs = uniqueNonEmpty(tagIDs)
	if len(terminalIDs) == 0 {
		return 0, errors.New("terminal_ids must contain at least one terminal")
	}
	if len(terminalIDs) > 500 || len(tagIDs) > 100 {
		return 0, errors.New("terminal tag assignment exceeds the batch limit")
	}
	if action != "add" && action != "remove" && action != "set" {
		return 0, errors.New("assignment action must be add, remove or set")
	}
	if action != "set" && len(tagIDs) == 0 {
		return 0, errors.New("tag_ids must contain at least one tag")
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	if action == "set" {
		for _, terminalID := range terminalIDs {
			if _, err := transaction.Exec(
				`DELETE FROM gateway_terminal_tag_assignments WHERE terminal_id=?`,
				terminalID,
			); err != nil {
				return 0, err
			}
		}
	}
	for _, terminalID := range terminalIDs {
		for _, tagID := range tagIDs {
			switch action {
			case "add", "set":
				if _, err := transaction.Exec(
					`INSERT INTO gateway_terminal_tag_assignments(terminal_id, tag_id, assigned_at)
					 VALUES(?, ?, ?)
					 ON CONFLICT(terminal_id, tag_id) DO NOTHING`,
					terminalID, tagID, time.Now().UTC(),
				); err != nil {
					return 0, err
				}
			case "remove":
				if _, err := transaction.Exec(
					`DELETE FROM gateway_terminal_tag_assignments WHERE terminal_id=? AND tag_id=?`,
					terminalID, tagID,
				); err != nil {
					return 0, err
				}
			}
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return len(terminalIDs), nil
}

func (s *Store) TerminalTagAssignments() (map[string][]observability.TerminalTag, error) {
	rows, err := s.db.Query(
		`SELECT a.terminal_id, t.tag_id, t.name, t.color
		   FROM gateway_terminal_tag_assignments a
		   JOIN gateway_terminal_tags t ON t.tag_id=a.tag_id
		  ORDER BY a.terminal_id, lower(t.name), t.tag_id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string][]observability.TerminalTag)
	for rows.Next() {
		var terminalID string
		var tag observability.TerminalTag
		if err := rows.Scan(&terminalID, &tag.TagID, &tag.Name, &tag.Color); err != nil {
			return nil, err
		}
		result[terminalID] = append(result[terminalID], tag)
	}
	return result, rows.Err()
}

func (s *Store) TerminalIDsForTag(tagID string) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT terminal_id
		   FROM gateway_terminal_tag_assignments
		  WHERE tag_id=?
		  ORDER BY terminal_id`,
		strings.TrimSpace(tagID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var terminalID string
		if err := rows.Scan(&terminalID); err != nil {
			return nil, err
		}
		result = append(result, terminalID)
	}
	return result, rows.Err()
}

func uniqueNonEmpty(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func newTerminalTagID() (string, error) {
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate terminal tag ID: %w", err)
	}
	return "tag-" + hex.EncodeToString(random[:]), nil
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "duplicate key") ||
		strings.Contains(message, "unique constraint") ||
		strings.Contains(message, "sqlstate 23505")
}
