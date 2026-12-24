package platformstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	PolicyStatusDraft      = "draft"
	PolicyStatusPublished  = "published"
	PolicyStatusSuperseded = "superseded"
	maxPolicyPayloadBytes  = 2 << 20
)

var (
	ErrPolicyRevisionNotFound = errors.New("policy revision not found")
	ErrPolicyRevisionNotDraft = errors.New("policy revision is not a draft")
	ErrInvalidPolicyPayload   = errors.New("invalid policy payload")
)

type PolicyRevision struct {
	RevisionID     string          `json:"revision_id"`
	PolicyKind     string          `json:"policy_kind"`
	Revision       int64           `json:"revision"`
	Status         string          `json:"status"`
	Label          string          `json:"label,omitempty"`
	Summary        string          `json:"summary,omitempty"`
	Payload        json.RawMessage `json:"payload"`
	PayloadSHA256  string          `json:"payload_sha256"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
	PublishedBy    string          `json:"published_by,omitempty"`
	PublishedAt    *time.Time      `json:"published_at,omitempty"`
	SourceRevision *int64          `json:"source_revision,omitempty"`
}

type PolicyRevisionInput struct {
	PolicyKind     string
	Label          string
	Summary        string
	Payload        json.RawMessage
	CreatedBy      string
	SourceRevision *int64
}

func (s *Store) CreatePolicyRevision(input PolicyRevisionInput) (PolicyRevision, error) {
	input.PolicyKind = strings.TrimSpace(input.PolicyKind)
	input.Label = strings.TrimSpace(input.Label)
	input.Summary = strings.TrimSpace(input.Summary)
	input.CreatedBy = strings.TrimSpace(input.CreatedBy)
	if input.PolicyKind == "" {
		return PolicyRevision{}, errors.New("policy kind is required")
	}
	if len(input.Label) > 160 || len(input.Summary) > 2000 {
		return PolicyRevision{}, errors.New("policy label or summary exceeds the supported length")
	}
	payload, err := normalizePolicyPayload(input.Payload)
	if err != nil {
		return PolicyRevision{}, err
	}
	if input.CreatedBy == "" {
		input.CreatedBy = "system"
	}
	if s == nil || s.db == nil {
		return PolicyRevision{}, errors.New("platform store is closed")
	}
	now := time.Now().UTC()
	transaction, err := s.db.Begin()
	if err != nil {
		return PolicyRevision{}, err
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(
		`INSERT INTO gateway_policy_heads(policy_kind, next_revision, published_revision, updated_at)
		 VALUES(?,1,0,?) ON CONFLICT(policy_kind) DO NOTHING`,
		input.PolicyKind, now,
	); err != nil {
		return PolicyRevision{}, err
	}
	var revision int64
	if err := transaction.QueryRow(
		`SELECT next_revision FROM gateway_policy_heads WHERE policy_kind=? FOR UPDATE`,
		input.PolicyKind,
	).Scan(&revision); err != nil {
		return PolicyRevision{}, err
	}
	revisionID := policyRevisionID(input.PolicyKind, revision)
	digest := sha256.Sum256(payload)
	if _, err := transaction.Exec(
		`INSERT INTO gateway_policy_revisions(
			revision_id, policy_kind, revision, status, label, summary, payload,
			payload_sha256, created_by, created_at, source_revision
		) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		revisionID, input.PolicyKind, revision, PolicyStatusDraft,
		safePostgresText(input.Label), safePostgresText(input.Summary), payload,
		hex.EncodeToString(digest[:]), safePostgresText(input.CreatedBy), now,
		input.SourceRevision,
	); err != nil {
		return PolicyRevision{}, err
	}
	if _, err := transaction.Exec(
		`UPDATE gateway_policy_heads SET next_revision=?, updated_at=? WHERE policy_kind=?`,
		revision+1, now, input.PolicyKind,
	); err != nil {
		return PolicyRevision{}, err
	}
	if err := transaction.Commit(); err != nil {
		return PolicyRevision{}, err
	}
	return PolicyRevision{
		RevisionID: revisionID, PolicyKind: input.PolicyKind, Revision: revision,
		Status: PolicyStatusDraft, Label: input.Label, Summary: input.Summary,
		Payload: payload, PayloadSHA256: hex.EncodeToString(digest[:]),
		CreatedBy: input.CreatedBy, CreatedAt: now, SourceRevision: input.SourceRevision,
	}, nil
}

func (s *Store) PolicyRevisions(policyKind string, limit int) ([]PolicyRevision, error) {
	policyKind = strings.TrimSpace(policyKind)
	if policyKind == "" {
		return nil, errors.New("policy kind is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(
		`SELECT revision_id, policy_kind, revision, status, label, summary, payload,
			payload_sha256, created_by, created_at, published_by, published_at, source_revision
		 FROM gateway_policy_revisions WHERE policy_kind=? ORDER BY revision DESC LIMIT ?`,
		policyKind, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]PolicyRevision, 0)
	for rows.Next() {
		item, err := scanPolicyRevision(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) PolicyRevision(policyKind, revisionID string) (PolicyRevision, bool, error) {
	if s == nil || s.db == nil {
		return PolicyRevision{}, false, errors.New("platform store is closed")
	}
	item, err := scanPolicyRevision(s.db.QueryRow(
		`SELECT revision_id, policy_kind, revision, status, label, summary, payload,
			payload_sha256, created_by, created_at, published_by, published_at, source_revision
		 FROM gateway_policy_revisions WHERE policy_kind=? AND revision_id=?`,
		strings.TrimSpace(policyKind), strings.TrimSpace(revisionID),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyRevision{}, false, nil
	}
	if err != nil {
		return PolicyRevision{}, false, err
	}
	return item, true, nil
}

func (s *Store) PublishPolicyRevision(policyKind, revisionID, actor string) (PolicyRevision, error) {
	if s == nil || s.db == nil {
		return PolicyRevision{}, errors.New("platform store is closed")
	}
	policyKind = strings.TrimSpace(policyKind)
	revisionID = strings.TrimSpace(revisionID)
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "system"
	}
	now := time.Now().UTC()
	transaction, err := s.db.Begin()
	if err != nil {
		return PolicyRevision{}, err
	}
	defer transaction.Rollback()
	var revision int64
	var status string
	if err := transaction.QueryRow(
		`SELECT revision, status FROM gateway_policy_revisions
		 WHERE policy_kind=? AND revision_id=? FOR UPDATE`,
		policyKind, revisionID,
	).Scan(&revision, &status); errors.Is(err, sql.ErrNoRows) {
		return PolicyRevision{}, ErrPolicyRevisionNotFound
	} else if err != nil {
		return PolicyRevision{}, err
	}
	if status == PolicyStatusPublished {
		item, found, err := s.PolicyRevision(policyKind, revisionID)
		if err != nil {
			return PolicyRevision{}, err
		}
		if !found {
			return PolicyRevision{}, ErrPolicyRevisionNotFound
		}
		return item, nil
	}
	if status != PolicyStatusDraft {
		return PolicyRevision{}, ErrPolicyRevisionNotDraft
	}
	if _, err := transaction.Exec(
		`UPDATE gateway_policy_revisions SET status=?
		 WHERE policy_kind=? AND status=?`,
		PolicyStatusSuperseded, policyKind, PolicyStatusPublished,
	); err != nil {
		return PolicyRevision{}, err
	}
	if _, err := transaction.Exec(
		`UPDATE gateway_policy_revisions
		 SET status=?, published_by=?, published_at=?
		 WHERE policy_kind=? AND revision_id=?`,
		PolicyStatusPublished, safePostgresText(actor), now, policyKind, revisionID,
	); err != nil {
		return PolicyRevision{}, err
	}
	if _, err := transaction.Exec(
		`UPDATE gateway_policy_heads SET published_revision=?, updated_at=? WHERE policy_kind=?`,
		revision, now, policyKind,
	); err != nil {
		return PolicyRevision{}, err
	}
	if err := transaction.Commit(); err != nil {
		return PolicyRevision{}, err
	}
	return s.mustPolicyRevision(policyKind, revisionID)
}

func (s *Store) mustPolicyRevision(policyKind, revisionID string) (PolicyRevision, error) {
	item, found, err := s.PolicyRevision(policyKind, revisionID)
	if err != nil {
		return PolicyRevision{}, err
	}
	if !found {
		return PolicyRevision{}, ErrPolicyRevisionNotFound
	}
	return item, nil
}

type policyRevisionScanner interface {
	Scan(dest ...any) error
}

func scanPolicyRevision(scanner policyRevisionScanner) (PolicyRevision, error) {
	var item PolicyRevision
	var payload []byte
	var published sql.NullTime
	var source sql.NullInt64
	if err := scanner.Scan(
		&item.RevisionID, &item.PolicyKind, &item.Revision, &item.Status,
		&item.Label, &item.Summary, &payload, &item.PayloadSHA256,
		&item.CreatedBy, &item.CreatedAt, &item.PublishedBy, &published, &source,
	); err != nil {
		return PolicyRevision{}, err
	}
	item.Payload = append(json.RawMessage(nil), payload...)
	if published.Valid {
		value := published.Time.UTC()
		item.PublishedAt = &value
	}
	if source.Valid {
		value := source.Int64
		item.SourceRevision = &value
	}
	item.CreatedAt = item.CreatedAt.UTC()
	return item, nil
}

func normalizePolicyPayload(payload json.RawMessage) (json.RawMessage, error) {
	if len(payload) == 0 || len(payload) > maxPolicyPayloadBytes {
		return nil, ErrInvalidPolicyPayload
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(payload, &object); err != nil || object == nil {
		return nil, ErrInvalidPolicyPayload
	}
	compact, err := json.Marshal(object)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicyPayload, err)
	}
	return compact, nil
}

func policyRevisionID(policyKind string, revision int64) string {
	sum := sha256.Sum256([]byte(policyKind + "\x00" + fmt.Sprint(revision)))
	return "policy-" + hex.EncodeToString(sum[:12])
}
