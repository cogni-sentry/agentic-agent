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

	"agentic-agent/internal/accesscontrol"
)

func (s *Store) RecordAccessDecision(item accesscontrol.Decision) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	matched, _ := json.Marshal(item.MatchedRules)
	trace := item.Trace
	if len(trace) == 0 {
		trace = json.RawMessage(`{}`)
	}
	_, err := s.db.Exec(
		`INSERT INTO gateway_access_decisions(
				decision_id,occurred_at,terminal_id,flow_id,tid,aid,iid,eid,identity_name,identity_type,
				app_id,process_path,process_start,executable_sha256,boot_id,action,resource_id,resource_name,resource_type,host,method,path,
				decision,reason,matched_rules_json,policy_mode,policy_revision,latency_ms,trace_json
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(decision_id) DO NOTHING`,
		item.DecisionID, item.OccurredAt, item.TerminalID, item.FlowID, item.TID, item.AID, item.IID, item.EID,
		item.IdentityName, item.IdentityType, item.AppID, item.ProcessPath,
		item.ProcessStart, item.ExecutableHash, item.BootID, item.Action, item.ResourceID,
		item.ResourceName, item.ResourceType, item.Host, item.Method, item.Path, item.Decision,
		item.Reason, string(matched), item.PolicyMode, item.PolicyRevision, item.LatencyMS, string(trace),
	)
	return err
}

func (s *Store) LoadAccessDecisions(filter accesscontrol.DecisionFilter) (accesscontrol.DecisionPage, error) {
	if s == nil || s.db == nil {
		return accesscontrol.DecisionPage{}, errors.New("platform store is closed")
	}
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 || filter.PageSize > 100 {
		filter.PageSize = 20
	}
	where := []string{"1=1"}
	args := make([]any, 0, 8)
	if filter.Hours > 0 {
		where = append(where, "occurred_at >= ?")
		args = append(args, time.Now().UTC().Add(-time.Duration(filter.Hours)*time.Hour))
	}
	if value := strings.TrimSpace(filter.Decision); value != "" && value != "all" {
		where = append(where, "decision = ?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Action); value != "" && value != "all" {
		where = append(where, "action = ?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.PolicyMode); value != "" && value != "all" {
		where = append(where, "policy_mode = ?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.TerminalID); value != "" {
		where = append(where, "terminal_id = ?")
		args = append(args, value)
	}
	if len(filter.AssetIDs) > 0 {
		values := make([]string, 0, len(filter.AssetIDs)+1)
		seen := make(map[string]struct{}, len(filter.AssetIDs)+1)
		for _, value := range append([]string{filter.AssetID}, filter.AssetIDs...) {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			values = append(values, value)
		}
		if len(values) > 0 {
			placeholders := make([]string, len(values))
			for index, value := range values {
				placeholders[index] = "?"
				args = append(args, value)
			}
			where = append(where, "aid IN ("+strings.Join(placeholders, ",")+")")
		}
	} else if value := strings.TrimSpace(filter.AssetID); value != "" {
		where = append(where, "aid = ?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.ResourceID); value != "" {
		where = append(where, "resource_id = ?")
		args = append(args, value)
	}
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		where = append(where, `(lower(decision_id) LIKE ? OR lower(identity_name) LIKE ? OR lower(aid) LIKE ?
			OR lower(resource_name) LIKE ? OR lower(resource_id) LIKE ? OR lower(host) LIKE ? OR lower(path) LIKE ?)`)
		like := "%" + query + "%"
		args = append(args, like, like, like, like, like, like, like)
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow("SELECT count(*) FROM gateway_access_decisions WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return accesscontrol.DecisionPage{}, err
	}
	offset := (filter.Page - 1) * filter.PageSize
	pageArgs := append(append([]any(nil), args...), filter.PageSize, offset)
	rows, err := s.db.Query(
		`SELECT decision_id,occurred_at,terminal_id,flow_id,tid,aid,iid,eid,identity_name,identity_type,
				app_id,process_path,process_start,executable_sha256,boot_id,action,resource_id,resource_name,resource_type,host,method,path,
				decision,reason,matched_rules_json,policy_mode,policy_revision,latency_ms,trace_json
		 FROM gateway_access_decisions WHERE `+whereSQL+`
		 ORDER BY occurred_at DESC, decision_id DESC LIMIT ? OFFSET ?`,
		pageArgs...,
	)
	if err != nil {
		return accesscontrol.DecisionPage{}, err
	}
	defer rows.Close()
	items := make([]accesscontrol.Decision, 0, filter.PageSize)
	for rows.Next() {
		item, err := scanAccessDecision(rows)
		if err != nil {
			return accesscontrol.DecisionPage{}, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return accesscontrol.DecisionPage{}, err
	}
	pages := (total + filter.PageSize - 1) / filter.PageSize
	return accesscontrol.DecisionPage{
		Items: items, Page: filter.Page, PageSize: filter.PageSize, Pages: pages, Total: total,
	}, nil
}

func (s *Store) LoadAccessDecision(id string) (accesscontrol.Decision, bool, error) {
	if s == nil || s.db == nil {
		return accesscontrol.Decision{}, false, errors.New("platform store is closed")
	}
	item, err := scanAccessDecision(s.db.QueryRow(
		`SELECT decision_id,occurred_at,terminal_id,flow_id,tid,aid,iid,eid,identity_name,identity_type,
				app_id,process_path,process_start,executable_sha256,boot_id,action,resource_id,resource_name,resource_type,host,method,path,
				decision,reason,matched_rules_json,policy_mode,policy_revision,latency_ms,trace_json
		 FROM gateway_access_decisions WHERE decision_id=?`,
		strings.TrimSpace(id),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return accesscontrol.Decision{}, false, nil
	}
	return item, err == nil, err
}

type accessDecisionScanner interface {
	Scan(dest ...any) error
}

func scanAccessDecision(scanner accessDecisionScanner) (accesscontrol.Decision, error) {
	var item accesscontrol.Decision
	var matched, trace string
	err := scanner.Scan(
		&item.DecisionID, &item.OccurredAt, &item.TerminalID, &item.FlowID, &item.TID, &item.AID,
		&item.IID, &item.EID, &item.IdentityName, &item.IdentityType, &item.AppID, &item.ProcessPath,
		&item.ProcessStart, &item.ExecutableHash, &item.BootID,
		&item.Action, &item.ResourceID, &item.ResourceName, &item.ResourceType, &item.Host,
		&item.Method, &item.Path, &item.Decision, &item.Reason, &matched, &item.PolicyMode,
		&item.PolicyRevision, &item.LatencyMS, &trace,
	)
	if err != nil {
		return accesscontrol.Decision{}, err
	}
	_ = json.Unmarshal([]byte(matched), &item.MatchedRules)
	if strings.TrimSpace(trace) != "" {
		item.Trace = json.RawMessage(trace)
	}
	return item, nil
}

func (s *Store) SaveAccessMetadata(item accesscontrol.Metadata) (accesscontrol.Metadata, error) {
	if s == nil || s.db == nil {
		return accesscontrol.Metadata{}, errors.New("platform store is closed")
	}
	item.Kind = strings.ToLower(strings.TrimSpace(item.Kind))
	item.ID = strings.TrimSpace(item.ID)
	if item.Kind != "identity" && item.Kind != "resource" {
		return accesscontrol.Metadata{}, fmt.Errorf("unsupported metadata kind %q", item.Kind)
	}
	if item.ID == "" {
		return accesscontrol.Metadata{}, errors.New("metadata entity id is required")
	}
	item.Tags = normalizeAccessTags(item.Tags)
	tags, _ := json.Marshal(item.Tags)
	now := time.Now().UTC()
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = now
	}
	_, err := s.db.Exec(
		`INSERT INTO gateway_access_metadata(kind,entity_id,owner,business_unit,status,tags_json,signing_enabled,updated_by,updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(kind,entity_id) DO UPDATE SET owner=excluded.owner,business_unit=excluded.business_unit,
		 status=excluded.status,tags_json=excluded.tags_json,signing_enabled=excluded.signing_enabled,
		 updated_by=excluded.updated_by,updated_at=excluded.updated_at`,
		item.Kind, item.ID, item.Owner, item.BusinessUnit, item.Status, string(tags),
		item.SigningEnabled, item.UpdatedBy, item.UpdatedAt,
	)
	return item, err
}

func (s *Store) LoadAccessMetadata() ([]accesscontrol.Metadata, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(
		`SELECT kind,entity_id,owner,business_unit,status,tags_json,signing_enabled,updated_by,updated_at
		 FROM gateway_access_metadata ORDER BY kind,entity_id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []accesscontrol.Metadata
	for rows.Next() {
		var item accesscontrol.Metadata
		var tags string
		if err := rows.Scan(&item.Kind, &item.ID, &item.Owner, &item.BusinessUnit, &item.Status, &tags,
			&item.SigningEnabled, &item.UpdatedBy, &item.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tags), &item.Tags)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) SaveIdentityAlias(item accesscontrol.IdentityAlias) (accesscontrol.IdentityAlias, error) {
	if s == nil || s.db == nil {
		return accesscontrol.IdentityAlias{}, errors.New("platform store is closed")
	}
	item.AliasAID = strings.TrimSpace(item.AliasAID)
	item.CanonicalAID = strings.TrimSpace(item.CanonicalAID)
	if item.AliasAID == "" || item.CanonicalAID == "" || item.AliasAID == item.CanonicalAID {
		return accesscontrol.IdentityAlias{}, errors.New("identity alias and canonical AID must be different and non-empty")
	}
	now := time.Now().UTC()
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	item.UpdatedAt = now
	_, err := s.db.Exec(
		`INSERT INTO gateway_access_identity_aliases(
			alias_aid,canonical_aid,reason,created_by,created_at,updated_at
		) VALUES(?,?,?,?,?,?)
		ON CONFLICT(alias_aid) DO UPDATE SET canonical_aid=excluded.canonical_aid,
			reason=excluded.reason,created_by=excluded.created_by,updated_at=excluded.updated_at`,
		item.AliasAID, item.CanonicalAID, item.Reason, item.CreatedBy, item.CreatedAt, item.UpdatedAt,
	)
	return item, err
}

func (s *Store) LoadIdentityAliases() ([]accesscontrol.IdentityAlias, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(
		`SELECT alias_aid,canonical_aid,reason,created_by,created_at,updated_at
		 FROM gateway_access_identity_aliases ORDER BY canonical_aid,alias_aid`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []accesscontrol.IdentityAlias
	for rows.Next() {
		var item accesscontrol.IdentityAlias
		if err := rows.Scan(
			&item.AliasAID, &item.CanonicalAID, &item.Reason, &item.CreatedBy,
			&item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) DeleteIdentityAlias(aliasAID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("platform store is closed")
	}
	result, err := s.db.Exec(
		`DELETE FROM gateway_access_identity_aliases WHERE alias_aid=?`,
		strings.TrimSpace(aliasAID),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected > 0, err
}

func (s *Store) SaveAccessApprovalGrant(item accesscontrol.ApprovalGrant) (accesscontrol.ApprovalGrant, error) {
	if s == nil || s.db == nil {
		return accesscontrol.ApprovalGrant{}, errors.New("platform store is closed")
	}
	item.AID = strings.TrimSpace(item.AID)
	item.Action = strings.TrimSpace(item.Action)
	if item.AID == "" || item.Action == "" || !item.ExpiresAt.After(time.Now().UTC()) {
		return accesscontrol.ApprovalGrant{}, errors.New("approval subject, action and future expiry are required")
	}
	if item.ApprovalID == "" {
		item.ApprovalID = "ag:ap:" + shortStoreDigest(item.AID, item.Action, item.ResourceID, item.Host, time.Now().UTC().Format(time.RFC3339Nano))
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(
		`INSERT INTO gateway_access_approval_grants(
			approval_id,aid,action,resource_id,host,reason,created_by,created_at,expires_at
		) VALUES(?,?,?,?,?,?,?,?,?)`,
		item.ApprovalID, item.AID, item.Action, item.ResourceID, item.Host,
		item.Reason, item.CreatedBy, item.CreatedAt, item.ExpiresAt,
	)
	return item, err
}

func (s *Store) LoadActiveApprovalGrants(now time.Time) ([]accesscontrol.ApprovalGrant, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(
		`SELECT approval_id,aid,action,resource_id,host,reason,created_by,created_at,expires_at
		 FROM gateway_access_approval_grants WHERE expires_at > ? ORDER BY created_at DESC`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []accesscontrol.ApprovalGrant
	for rows.Next() {
		var item accesscontrol.ApprovalGrant
		if err := rows.Scan(
			&item.ApprovalID, &item.AID, &item.Action, &item.ResourceID, &item.Host,
			&item.Reason, &item.CreatedBy, &item.CreatedAt, &item.ExpiresAt,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) SaveAccessRevocation(item accesscontrol.Revocation) (accesscontrol.Revocation, error) {
	if s == nil || s.db == nil {
		return accesscontrol.Revocation{}, errors.New("platform store is closed")
	}
	item.Scope = strings.ToLower(strings.TrimSpace(item.Scope))
	item.TargetID = strings.TrimSpace(item.TargetID)
	if item.Scope == "" || item.TargetID == "" {
		return accesscontrol.Revocation{}, errors.New("revocation scope and target are required")
	}
	if item.RevocationID == "" {
		item.RevocationID = "ag:rv:" + shortStoreDigest(item.Scope, item.TargetID, time.Now().UTC().Format(time.RFC3339Nano))
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(
		`INSERT INTO gateway_access_revocations(revocation_id,scope,target_id,reason,created_by,created_at,expires_at)
		 VALUES(?,?,?,?,?,?,?) ON CONFLICT(revocation_id) DO NOTHING`,
		item.RevocationID, item.Scope, item.TargetID, item.Reason, item.CreatedBy, item.CreatedAt, item.ExpiresAt,
	)
	return item, err
}

func (s *Store) LoadActiveAccessRevocations(now time.Time) ([]accesscontrol.Revocation, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(
		`SELECT revocation_id,scope,target_id,reason,created_by,created_at,expires_at
		 FROM gateway_access_revocations
		 WHERE expires_at IS NULL OR expires_at > ?
		 ORDER BY created_at DESC`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []accesscontrol.Revocation
	for rows.Next() {
		var item accesscontrol.Revocation
		if err := rows.Scan(&item.RevocationID, &item.Scope, &item.TargetID, &item.Reason, &item.CreatedBy, &item.CreatedAt, &item.ExpiresAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func normalizeAccessTags(values []string) []string {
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
	return result
}

func shortStoreDigest(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}
