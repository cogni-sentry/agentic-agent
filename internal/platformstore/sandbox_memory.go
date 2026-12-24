package platformstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

func (s *Store) SandboxAuthorizationContext(
	ctx context.Context,
	terminalID, agentType string,
) (sandbox.AuthorizationContext, error) {
	now := time.Now().UTC()
	row := s.db.QueryRow(`
		SELECT grant_id, asset_id, asset_owner, environment,
			allowed_tools_json, allowed_paths_json, allowed_hosts_json,
			allowed_operations_json, credential_access, change_id, approval_id,
			valid_from, valid_until, source, evidence_json
		FROM sandbox_authorization_grants
		WHERE enabled=TRUE
		  AND (terminal_id='' OR terminal_id=?)
		  AND (agent_type='' OR lower(agent_type)=lower(?))
		  AND (valid_from IS NULL OR valid_from<=?)
		  AND (valid_until IS NULL OR valid_until>=?)
		ORDER BY
			CASE WHEN terminal_id<>'' THEN 0 ELSE 1 END,
			CASE WHEN agent_type<>'' THEN 0 ELSE 1 END,
			COALESCE(valid_until, TIMESTAMPTZ 'infinity') DESC,
			updated_at DESC
		LIMIT 1`, terminalID, agentType, now, now)
	var grantID string
	var toolsJSON, pathsJSON, hostsJSON, operationsJSON, evidenceJSON string
	var validFrom, validUntil *time.Time
	contextValue := sandbox.AuthorizationContext{
		Status: sandbox.AuthorizationUnknown, Source: "no_trusted_grant",
	}
	if err := row.Scan(
		&grantID, &contextValue.AssetID, &contextValue.AssetOwner,
		&contextValue.Environment, &toolsJSON, &pathsJSON, &hostsJSON,
		&operationsJSON, &contextValue.CredentialAccess, &contextValue.ChangeID,
		&contextValue.ApprovalID, &validFrom, &validUntil, &contextValue.Source,
		&evidenceJSON,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return contextValue, nil
		}
		return sandbox.AuthorizationContext{}, err
	}
	contextValue.AgentIdentity = agentType
	contextValue.Status = sandbox.AuthorizationAuthorized
	contextValue.Source = firstNonEmptyStore(contextValue.Source, "sandbox_authorization_grant:"+grantID)
	_ = json.Unmarshal([]byte(toolsJSON), &contextValue.AllowedTools)
	_ = json.Unmarshal([]byte(pathsJSON), &contextValue.AllowedPaths)
	_ = json.Unmarshal([]byte(hostsJSON), &contextValue.AllowedHosts)
	_ = json.Unmarshal([]byte(operationsJSON), &contextValue.AllowedOperations)
	_ = json.Unmarshal([]byte(evidenceJSON), &contextValue.Evidence)
	if validFrom != nil {
		contextValue.ValidFrom = *validFrom
	}
	if validUntil != nil {
		contextValue.ValidUntil = *validUntil
	}
	return contextValue, nil
}

func (s *Store) SandboxAuthorizationGrants(
	ctx context.Context,
	terminalID, agentType string,
) ([]sandbox.AuthorizationGrant, error) {
	where := []string{"1=1"}
	args := []any{}
	if terminalID != "" {
		where = append(where, "(terminal_id='' OR terminal_id=?)")
		args = append(args, terminalID)
	}
	if agentType != "" {
		where = append(where, "(agent_type='' OR lower(agent_type)=lower(?))")
		args = append(args, agentType)
	}
	rows, err := s.db.Query(`
		SELECT grant_id, terminal_id, agent_type, asset_id, asset_owner,
			environment, allowed_tools_json, allowed_paths_json,
			allowed_hosts_json, allowed_operations_json, credential_access,
			change_id, approval_id, valid_from, valid_until, source,
			evidence_json, enabled, created_at, updated_at
		FROM sandbox_authorization_grants
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY updated_at DESC, grant_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.AuthorizationGrant, 0)
	for rows.Next() {
		var grant sandbox.AuthorizationGrant
		var toolsJSON, pathsJSON, hostsJSON, operationsJSON, evidenceJSON string
		var validFrom, validUntil *time.Time
		if err := rows.Scan(
			&grant.GrantID, &grant.TerminalID, &grant.AgentType, &grant.AssetID,
			&grant.AssetOwner, &grant.Environment, &toolsJSON, &pathsJSON,
			&hostsJSON, &operationsJSON, &grant.CredentialAccess, &grant.ChangeID,
			&grant.ApprovalID, &validFrom, &validUntil, &grant.Source,
			&evidenceJSON, &grant.Enabled, &grant.CreatedAt, &grant.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(toolsJSON), &grant.AllowedTools)
		_ = json.Unmarshal([]byte(pathsJSON), &grant.AllowedPaths)
		_ = json.Unmarshal([]byte(hostsJSON), &grant.AllowedHosts)
		_ = json.Unmarshal([]byte(operationsJSON), &grant.AllowedOperations)
		_ = json.Unmarshal([]byte(evidenceJSON), &grant.Evidence)
		if validFrom != nil {
			grant.ValidFrom = *validFrom
		}
		if validUntil != nil {
			grant.ValidUntil = *validUntil
		}
		result = append(result, grant)
	}
	return result, rows.Err()
}

func (s *Store) SaveSandboxAuthorizationGrant(
	ctx context.Context,
	grant sandbox.AuthorizationGrant,
) (sandbox.AuthorizationGrant, error) {
	grant.GrantID = strings.TrimSpace(grant.GrantID)
	if grant.GrantID == "" {
		return sandbox.AuthorizationGrant{}, errors.New("authorization grant ID is required")
	}
	now := time.Now().UTC()
	if grant.CreatedAt.IsZero() {
		grant.CreatedAt = now
	}
	grant.UpdatedAt = now
	tools, _ := json.Marshal(grant.AllowedTools)
	paths, _ := json.Marshal(grant.AllowedPaths)
	hosts, _ := json.Marshal(grant.AllowedHosts)
	operations, _ := json.Marshal(grant.AllowedOperations)
	evidence, _ := json.Marshal(grant.Evidence)
	_, err := s.db.Exec(`
		INSERT INTO sandbox_authorization_grants(
			grant_id, terminal_id, agent_type, asset_id, asset_owner,
			environment, allowed_tools_json, allowed_paths_json,
			allowed_hosts_json, allowed_operations_json, credential_access,
			change_id, approval_id, valid_from, valid_until, source,
			evidence_json, enabled, created_at, updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(grant_id) DO UPDATE SET
			terminal_id=excluded.terminal_id,
			agent_type=excluded.agent_type,
			asset_id=excluded.asset_id,
			asset_owner=excluded.asset_owner,
			environment=excluded.environment,
			allowed_tools_json=excluded.allowed_tools_json,
			allowed_paths_json=excluded.allowed_paths_json,
			allowed_hosts_json=excluded.allowed_hosts_json,
			allowed_operations_json=excluded.allowed_operations_json,
			credential_access=excluded.credential_access,
			change_id=excluded.change_id,
			approval_id=excluded.approval_id,
			valid_from=excluded.valid_from,
			valid_until=excluded.valid_until,
			source=excluded.source,
			evidence_json=excluded.evidence_json,
			enabled=excluded.enabled,
			updated_at=excluded.updated_at`,
		grant.GrantID, grant.TerminalID, grant.AgentType, grant.AssetID,
		grant.AssetOwner, grant.Environment, string(tools), string(paths),
		string(hosts), string(operations), grant.CredentialAccess,
		grant.ChangeID, grant.ApprovalID, nullableTime(grant.ValidFrom),
		nullableTime(grant.ValidUntil), grant.Source, string(evidence),
		grant.Enabled, grant.CreatedAt.UTC(), grant.UpdatedAt.UTC(),
	)
	return grant, err
}

func (s *Store) LoadSandboxMemory(
	ctx context.Context,
	sessionID string,
	checkpointLimit int,
) (sandbox.ContextMemory, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return sandbox.ContextMemory{}, nil
	}
	if checkpointLimit <= 0 || checkpointLimit > 16 {
		checkpointLimit = 4
	}
	result := sandbox.ContextMemory{}
	var statePayload string
	err := s.db.QueryRow(`
		SELECT payload FROM sandbox_session_memories WHERE source_session_id=?`,
		sessionID,
	).Scan(&statePayload)
	if err == nil {
		var state sandbox.SessionMemory
		if json.Unmarshal([]byte(statePayload), &state) == nil {
			result.State = &state
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return sandbox.ContextMemory{}, err
	}
	rows, err := s.db.Query(`
		SELECT payload FROM sandbox_turn_checkpoints
		WHERE source_session_id=?
		ORDER BY created_at DESC LIMIT ?`, sessionID, checkpointLimit)
	if err != nil {
		return sandbox.ContextMemory{}, err
	}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			rows.Close()
			return sandbox.ContextMemory{}, err
		}
		var checkpoint sandbox.TurnCheckpoint
		if json.Unmarshal([]byte(payload), &checkpoint) == nil {
			result.Checkpoints = append(result.Checkpoints, checkpoint)
		}
	}
	rows.Close()
	segmentRows, err := s.db.Query(`
		SELECT payload FROM sandbox_memory_segments
		WHERE source_session_id=? ORDER BY version DESC LIMIT 8`, sessionID)
	if err != nil {
		return sandbox.ContextMemory{}, err
	}
	for segmentRows.Next() {
		var payload string
		if err := segmentRows.Scan(&payload); err != nil {
			segmentRows.Close()
			return sandbox.ContextMemory{}, err
		}
		var segment sandbox.MemorySegment
		if json.Unmarshal([]byte(payload), &segment) == nil {
			result.Segments = append(result.Segments, segment)
		}
	}
	segmentRows.Close()
	result.Segments = activeSandboxMemorySegments(result.Segments)
	ids := make([]string, 0)
	for _, checkpoint := range result.Checkpoints {
		ids = appendUniqueStoreString(ids, checkpoint.ExchangeIDs...)
	}
	for _, segment := range result.Segments {
		ids = appendUniqueStoreString(ids, segment.ExchangeIDs...)
	}
	if len(ids) > 0 {
		if len(ids) > 500 {
			ids = ids[:500]
		}
		placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
		args := make([]any, 0, len(ids))
		for _, id := range ids {
			args = append(args, id)
		}
		exchangeRows, queryErr := s.db.Query(`
			SELECT `+sandboxExchangeColumns+`
			FROM sandbox_tool_exchanges
			WHERE exchange_id IN (`+placeholders+`)
			ORDER BY last_seen_at DESC LIMIT 128`, args...)
		if queryErr != nil {
			return sandbox.ContextMemory{}, queryErr
		}
		for exchangeRows.Next() {
			exchange, scanErr := scanSandboxExchange(exchangeRows)
			if scanErr != nil {
				exchangeRows.Close()
				return sandbox.ContextMemory{}, scanErr
			}
			result.Evidence = append(result.Evidence, exchange)
		}
		exchangeRows.Close()
	}
	return result, nil
}

func activeSandboxMemorySegments(segments []sandbox.MemorySegment) []sandbox.MemorySegment {
	covered := make(map[string]bool)
	result := make([]sandbox.MemorySegment, 0, len(segments))
	for _, segment := range segments {
		if len(segment.ExchangeIDs) == 0 {
			result = append(result, segment)
			continue
		}
		hasNew := false
		for _, exchangeID := range segment.ExchangeIDs {
			if !covered[exchangeID] {
				hasNew = true
				break
			}
		}
		if !hasNew {
			continue
		}
		result = append(result, segment)
		for _, exchangeID := range segment.ExchangeIDs {
			covered[exchangeID] = true
		}
	}
	return result
}

func (s *Store) SaveSandboxMemory(
	ctx context.Context,
	run sandbox.Run,
	checkpoint sandbox.TurnCheckpoint,
	session sandbox.SessionMemory,
	segment *sandbox.MemorySegment,
	findings []sandbox.Finding,
	exchanges []sandbox.ToolExchange,
	manifests []sandbox.ContextManifest,
) error {
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	checkpointPayload, _ := json.Marshal(checkpoint)
	checkpointExchanges := marshalSandboxArray(checkpoint.ExchangeIDs)
	if _, err := transaction.Exec(`
		INSERT INTO sandbox_turn_checkpoints(
			checkpoint_id, source_session_id, turn_id, version, status,
			coverage_start, coverage_end, exchange_ids_json, source_hash,
			payload, model, prompt_version, normalization_version,
			taxonomy_version, created_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(source_session_id, turn_id, version) DO NOTHING`,
		checkpoint.ID, checkpoint.SessionID, checkpoint.TurnID, checkpoint.Version,
		checkpoint.Status, checkpoint.CoverageStart, checkpoint.CoverageEnd,
		string(checkpointExchanges), checkpoint.SourceHash, string(checkpointPayload),
		checkpoint.Model, checkpoint.PromptVersion, checkpoint.NormalizationVersion,
		checkpoint.TaxonomyVersion, checkpoint.CreatedAt.UTC(),
	); err != nil {
		return err
	}
	memoryPayload, _ := json.Marshal(session)
	if _, err := transaction.Exec(`
		INSERT INTO sandbox_session_memories(
			source_session_id, version, payload, source_hash, updated_at
		) VALUES(?,?,?,?,?)
		ON CONFLICT(source_session_id) DO UPDATE SET
			version=GREATEST(sandbox_session_memories.version+1, excluded.version),
			payload=excluded.payload,
			source_hash=excluded.source_hash,
			updated_at=excluded.updated_at`,
		session.SessionID, session.Version, string(memoryPayload),
		session.SourceHash, session.UpdatedAt.UTC(),
	); err != nil {
		return err
	}
	if segment != nil {
		segmentPayload, _ := json.Marshal(segment)
		segmentExchanges := marshalSandboxArray(segment.ExchangeIDs)
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_memory_segments(
				segment_id, source_session_id, version, payload,
				exchange_ids_json, source_hash, created_at
			) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(segment_id) DO NOTHING`,
			segment.ID, segment.SessionID, segment.Version, string(segmentPayload),
			string(segmentExchanges), segment.SourceHash, segment.CreatedAt.UTC(),
		); err != nil {
			return err
		}
	}
	exchangeByID := make(map[string]sandbox.ToolExchange, len(exchanges))
	for _, exchange := range exchanges {
		exchangeByID[exchange.ID] = exchange
	}
	for _, exchangeID := range checkpoint.ExchangeIDs {
		exchange, ok := exchangeByID[exchangeID]
		if !ok {
			continue
		}
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_memory_evidence_refs(
				memory_id, memory_kind, exchange_id, content_ref, content_hash, reason
			) VALUES(?,?,?,?,?,?)
			ON CONFLICT(memory_id, memory_kind, exchange_id) DO UPDATE SET
				content_ref=excluded.content_ref,
				content_hash=excluded.content_hash,
				reason=excluded.reason`,
			checkpoint.ID, "checkpoint", exchangeID, exchange.ContentRef,
			exchange.ResultRawHash, "turn checkpoint evidence",
		); err != nil {
			return err
		}
	}
	for _, manifest := range manifests {
		payload, _ := json.Marshal(manifest)
		if _, err := transaction.Exec(`
			INSERT INTO sandbox_context_manifests(
				manifest_id, run_id, source_session_id, turn_id, payload,
				input_tokens, budget_tokens, source_hash, created_at
			) VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(manifest_id) DO NOTHING`,
			manifest.ManifestID, run.ID, manifest.SessionID, manifest.TurnID,
			string(payload), manifest.EstimatedInputTokens, manifest.InputBudgetTokens,
			manifest.SourceHash, manifest.CreatedAt.UTC(),
		); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (s *Store) SandboxContextManifests(
	ctx context.Context,
	runID string,
) ([]sandbox.ContextManifest, error) {
	rows, err := s.db.Query(`
		SELECT payload FROM sandbox_context_manifests
		WHERE run_id=? ORDER BY created_at, manifest_id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]sandbox.ContextManifest, 0)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var manifest sandbox.ContextManifest
		if json.Unmarshal([]byte(payload), &manifest) == nil {
			result = append(result, manifest)
		}
	}
	return result, rows.Err()
}
