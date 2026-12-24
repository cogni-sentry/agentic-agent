package platformstore

import (
	"context"
	"encoding/json"
	"strings"

	"agentic-agent/internal/sandbox"
)

func (s *Store) SandboxToolEvents(
	ctx context.Context,
	filter sandbox.ToolEventFilter,
) (sandbox.ToolEventsPage, error) {
	page, pageSize := filter.Page, filter.PageSize
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where := []string{"observed_at >= ?", "observed_at <= ?"}
	args := []any{filter.Start.UTC(), filter.End.UTC()}
	if value := strings.TrimSpace(filter.Disposition); value != "" {
		where = append(where, "analysis_disposition IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.EventType); value != "" {
		where = append(where, "event_type IN ("+stringPlaceholders(value)+")")
		args = append(args, stringsToAny(splitCSV(value))...)
	}
	if value := strings.TrimSpace(filter.CallIDSource); value != "" {
		where = append(where, "call_id_source=?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Tool); value != "" {
		where = append(where, "lower(canonical_tool_name)=lower(?)")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Query); value != "" {
		where = append(where, `lower(
			source_event_type || ' ' || event_type || ' ' || original_tool_name || ' ' ||
			canonical_tool_name || ' ' || call_id || ' ' || content_type ||
			' ' || normalization_warnings_json
		) LIKE ?`)
		args = append(args, "%"+strings.ToLower(value)+"%")
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`
		SELECT count(*) FROM sandbox_tool_events WHERE `+whereSQL, args...,
	).Scan(&total); err != nil {
		return sandbox.ToolEventsPage{}, err
	}
	rows, err := s.db.Query(`
		SELECT event_id, audit_id, message_index, source_session_id, flow_id,
			terminal_id, app_id, agent_type, domain, source_event_type,
			event_type, original_tool_name, canonical_tool_name, call_id,
			call_id_source, arguments_raw_hash, result_raw_hash, content_type,
			content_size, content_ref, result_status, pair_status,
			analysis_disposition, normalization_version,
			normalization_warnings_json, observed_at, created_at
		FROM sandbox_tool_events
		WHERE `+whereSQL+`
		ORDER BY observed_at DESC, audit_id DESC, message_index DESC
		LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return sandbox.ToolEventsPage{}, err
	}
	defer rows.Close()
	items := make([]sandbox.NormalizedToolEvent, 0, pageSize)
	for rows.Next() {
		var event sandbox.NormalizedToolEvent
		var warnings string
		if err := rows.Scan(
			&event.ID, &event.AuditID, &event.MessageIndex, &event.SessionID,
			&event.FlowID, &event.TerminalID, &event.AppID, &event.AgentType,
			&event.Domain, &event.SourceEventType, &event.EventType,
			&event.OriginalToolName, &event.CanonicalToolName, &event.CallID,
			&event.CallIDSource, &event.ArgumentsRawHash, &event.ResultRawHash,
			&event.ContentType, &event.ContentSize, &event.ContentRef,
			&event.ResultStatus, &event.PairStatus, &event.AnalysisDisposition,
			&event.NormalizationVersion, &warnings, &event.ObservedAt, &event.CreatedAt,
		); err != nil {
			return sandbox.ToolEventsPage{}, err
		}
		_ = json.Unmarshal([]byte(warnings), &event.NormalizationWarnings)
		items = append(items, event)
	}
	return sandbox.ToolEventsPage{
		Items: items, Total: total, Page: page, PageSize: pageSize,
		Pages: (total + pageSize - 1) / pageSize,
	}, rows.Err()
}
