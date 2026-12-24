package platformstore

import (
	"context"
	"errors"
	"sort"
	"strings"

	"agentic-agent/internal/sandbox"
)

const toolAnalyticsNameExpression = `COALESCE(
	NULLIF(canonical_tool_name, ''),
	NULLIF(tool_name, ''),
	NULLIF(original_tool_name, ''),
	'unknown'
)`

const (
	toolAnalyticsSuccessExpression = `lower(trim(COALESCE(result_status,''))) IN ('success','completed','ok')`
	toolAnalyticsErrorExpression   = `lower(trim(COALESCE(result_status,''))) IN ('error','failed','failure','timeout','timed_out','deadline_exceeded','denied','permission_denied','forbidden')`
	toolAnalyticsPendingExpression = `NOT (` + toolAnalyticsSuccessExpression + `) AND NOT (` + toolAnalyticsErrorExpression + `)`
)

// ToolAnalytics reads the durable tool-exchange projection. The in-memory
// flow window is intentionally bounded, so using it for management totals made
// the usage page disagree with the paginated tool-call explorer.
func (s *Store) ToolAnalytics(
	ctx context.Context,
	terminalFilter, toolFilter, query string,
) (sandbox.ToolAnalyticsReport, error) {
	report := sandbox.ToolAnalyticsReport{
		ByTool: []sandbox.ToolUsageSummary{}, ByTerminal: []sandbox.TerminalToolUsage{},
		Recent: []sandbox.ToolCallRecord{},
	}
	if s == nil || s.db == nil {
		return report, errors.New("platform store is closed")
	}
	_ = ctx
	filter, args := toolAnalyticsFilter(terminalFilter, toolFilter, query)
	source := `WITH calls AS (
		SELECT
			terminal_id,
			agent_type,
			source_session_id,
			call_id,
			` + toolAnalyticsNameExpression + ` AS tool_name,
			result_status,
			domain,
			octet_length(arguments) AS arguments_bytes,
			octet_length(result) AS result_bytes,
			last_seen_at
		FROM sandbox_active_tool_exchanges
	)
	`
	toolRows, err := s.db.Query(source+`
		SELECT
			tool_name,
			count(*),
			count(DISTINCT NULLIF(terminal_id, '')),
			count(*) FILTER (WHERE `+toolAnalyticsSuccessExpression+`),
			count(*) FILTER (WHERE `+toolAnalyticsErrorExpression+`),
			count(*) FILTER (WHERE `+toolAnalyticsPendingExpression+`),
			COALESCE(sum(arguments_bytes), 0),
			COALESCE(sum(result_bytes), 0)
		FROM calls
		WHERE `+filter+`
		GROUP BY tool_name
		ORDER BY count(*) DESC, tool_name ASC`, args...)
	if err != nil {
		return report, err
	}
	defer toolRows.Close()
	byTool := make([]sandbox.ToolUsageSummary, 0)
	for toolRows.Next() {
		var item sandbox.ToolUsageSummary
		if err := toolRows.Scan(
			&item.Name, &item.CallCount, &item.TerminalCount,
			&item.SuccessCount, &item.ErrorCount, &item.PendingCount,
			&item.ArgumentsBytes, &item.ResultBytes,
		); err != nil {
			return report, err
		}
		report.TotalCalls += item.CallCount
		report.SuccessCount += item.SuccessCount
		report.ErrorCount += item.ErrorCount
		report.PendingCount += item.PendingCount
		report.ArgumentsBytes += item.ArgumentsBytes
		report.ResultBytes += item.ResultBytes
		byTool = append(byTool, item)
	}
	if err := toolRows.Err(); err != nil {
		return report, err
	}
	report.ByTool = byTool
	report.UniqueTools = len(byTool)

	terminalRows, err := s.db.Query(source+`
		SELECT
			terminal_id,
			COALESCE(max(agent_type), ''),
			tool_name,
			count(*),
			count(*) FILTER (WHERE `+toolAnalyticsSuccessExpression+`),
			count(*) FILTER (WHERE `+toolAnalyticsErrorExpression+`),
			count(*) FILTER (WHERE `+toolAnalyticsPendingExpression+`),
			COALESCE(sum(arguments_bytes), 0),
			COALESCE(sum(result_bytes), 0)
		FROM calls
		WHERE `+filter+`
		GROUP BY terminal_id, tool_name
		ORDER BY terminal_id ASC, count(*) DESC, tool_name ASC`, args...)
	if err != nil {
		return report, err
	}
	defer terminalRows.Close()
	terminals := make(map[string]*sandbox.TerminalToolUsage)
	for terminalRows.Next() {
		var terminalID, agentType string
		var tool sandbox.ToolUsageSummary
		tool.TerminalCount = 1
		if err := terminalRows.Scan(
			&terminalID, &agentType, &tool.Name, &tool.CallCount,
			&tool.SuccessCount, &tool.ErrorCount, &tool.PendingCount,
			&tool.ArgumentsBytes, &tool.ResultBytes,
		); err != nil {
			return report, err
		}
		terminal := terminals[terminalID]
		if terminal == nil {
			terminal = &sandbox.TerminalToolUsage{
				TerminalID: terminalID, AgentType: agentType,
				TopTools: []sandbox.ToolUsageSummary{},
			}
			terminals[terminalID] = terminal
		}
		terminal.CallCount += tool.CallCount
		terminal.SuccessCount += tool.SuccessCount
		terminal.ErrorCount += tool.ErrorCount
		terminal.ToolCount++
		terminal.TopTools = append(terminal.TopTools, tool)
	}
	if err := terminalRows.Err(); err != nil {
		return report, err
	}
	report.TerminalCount = len(terminals)
	for _, terminal := range terminals {
		sort.Slice(terminal.TopTools, func(left, right int) bool {
			if terminal.TopTools[left].CallCount != terminal.TopTools[right].CallCount {
				return terminal.TopTools[left].CallCount > terminal.TopTools[right].CallCount
			}
			return terminal.TopTools[left].Name < terminal.TopTools[right].Name
		})
		if len(terminal.TopTools) > 10 {
			terminal.TopTools = terminal.TopTools[:10]
		}
		report.ByTerminal = append(report.ByTerminal, *terminal)
	}
	sort.Slice(report.ByTerminal, func(left, right int) bool {
		if report.ByTerminal[left].CallCount != report.ByTerminal[right].CallCount {
			return report.ByTerminal[left].CallCount > report.ByTerminal[right].CallCount
		}
		return report.ByTerminal[left].TerminalID < report.ByTerminal[right].TerminalID
	})

	recentRows, err := s.db.Query(source+`
		SELECT
			terminal_id, agent_type, source_session_id, call_id, tool_name,
			COALESCE(NULLIF(result_status, ''), 'pending'),
			arguments_bytes, result_bytes, domain, last_seen_at
		FROM calls
		WHERE `+filter+`
		ORDER BY last_seen_at DESC, call_id ASC
		LIMIT 100`, args...)
	if err != nil {
		return report, err
	}
	defer recentRows.Close()
	for recentRows.Next() {
		var record sandbox.ToolCallRecord
		var domain string
		if err := recentRows.Scan(
			&record.TerminalID, &record.AgentType, &record.ChatSessionID,
			&record.CallID, &record.Name, &record.Status,
			&record.ArgumentsBytes, &record.ResultBytes, &domain, &record.UpdatedAt,
		); err != nil {
			return report, err
		}
		if domain = strings.TrimSpace(domain); domain != "" {
			record.Domains = []string{domain}
		}
		report.Recent = append(report.Recent, record)
	}
	return report, recentRows.Err()
}

func toolAnalyticsFilter(
	terminalFilter, toolFilter, query string,
) (string, []any) {
	where := []string{"1=1"}
	args := make([]any, 0, 3)
	if terminalFilter = strings.TrimSpace(terminalFilter); terminalFilter != "" {
		where = append(where, "terminal_id=?")
		args = append(args, terminalFilter)
	}
	if toolFilter = strings.TrimSpace(toolFilter); toolFilter != "" {
		where = append(where, "lower(tool_name)=lower(?)")
		args = append(args, toolFilter)
	}
	if query = strings.TrimSpace(query); query != "" {
		where = append(where, `lower(
			COALESCE(terminal_id, '') || ' ' ||
			COALESCE(agent_type, '') || ' ' ||
			COALESCE(source_session_id, '') || ' ' ||
			COALESCE(call_id, '') || ' ' ||
			COALESCE(tool_name, '')
		) LIKE ?`)
		args = append(args, "%"+strings.ToLower(query)+"%")
	}
	return strings.Join(where, " AND "), args
}
