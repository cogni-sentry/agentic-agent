package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type SecurityAuditStats struct {
	Total            int
	High             int
	Medium           int
	Low              int
	Unknown          int
	Blocked          int
	Review           int
	Errors           int
	NotEvaluable     int
	CoveragePartial  int
	SlowOver30       int
	SlowOver180      int
	BudgetExceeded   int
	Agents           int
	Sessions         int
	AlertingSessions int
	TerminalsAtRisk  int
	AverageLatencyMS float64
	LastAudited      time.Time
	CoverageReasons  []SecurityAuditCount
}

type SecurityAuditCount struct {
	Name  string
	Count int
}

type SecurityAuditCategoryStat struct {
	Category string
	Count    int
	High     int
	Medium   int
	Low      int
}

type SecurityAuditTerminalStat struct {
	TerminalID  string
	Cases       int
	Sessions    int
	High        int
	Medium      int
	Low         int
	Errors      int
	LastAudited time.Time
}

type SecurityAuditTrendPoint struct {
	Start                time.Time
	Audits               int
	High                 int
	Medium               int
	Low                  int
	Unknown              int
	Blocked              int
	Errors               int
	RegexHits            int
	RegexDirectHits      int
	RegexConfirmHits     int
	SemanticProbes       int
	SemanticCandidates   int
	SemanticHits         int
	SemanticDirectAllows int
	SemanticDirectAlerts int
	SemanticFallbacks    int
	ModelCallsSaved      int
	SemanticTotalMS      int
}

type SecurityAuditAnalytics struct {
	Actions    []SecurityAuditCount
	Directions []SecurityAuditCount
	Domains    []SecurityAuditCount
	Trend      []SecurityAuditTrendPoint
}

// SecurityAuditStats returns dashboard counters without materializing audit
// rows. The filter intentionally excludes pagination fields.
func (s *Store) SecurityAuditStats(filter SecurityAuditFilter) (SecurityAuditStats, error) {
	if s == nil || s.db == nil {
		return SecurityAuditStats{}, errors.New("platform store is closed")
	}
	if securityAuditAggregateEligible(filter) {
		return s.securityAuditAggregateStats(filter, time.Time{})
	}
	where, args := securityAuditWhere(filter)
	var stats SecurityAuditStats
	var last sql.NullTime
	if err := s.db.QueryRow(`
		SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN risk_level='high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level NOT IN ('high','medium','low') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action='block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action='review' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN error != '' OR action='error' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action='not_evaluable'
				OR (decision_action='not_evaluable' AND action<>'error') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN coverage_status='partial' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN latency_ms > 30000 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN latency_ms > 180000 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN model_budget_exceeded THEN 1 ELSE 0 END), 0),
			COUNT(DISTINCT NULLIF(trim(agent_type), '')),
			COUNT(DISTINCT COALESCE(NULLIF(chat_session_id, ''), flow_id)),
			COUNT(DISTINCT CASE WHEN risk_level IN ('high','medium')
				THEN COALESCE(NULLIF(chat_session_id, ''), flow_id) END),
			COUNT(DISTINCT CASE WHEN risk_level IN ('high','medium')
				THEN NULLIF(terminal_id, '') END),
			COALESCE(AVG(latency_ms), 0),
			MAX(audited_at)
		FROM security_audit_results`+where, args...,
	).Scan(
		&stats.Total, &stats.High, &stats.Medium, &stats.Low, &stats.Unknown,
		&stats.Blocked, &stats.Review, &stats.Errors, &stats.NotEvaluable,
		&stats.CoveragePartial, &stats.SlowOver30, &stats.SlowOver180,
		&stats.BudgetExceeded, &stats.Agents, &stats.Sessions,
		&stats.AlertingSessions, &stats.TerminalsAtRisk, &stats.AverageLatencyMS, &last,
	); err != nil {
		return SecurityAuditStats{}, fmt.Errorf("summarize security audits: %w", err)
	}
	if last.Valid {
		stats.LastAudited = last.Time
	}
	reasons, err := s.SecurityAuditCoverageReasonStats(filter, 5)
	if err != nil {
		return SecurityAuditStats{}, err
	}
	stats.CoverageReasons = reasons
	return stats, nil
}

// SecurityAuditCoverageReasonStats returns the most frequent audit failure or
// skip codes without decoding complete audit payloads.
func (s *Store) SecurityAuditCoverageReasonStats(
	filter SecurityAuditFilter,
	limit int,
) ([]SecurityAuditCount, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 {
		limit = 5
	}
	if securityAuditAggregateEligible(filter) {
		return s.securityAuditAggregateDimensionStats(
			filter, time.Time{}, "coverage_reason", limit,
		)
	}
	where, args := securityAuditWhere(filter)
	rows, err := s.db.Query(
		`SELECT coverage_reasons_json FROM security_audit_results`+where,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("load security audit coverage reasons: %w", err)
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		var reasons []string
		if err := json.Unmarshal([]byte(encoded), &reasons); err != nil {
			continue
		}
		for _, reason := range reasons {
			reason = strings.TrimSpace(reason)
			if reason != "" {
				counts[reason]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make([]SecurityAuditCount, 0, len(counts))
	for reason, count := range counts {
		result = append(result, SecurityAuditCount{Name: reason, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count != result[j].Count {
			return result[i].Count > result[j].Count
		}
		return result[i].Name < result[j].Name
	})
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (s *Store) SecurityAuditCategoryStats(filter SecurityAuditFilter) ([]SecurityAuditCategoryStat, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if securityAuditAggregateEligible(filter) {
		where, args := securityAuditAggregateRange(filter, time.Time{})
		rows, err := s.db.Query(`
			SELECT category, COALESCE(SUM(audits),0), COALESCE(SUM(high),0),
				COALESCE(SUM(medium),0), COALESCE(SUM(low),0)
			FROM security_audit_category_hourly_metrics`+where+`
			GROUP BY category
			HAVING SUM(audits)>0
			ORDER BY SUM(audits) DESC, category`, args...)
		if err != nil {
			return nil, fmt.Errorf("load security category metrics: %w", err)
		}
		defer rows.Close()
		result := make([]SecurityAuditCategoryStat, 0, 16)
		for rows.Next() {
			var item SecurityAuditCategoryStat
			if err := rows.Scan(
				&item.Category, &item.Count, &item.High, &item.Medium, &item.Low,
			); err != nil {
				return nil, err
			}
			result = append(result, item)
		}
		return result, rows.Err()
	}
	where, args := securityAuditWhere(filter)
	rows, err := s.db.Query(`
		SELECT trim(category), COUNT(*),
			COALESCE(SUM(CASE WHEN risk_level='high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='low' THEN 1 ELSE 0 END), 0)
		FROM security_audit_results,
			jsonb_array_elements_text(
				CASE
					WHEN jsonb_typeof(categories_json::jsonb) = 'array' THEN categories_json::jsonb
					WHEN jsonb_typeof(categories_json::jsonb) = 'null' THEN '[]'::jsonb
					ELSE jsonb_build_array(categories_json::jsonb)
				END
			) AS category
		`+where+` AND trim(category) != ''
		GROUP BY trim(category) ORDER BY COUNT(*) DESC, trim(category)`, args...)
	if err != nil {
		return nil, fmt.Errorf("summarize security audit categories: %w", err)
	}
	defer rows.Close()
	result := make([]SecurityAuditCategoryStat, 0, 16)
	for rows.Next() {
		var item SecurityAuditCategoryStat
		if err := rows.Scan(&item.Category, &item.Count, &item.High, &item.Medium, &item.Low); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) SecurityAuditTerminalStats(filter SecurityAuditFilter) ([]SecurityAuditTerminalStat, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if securityAuditAggregateEligible(filter) {
		where, args := securityAuditAggregateRange(filter, time.Time{})
		rows, err := s.db.Query(`
			WITH sessions AS (
				SELECT scope_value, terminal_id
				FROM security_audit_scope_hourly_metrics`+where+`
				  AND scope_kind='session'
				GROUP BY scope_value, terminal_id
				HAVING SUM(audits)>0
			),
			terminal_sessions AS (
				SELECT terminal_id, COUNT(*) AS sessions
				FROM sessions GROUP BY terminal_id
			),
			dimensions AS (
				SELECT name, SUM(audits) AS audits, SUM(high) AS high,
					SUM(medium) AS medium, SUM(low) AS low, SUM(errors) AS errors,
					MAX(last_audited) AS last_audited
				FROM security_audit_dimension_hourly_metrics`+where+`
				  AND dimension='terminal'
				GROUP BY name
				HAVING SUM(audits)>0
			)
			SELECT d.name, d.audits,
				COALESCE(ts.sessions,0),
				d.high, d.medium, d.low, d.errors,
				COALESCE(d.last_audited, to_timestamp(0))
			FROM dimensions d
			LEFT JOIN terminal_sessions ts ON ts.terminal_id=d.name
			ORDER BY d.audits DESC, d.name`, args...)
		if err != nil {
			return nil, fmt.Errorf("load security terminal metrics: %w", err)
		}
		defer rows.Close()
		result := make([]SecurityAuditTerminalStat, 0, 16)
		for rows.Next() {
			var item SecurityAuditTerminalStat
			if err := rows.Scan(
				&item.TerminalID, &item.Cases, &item.Sessions, &item.High,
				&item.Medium, &item.Low, &item.Errors, &item.LastAudited,
			); err != nil {
				return nil, err
			}
			result = append(result, item)
		}
		return result, rows.Err()
	}
	where, args := securityAuditWhere(filter)
	rows, err := s.db.Query(`
		SELECT terminal_id, COUNT(*),
			COUNT(DISTINCT COALESCE(NULLIF(chat_session_id, ''), flow_id)),
			COALESCE(SUM(CASE WHEN risk_level='high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN error != '' THEN 1 ELSE 0 END), 0),
			MAX(audited_at)
		FROM security_audit_results`+where+` AND terminal_id != ''
		GROUP BY terminal_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("summarize security audit terminals: %w", err)
	}
	defer rows.Close()
	result := make([]SecurityAuditTerminalStat, 0, 16)
	for rows.Next() {
		var item SecurityAuditTerminalStat
		if err := rows.Scan(
			&item.TerminalID, &item.Cases, &item.Sessions, &item.High,
			&item.Medium, &item.Low, &item.Errors, &item.LastAudited,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

type securityAuditCountTarget struct {
	column string
	target *[]SecurityAuditCount
}

func (s *Store) SecurityAuditAnalytics(filter SecurityAuditFilter, since time.Time, bucketSize time.Duration) (SecurityAuditAnalytics, error) {
	if s == nil || s.db == nil {
		return SecurityAuditAnalytics{}, errors.New("platform store is closed")
	}
	if bucketSize <= 0 {
		bucketSize = time.Hour
	}
	if securityAuditAggregateEligible(filter) {
		return s.securityAuditAggregateAnalytics(filter, since, bucketSize)
	}
	window := filter
	window.DateFrom = since.UTC()
	where, args := securityAuditWhere(window)
	result := SecurityAuditAnalytics{}
	for _, group := range []securityAuditCountTarget{
		{"action", &result.Actions},
		{"direction", &result.Directions},
		{"domain", &result.Domains},
	} {
		values, err := s.securityAuditCounts(where, args, group.column)
		if err != nil {
			return SecurityAuditAnalytics{}, err
		}
		*group.target = values
	}
	seconds := int64(bucketSize / time.Second)
	if seconds <= 0 {
		seconds = 3600
	}
	rows, err := s.db.Query(`
		SELECT to_timestamp(floor(extract(epoch FROM audited_at) / ?) * ?),
			COUNT(*),
			COALESCE(SUM(CASE WHEN risk_level='high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level='low' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN risk_level NOT IN ('high','medium','low') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action='block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN error != '' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN categories_json LIKE '%"direct_rule:%'
				OR categories_json LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN categories_json LIKE '%"direct_rule:%'
				THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN categories_json LIKE '%"confirm_rule:%'
				THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(semantic_probe_count), 0),
			COALESCE(SUM(semantic_candidate_count), 0),
			COALESCE(SUM(semantic_hit_count), 0),
			COALESCE(SUM(semantic_direct_allow_count), 0),
			COALESCE(SUM(semantic_direct_alert_count), 0),
			COALESCE(SUM(semantic_fallback_count), 0),
			COALESCE(SUM(model_calls_saved), 0),
			COALESCE(SUM(semantic_total_ms), 0)
		FROM security_audit_results`+where+`
		GROUP BY 1 ORDER BY 1`, append([]any{seconds, seconds}, args...)...)
	if err != nil {
		return SecurityAuditAnalytics{}, fmt.Errorf("trend security audits: %w", err)
	}
	defer rows.Close()
	buckets := make(map[int64]SecurityAuditTrendPoint)
	for rows.Next() {
		var point SecurityAuditTrendPoint
		if err := rows.Scan(
			&point.Start, &point.Audits, &point.High, &point.Medium,
			&point.Low, &point.Unknown, &point.Blocked, &point.Errors,
			&point.RegexHits, &point.RegexDirectHits, &point.RegexConfirmHits,
			&point.SemanticProbes, &point.SemanticCandidates, &point.SemanticHits,
			&point.SemanticDirectAllows, &point.SemanticDirectAlerts,
			&point.SemanticFallbacks, &point.ModelCallsSaved, &point.SemanticTotalMS,
		); err != nil {
			return SecurityAuditAnalytics{}, err
		}
		buckets[point.Start.Unix()] = point
	}
	if err := rows.Err(); err != nil {
		return SecurityAuditAnalytics{}, err
	}
	end := filter.DateTo.UTC()
	if end.IsZero() {
		end = time.Now().UTC()
	}
	start := since.UTC().Truncate(bucketSize)
	if since.IsZero() {
		start = earliestSecurityTrendBucket(buckets, end, bucketSize)
	}
	count := max(1, int(end.Sub(start)/bucketSize)+1)
	result.Trend = make([]SecurityAuditTrendPoint, 0, count)
	for index := 0; index < count; index++ {
		current := start.Add(time.Duration(index) * bucketSize)
		point := buckets[current.Unix()]
		point.Start = current
		result.Trend = append(result.Trend, point)
	}
	return result, nil
}

// SecurityAuditDetectionTrend reads pre-aggregated hourly counters. Detection
// dashboards must not decode or scan security_audit_results payloads.
func (s *Store) SecurityAuditDetectionTrend(
	since time.Time,
	bucketSize time.Duration,
) ([]SecurityAuditTrendPoint, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if bucketSize <= 0 {
		bucketSize = time.Hour
	}
	start := since.UTC().Truncate(bucketSize)
	rows, err := s.db.Query(`
		SELECT bucket_start, audits, high, medium, low, unknown, blocked, errors,
			regex_hits, regex_direct_hits, regex_confirm_hits,
			semantic_probes, semantic_candidates, semantic_hits,
			semantic_direct_allows, semantic_direct_alerts,
			semantic_fallbacks, model_calls_saved, semantic_total_ms
		FROM security_audit_hourly_metrics
		WHERE bucket_start >= ?
		ORDER BY bucket_start`, start)
	if err != nil {
		return nil, fmt.Errorf("load security audit hourly metrics: %w", err)
	}
	defer rows.Close()
	buckets := make(map[int64]SecurityAuditTrendPoint)
	for rows.Next() {
		var point SecurityAuditTrendPoint
		if err := rows.Scan(
			&point.Start, &point.Audits, &point.High, &point.Medium, &point.Low,
			&point.Unknown, &point.Blocked, &point.Errors,
			&point.RegexHits, &point.RegexDirectHits, &point.RegexConfirmHits,
			&point.SemanticProbes, &point.SemanticCandidates, &point.SemanticHits,
			&point.SemanticDirectAllows, &point.SemanticDirectAlerts,
			&point.SemanticFallbacks, &point.ModelCallsSaved, &point.SemanticTotalMS,
		); err != nil {
			return nil, err
		}
		point.Start = point.Start.UTC()
		buckets[point.Start.Unix()] = point
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	count := int(time.Since(start)/bucketSize) + 1
	result := make([]SecurityAuditTrendPoint, 0, count)
	for index := 0; index < count; index++ {
		current := start.Add(time.Duration(index) * bucketSize)
		point := buckets[current.Unix()]
		point.Start = current
		result = append(result, point)
	}
	return result, nil
}

func securityAuditAggregateEligible(filter SecurityAuditFilter) bool {
	return filter.Query == "" && filter.Risk == "" && filter.Terminal == "" &&
		filter.Action == "" && filter.Direction == "" && filter.Agent == "" &&
		filter.Asset == "" && filter.SessionID == "" && !filter.ActionableOnly
}

func securityAuditAggregateRange(filter SecurityAuditFilter, since time.Time) (string, []any) {
	start := filter.DateFrom.UTC()
	if !since.IsZero() {
		since = since.UTC()
		if start.IsZero() || since.After(start) {
			start = since
		}
	}
	where := " WHERE TRUE"
	args := make([]any, 0, 2)
	if !start.IsZero() {
		where += " AND bucket_start >= ?"
		args = append(args, start.Truncate(time.Hour))
	}
	if !filter.DateTo.IsZero() {
		where += " AND bucket_start <= ?"
		args = append(args, filter.DateTo.UTC())
	}
	return where, args
}

func (s *Store) securityAuditAggregateStats(
	filter SecurityAuditFilter,
	since time.Time,
) (SecurityAuditStats, error) {
	where, args := securityAuditAggregateRange(filter, since)
	var stats SecurityAuditStats
	var latencyMS int64
	if err := s.db.QueryRow(`
		SELECT COALESCE(SUM(audits),0), COALESCE(SUM(high),0),
			COALESCE(SUM(medium),0), COALESCE(SUM(low),0),
			COALESCE(SUM(unknown),0), COALESCE(SUM(blocked),0),
			COALESCE(SUM(review),0), COALESCE(SUM(errors),0),
			COALESCE(SUM(not_evaluable),0), COALESCE(SUM(coverage_partial),0),
			COALESCE(SUM(slow_over_30),0), COALESCE(SUM(slow_over_180),0),
			COALESCE(SUM(budget_exceeded),0), COALESCE(SUM(latency_ms),0)
		FROM security_audit_hourly_metrics`+where, args...,
	).Scan(
		&stats.Total, &stats.High, &stats.Medium, &stats.Low, &stats.Unknown,
		&stats.Blocked, &stats.Review, &stats.Errors, &stats.NotEvaluable,
		&stats.CoveragePartial, &stats.SlowOver30, &stats.SlowOver180,
		&stats.BudgetExceeded, &latencyMS,
	); err != nil {
		return SecurityAuditStats{}, fmt.Errorf("load security audit aggregates: %w", err)
	}
	if stats.Total > 0 {
		stats.AverageLatencyMS = float64(latencyMS) / float64(stats.Total)
	}
	if err := s.db.QueryRow(`
		WITH grouped AS (
			SELECT scope_kind, scope_value, terminal_id,
				SUM(audits) AS audits, SUM(high_medium) AS high_medium
			FROM security_audit_scope_hourly_metrics`+where+`
			GROUP BY scope_kind, scope_value, terminal_id
			HAVING SUM(audits)>0
		)
		SELECT
			COALESCE((SELECT COUNT(DISTINCT scope_value) FROM grouped
				WHERE scope_kind='agent'),0),
			COALESCE((SELECT COUNT(DISTINCT scope_value) FROM grouped
				WHERE scope_kind='session'),0),
			COALESCE((SELECT COUNT(*) FROM grouped
				WHERE scope_kind='session' AND high_medium>0),0),
			COALESCE((SELECT COUNT(DISTINCT terminal_id) FROM grouped
				WHERE scope_kind='session' AND high_medium>0 AND terminal_id<>''),0)`,
		args...,
	).Scan(
		&stats.Agents, &stats.Sessions, &stats.AlertingSessions,
		&stats.TerminalsAtRisk,
	); err != nil {
		return SecurityAuditStats{}, fmt.Errorf("load security scope aggregates: %w", err)
	}
	if err := s.db.QueryRow(`
		SELECT COALESCE(MAX(last_audited), to_timestamp(0))
		FROM security_audit_scope_hourly_metrics`+where,
		args...,
	).Scan(&stats.LastAudited); err != nil {
		return SecurityAuditStats{}, fmt.Errorf("load security last-audited time: %w", err)
	}
	if stats.LastAudited.Unix() <= 0 {
		stats.LastAudited = time.Time{}
	}
	reasons, err := s.securityAuditAggregateDimensionStats(
		filter, since, "coverage_reason", 5,
	)
	if err != nil {
		return SecurityAuditStats{}, err
	}
	stats.CoverageReasons = reasons
	return stats, nil
}

func (s *Store) securityAuditAggregateDimensionStats(
	filter SecurityAuditFilter,
	since time.Time,
	dimension string,
	limit int,
) ([]SecurityAuditCount, error) {
	if limit <= 0 {
		limit = 5
	}
	where, args := securityAuditAggregateRange(filter, since)
	args = append(args, dimension, limit)
	rows, err := s.db.Query(`
		SELECT name, COALESCE(SUM(audits),0)
		FROM security_audit_dimension_hourly_metrics`+where+`
		  AND dimension=?
		GROUP BY name
		HAVING SUM(audits)>0
		ORDER BY SUM(audits) DESC, name
		LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("load security %s metrics: %w", dimension, err)
	}
	defer rows.Close()
	result := make([]SecurityAuditCount, 0, limit)
	for rows.Next() {
		var item SecurityAuditCount
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) securityAuditAggregateAnalytics(
	filter SecurityAuditFilter,
	since time.Time,
	bucketSize time.Duration,
) (SecurityAuditAnalytics, error) {
	result := SecurityAuditAnalytics{}
	for _, group := range []struct {
		dimension string
		target    *[]SecurityAuditCount
	}{
		{"action", &result.Actions},
		{"direction", &result.Directions},
		{"domain", &result.Domains},
	} {
		where, args := securityAuditAggregateRange(filter, since)
		args = append(args, group.dimension)
		rows, err := s.db.Query(`
			SELECT name, COALESCE(SUM(audits),0)
			FROM security_audit_dimension_hourly_metrics`+where+`
			  AND dimension=?
			GROUP BY name
			HAVING SUM(audits)>0
			ORDER BY SUM(audits) DESC, name`, args...)
		if err != nil {
			return SecurityAuditAnalytics{}, err
		}
		for rows.Next() {
			var item SecurityAuditCount
			if err := rows.Scan(&item.Name, &item.Count); err != nil {
				rows.Close()
				return SecurityAuditAnalytics{}, err
			}
			*group.target = append(*group.target, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return SecurityAuditAnalytics{}, err
		}
		rows.Close()
	}
	seconds := int64(bucketSize / time.Second)
	if seconds <= 0 {
		seconds = 3600
	}
	where, args := securityAuditAggregateRange(filter, since)
	rows, err := s.db.Query(`
		SELECT to_timestamp(floor(extract(epoch FROM bucket_start) / ?) * ?),
			COALESCE(SUM(audits),0), COALESCE(SUM(high),0),
			COALESCE(SUM(medium),0), COALESCE(SUM(low),0),
			COALESCE(SUM(unknown),0), COALESCE(SUM(blocked),0),
			COALESCE(SUM(errors),0), COALESCE(SUM(regex_hits),0),
			COALESCE(SUM(regex_direct_hits),0), COALESCE(SUM(regex_confirm_hits),0),
			COALESCE(SUM(semantic_probes),0), COALESCE(SUM(semantic_candidates),0),
			COALESCE(SUM(semantic_hits),0), COALESCE(SUM(semantic_direct_allows),0),
			COALESCE(SUM(semantic_direct_alerts),0),
			COALESCE(SUM(semantic_fallbacks),0),
			COALESCE(SUM(model_calls_saved),0), COALESCE(SUM(semantic_total_ms),0)
		FROM security_audit_hourly_metrics`+where+`
		GROUP BY 1 ORDER BY 1`, append([]any{seconds, seconds}, args...)...)
	if err != nil {
		return SecurityAuditAnalytics{}, err
	}
	defer rows.Close()
	buckets := make(map[int64]SecurityAuditTrendPoint)
	for rows.Next() {
		var point SecurityAuditTrendPoint
		if err := rows.Scan(
			&point.Start, &point.Audits, &point.High, &point.Medium,
			&point.Low, &point.Unknown, &point.Blocked, &point.Errors,
			&point.RegexHits, &point.RegexDirectHits, &point.RegexConfirmHits,
			&point.SemanticProbes, &point.SemanticCandidates, &point.SemanticHits,
			&point.SemanticDirectAllows, &point.SemanticDirectAlerts,
			&point.SemanticFallbacks, &point.ModelCallsSaved, &point.SemanticTotalMS,
		); err != nil {
			return SecurityAuditAnalytics{}, err
		}
		buckets[point.Start.Unix()] = point
	}
	if err := rows.Err(); err != nil {
		return SecurityAuditAnalytics{}, err
	}
	end := filter.DateTo.UTC()
	if end.IsZero() {
		end = time.Now().UTC()
	}
	start := since.UTC().Truncate(bucketSize)
	if since.IsZero() {
		start = earliestSecurityTrendBucket(buckets, end, bucketSize)
	}
	count := max(1, int(end.Sub(start)/bucketSize)+1)
	result.Trend = make([]SecurityAuditTrendPoint, 0, count)
	for index := 0; index < count; index++ {
		current := start.Add(time.Duration(index) * bucketSize)
		point := buckets[current.Unix()]
		point.Start = current
		result.Trend = append(result.Trend, point)
	}
	return result, nil
}

func earliestSecurityTrendBucket(
	buckets map[int64]SecurityAuditTrendPoint,
	end time.Time,
	bucketSize time.Duration,
) time.Time {
	if len(buckets) == 0 {
		return end.UTC().Truncate(bucketSize)
	}
	var earliest int64
	for value := range buckets {
		if earliest == 0 || value < earliest {
			earliest = value
		}
	}
	return time.Unix(earliest, 0).UTC()
}

func (s *Store) securityAuditCounts(where string, args []any, column string) ([]SecurityAuditCount, error) {
	if column != "action" && column != "direction" && column != "domain" {
		return nil, errors.New("unsupported security audit grouping")
	}
	rows, err := s.db.Query(`
		SELECT COALESCE(NULLIF(trim(`+column+`), ''), 'unknown'), COUNT(*)
		FROM security_audit_results`+where+`
		GROUP BY 1 ORDER BY COUNT(*) DESC, 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("group security audits by %s: %w", column, err)
	}
	defer rows.Close()
	result := make([]SecurityAuditCount, 0, 12)
	for rows.Next() {
		var item SecurityAuditCount
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
