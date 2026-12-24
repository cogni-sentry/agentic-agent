package platformstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
)

const intrusionMaximumWindow = 90 * 24 * time.Hour

type IntrusionCount struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type IntrusionStageRisk struct {
	Stage   string `json:"stage"`
	Total   int    `json:"total"`
	High    int    `json:"high"`
	Medium  int    `json:"medium"`
	Low     int    `json:"low"`
	Unknown int    `json:"unknown"`
}

type IntrusionBatchTrendPoint struct {
	Start           time.Time `json:"start"`
	Batches         int       `json:"batches"`
	Events          int64     `json:"events"`
	CompressedBytes int64     `json:"compressed_bytes"`
}

type IntrusionTrendPoint struct {
	Start   time.Time `json:"start"`
	Total   int       `json:"total"`
	High    int       `json:"high"`
	Medium  int       `json:"medium"`
	Low     int       `json:"low"`
	Unknown int       `json:"unknown"`
}

type IntrusionCollectorStats struct {
	BatchCount      int       `json:"batch_count"`
	EventCount      int64     `json:"event_count"`
	CompressedBytes int64     `json:"compressed_bytes"`
	LastReceivedAt  time.Time `json:"last_received_at,omitempty"`
	Collectors      []string  `json:"collectors,omitempty"`
}

type IntrusionStatistics struct {
	Start             time.Time                  `json:"start"`
	End               time.Time                  `json:"end"`
	Total             int                        `json:"total"`
	IncidentTotal     int                        `json:"incident_total"`
	High              int                        `json:"high"`
	Medium            int                        `json:"medium"`
	Low               int                        `json:"low"`
	Unknown           int                        `json:"unknown"`
	IncidentHigh      int                        `json:"incident_high"`
	IncidentMedium    int                        `json:"incident_medium"`
	IncidentLow       int                        `json:"incident_low"`
	IncidentUnknown   int                        `json:"incident_unknown"`
	AffectedTerminals int                        `json:"affected_terminals"`
	AffectedRules     int                        `json:"affected_rules"`
	LastSeenAt        time.Time                  `json:"last_seen_at,omitempty"`
	Trend             []IntrusionTrendPoint      `json:"trend"`
	ByRisk            []IntrusionCount           `json:"by_risk"`
	ByAttackStage     []IntrusionCount           `json:"by_attack_stage"`
	ByRule            []IntrusionCount           `json:"by_rule"`
	ByTerminal        []IntrusionCount           `json:"by_terminal"`
	ByAlertType       []IntrusionCount           `json:"by_alert_type"`
	ByStageRisk       []IntrusionStageRisk       `json:"by_stage_risk"`
	CollectorTrend    []IntrusionBatchTrendPoint `json:"collector_trend"`
	Collector         IntrusionCollectorStats    `json:"collector"`
}

type IntrusionEventFilter struct {
	Since       time.Time
	Until       time.Time
	Page        int
	PageSize    int
	Query       string
	Risk        string
	RuleID      string
	TerminalID  string
	AttackStage string
	AlertType   string
}

type IntrusionEventPage struct {
	Items    []protocol.ADRDetectionAlert `json:"items"`
	Total    int                          `json:"total"`
	Page     int                          `json:"page"`
	PageSize int                          `json:"page_size"`
	Pages    int                          `json:"pages"`
}

type IntrusionRuleHit struct {
	RuleID  string    `json:"rule_id"`
	Hits    int       `json:"hits"`
	LastHit time.Time `json:"last_hit_at,omitempty"`
}

func normalizeIntrusionWindow(since, until time.Time) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	if until.IsZero() {
		until = now
	} else {
		until = until.UTC()
	}
	if since.IsZero() {
		since = until.Add(-24 * time.Hour)
	} else {
		since = since.UTC()
	}
	if !since.Before(until) {
		return time.Time{}, time.Time{}, errors.New("intrusion time window start must precede end")
	}
	if until.Sub(since) > intrusionMaximumWindow {
		return time.Time{}, time.Time{}, fmt.Errorf("intrusion time window cannot exceed %s", intrusionMaximumWindow)
	}
	return since, until, nil
}

// IntrusionStatistics reads a bounded time window with one grouped-set scan
// for distributions and one scan for the trend. Callers cache the result so
// dashboard polls do not repeatedly scan raw alert rows.
func (s *Store) IntrusionStatistics(since, until time.Time, bucket time.Duration) (IntrusionStatistics, error) {
	if s == nil || s.db == nil {
		return IntrusionStatistics{}, errors.New("platform store is closed")
	}
	since, until, err := normalizeIntrusionWindow(since, until)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	return s.intrusionStatistics(since, until, bucket)
}

// IntrusionStatisticsAll uses the complete retained intrusion fact table.
func (s *Store) IntrusionStatisticsAll(until time.Time, bucket time.Duration) (IntrusionStatistics, error) {
	if s == nil || s.db == nil {
		return IntrusionStatistics{}, errors.New("platform store is closed")
	}
	if until.IsZero() {
		until = time.Now().UTC()
	} else {
		until = until.UTC()
	}
	var earliest sql.NullTime
	if err := s.db.QueryRow(
		`SELECT MIN(occurred_at) FROM gateway_adr_detection_alerts`,
	).Scan(&earliest); err != nil {
		return IntrusionStatistics{}, err
	}
	if !earliest.Valid || earliest.Time.IsZero() {
		return IntrusionStatistics{
			Start: until, End: until, Trend: []IntrusionTrendPoint{},
			ByRisk: []IntrusionCount{}, ByAttackStage: []IntrusionCount{},
			ByRule: []IntrusionCount{}, ByTerminal: []IntrusionCount{},
			ByAlertType: []IntrusionCount{}, ByStageRisk: []IntrusionStageRisk{},
			CollectorTrend: []IntrusionBatchTrendPoint{},
		}, nil
	}
	since := earliest.Time.UTC()
	return s.intrusionStatistics(since, until, bucket)
}

func (s *Store) intrusionStatistics(since, until time.Time, bucket time.Duration) (IntrusionStatistics, error) {
	if bucket <= 0 {
		window := until.Sub(since)
		switch {
		case window <= 48*time.Hour:
			bucket = time.Hour
		case window <= 7*24*time.Hour:
			bucket = 6 * time.Hour
		default:
			bucket = 24 * time.Hour
		}
	}
	result := IntrusionStatistics{
		Start: since, End: until,
		Trend:          make([]IntrusionTrendPoint, 0),
		ByRisk:         make([]IntrusionCount, 0),
		ByAttackStage:  make([]IntrusionCount, 0),
		ByRule:         make([]IntrusionCount, 0),
		ByTerminal:     make([]IntrusionCount, 0),
		ByAlertType:    make([]IntrusionCount, 0),
		ByStageRisk:    make([]IntrusionStageRisk, 0),
		CollectorTrend: make([]IntrusionBatchTrendPoint, 0),
	}
	rows, err := s.db.Query(
		`SELECT
			CASE
				WHEN GROUPING(risk_level) = 0 AND GROUPING(attack_stage) = 0 THEN 'stage_risk'
				WHEN GROUPING(attack_stage) = 0 THEN 'attack_stage'
				WHEN GROUPING(risk_level) = 0 THEN 'risk'
				WHEN GROUPING(rule_id) = 0 THEN 'rule'
				WHEN GROUPING(terminal_id) = 0 THEN 'terminal'
				WHEN GROUPING(alert_type) = 0 THEN 'alert_type'
				ELSE 'total'
			END AS dimension,
			COALESCE(MAX(risk_level), ''),
			COALESCE(MAX(attack_stage), ''),
			COALESCE(MAX(rule_id), ''),
			COALESCE(MAX(rule_name), ''),
			COALESCE(MAX(terminal_id), ''),
			COALESCE(MAX(alert_type), ''),
			COUNT(*) AS hits,
			COUNT(DISTINCT NULLIF(terminal_id, '')) AS affected_terminals,
			COUNT(DISTINCT NULLIF(rule_id, '')) AS affected_rules,
			MAX(occurred_at) AS last_seen_at
		 FROM gateway_adr_detection_alerts
		 WHERE occurred_at >= ? AND occurred_at < ?
		 GROUP BY GROUPING SETS (
			(risk_level), (attack_stage), (attack_stage, risk_level), (rule_id, rule_name),
			(terminal_id), (alert_type), ()
		 )`,
		since, until,
	)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	for rows.Next() {
		var dimension, risk, stage, ruleID, ruleName, terminalID, alertType string
		var hits, terminals, rules int
		var lastSeen sql.NullTime
		if err := rows.Scan(
			&dimension, &risk, &stage, &ruleID, &ruleName, &terminalID,
			&alertType, &hits, &terminals, &rules, &lastSeen,
		); err != nil {
			rows.Close()
			return IntrusionStatistics{}, err
		}
		switch dimension {
		case "stage_risk":
			result.ByStageRisk = append(result.ByStageRisk, IntrusionStageRisk{
				Stage:   firstNonEmpty(stage, "未标注"),
				Total:   hits,
				High:    riskCount(risk, "high", hits),
				Medium:  riskCount(risk, "medium", hits),
				Low:     riskCount(risk, "low", hits),
				Unknown: riskCount(risk, "unknown", hits),
			})
		case "risk":
			switch normalizeIntrusionRisk(risk) {
			case "high":
				result.High = hits
			case "medium":
				result.Medium = hits
			case "low":
				result.Low = hits
			default:
				result.Unknown += hits
			}
			result.ByRisk = append(result.ByRisk, IntrusionCount{Name: normalizeIntrusionRisk(risk), Count: hits})
		case "attack_stage":
			result.ByAttackStage = append(result.ByAttackStage, IntrusionCount{Name: firstNonEmpty(stage, "未标注"), Count: hits})
		case "rule":
			result.ByRule = append(result.ByRule, IntrusionCount{ID: ruleID, Name: firstNonEmpty(ruleName, ruleID, "未标注"), Count: hits})
		case "terminal":
			result.ByTerminal = append(result.ByTerminal, IntrusionCount{ID: terminalID, Name: firstNonEmpty(terminalID, "未记录终端"), Count: hits})
		case "alert_type":
			result.ByAlertType = append(result.ByAlertType, IntrusionCount{Name: firstNonEmpty(alertType, "未分类"), Count: hits})
		case "total":
			result.Total = hits
			result.AffectedTerminals = terminals
			result.AffectedRules = rules
			if lastSeen.Valid {
				result.LastSeenAt = lastSeen.Time.UTC()
			}
		}
	}
	if err := rows.Close(); err != nil {
		return IntrusionStatistics{}, err
	}
	if err := rows.Err(); err != nil {
		return IntrusionStatistics{}, err
	}
	sort.Slice(result.ByRule, func(i, j int) bool {
		return result.ByRule[i].Count > result.ByRule[j].Count
	})
	result.ByRule = topIntrusionCounts(result.ByRule, 10)
	result.ByTerminal = topIntrusionCounts(result.ByTerminal, 10)
	result.ByAttackStage = topIntrusionCounts(result.ByAttackStage, 10)
	result.ByAlertType = topIntrusionCounts(result.ByAlertType, 10)
	result.ByRisk = topIntrusionCounts(result.ByRisk, 10)
	sort.Slice(result.ByStageRisk, func(i, j int) bool {
		if result.ByStageRisk[i].Total == result.ByStageRisk[j].Total {
			return result.ByStageRisk[i].Stage < result.ByStageRisk[j].Stage
		}
		return result.ByStageRisk[i].Total > result.ByStageRisk[j].Total
	})
	if len(result.ByStageRisk) > 10 {
		result.ByStageRisk = result.ByStageRisk[:10]
	}

	bucketSeconds := int64(bucket / time.Second)
	if bucketSeconds < 1 {
		bucketSeconds = 3600
	}
	trendRows, err := s.db.Query(
		`SELECT to_timestamp(floor(extract(epoch FROM occurred_at) / ?) * ?) AS bucket,
		        COUNT(*) AS total,
		        COUNT(*) FILTER (WHERE risk_level = 'high') AS high,
		        COUNT(*) FILTER (WHERE risk_level = 'medium') AS medium,
		        COUNT(*) FILTER (WHERE risk_level = 'low') AS low,
		        COUNT(*) FILTER (WHERE risk_level NOT IN ('high','medium','low')) AS unknown
		 FROM gateway_adr_detection_alerts
		 WHERE occurred_at >= ? AND occurred_at < ?
		 GROUP BY bucket ORDER BY bucket`,
		bucketSeconds, bucketSeconds, since, until,
	)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	for trendRows.Next() {
		var point IntrusionTrendPoint
		if err := trendRows.Scan(
			&point.Start, &point.Total, &point.High, &point.Medium,
			&point.Low, &point.Unknown,
		); err != nil {
			trendRows.Close()
			return IntrusionStatistics{}, err
		}
		point.Start = point.Start.UTC()
		result.Trend = append(result.Trend, point)
	}
	if err := trendRows.Close(); err != nil {
		return IntrusionStatistics{}, err
	}
	if err := trendRows.Err(); err != nil {
		return IntrusionStatistics{}, err
	}
	incidentRows, err := s.db.Query(
		`WITH incidents AS (
			SELECT DISTINCT
				terminal_id,
				rule_id,
				risk_level,
				to_timestamp(floor(extract(epoch FROM occurred_at) / 600) * 600) AS incident_bucket
			FROM gateway_adr_detection_alerts
			WHERE occurred_at >= ? AND occurred_at < ?
		)
		SELECT risk_level, COUNT(*) FROM incidents GROUP BY risk_level`,
		since, until,
	)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	for incidentRows.Next() {
		var risk string
		var count int
		if err := incidentRows.Scan(&risk, &count); err != nil {
			incidentRows.Close()
			return IntrusionStatistics{}, err
		}
		switch normalizeIntrusionRisk(risk) {
		case "high":
			result.IncidentHigh += count
		case "medium":
			result.IncidentMedium += count
		case "low":
			result.IncidentLow += count
		default:
			result.IncidentUnknown += count
		}
		result.IncidentTotal += count
	}
	if err := incidentRows.Close(); err != nil {
		return IntrusionStatistics{}, err
	}
	if err := incidentRows.Err(); err != nil {
		return IntrusionStatistics{}, err
	}
	collector, err := s.intrusionCollectorStats(since, until)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	result.Collector = collector
	collectorTrend, err := s.intrusionCollectorTrend(since, until, bucket)
	if err != nil {
		return IntrusionStatistics{}, err
	}
	result.CollectorTrend = collectorTrend
	return result, nil
}

func riskCount(risk, expected string, hits int) int {
	if normalizeIntrusionRisk(risk) == expected {
		return hits
	}
	if expected == "unknown" && normalizeIntrusionRisk(risk) == "unknown" {
		return hits
	}
	return 0
}

func (s *Store) intrusionCollectorStats(since, until time.Time) (IntrusionCollectorStats, error) {
	var result IntrusionCollectorStats
	var lastReceived sql.NullTime
	err := s.db.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(event_count), 0),
		        COALESCE(SUM(compressed_bytes), 0), MAX(received_at)
		 FROM gateway_adr_batches
		 WHERE received_at >= ? AND received_at < ?`,
		since, until,
	).Scan(&result.BatchCount, &result.EventCount, &result.CompressedBytes, &lastReceived)
	if err != nil {
		return IntrusionCollectorStats{}, err
	}
	if lastReceived.Valid {
		result.LastReceivedAt = lastReceived.Time.UTC()
	}
	rows, err := s.db.Query(
		`SELECT DISTINCT collector FROM gateway_adr_batches
		 WHERE received_at >= ? AND received_at < ?
		   AND collector <> ''
		 ORDER BY collector`,
		since, until,
	)
	if err != nil {
		return IntrusionCollectorStats{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var collector string
		if err := rows.Scan(&collector); err != nil {
			return IntrusionCollectorStats{}, err
		}
		result.Collectors = append(result.Collectors, collector)
	}
	return result, rows.Err()
}

func (s *Store) intrusionCollectorTrend(since, until time.Time, bucket time.Duration) ([]IntrusionBatchTrendPoint, error) {
	seconds := int64(bucket / time.Second)
	if seconds < 1 {
		seconds = 3600
	}
	rows, err := s.db.Query(
		`SELECT to_timestamp(floor(extract(epoch FROM received_at) / ?) * ?) AS bucket,
		        COUNT(*) AS batches,
		        COALESCE(SUM(event_count), 0) AS events,
		        COALESCE(SUM(compressed_bytes), 0) AS compressed_bytes
		 FROM gateway_adr_batches
		 WHERE received_at >= ? AND received_at < ?
		 GROUP BY bucket ORDER BY bucket`,
		seconds, seconds, since, until,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]IntrusionBatchTrendPoint, 0)
	for rows.Next() {
		var point IntrusionBatchTrendPoint
		if err := rows.Scan(&point.Start, &point.Batches, &point.Events, &point.CompressedBytes); err != nil {
			return nil, err
		}
		point.Start = point.Start.UTC()
		result = append(result, point)
	}
	return result, rows.Err()
}

func (s *Store) IntrusionEvents(filter IntrusionEventFilter) (IntrusionEventPage, error) {
	if s == nil || s.db == nil {
		return IntrusionEventPage{}, errors.New("platform store is closed")
	}
	since, until, err := normalizeIntrusionWindow(filter.Since, filter.Until)
	if err != nil {
		return IntrusionEventPage{}, err
	}
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 || filter.PageSize > 100 {
		filter.PageSize = 20
	}
	where := []string{"occurred_at >= ?", "occurred_at < ?"}
	args := []any{since, until}
	appendEquals := func(column, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		where = append(where, column+" = ?")
		args = append(args, value)
	}
	appendEquals("risk_level", normalizeIntrusionRisk(filter.Risk))
	appendEquals("rule_id", filter.RuleID)
	appendEquals("terminal_id", filter.TerminalID)
	appendEquals("attack_stage", filter.AttackStage)
	appendEquals("alert_type", filter.AlertType)
	if query := strings.TrimSpace(filter.Query); query != "" {
		where = append(where,
			`(alert_id ILIKE ? OR batch_id ILIKE ? OR rule_id ILIKE ? OR
			  rule_name ILIKE ? OR alert_type ILIKE ? OR
			  terminal_id ILIKE ? OR description ILIKE ? OR attack_stage ILIKE ? OR
			  attack_id ILIKE ? OR evidence_json ILIKE ?)`)
		pattern := "%" + query + "%"
		for range 10 {
			args = append(args, pattern)
		}
	}
	base := ` FROM gateway_adr_detection_alerts WHERE ` + strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*)`+base, args...).Scan(&total); err != nil {
		return IntrusionEventPage{}, err
	}
	pages := max(1, (total+filter.PageSize-1)/filter.PageSize)
	filter.Page = min(max(1, filter.Page), pages)
	offset := (filter.Page - 1) * filter.PageSize
	queryArgs := append(append([]any(nil), args...), filter.PageSize, offset)
	rows, err := s.db.Query(
		`SELECT alert_id, batch_id, terminal_id, event_index, rule_id, rule_name,
		        alert_type, risk_level, action, description, attack_stage, attack_id,
		        evidence_json, payload, occurred_at, received_at`+base+`
		 ORDER BY occurred_at DESC, alert_id DESC LIMIT ? OFFSET ?`,
		queryArgs...,
	)
	if err != nil {
		return IntrusionEventPage{}, err
	}
	defer rows.Close()
	items := make([]protocol.ADRDetectionAlert, 0, filter.PageSize)
	for rows.Next() {
		var alert protocol.ADRDetectionAlert
		var evidence string
		if err := rows.Scan(
			&alert.AlertID, &alert.BatchID, &alert.TerminalID, &alert.EventIndex,
			&alert.RuleID, &alert.RuleName, &alert.AlertType, &alert.RiskLevel,
			&alert.Action, &alert.Description, &alert.AttackStage, &alert.AttackID,
			&evidence, &alert.Payload, &alert.OccurredAt, &alert.ReceivedAt,
		); err != nil {
			return IntrusionEventPage{}, err
		}
		_ = json.Unmarshal([]byte(evidence), &alert.Evidence)
		items = append(items, alert)
	}
	return IntrusionEventPage{
		Items: items, Total: total, Page: filter.Page,
		PageSize: filter.PageSize, Pages: pages,
	}, rows.Err()
}

func (s *Store) IntrusionRuleHits(since, until time.Time) ([]IntrusionRuleHit, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	since, until, err := normalizeIntrusionWindow(since, until)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT rule_id, COUNT(*), MAX(occurred_at)
		 FROM gateway_adr_detection_alerts
		 WHERE occurred_at >= ? AND occurred_at < ?
		 GROUP BY rule_id`,
		since, until,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]IntrusionRuleHit, 0)
	for rows.Next() {
		var item IntrusionRuleHit
		if err := rows.Scan(&item.RuleID, &item.Hits, &item.LastHit); err != nil {
			return nil, err
		}
		item.LastHit = item.LastHit.UTC()
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) IntrusionDisabledRuleIDs() ([]string, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	rows, err := s.db.Query(`SELECT rule_id FROM gateway_intrusion_rule_settings WHERE enabled=FALSE ORDER BY rule_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

func (s *Store) SetIntrusionRuleEnabled(ruleID string, enabled bool) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return errors.New("intrusion rule ID is required")
	}
	_, err := s.db.Exec(
		`INSERT INTO gateway_intrusion_rule_settings(rule_id, enabled, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(rule_id) DO UPDATE SET
			enabled=excluded.enabled, updated_at=excluded.updated_at`,
		ruleID, enabled, time.Now().UTC(),
	)
	return err
}

func normalizeIntrusionRisk(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(value))
	case "":
		return ""
	default:
		return "unknown"
	}
}

func topIntrusionCounts(values []IntrusionCount, limit int) []IntrusionCount {
	sort.SliceStable(values, func(i, j int) bool {
		if values[i].Count == values[j].Count {
			return values[i].Name < values[j].Name
		}
		return values[i].Count > values[j].Count
	})
	if len(values) > limit {
		return values[:limit]
	}
	return values
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
