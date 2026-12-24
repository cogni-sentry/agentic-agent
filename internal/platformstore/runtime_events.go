package platformstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/runtimeevents"
)

type runtimeHourlyKey struct {
	bucket     time.Time
	terminalID string
	eventType  string
	category   string
	collector  string
	platform   string
}

type runtimeHourlyValue struct {
	count  int64
	lastAt time.Time
}

// RuntimeEventsPage reads only the requested page from the normalized event
// index. Search and filter columns are indexed, so pagination no longer
// requires decompressing every stored JSONL batch.
func (s *Store) RuntimeEventsPage(filter runtimeevents.Filter) (runtimeevents.Page, error) {
	if s == nil || s.db == nil {
		return runtimeevents.Page{}, errors.New("platform store is closed")
	}
	if filter.Start.IsZero() || filter.End.IsZero() || !filter.Start.Before(filter.End) {
		return runtimeevents.Page{}, errors.New("invalid runtime event time range")
	}
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 || filter.PageSize > 100 {
		filter.PageSize = 20
	}
	where := []string{"occurred_at >= ?", "occurred_at < ?"}
	args := []any{filter.Start.UTC(), filter.End.UTC()}
	appendEquals := func(column, value string) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			where = append(where, column+" = ?")
			args = append(args, value)
		}
	}
	appendEquals("event_type_key", filter.EventType)
	appendEquals("collector_key", filter.Collector)
	appendEquals("platform_key", filter.Platform)
	if terminalID := strings.TrimSpace(filter.TerminalID); terminalID != "" {
		where = append(where, "lower(terminal_id) = ?")
		args = append(args, strings.ToLower(terminalID))
	}
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		where = append(where, `search_text LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLikePattern(query)+"%")
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM gateway_adr_runtime_events WHERE `+whereSQL,
		args...,
	).Scan(&total); err != nil {
		return runtimeevents.Page{}, err
	}
	pages := (total + filter.PageSize - 1) / filter.PageSize
	if pages < 1 {
		pages = 1
	}
	offset := (filter.Page - 1) * filter.PageSize
	pageArgs := append(append([]any(nil), args...), filter.PageSize, offset)
	rows, err := s.db.Query(
		`SELECT event_id, batch_id, terminal_id, app_id, host, collector, platform,
		        collector_version, event_index, event_type, category, phase,
		        process_json, fields_json, syscall_json, event_json, object,
		        occurred_at, received_at
		 FROM gateway_adr_runtime_events
		 WHERE `+whereSQL+`
		 ORDER BY occurred_at DESC, event_id DESC
		 LIMIT ? OFFSET ?`,
		pageArgs...,
	)
	if err != nil {
		return runtimeevents.Page{}, err
	}
	defer rows.Close()
	items := make([]runtimeevents.Event, 0, filter.PageSize)
	for rows.Next() {
		var event runtimeevents.Event
		var processJSON, fieldsJSON, syscallJSON, eventJSON []byte
		if err := rows.Scan(
			&event.ID, &event.BatchID, &event.TerminalID, &event.AppID, &event.Host,
			&event.Collector, &event.Platform, &event.CollectorVersion, &event.EventIndex,
			&event.EventType, &event.Category, &event.Phase,
			&processJSON, &fieldsJSON, &syscallJSON, &eventJSON, &event.Object,
			&event.OccurredAt, &event.ReceivedAt,
		); err != nil {
			return runtimeevents.Page{}, err
		}
		if err := decodeRuntimeMap(processJSON, &event.Process); err != nil {
			return runtimeevents.Page{}, fmt.Errorf("decode runtime event %s process: %w", event.ID, err)
		}
		if err := decodeRuntimeMap(fieldsJSON, &event.Fields); err != nil {
			return runtimeevents.Page{}, fmt.Errorf("decode runtime event %s fields: %w", event.ID, err)
		}
		if err := decodeRuntimeMap(syscallJSON, &event.Syscall); err != nil {
			return runtimeevents.Page{}, fmt.Errorf("decode runtime event %s syscall: %w", event.ID, err)
		}
		if err := decodeRuntimeMap(eventJSON, &event.Event); err != nil {
			return runtimeevents.Page{}, fmt.Errorf("decode runtime event %s payload: %w", event.ID, err)
		}
		event.OccurredAt = event.OccurredAt.UTC()
		event.ReceivedAt = event.ReceivedAt.UTC()
		items = append(items, event)
	}
	if err := rows.Err(); err != nil {
		return runtimeevents.Page{}, err
	}
	return runtimeevents.Page{
		Items: items, Total: total, Page: filter.Page,
		PageSize: filter.PageSize, Pages: pages,
	}, nil
}

// RuntimeEventStatistics reads hourly rollups rather than the raw event
// table. The only row scans are bounded batch metadata and trend lookups.
func (s *Store) RuntimeEventStatistics(start, end time.Time) (runtimeevents.Stats, error) {
	if s == nil || s.db == nil {
		return runtimeevents.Stats{}, errors.New("platform store is closed")
	}
	if start.IsZero() || end.IsZero() || !start.Before(end) {
		return runtimeevents.Stats{}, errors.New("invalid runtime event time range")
	}
	stats := runtimeevents.Stats{
		Start: start.UTC(), End: end.UTC(),
		Trend:       make([]runtimeevents.TrendPoint, 0),
		ByEventType: make([]runtimeevents.Count, 0),
		ByCategory:  make([]runtimeevents.Count, 0),
		ByCollector: make([]runtimeevents.Count, 0),
		ByTerminal:  make([]runtimeevents.TerminalCount, 0),
	}
	bucketStart := start.UTC().Truncate(time.Hour)
	bucketEnd := end.UTC().Truncate(time.Hour).Add(time.Hour)
	rows, err := s.db.Query(
		`SELECT
			CASE WHEN GROUPING(terminal_id) = 0 THEN 'terminal'
			     WHEN GROUPING(event_type) = 0 THEN 'event_type'
			     WHEN GROUPING(category) = 0 THEN 'category'
			     WHEN GROUPING(collector) = 0 THEN 'collector'
			     ELSE 'total' END AS dimension,
			COALESCE(MAX(event_type), ''),
			COALESCE(MAX(category), ''),
			COALESCE(MAX(collector), ''),
			COALESCE(MAX(terminal_id), ''),
			COALESCE(SUM(event_count), 0) AS events,
			COUNT(DISTINCT NULLIF(terminal_id, '')) AS terminals,
			COUNT(DISTINCT NULLIF(event_type, '')) AS event_types,
			COUNT(DISTINCT NULLIF(category, '')) AS categories,
			COUNT(DISTINCT NULLIF(collector, '')) AS collectors,
			MAX(last_occurred_at)
		 FROM gateway_adr_runtime_hourly
		 WHERE bucket_start >= ? AND bucket_start < ?
		 GROUP BY GROUPING SETS (
			(event_type), (category), (collector), (terminal_id), ()
		 )`,
		bucketStart, bucketEnd,
	)
	if err != nil {
		return runtimeevents.Stats{}, err
	}
	eventTypes := map[string]int{}
	categories := map[string]int{}
	collectors := map[string]int{}
	terminals := map[string]*runtimeevents.TerminalCount{}
	for rows.Next() {
		var dimension, eventType, category, collector, terminalID string
		var events, terminalCount, eventTypeCount, categoryCount, collectorCount int64
		var lastSeen time.Time
		if err := rows.Scan(
			&dimension, &eventType, &category, &collector, &terminalID,
			&events, &terminalCount, &eventTypeCount, &categoryCount, &collectorCount,
			&lastSeen,
		); err != nil {
			rows.Close()
			return runtimeevents.Stats{}, err
		}
		switch dimension {
		case "event_type":
			eventTypes[displayRuntimeDimension(eventType, "未分类")] += int(events)
		case "category":
			categories[displayRuntimeDimension(category, "未分类")] += int(events)
		case "collector":
			collectors[displayRuntimeDimension(collector, "unknown")] += int(events)
		case "terminal":
			name := displayRuntimeDimension(terminalID, "未记录终端")
			if terminals[name] == nil {
				terminals[name] = &runtimeevents.TerminalCount{ID: terminalID, Name: name}
			}
			terminals[name].Count += int(events)
		default:
			stats.TotalEvents = int(events)
			stats.AffectedTerminals = int(terminalCount)
			stats.EventTypes = int(eventTypeCount)
			stats.Categories = int(categoryCount)
			stats.Collectors = int(collectorCount)
			if !lastSeen.IsZero() {
				stats.LastSeenAt = lastSeen.UTC()
			}
		}
	}
	if err := rows.Close(); err != nil {
		return runtimeevents.Stats{}, err
	}
	if err := rows.Err(); err != nil {
		return runtimeevents.Stats{}, err
	}
	stats.ByEventType = runtimeevents.CountsFromMap(eventTypes)
	stats.ByCategory = runtimeevents.CountsFromMap(categories)
	stats.ByCollector = runtimeevents.CountsFromMap(collectors)
	for _, terminal := range terminals {
		stats.ByTerminal = append(stats.ByTerminal, *terminal)
	}
	sort.Slice(stats.ByTerminal, func(i, j int) bool {
		if stats.ByTerminal[i].Count != stats.ByTerminal[j].Count {
			return stats.ByTerminal[i].Count > stats.ByTerminal[j].Count
		}
		return stats.ByTerminal[i].Name < stats.ByTerminal[j].Name
	})
	if err := s.db.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(compressed_bytes), 0),
		        COALESCE(SUM(uncompressed_bytes), 0)
		 FROM gateway_adr_batches
		 WHERE ended_at >= ? AND started_at <= ?`,
		start.UTC(), end.UTC(),
	).Scan(&stats.Batches, &stats.CompressedBytes, &stats.UncompressedBytes); err != nil {
		return runtimeevents.Stats{}, err
	}
	trend, err := s.runtimeEventTrend(bucketStart, bucketEnd)
	if err != nil {
		return runtimeevents.Stats{}, err
	}
	stats.Trend = trend
	return stats, nil
}

func (s *Store) runtimeEventTrend(start, end time.Time) ([]runtimeevents.TrendPoint, error) {
	bucketCount := int(end.Sub(start) / time.Hour)
	if bucketCount < 1 {
		bucketCount = 1
	}
	trend := make([]runtimeevents.TrendPoint, bucketCount)
	index := make(map[time.Time]int, bucketCount)
	for position := range trend {
		trend[position].Start = start.Add(time.Duration(position) * time.Hour)
		index[trend[position].Start] = position
	}
	rows, err := s.db.Query(
		`SELECT bucket_start, COALESCE(SUM(event_count), 0)
		 FROM gateway_adr_runtime_hourly
		 WHERE bucket_start >= ? AND bucket_start < ?
		 GROUP BY bucket_start`,
		start, end,
	)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var bucket time.Time
		var total int64
		if err := rows.Scan(&bucket, &total); err != nil {
			rows.Close()
			return nil, err
		}
		if position, ok := index[bucket.UTC()]; ok {
			trend[position].Total = int(total)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.db.Query(
		`SELECT bucket_start, COUNT(*)
		 FROM gateway_adr_runtime_batch_hours
		 WHERE bucket_start >= ? AND bucket_start < ?
		 GROUP BY bucket_start`,
		start, end,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucket time.Time
		var batches int
		if err := rows.Scan(&bucket, &batches); err != nil {
			return nil, err
		}
		if position, ok := index[bucket.UTC()]; ok {
			trend[position].Batches = batches
		}
	}
	return trend, rows.Err()
}

// BackfillADRRuntimeEvents indexes batches persisted before the event index
// existed. It is deliberately bounded so startup migration cannot monopolize
// the database connection pool.
func (s *Store) BackfillADRRuntimeEvents(ctx context.Context, limit int) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	rows, err := transaction.Query(
		`SELECT batch_id, terminal_id, app_id, team_id, host, collector, platform,
		        collector_version, event_count,
		        uncompressed_bytes, compressed_bytes, sha256, started_at,
		        ended_at, received_at, status, payload
		 FROM gateway_adr_batches
		 WHERE runtime_indexed_at IS NULL
		 ORDER BY received_at DESC
		 LIMIT ?
		 FOR UPDATE SKIP LOCKED`,
		limit,
	)
	if err != nil {
		return 0, err
	}
	batches := make([]protocol.ADRBatchRecord, 0, limit)
	for rows.Next() {
		var record protocol.ADRBatchRecord
		if err := rows.Scan(
			&record.BatchID, &record.TerminalID, &record.AppID, &record.TeamID,
			&record.Host, &record.Collector, &record.Platform, &record.CollectorVersion,
			&record.EventCount, &record.UncompressedBytes,
			&record.CompressedBytes, &record.SHA256, &record.StartedAt,
			&record.EndedAt, &record.ReceivedAt, &record.Status, &record.Payload,
		); err != nil {
			rows.Close()
			return 0, err
		}
		batches = append(batches, record)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(batches) == 0 {
		_ = transaction.Commit()
		return 0, nil
	}
	if err := indexADRRuntimeBatches(transaction, batches); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return len(batches), nil
}

func indexADRRuntimeBatches(tx *platformTx, batches []protocol.ADRBatchRecord) error {
	if len(batches) == 0 {
		return nil
	}
	eventGroups := make([]string, 0)
	eventArgs := make([]any, 0)
	hourly := make(map[runtimeHourlyKey]runtimeHourlyValue)
	batchHours := make(map[string]time.Time)
	indexedAt := time.Now().UTC()

	addEvent := func(event runtimeevents.Event) error {
		processJSON, err := encodeRuntimeMap(event.Process)
		if err != nil {
			return err
		}
		fieldsJSON, err := encodeRuntimeMap(event.Fields)
		if err != nil {
			return err
		}
		syscallJSON, err := encodeRuntimeMap(event.Syscall)
		if err != nil {
			return err
		}
		eventJSON, err := encodeRuntimeMap(event.Event)
		if err != nil {
			return err
		}
		eventGroups = append(eventGroups, "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
		eventArgs = append(eventArgs,
			event.ID, event.BatchID, event.TerminalID, event.AppID, event.Host,
			event.Collector, strings.ToLower(event.Collector),
			event.Platform, strings.ToLower(event.Platform), event.CollectorVersion,
			event.EventIndex, event.EventType, strings.ToLower(event.EventType),
			event.Category, event.Phase, string(processJSON), string(fieldsJSON), string(syscallJSON),
			string(eventJSON), event.Object, event.SearchText(), event.OccurredAt.UTC(),
			event.ReceivedAt.UTC(),
		)
		bucket := event.OccurredAt.UTC().Truncate(time.Hour)
		key := runtimeHourlyKey{
			bucket: bucket, terminalID: event.TerminalID, eventType: event.EventType,
			category: event.Category, collector: event.Collector, platform: event.Platform,
		}
		value := hourly[key]
		value.count++
		if event.OccurredAt.After(value.lastAt) {
			value.lastAt = event.OccurredAt.UTC()
		}
		hourly[key] = value
		if event.BatchID != "" {
			batchHours[event.BatchID+"\x00"+bucket.Format(time.RFC3339Nano)] = bucket
		}
		return nil
	}

	for _, batch := range batches {
		events, err := runtimeevents.DecodeAllBatch(batch)
		if err != nil {
			// A malformed historical payload must not block the ingestion queue
			// or be retried forever. It remains available in the original batch
			// table for forensic recovery.
			log.Printf("index ADR runtime batch %s skipped: %v", batch.BatchID, err)
			continue
		}
		for _, event := range events {
			if err := addEvent(event); err != nil {
				return err
			}
		}
		if err := insertRuntimeEventRows(tx, eventGroups, eventArgs); err != nil {
			return err
		}
		eventGroups = eventGroups[:0]
		eventArgs = eventArgs[:0]
	}
	if err := insertRuntimeHourlyRows(tx, hourly); err != nil {
		return err
	}
	if err := insertRuntimeBatchHours(tx, batchHours); err != nil {
		return err
	}
	for start := 0; start < len(batches); start += 500 {
		end := min(start+500, len(batches))
		marks := make([]string, 0, end-start)
		args := make([]any, 0, end-start+1)
		args = append(args, indexedAt)
		for _, batch := range batches[start:end] {
			marks = append(marks, "?")
			args = append(args, batch.BatchID)
		}
		if _, err := tx.Exec(
			`UPDATE gateway_adr_batches SET runtime_indexed_at=?
			 WHERE batch_id IN (`+strings.Join(marks, ",")+`)`,
			args...,
		); err != nil {
			return err
		}
	}
	return nil
}

func insertRuntimeEventRows(tx *platformTx, groups []string, args []any) error {
	const chunkSize = 400
	const columns = 23
	for start := 0; start < len(groups); start += chunkSize {
		end := min(start+chunkSize, len(groups))
		if _, err := tx.Exec(
			`INSERT INTO gateway_adr_runtime_events(
				event_id, batch_id, terminal_id, app_id, host, collector,
				collector_key, platform, platform_key, collector_version,
				event_index, event_type, event_type_key, category, phase,
				process_json, fields_json, syscall_json, event_json, object,
				search_text, occurred_at, received_at
			) VALUES `+strings.Join(groups[start:end], ",")+`
			ON CONFLICT(event_id) DO NOTHING`,
			args[start*columns:end*columns]...,
		); err != nil {
			return err
		}
	}
	return nil
}

func insertRuntimeHourlyRows(tx *platformTx, values map[runtimeHourlyKey]runtimeHourlyValue) error {
	if len(values) == 0 {
		return nil
	}
	type entry struct {
		key   runtimeHourlyKey
		value runtimeHourlyValue
	}
	entries := make([]entry, 0, len(values))
	for key, value := range values {
		entries = append(entries, entry{key: key, value: value})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].key.bucket.Equal(entries[j].key.bucket) {
			return entries[i].key.bucket.Before(entries[j].key.bucket)
		}
		if entries[i].key.terminalID != entries[j].key.terminalID {
			return entries[i].key.terminalID < entries[j].key.terminalID
		}
		if entries[i].key.eventType != entries[j].key.eventType {
			return entries[i].key.eventType < entries[j].key.eventType
		}
		if entries[i].key.category != entries[j].key.category {
			return entries[i].key.category < entries[j].key.category
		}
		if entries[i].key.collector != entries[j].key.collector {
			return entries[i].key.collector < entries[j].key.collector
		}
		return entries[i].key.platform < entries[j].key.platform
	})
	const chunkSize = 500
	for start := 0; start < len(entries); start += chunkSize {
		end := min(start+chunkSize, len(entries))
		groups := make([]string, 0, end-start)
		args := make([]any, 0, (end-start)*8)
		for _, item := range entries[start:end] {
			groups = append(groups, "(?,?,?,?,?,?,?,?)")
			args = append(args,
				item.key.bucket, item.key.terminalID, item.key.eventType,
				item.key.category, item.key.collector, item.key.platform,
				item.value.count, item.value.lastAt.UTC(),
			)
		}
		if _, err := tx.Exec(
			`INSERT INTO gateway_adr_runtime_hourly(
				bucket_start, terminal_id, event_type, category, collector,
				platform, event_count, last_occurred_at
			) VALUES `+strings.Join(groups, ",")+`
			ON CONFLICT(bucket_start, terminal_id, event_type, category, collector, platform)
			DO UPDATE SET
				event_count=gateway_adr_runtime_hourly.event_count+EXCLUDED.event_count,
				last_occurred_at=GREATEST(
					gateway_adr_runtime_hourly.last_occurred_at,
					EXCLUDED.last_occurred_at
				)`,
			args...,
		); err != nil {
			return err
		}
	}
	return nil
}

func insertRuntimeBatchHours(tx *platformTx, values map[string]time.Time) error {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	const chunkSize = 500
	for start := 0; start < len(keys); start += chunkSize {
		end := min(start+chunkSize, len(keys))
		groups := make([]string, 0, end-start)
		args := make([]any, 0, (end-start)*2)
		for _, key := range keys[start:end] {
			separator := strings.IndexByte(key, 0)
			if separator < 1 {
				continue
			}
			groups = append(groups, "(?,?)")
			args = append(args, key[:separator], values[key])
		}
		if len(groups) == 0 {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO gateway_adr_runtime_batch_hours(batch_id, bucket_start)
			 VALUES `+strings.Join(groups, ",")+`
			 ON CONFLICT(batch_id, bucket_start) DO NOTHING`,
			args...,
		); err != nil {
			return err
		}
	}
	return nil
}

func encodeRuntimeMap(value map[string]any) ([]byte, error) {
	if len(value) == 0 {
		return []byte("null"), nil
	}
	return json.Marshal(value)
}

func decodeRuntimeMap(value []byte, target *map[string]any) error {
	if len(value) == 0 || string(value) == "null" {
		*target = nil
		return nil
	}
	return json.Unmarshal(value, target)
}

func displayRuntimeDimension(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func escapeLikePattern(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	return strings.ReplaceAll(value, `_`, `\_`)
}
