package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/storagepolicy"

	_ "modernc.org/sqlite"
)

type SQLiteDB struct {
	db         *sql.DB
	readDB     *sql.DB
	analytics  *AnalyticsDB
	path       string
	backupPath string
	maxBytes   int64
	retain     int
	retention  time.Duration
	mu         sync.Mutex
	saveMu     sync.Mutex
}

type MaintenanceResult struct {
	BeforeBytes     int64
	AfterBytes      int64
	BackupPath      string
	BackupCreated   bool
	DeletedSessions int64
	DeletedMessages int64
	TrimmedSessions int64
}

func OpenSQLite(path string, options SQLiteOptions) (*SQLiteDB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is required")
	}
	if options.MaxBytes <= 0 || options.MaxBytes > DefaultDatabaseMaxBytes {
		options.MaxBytes = DefaultDatabaseMaxBytes
	}
	if options.RetainSessions <= 0 {
		options.RetainSessions = DefaultDatabaseRetainSessions
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	database, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	analyticsPath := strings.TrimSpace(options.AnalyticsPath)
	if analyticsPath == "" {
		analyticsPath = absolute + ".analytics"
	}
	analytics, err := openAnalytics(analyticsPath, options)
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	retention := options.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}
	store := &SQLiteDB{
		db:         database,
		analytics:  analytics,
		path:       absolute,
		backupPath: absolute + ".backup",
		maxBytes:   options.MaxBytes,
		retain:     options.RetainSessions,
		retention:  retention,
	}
	if err := store.initialize(); err != nil {
		_ = database.Close()
		_ = analytics.Close()
		return nil, err
	}
	if err := store.backfillAnalytics(); err != nil {
		_ = database.Close()
		_ = analytics.Close()
		return nil, err
	}
	readOnly, err := sql.Open(
		"sqlite",
		"file:"+absolute+"?mode=ro&_pragma=busy_timeout(5000)",
	)
	if err != nil {
		_ = database.Close()
		_ = analytics.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", err)
	}
	readOnly.SetMaxOpenConns(8)
	readOnly.SetMaxIdleConns(8)
	store.readDB = readOnly
	return store, nil
}

func (store *SQLiteDB) readDatabase() *sql.DB {
	if store == nil {
		return nil
	}
	if store.readDB != nil {
		return store.readDB
	}
	return store.db
}

func (store *SQLiteDB) backfillAnalytics() error {
	if store == nil || store.analytics == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.analytics.migrateBinaryTrafficClassification(); err != nil {
		return fmt.Errorf("normalize binary traffic analytics: %w", err)
	}
	if _, err := store.analytics.backfillSessions(
		context.Background(),
		store.db,
		time.Now().UTC(),
	); err != nil {
		return fmt.Errorf("backfill session analytics: %w", err)
	}
	if _, err := store.reconcileAnalyticsLocked(context.Background()); err != nil {
		return fmt.Errorf("reconcile session analytics: %w", err)
	}
	if _, err := store.analytics.backfillTrafficMetadata(
		context.Background(),
		store.db,
		time.Now().UTC(),
	); err != nil {
		return fmt.Errorf("backfill traffic analytics metadata: %w", err)
	}
	if err := store.analytics.migrateNetworkTrafficOnly(); err != nil {
		return fmt.Errorf("normalize network-only traffic analytics: %w", err)
	}
	return nil
}

func (store *SQLiteDB) initialize() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	statements := []string{
		// New databases return deleted pages to the filesystem incrementally.
		// A full VACUUM temporarily creates another copy of the complete file
		// and cannot stay inside the product's 1-GiB disk ceiling.
		`PRAGMA auto_vacuum=INCREMENTAL`,
		`PRAGMA journal_mode=WAL`,
		`PRAGMA synchronous=NORMAL`,
		`PRAGMA busy_timeout=5000`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			mode TEXT NOT NULL,
			route TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL,
			state TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT '',
			destination TEXT NOT NULL DEFAULT '',
			guard_endpoint TEXT NOT NULL DEFAULT '',
			process_json TEXT NOT NULL DEFAULT '{}',
			method TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			status_code INTEGER NOT NULL DEFAULT 0,
			request_bytes INTEGER NOT NULL DEFAULT 0,
			response_bytes INTEGER NOT NULL DEFAULT 0,
			classification_json TEXT NOT NULL DEFAULT '{}',
			ai_content_json TEXT NOT NULL DEFAULT '{}',
			latency_ms INTEGER NOT NULL DEFAULT 0,
			started_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			ended_at TEXT,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS sessions_updated_at ON sessions(updated_at DESC)`,
		// The periodic retention and capacity queries compare
		// julianday(updated_at) for closed sessions. Indexing that expression
		// keeps maintenance bounded instead of scanning and parsing every
		// persisted session every interval.
		`CREATE INDEX IF NOT EXISTS sessions_closed_updated_at_jd
			ON sessions(julianday(updated_at)) WHERE state!='active'`,
		`CREATE INDEX IF NOT EXISTS sessions_started_at ON sessions(started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS sessions_started_id
			ON sessions(started_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS sessions_classified_started_at
			ON sessions (` + classifiedTrafficClassSQL + `, started_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS sessions_substantive_content
			ON sessions (` + substantiveAIContentSQL + `)`,
		`CREATE INDEX IF NOT EXISTS sessions_classified_substantive
			ON sessions (` + classifiedTrafficClassSQL + `, ` + substantiveAIContentSQL + `)`,
		`CREATE TABLE IF NOT EXISTS process_policies (
			policy_id TEXT PRIMARY KEY,
			proxy_enabled INTEGER NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS domain_policies (
			pattern TEXT PRIMARY KEY,
			proxy_enabled INTEGER NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS process_observations (
			policy_id TEXT PRIMARY KEY,
			process_json TEXT NOT NULL,
			last_seen TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS asset_catalog (
			id TEXT PRIMARY KEY,
			payload BLOB NOT NULL,
			last_seen TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS runtime_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ai_audit_watermarks (
			state_key TEXT PRIMARY KEY,
			message_count INTEGER NOT NULL,
			prefix_digest BLOB NOT NULL,
			known_fingerprints_json TEXT NOT NULL DEFAULT '{}',
			classification_class TEXT NOT NULL DEFAULT '',
			classification_confidence TEXT NOT NULL DEFAULT '',
			classification_reason TEXT NOT NULL DEFAULT '',
			classification_evidence_json TEXT NOT NULL DEFAULT '[]',
			classification_provider TEXT NOT NULL DEFAULT '',
			classification_protocol TEXT NOT NULL DEFAULT '',
			ruleset_version TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ai_audit_watermarks_updated_at
			ON ai_audit_watermarks(updated_at DESC)`,
		`CREATE TABLE IF NOT EXISTS ai_conversation_messages (
			state_key TEXT NOT NULL,
			direction TEXT NOT NULL,
			source_id TEXT NOT NULL DEFAULT '',
			content_hash TEXT NOT NULL,
			occurrence INTEGER NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			event TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			content BLOB NOT NULL,
			analysis_complete INTEGER NOT NULL DEFAULT 0,
			analysis_ruleset_version TEXT NOT NULL DEFAULT '',
			analysis_checked_at TEXT NOT NULL DEFAULT '',
			report_acked INTEGER NOT NULL DEFAULT 0,
			report_acknowledged_at TEXT NOT NULL DEFAULT '',
			first_seen_at TEXT NOT NULL,
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY(state_key, direction, content_hash, occurrence)
		)`,
		`CREATE INDEX IF NOT EXISTS ai_conversation_messages_state
			ON ai_conversation_messages(state_key, direction, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS ai_conversation_messages_source
			ON ai_conversation_messages(state_key, direction, source_id)`,
		`CREATE INDEX IF NOT EXISTS ai_conversation_messages_last_seen_at
			ON ai_conversation_messages(julianday(last_seen_at))`,
		`CREATE TABLE IF NOT EXISTS local_conversation_state (
			state_key TEXT PRIMARY KEY,
			content_digest BLOB NOT NULL,
			ruleset_version TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS local_conversation_state_updated_at
			ON local_conversation_state(updated_at DESC)`,
		`CREATE TABLE IF NOT EXISTS learned_flow_targets_v2 (
			host TEXT NOT NULL DEFAULT '',
			target_ip TEXT NOT NULL,
			port INTEGER NOT NULL,
			decision TEXT NOT NULL,
			confidence TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			last_hit_at TEXT NOT NULL,
			PRIMARY KEY(host, target_ip, port)
		)`,
		`CREATE INDEX IF NOT EXISTS learned_flow_targets_v2_lru
			ON learned_flow_targets_v2(last_hit_at DESC)`,
		`CREATE TABLE IF NOT EXISTS migration_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		// Releases before unified session storage retained a second transcript
		// copy inside each asset payload. Normalize installed databases so the
		// sessions table is the only durable source for conversation content.
		`UPDATE asset_catalog
		 SET payload=json_remove(CAST(payload AS TEXT), '$.local_sessions')
		 WHERE json_valid(CAST(payload AS TEXT))
		   AND json_type(CAST(payload AS TEXT), '$.local_sessions') IS NOT NULL`,
		`UPDATE sessions
		 SET classification_json=json_patch(
			classification_json,
			json_object(
				'capture_source', 'mitm',
				'source_session_id', json_extract(classification_json, '$.chat_session_id')
			)
		 )
		 WHERE LOWER(TRIM(mode))='local_mitm'
		   AND json_valid(classification_json)
		   AND COALESCE(json_extract(classification_json, '$.capture_source'), '')=''
		   AND COALESCE(json_extract(classification_json, '$.chat_session_id'), '')<>''`,
	}
	for _, statement := range statements {
		if _, err := store.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize sqlite: %w", err)
		}
	}
	// Older ledgers persisted every SSE delta as a separate durable response
	// message. They are derived transport frames, not logical messages, and
	// must never be replayed to the management platform as new content.
	if _, err := store.db.Exec(`
		DELETE FROM ai_conversation_messages
		WHERE LOWER(TRIM(direction))='response'
		  AND (
			LOWER(event) LIKE '%.delta'
			OR LOWER(event) LIKE '%_delta'
			OR LOWER(event) LIKE '%.done'
			OR LOWER(event) LIKE '%.completed'
			OR LOWER(event) LIKE '%.in_progress'
			OR LOWER(event) LIKE '%_in_progress'
		  )
	`); err != nil {
		return fmt.Errorf("remove legacy streaming response fragments: %w", err)
	}
	for _, column := range []struct {
		name       string
		definition string
	}{
		{name: "classification_json", definition: "TEXT NOT NULL DEFAULT '{}'"},
		{name: "ai_content_json", definition: "TEXT NOT NULL DEFAULT '{}'"},
		{name: "latency_ms", definition: "INTEGER NOT NULL DEFAULT 0"},
	} {
		if err := ensureSQLiteColumn(store.db, "sessions", column.name, column.definition); err != nil {
			return err
		}
	}
	if err := ensureSQLiteColumn(
		store.db,
		"ai_audit_watermarks",
		"ruleset_version",
		"TEXT NOT NULL DEFAULT ''",
	); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(
		store.db,
		"ai_audit_watermarks",
		"known_fingerprints_json",
		"TEXT NOT NULL DEFAULT '{}'",
	); err != nil {
		return err
	}
	if err := store.migrateBinaryTrafficClassification(); err != nil {
		return err
	}
	if err := store.reclassifyLegacyProviderWebSocketHeuristic(); err != nil {
		return err
	}
	if err := store.removeSupersededLocalHistory(); err != nil {
		return err
	}
	if err := store.initializeSessionSearch(); err != nil {
		return err
	}
	for _, path := range []string{store.path, store.path + "-wal", store.path + "-shm"} {
		if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secure sqlite file %s: %w", path, err)
		}
	}
	return nil
}

// migrateBinaryTrafficClassification is a one-time, transactional rewrite of
// historical rows that used "uncertain" or had no class at all. Classification
// is deterministic: no known model message schema means non-AI. The migration
// also removes old speculative evidence and any content that should never have
// been retained for non-AI traffic.
func (store *SQLiteDB) migrateBinaryTrafficClassification() error {
	var migrated string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key='binary_traffic_class_v1'`,
	).Scan(&migrated)
	if err == nil && migrated == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read binary traffic migration state: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin binary traffic migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`
		UPDATE sessions
		SET classification_json = json_object(
			'traffic_class', 'non_ai',
			'confidence', 'confirmed',
			'reason', 'no known large-language-model message format matched the bounded inspection sample',
			'local_route', COALESCE(
				CASE WHEN json_valid(classification_json)
					THEN json_extract(classification_json, '$.local_route')
				END,
				route,
				''
			)
		),
		ai_content_json = '{}'
		WHERE CASE WHEN json_valid(classification_json)
			THEN LOWER(COALESCE(json_extract(classification_json, '$.traffic_class'), ''))
			ELSE ''
		END NOT IN ('ai', 'non_ai')
		OR CASE WHEN json_valid(classification_json)
			THEN LOWER(COALESCE(json_extract(classification_json, '$.confidence'), ''))
			ELSE ''
		END != 'confirmed'
	`); err != nil {
		return fmt.Errorf("normalize primary traffic classes: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('binary_traffic_class_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("save binary traffic migration state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit binary traffic migration: %w", err)
	}
	return nil
}

// reclassifyLegacyProviderWebSocketHeuristic retracts rows that were marked as
// AI only because both a hostname and a WebSocket path matched a registry and
// never acquired structured message evidence. Host-based ownership is not
// model evidence. Such rows remain useful as non-AI network history, so the
// migration removes the heuristic AI claim without deleting the network
// evidence. Rows with parsed request or response messages remain intact.
func (store *SQLiteDB) reclassifyLegacyProviderWebSocketHeuristic() error {
	const migration = "legacy_provider_websocket_host_heuristic_non_ai_v1"
	var state string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key=?`, migration,
	).Scan(&state)
	if err == nil && state == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read legacy WebSocket migration state: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin legacy WebSocket migration: %w", err)
	}
	defer transaction.Rollback()
	result, err := transaction.Exec(`
		UPDATE sessions
		SET classification_json = json_patch(
				classification_json,
				json_object(
					'traffic_class', 'non_ai',
					'confidence', 'confirmed',
					'reason', 'legacy host-based WebSocket heuristic is not model evidence',
					'local_route', 'local_direct'
				)
			),
			ai_content_json = '{}',
			route = 'local_direct'
		WHERE LOWER(TRIM(mode)) = 'local_mitm'
		  AND json_valid(classification_json)
		  AND LOWER(COALESCE(
			json_extract(classification_json, '$.traffic_class'), ''
		  )) = 'ai'
		  AND LOWER(COALESCE(
			json_extract(classification_json, '$.reason'), ''
		  )) = 'registered ai provider browser websocket'
		  AND json_valid(ai_content_json)
		  AND COALESCE(
			json_array_length(ai_content_json, '$.request_structure.messages'), 0
		  ) = 0
		  AND COALESCE(
			json_array_length(ai_content_json, '$.response_structure.messages'), 0
		  ) = 0
	`)
	if err != nil {
		return fmt.Errorf("reclassify legacy WebSocket traffic: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count legacy WebSocket migration rows: %w", err)
	}
	if updated > 0 {
		if err := markAnalyticsReconcileNeeded(transaction); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES(?, 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`, migration); err != nil {
		return fmt.Errorf("save legacy WebSocket migration state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit legacy WebSocket migration: %w", err)
	}
	return nil
}

// removeSupersededLocalHistory applies the terminal-wide MITM-first policy to
// persisted rows even when the fallback is no longer resident in memory. Local
// files and databases remain available whenever no AI MITM capture exists for
// that application and provider conversation.
func (store *SQLiteDB) removeSupersededLocalHistory() error {
	const migration = "mitm_preferred_history_v1"
	var state string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key=?`, migration,
	).Scan(&state)
	if err == nil && state == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read MITM precedence state: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin MITM precedence migration: %w", err)
	}
	defer transaction.Rollback()
	result, err := transaction.Exec(`
		DELETE FROM sessions
		WHERE LOWER(COALESCE(
				json_extract(classification_json, '$.capture_source'), ''
			)) = 'local_history'
		  AND LOWER(TRIM(COALESCE(
				json_extract(classification_json, '$.source_session_id'), ''
			))) <> ''
		  AND EXISTS (
			SELECT 1
			FROM sessions AS preferred
			WHERE LOWER(COALESCE(
					json_extract(preferred.classification_json, '$.traffic_class'), ''
				)) = 'ai'
			  AND LOWER(COALESCE(
					json_extract(preferred.classification_json, '$.capture_source'), ''
				)) = 'mitm'
			  AND LOWER(TRIM(COALESCE(
					json_extract(preferred.classification_json, '$.source_session_id'), ''
				))) = LOWER(TRIM(COALESCE(
					json_extract(sessions.classification_json, '$.source_session_id'), ''
				)))
			  AND (
				COALESCE(json_extract(sessions.process_json, '$.app_id'), '') = ''
				OR COALESCE(json_extract(preferred.process_json, '$.app_id'), '') = ''
				OR LOWER(TRIM(json_extract(preferred.process_json, '$.app_id')))
					= LOWER(TRIM(json_extract(sessions.process_json, '$.app_id')))
				OR LOWER(TRIM(json_extract(preferred.process_json, '$.app_id')))
					LIKE LOWER(TRIM(json_extract(sessions.process_json, '$.app_id'))) || '.%'
				OR (
					LOWER(COALESCE(json_extract(sessions.process_json, '$.app_id'), ''))
						IN ('com.bot.neotix.doubao', 'com.bot.pc.doubao')
					AND (
						LOWER(COALESCE(json_extract(preferred.process_json, '$.app_id'), ''))
							= 'com.bot.pc.doubao'
						OR LOWER(COALESCE(json_extract(preferred.process_json, '$.app_id'), ''))
							LIKE 'com.bot.pc.doubao.%'
					)
				)
			  )
		  )
	`)
	if err != nil {
		return fmt.Errorf("remove superseded local history: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count superseded local history: %w", err)
	}
	if deleted > 0 {
		if err := markAnalyticsReconcileNeeded(transaction); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES(?, 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`, migration); err != nil {
		return fmt.Errorf("save MITM precedence state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit MITM precedence migration: %w", err)
	}
	return nil
}

func ensureSQLiteColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", table, err)
	}
	found := false
	for rows.Next() {
		var (
			cid      int
			name     string
			dataType string
			notNull  int
			defaultV any
			primary  int
		)
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultV, &primary); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if found {
		return nil
	}
	if _, err := db.Exec(
		`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + definition,
	); err != nil {
		return fmt.Errorf("add %s.%s: %w", table, column, err)
	}
	return nil
}

func (store *SQLiteDB) Path() string {
	if store == nil {
		return ""
	}
	return store.path
}

func (store *SQLiteDB) RecoverInterruptedSessions() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	// Sessions that were open when the process stopped cannot report their real
	// outcome. They are closed with a note instead of being flagged as proxy
	// failures: a restart (upgrade, task restart) would otherwise paint the whole
	// dashboard red even though nothing about the traffic path was wrong.
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin interrupted session recovery: %w", err)
	}
	defer transaction.Rollback()
	result, err := transaction.Exec(
		`UPDATE sessions
		 SET state='closed', error='interrupted: guard restarted while the session was active',
		     updated_at=?, ended_at=?, duration_ms=MAX(0, duration_ms)
		 WHERE state='active'`,
		now,
		now,
	)
	if err != nil {
		return fmt.Errorf("recover interrupted sessions: %w", err)
	}
	recovered, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count recovered interrupted sessions: %w", err)
	}
	// The analytics database mirrors the active flag from the primary session
	// table. A crash can leave primary rows active, and a restart with the
	// previous recovery logic could leave the derived analytics rows active
	// even after the primary rows were closed. Reconcile in either case so the
	// dashboard never carries phantom active connections across generations.
	reconcile := recovered > 0
	if !reconcile && store.analytics != nil {
		reconcile, err = store.analytics.hasActiveSessions()
		if err != nil {
			return fmt.Errorf("inspect active session analytics: %w", err)
		}
	}
	if reconcile {
		if err := markAnalyticsReconcileNeeded(transaction); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit interrupted session recovery: %w", err)
	}
	return nil
}

func (store *SQLiteDB) LoadSessions(limit int) ([]*Session, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if limit <= 0 {
		limit = maxRetainedSessions
	}
	rows, err := store.db.Query(
		`SELECT id, mode, route, protocol, state, source, destination,
		        guard_endpoint, process_json, method, host, path, status_code,
		        request_bytes, response_bytes, classification_json,
		        CASE
		            WHEN json_valid(ai_content_json) AND
		                 TRIM(ai_content_json) NOT IN ('', '{}')
		            THEN json_object(
		                'model', json_extract(ai_content_json, '$.model'),
		                'request_preview', substr(
		                    json_extract(ai_content_json, '$.request_preview'), 1, 4096
		                ),
		                'response_preview', substr(
		                    json_extract(ai_content_json, '$.response_preview'), 1, 4096
		                ),
		                'request_match', json_extract(ai_content_json, '$.request_match'),
		                'response_match', json_extract(ai_content_json, '$.response_match'),
		                'truncated', CASE
		                    WHEN COALESCE(json_extract(ai_content_json, '$.truncated'), 0)
		                    THEN json('true')
		                    ELSE json('false')
		                END,
		                'captured_at', json_extract(ai_content_json, '$.captured_at')
		            )
		            ELSE '{}'
		        END AS ai_content_json,
		        latency_ms,
		        started_at, updated_at, ended_at, duration_ms, error
		 FROM sessions ORDER BY updated_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("load sessions: %w", err)
	}
	defer rows.Close()
	result := make([]*Session, 0)
	for rows.Next() {
		session, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, session)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

type sqlRowScanner interface {
	Scan(dest ...any) error
}

func scanSessionRow(scanner sqlRowScanner, extra ...any) (*Session, error) {
	session := &Session{}
	var processJSON string
	var classificationJSON string
	var aiContentJSON string
	var startedAt, updatedAt string
	var endedAt sql.NullString
	destinations := []any{
		&session.ID,
		&session.Mode,
		&session.Route,
		&session.Protocol,
		&session.State,
		&session.Source,
		&session.Destination,
		&session.GuardEndpoint,
		&processJSON,
		&session.Method,
		&session.Host,
		&session.Path,
		&session.StatusCode,
		&session.RequestBytes,
		&session.ResponseBytes,
		&classificationJSON,
		&aiContentJSON,
		&session.LatencyMS,
		&startedAt,
		&updatedAt,
		&endedAt,
		&session.DurationMS,
		&session.Error,
	}
	destinations = append(destinations, extra...)
	if err := scanner.Scan(destinations...); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(processJSON), &session.Process); err != nil {
		return nil, fmt.Errorf("decode session process: %w", err)
	}
	var classification struct {
		TrafficClass      string   `json:"traffic_class,omitempty"`
		Confidence        string   `json:"confidence,omitempty"`
		Reason            string   `json:"reason,omitempty"`
		Evidence          []string `json:"evidence,omitempty"`
		LocalRoute        string   `json:"local_route,omitempty"`
		ChatSessionID     string   `json:"chat_session_id,omitempty"`
		CaptureSource     string   `json:"capture_source,omitempty"`
		SourceSessionID   string   `json:"source_session_id,omitempty"`
		ConversationTitle string   `json:"conversation_title,omitempty"`
		Workspace         string   `json:"workspace,omitempty"`
	}
	if classificationJSON != "" {
		if err := json.Unmarshal([]byte(classificationJSON), &classification); err != nil {
			return nil, fmt.Errorf("decode session classification: %w", err)
		}
	}
	session.TrafficClass = classification.TrafficClass
	session.ClassificationConfidence = classification.Confidence
	session.ClassificationReason = classification.Reason
	session.ClassificationEvidence = classification.Evidence
	session.LocalRoute = classification.LocalRoute
	session.ChatSessionID = classification.ChatSessionID
	session.CaptureSource = classification.CaptureSource
	session.SourceSessionID = classification.SourceSessionID
	session.ConversationTitle = classification.ConversationTitle
	session.Workspace = classification.Workspace
	if strings.TrimSpace(aiContentJSON) != "" && aiContentJSON != "{}" {
		var content AIContent
		if err := json.Unmarshal([]byte(aiContentJSON), &content); err != nil {
			return nil, fmt.Errorf("decode session ai content: %w", err)
		}
		session.AIContent = &content
	}
	var parseErr error
	session.StartedAt, parseErr = time.Parse(time.RFC3339Nano, startedAt)
	if parseErr != nil {
		return nil, fmt.Errorf("decode session start: %w", parseErr)
	}
	session.UpdatedAt, parseErr = time.Parse(time.RFC3339Nano, updatedAt)
	if parseErr != nil {
		return nil, fmt.Errorf("decode session update: %w", parseErr)
	}
	if endedAt.Valid {
		parsed, err := time.Parse(time.RFC3339Nano, endedAt.String)
		if err != nil {
			return nil, fmt.Errorf("decode session end: %w", err)
		}
		session.EndedAt = &parsed
	}
	normalizeSessionClassification(session)
	normalizeLegacyAIContent(session)
	normalizeCurrentAIRegexContent(session.AIContent)
	return session, nil
}

const (
	saveSessionBatchSize     = 32
	saveSessionArgumentCount = 23
	saveSessionInsertSQL     = `INSERT INTO sessions (
	id, mode, route, protocol, state, source, destination,
	guard_endpoint, process_json, method, host, path, status_code,
	request_bytes, response_bytes, classification_json, ai_content_json, latency_ms,
	started_at, updated_at, ended_at, duration_ms, error
) VALUES `
	saveSessionConflictSQL = `
ON CONFLICT(id) DO UPDATE SET
	mode=excluded.mode, route=excluded.route, protocol=excluded.protocol,
	state=excluded.state, source=excluded.source, destination=excluded.destination,
	guard_endpoint=excluded.guard_endpoint, process_json=excluded.process_json,
	method=excluded.method, host=excluded.host, path=excluded.path,
	status_code=excluded.status_code, request_bytes=excluded.request_bytes,
	response_bytes=excluded.response_bytes,
	classification_json=excluded.classification_json,
	ai_content_json=CASE
		WHEN json_valid(sessions.ai_content_json) AND json_valid(excluded.ai_content_json)
		THEN json_patch(sessions.ai_content_json, excluded.ai_content_json)
		ELSE excluded.ai_content_json
	END,
	latency_ms=excluded.latency_ms,
	started_at=excluded.started_at,
	updated_at=excluded.updated_at, ended_at=excluded.ended_at,
	duration_ms=excluded.duration_ms, error=excluded.error`
	saveSessionPlaceholderSQL = `(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
)

func saveSessionsSQL(rows int) string {
	if rows <= 0 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(len(saveSessionInsertSQL) + len(saveSessionConflictSQL) +
		rows*(len(saveSessionPlaceholderSQL)+2))
	builder.WriteString(saveSessionInsertSQL)
	for row := 0; row < rows; row++ {
		if row > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(saveSessionPlaceholderSQL)
	}
	builder.WriteString(saveSessionConflictSQL)
	return builder.String()
}

func prepareSessionForStorage(session *Session) (*Session, []any, error) {
	normalized := *session
	normalizeSessionClassification(&normalized)
	processJSON, err := json.Marshal(normalized.Process)
	if err != nil {
		return nil, nil, err
	}
	aiContentJSON := ""
	if normalized.AIContent != nil {
		encoded, err := json.Marshal(normalized.AIContent)
		if err != nil {
			return nil, nil, err
		}
		aiContentJSON = string(encoded)
	}
	classificationJSON, err := json.Marshal(struct {
		TrafficClass      string   `json:"traffic_class,omitempty"`
		Confidence        string   `json:"confidence,omitempty"`
		Reason            string   `json:"reason,omitempty"`
		Evidence          []string `json:"evidence,omitempty"`
		LocalRoute        string   `json:"local_route,omitempty"`
		ChatSessionID     string   `json:"chat_session_id,omitempty"`
		CaptureSource     string   `json:"capture_source,omitempty"`
		SourceSessionID   string   `json:"source_session_id,omitempty"`
		ConversationTitle string   `json:"conversation_title,omitempty"`
		Workspace         string   `json:"workspace,omitempty"`
	}{
		TrafficClass:      normalized.TrafficClass,
		Confidence:        normalized.ClassificationConfidence,
		Reason:            normalized.ClassificationReason,
		Evidence:          normalized.ClassificationEvidence,
		LocalRoute:        normalized.LocalRoute,
		ChatSessionID:     normalized.ChatSessionID,
		CaptureSource:     normalized.CaptureSource,
		SourceSessionID:   normalized.SourceSessionID,
		ConversationTitle: normalized.ConversationTitle,
		Workspace:         normalized.Workspace,
	})
	if err != nil {
		return nil, nil, err
	}
	var endedAt any
	if normalized.EndedAt != nil {
		endedAt = normalized.EndedAt.Format(time.RFC3339Nano)
	}
	arguments := []any{
		normalized.ID,
		normalized.Mode,
		normalized.Route,
		normalized.Protocol,
		normalized.State,
		normalized.Source,
		normalized.Destination,
		normalized.GuardEndpoint,
		string(processJSON),
		normalized.Method,
		normalized.Host,
		normalized.Path,
		normalized.StatusCode,
		normalized.RequestBytes,
		normalized.ResponseBytes,
		string(classificationJSON),
		aiContentJSON,
		normalized.LatencyMS,
		normalized.StartedAt.Format(time.RFC3339Nano),
		normalized.UpdatedAt.Format(time.RFC3339Nano),
		endedAt,
		normalized.DurationMS,
		normalized.Error,
	}
	return &normalized, arguments, nil
}

func (store *SQLiteDB) SaveSession(session *Session) error {
	if store == nil || session == nil {
		return nil
	}
	return store.SaveSessions([]*Session{session})
}

// SaveSessions commits one coalesced persistence batch in two compact
// transactions: all session rows in the main database, then their derived
// analytics facts. The old per-row path started two transactions for every
// session, which became a dominant idle CPU cost on network-wide capture.
func (store *SQLiteDB) SaveSessions(sessions []*Session) error {
	if store == nil || len(sessions) == 0 {
		return nil
	}
	store.saveMu.Lock()
	defer store.saveMu.Unlock()
	saved, err := store.saveSessionsMain(sessions)
	if err != nil {
		return err
	}
	if store.analytics != nil && len(saved) > 0 {
		if err := store.analytics.UpsertSessions(saved); err != nil {
			return fmt.Errorf("update session analytics batch: %w", err)
		}
		store.mu.Lock()
		err := store.clearAnalyticsReconcileNeeded(context.Background())
		store.mu.Unlock()
		if err != nil {
			return fmt.Errorf("clear analytics reconciliation marker: %w", err)
		}
	}
	return nil
}

func (store *SQLiteDB) saveSessionsMain(
	sessions []*Session,
) ([]*Session, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin session batch: %w", err)
	}
	defer transaction.Rollback()
	saved := make([]*Session, 0, len(sessions))
	for start := 0; start < len(sessions); start += saveSessionBatchSize {
		end := min(start+saveSessionBatchSize, len(sessions))
		arguments := make([]any, 0, (end-start)*saveSessionArgumentCount)
		rows := 0
		for _, session := range sessions[start:end] {
			if session == nil {
				continue
			}
			normalized, sessionArguments, prepareErr := prepareSessionForStorage(session)
			if prepareErr != nil {
				return nil, prepareErr
			}
			arguments = append(arguments, sessionArguments...)
			saved = append(saved, normalized)
			rows++
		}
		if rows == 0 {
			continue
		}
		if _, execErr := transaction.Exec(saveSessionsSQL(rows), arguments...); execErr != nil {
			return nil, fmt.Errorf("save session batch: %w", execErr)
		}
	}
	if store.analytics != nil {
		if err := markAnalyticsReconcileNeeded(transaction); err != nil {
			return nil, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return nil, fmt.Errorf("commit session batch: %w", err)
	}
	return saved, nil
}

func (store *SQLiteDB) DeleteSession(id string) error {
	if store == nil || strings.TrimSpace(id) == "" {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.deleteSessionQuery(
		context.Background(),
		`SELECT id FROM sessions WHERE id=?`,
		id,
	)
	return err
}

func (store *SQLiteDB) BackfillLocalConversationMetadata(
	id, sourceSessionID, title, workspace string,
) (bool, error) {
	if store == nil || strings.TrimSpace(id) == "" {
		return false, nil
	}
	metadata := map[string]string{
		"capture_source":    CaptureSourceLocalHistory,
		"source_session_id": canonicalCaptureSessionID(sourceSessionID),
	}
	if title = strings.TrimSpace(title); title != "" {
		metadata["conversation_title"] = title
	}
	if workspace = strings.TrimSpace(workspace); workspace != "" {
		metadata["workspace"] = workspace
	}
	patch, err := json.Marshal(metadata)
	if err != nil {
		return false, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	result, err := store.db.Exec(`
		UPDATE sessions
		SET classification_json=json_patch(
			CASE WHEN json_valid(classification_json) THEN classification_json ELSE '{}' END,
			?
		)
		WHERE id=? AND LOWER(mode)='local_history'`,
		patch,
		id,
	)
	if err != nil {
		return false, fmt.Errorf("backfill local conversation metadata: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

func (store *SQLiteDB) ClearClosed() (int64, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.deleteSessionQuery(
		context.Background(),
		`SELECT id FROM sessions WHERE state!='active'`,
	)
}

func (store *SQLiteDB) SaveProcessPolicy(policyID string, enabled bool) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO process_policies(policy_id, proxy_enabled, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(policy_id) DO UPDATE SET
		     proxy_enabled=excluded.proxy_enabled, updated_at=excluded.updated_at`,
		policyID,
		enabled,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("save process policy: %w", err)
	}
	return nil
}

func (store *SQLiteDB) LoadProcessPolicies() (map[string]bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(`SELECT policy_id, proxy_enabled FROM process_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]bool)
	for rows.Next() {
		var policyID string
		var enabled bool
		if err := rows.Scan(&policyID, &enabled); err != nil {
			return nil, err
		}
		result[policyID] = enabled
	}
	return result, rows.Err()
}

func (store *SQLiteDB) SaveDomainPolicy(pattern string, enabled bool) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO domain_policies(pattern, proxy_enabled, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(pattern) DO UPDATE SET
		     proxy_enabled=excluded.proxy_enabled, updated_at=excluded.updated_at`,
		pattern,
		enabled,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) DeleteDomainPolicy(pattern string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(`DELETE FROM domain_policies WHERE pattern=?`, pattern)
	return err
}

func (store *SQLiteDB) LoadDomainPolicies() (map[string]bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(`SELECT pattern, proxy_enabled FROM domain_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]bool)
	for rows.Next() {
		var pattern string
		var enabled bool
		if err := rows.Scan(&pattern, &enabled); err != nil {
			return nil, err
		}
		result[pattern] = enabled
	}
	return result, rows.Err()
}

func (store *SQLiteDB) SaveProcessObservation(policyID string, process ProcessInfo, lastSeen time.Time) error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	encoded, err := json.Marshal(process)
	if err != nil {
		return err
	}
	_, err = store.db.Exec(
		`INSERT INTO process_observations(policy_id, process_json, last_seen)
		 VALUES (?, ?, ?)
		 ON CONFLICT(policy_id) DO UPDATE SET
		     process_json=excluded.process_json, last_seen=excluded.last_seen`,
		policyID,
		string(encoded),
		lastSeen.Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadProcessObservations() (map[string]processObservation, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(`SELECT policy_id, process_json, last_seen FROM process_observations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]processObservation)
	for rows.Next() {
		var policyID, processJSON, lastSeen string
		if err := rows.Scan(&policyID, &processJSON, &lastSeen); err != nil {
			return nil, err
		}
		var process ProcessInfo
		if err := json.Unmarshal([]byte(processJSON), &process); err != nil {
			continue
		}
		parsed, _ := time.Parse(time.RFC3339Nano, lastSeen)
		result[policyID] = processObservation{Process: process, LastSeen: parsed}
	}
	return result, rows.Err()
}

func (store *SQLiteDB) ReplaceAssets(assets []AssetSummary, scannedAt time.Time) error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM asset_catalog`); err != nil {
		return err
	}
	for _, asset := range assets {
		asset.LocalSessions = nil
		payload, err := json.Marshal(asset)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO asset_catalog(id, payload, last_seen) VALUES(?, ?, ?)`,
			asset.ID,
			payload,
			asset.LastSeen.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(
		`INSERT INTO runtime_state(key, value, updated_at) VALUES ('asset_last_scan', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		scannedAt.UTC().Format(time.RFC3339Nano),
		scannedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	return transaction.Commit()
}

func (store *SQLiteDB) LoadAssets() ([]AssetSummary, time.Time, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(`SELECT payload FROM asset_catalog ORDER BY last_seen DESC`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var assets []AssetSummary
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, time.Time{}, err
		}
		var asset AssetSummary
		if err := json.Unmarshal(payload, &asset); err == nil {
			asset.LocalSessions = nil
			assets = append(assets, asset)
		}
	}
	var scannedAt time.Time
	var scanValue string
	if err := store.db.QueryRow(`SELECT value FROM runtime_state WHERE key='asset_last_scan'`).Scan(&scanValue); err == nil {
		scannedAt, _ = time.Parse(time.RFC3339Nano, scanValue)
	}
	return assets, scannedAt, rows.Err()
}

func (store *SQLiteDB) SaveAssetReport(coverage AssetCoverage, review []AssetReviewItem) error {
	if store == nil {
		return nil
	}
	payload, err := json.Marshal(struct {
		Coverage AssetCoverage     `json:"coverage"`
		Review   []AssetReviewItem `json:"review"`
	}{Coverage: coverage, Review: review})
	if err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at) VALUES ('asset_report', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		string(payload), now,
	)
	return err
}

func (store *SQLiteDB) LoadAssetReport() (AssetCoverage, []AssetReviewItem, error) {
	if store == nil {
		return AssetCoverage{Complete: false}, nil, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	if err := store.db.QueryRow(
		`SELECT value FROM runtime_state WHERE key='asset_report'`,
	).Scan(&value); errors.Is(err, sql.ErrNoRows) {
		return AssetCoverage{Complete: false}, nil, nil
	} else if err != nil {
		return AssetCoverage{}, nil, err
	}
	var payload struct {
		Coverage AssetCoverage     `json:"coverage"`
		Review   []AssetReviewItem `json:"review"`
	}
	if err := json.Unmarshal([]byte(value), &payload); err != nil {
		return AssetCoverage{}, nil, err
	}
	return payload.Coverage, payload.Review, nil
}

// saveProgramLastSeen checkpoints verified timestamps only. Live PIDs expire on restart.
func (store *SQLiteDB) saveProgramLastSeen(seen map[string]time.Time, at time.Time) error {
	payload, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err = store.db.Exec(`INSERT INTO runtime_state(key,value,updated_at) VALUES ('program_last_seen',?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, string(payload), at.Format(time.RFC3339Nano))
	return err
}

// loadProgramLastSeen leaves legacy observations unverified until the first live scan.
func (store *SQLiteDB) loadProgramLastSeen() (map[string]time.Time, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	err := store.db.QueryRow(`SELECT value FROM runtime_state WHERE key='program_last_seen'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var seen map[string]time.Time
	err = json.Unmarshal([]byte(value), &seen)
	return seen, err
}

func (store *SQLiteDB) SaveProxyEnabled(enabled bool) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at) VALUES ('proxy_enabled', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		fmt.Sprintf("%t", enabled),
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadProxyEnabled() (bool, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	err := store.db.QueryRow(`SELECT value FROM runtime_state WHERE key='proxy_enabled'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return value == "true", true, nil
}

func (store *SQLiteDB) SaveQUICDowngradeEnabled(enabled bool) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at)
		 VALUES ('quic_downgrade_enabled', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		     value=excluded.value, updated_at=excluded.updated_at`,
		fmt.Sprintf("%t", enabled),
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadQUICDowngradeEnabled() (bool, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	err := store.db.QueryRow(
		`SELECT value FROM runtime_state WHERE key='quic_downgrade_enabled'`,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return true, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return value == "true", true, nil
}

func (store *SQLiteDB) SaveNonAIBypassRules(
	rules []proxypolicy.NonAIBypassRule,
) error {
	encoded, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err = store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at)
		 VALUES ('non_ai_bypass_rules', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		     value=excluded.value, updated_at=excluded.updated_at`,
		string(encoded),
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadNonAIBypassRules() (
	[]proxypolicy.NonAIBypassRule,
	bool,
	error,
) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	err := store.db.QueryRow(
		`SELECT value FROM runtime_state WHERE key='non_ai_bypass_rules'`,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var rules []proxypolicy.NonAIBypassRule
	if err := json.Unmarshal([]byte(value), &rules); err != nil {
		return nil, false, err
	}
	normalized, err := proxypolicy.NormalizeNonAIBypassRules(rules)
	if err != nil {
		return nil, false, err
	}
	return normalized, true, nil
}

func (store *SQLiteDB) SaveExternalAccessPolicy(payload []byte, updatedAt time.Time) error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at)
		 VALUES ('external_access_policy', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		     value=excluded.value, updated_at=excluded.updated_at`,
		string(payload), updatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadExternalAccessPolicy() (proxypolicy.ExternalAccessPolicy, bool, error) {
	if store == nil {
		return proxypolicy.ExternalAccessPolicy{}, false, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var payload string
	err := store.db.QueryRow(
		`SELECT value FROM runtime_state WHERE key='external_access_policy'`,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return proxypolicy.ExternalAccessPolicy{}, false, nil
	}
	if err != nil {
		return proxypolicy.ExternalAccessPolicy{}, false, err
	}
	var policy proxypolicy.ExternalAccessPolicy
	if err := json.Unmarshal([]byte(payload), &policy); err != nil {
		return proxypolicy.ExternalAccessPolicy{}, false, err
	}
	normalized, err := proxypolicy.NormalizeExternalAccess(policy, time.Now().UTC())
	if err != nil {
		return proxypolicy.ExternalAccessPolicy{}, false, err
	}
	return normalized, true, nil
}

func (store *SQLiteDB) SaveExternalAccessPolicyOrigin(source, revision string) error {
	if store == nil {
		return nil
	}
	payload, err := json.Marshal(struct {
		Source   string `json:"source"`
		Revision string `json:"revision,omitempty"`
	}{Source: source, Revision: revision})
	if err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err = store.db.Exec(
		`INSERT INTO runtime_state(key, value, updated_at)
		 VALUES ('external_access_policy_origin', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		     value=excluded.value, updated_at=excluded.updated_at`,
		string(payload), time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (store *SQLiteDB) LoadExternalAccessPolicyOrigin() (string, string, bool, error) {
	if store == nil {
		return "", "", false, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var payload string
	err := store.db.QueryRow(
		`SELECT value FROM runtime_state WHERE key='external_access_policy_origin'`,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	var meta struct {
		Source   string `json:"source"`
		Revision string `json:"revision"`
	}
	if err := json.Unmarshal([]byte(payload), &meta); err != nil {
		return "", "", false, err
	}
	if meta.Source != "platform" && meta.Source != "local" {
		return "", "", false, fmt.Errorf("invalid external access policy origin %q", meta.Source)
	}
	return meta.Source, meta.Revision, true, nil
}

func (store *SQLiteDB) ClearExternalAccessPolicy() error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	_, err := store.db.Exec(
		`DELETE FROM runtime_state WHERE key IN ('external_access_policy', 'external_access_policy_origin')`,
	)
	return err
}

func (store *SQLiteDB) FileBytes() (int64, error) {
	var total int64
	for _, path := range []string{store.path, store.path + "-wal"} {
		info, err := os.Stat(path)
		if err == nil {
			total += info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			return total, err
		}
	}
	if store.analytics != nil {
		analyticsBytes, err := store.analytics.FileBytes()
		if err != nil {
			return total, err
		}
		total += analyticsBytes
	}
	return total, nil
}

func (store *SQLiteDB) Maintain(ctx context.Context) (MaintenanceResult, error) {
	result := MaintenanceResult{BackupPath: store.backupPath}
	store.mu.Lock()
	defer store.mu.Unlock()
	before, err := store.fileBytesLocked()
	if err != nil {
		return result, err
	}
	result.BeforeBytes = before
	now := time.Now().UTC()
	changed := false
	reconciled, err := store.reconcileAnalyticsLocked(ctx)
	if err != nil {
		return result, fmt.Errorf("reconcile session analytics: %w", err)
	}
	changed = changed || reconciled > 0
	if store.analytics != nil {
		analyticsChanged, pruneErr := store.analytics.prune(ctx, now)
		if pruneErr != nil {
			return result, pruneErr
		}
		changed = changed || analyticsChanged
	}
	cutoff := now.Add(-store.retention).Format(time.RFC3339Nano)
	removed, err := store.deleteSessionQuery(
		ctx,
		`SELECT id FROM sessions
		 WHERE state!='active' AND julianday(updated_at) < julianday(?)`,
		cutoff,
	)
	if err != nil {
		return result, fmt.Errorf("clean expired sessions: %w", err)
	}
	result.DeletedSessions += removed
	changed = changed || removed > 0

	if store.retain > 0 {
		removed, err = store.deleteSessionQuery(
			ctx,
			`SELECT id FROM sessions
			 WHERE state!='active' AND id NOT IN (
			     SELECT id FROM sessions WHERE state!='active'
			     ORDER BY julianday(updated_at) DESC LIMIT ?
			 )`,
			store.retain,
		)
		if err != nil {
			return result, fmt.Errorf("clean old sessions: %w", err)
		}
		result.DeletedSessions += removed
		changed = changed || removed > 0
	}

	observationCutoff := time.Now().UTC().Add(-store.retention).Format(time.RFC3339Nano)
	observations, _ := store.db.ExecContext(
		ctx, `DELETE FROM process_observations WHERE julianday(last_seen) < julianday(?)`, observationCutoff,
	)
	if observations != nil {
		if removed, err := observations.RowsAffected(); err == nil && removed > 0 {
			changed = true
		}
	}
	// The complete AI message ledger is durable historical content too. Refresh
	// LastSeenAt whenever a message is observed, so retaining an old message in
	// a still-active conversation does not make it expire while current, while
	// an abandoned conversation cannot keep content forever.
	for _, cleanup := range []struct {
		statement       string
		conversationLog bool
	}{
		{
			statement: `DELETE FROM ai_conversation_messages
			 WHERE julianday(last_seen_at) < julianday(?)`,
			conversationLog: true,
		},
		{
			statement: `DELETE FROM ai_audit_watermarks
			 WHERE julianday(updated_at) < julianday(?)`,
		},
		{
			statement: `DELETE FROM local_conversation_state
			 WHERE julianday(updated_at) < julianday(?)`,
		},
	} {
		deleted, deleteErr := store.db.ExecContext(ctx, cleanup.statement, cutoff)
		if deleteErr != nil {
			return result, fmt.Errorf("clean expired sqlite history: %w", deleteErr)
		}
		removed, _ := deleted.RowsAffected()
		if removed > 0 {
			changed = true
			if cleanup.conversationLog {
				result.DeletedMessages += removed
			}
		}
	}

	if changed || before > store.maxBytes {
		if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return result, err
		}
		if err := store.compactLocked(ctx); err != nil {
			return result, fmt.Errorf("compact sqlite: %w", err)
		}
		if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return result, fmt.Errorf("truncate sqlite after compaction: %w", err)
		}
	}
	current, err := store.fileBytesLocked()
	if err != nil {
		return result, err
	}
	// MaxBytes is the combined primary-database, WAL and analytics threshold.
	// Cleanup starts only after that threshold is exceeded rather than
	// sacrificing recent history early to reserve room for other files.
	targetBytes := max(int64(1), store.maxBytes)
	current, err = store.fileBytesLocked()
	if err != nil {
		return result, err
	}
	// Active sessions and live configuration are never discarded. A pressure
	// pass removes at most the oldest fifth of each eligible data class. If
	// the file remains over budget, later classes can also make their bounded
	// contribution in this pass; the next maintenance cycle continues from the
	// newly oldest data instead of looping and deleting an arbitrary multiple.
	if current > targetBytes {
		var closed int
		if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE state!='active'`).Scan(&closed); err != nil {
			return result, err
		}
		limit := capacityCleanupBatch(int64(closed))
		if limit > 0 {
			removed, err := store.deleteSessionQuery(
				ctx,
				`SELECT id FROM sessions WHERE state!='active'
				 ORDER BY julianday(updated_at) ASC LIMIT ?`,
				limit,
			)
			if err != nil {
				return result, fmt.Errorf("enforce sqlite capacity: %w", err)
			}
			result.DeletedSessions += removed
			if removed > 0 {
				if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
					return result, err
				}
				if err := store.compactLocked(ctx); err != nil {
					return result, fmt.Errorf("compact sqlite after capacity cleanup: %w", err)
				}
				if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
					return result, fmt.Errorf("truncate sqlite after capacity cleanup: %w", err)
				}
				current, err = store.fileBytesLocked()
				if err != nil {
					return result, err
				}
			}
		}
	}
	// Active sessions and live configuration are valuable, but a large
	// normalized transcript must not make the database permanently exceed its
	// quota. Preserve session identity, status and compact security matches;
	// remove only the oldest bulk previews/structures and mark them truncated.
	if current > targetBytes {
		trimmed, trimErr := store.trimOldestSessionContentLocked(ctx)
		if trimErr != nil {
			return result, trimErr
		}
		result.TrimmedSessions += trimmed
		if trimmed > 0 {
			if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				return result, err
			}
			if err := store.compactLocked(ctx); err != nil {
				return result, fmt.Errorf("compact sqlite after content cleanup: %w", err)
			}
			if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				return result, fmt.Errorf("truncate sqlite after content cleanup: %w", err)
			}
			current, err = store.fileBytesLocked()
			if err != nil {
				return result, err
			}
		}
	}
	// The AI message ledger can be much larger than the session rows that refer
	// to it. Remove its oldest complete messages in bounded batches when it is
	// what keeps SQLite above the shared capacity threshold. Invalidating the
	// small derived watermarks forces any future replay of a still-used
	// conversation to be classified and reported again from complete content.
	if current > targetBytes {
		removed, removeErr := store.deleteOldestConversationMessagesLocked(ctx)
		if removeErr != nil {
			return result, fmt.Errorf("enforce sqlite history capacity: %w", removeErr)
		}
		result.DeletedMessages += removed
		if removed > 0 {
			if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				return result, err
			}
			if err := store.compactLocked(ctx); err != nil {
				return result, fmt.Errorf("compact sqlite after message cleanup: %w", err)
			}
			if _, err := store.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				return result, fmt.Errorf("truncate sqlite after message cleanup: %w", err)
			}
			current, err = store.fileBytesLocked()
			if err != nil {
				return result, err
			}
		}
	}
	if store.analytics != nil {
		primaryBytes, sizeErr := fileBytes([]string{store.path, store.path + "-wal"})
		if sizeErr != nil {
			return result, sizeErr
		}
		analyticsBudget := max(int64(0), targetBytes-primaryBytes)
		if _, _, err := store.analytics.trimCapacity(ctx, analyticsBudget); err != nil {
			return result, err
		}
		current, err = store.fileBytesLocked()
		if err != nil {
			return result, err
		}
	}
	// Older releases retained a full backup beside the live databases. Remove
	// that legacy copy after a successful bounded cleanup; the SQLite
	// transaction and WAL remain the consistency mechanism.
	if err := os.Remove(store.backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("remove completed sqlite backup: %w", err)
	}
	result.BackupPath = ""
	after, err := store.fileBytesLocked()
	if err != nil {
		return result, err
	}
	result.AfterBytes = after
	return result, nil
}

func (store *SQLiteDB) deleteOldestConversationMessagesLocked(
	ctx context.Context,
) (int64, error) {
	var total int64
	if err := store.db.QueryRowContext(
		ctx, `SELECT COUNT(*) FROM ai_conversation_messages`,
	).Scan(&total); err != nil {
		return 0, err
	}
	limit := capacityCleanupBatch(total)
	if limit == 0 {
		return 0, nil
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT rowid
		  FROM ai_conversation_messages
		 ORDER BY julianday(last_seen_at) ASC, rowid ASC
		 LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	rowIDs := make([]int64, 0, limit)
	for rows.Next() {
		var rowID int64
		if err := rows.Scan(&rowID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		rowIDs = append(rowIDs, rowID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(rowIDs) == 0 {
		return 0, nil
	}
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	statement, err := transaction.PrepareContext(
		ctx, `DELETE FROM ai_conversation_messages WHERE rowid=?`,
	)
	if err != nil {
		return 0, err
	}
	var deleted int64
	for _, rowID := range rowIDs {
		result, deleteErr := statement.ExecContext(ctx, rowID)
		if deleteErr != nil {
			_ = statement.Close()
			return 0, deleteErr
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := statement.Close(); err != nil {
		return 0, err
	}
	if _, err := transaction.ExecContext(ctx, `DELETE FROM ai_audit_watermarks`); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (store *SQLiteDB) trimOldestSessionContentLocked(
	ctx context.Context,
) (int64, error) {
	const eligible = `(json_valid(ai_content_json) AND (
			COALESCE(json_extract(ai_content_json, '$.request_preview'), '')<>'' OR
			COALESCE(json_extract(ai_content_json, '$.response_preview'), '')<>'' OR
			json_type(ai_content_json, '$.request_structure') IS NOT NULL OR
			json_type(ai_content_json, '$.response_structure') IS NOT NULL
		)) OR (NOT json_valid(ai_content_json) AND length(ai_content_json)>512)`
	var total int64
	if err := store.db.QueryRowContext(
		ctx, `SELECT COUNT(*) FROM sessions WHERE `+eligible,
	).Scan(&total); err != nil {
		return 0, fmt.Errorf("count session content to trim: %w", err)
	}
	limit := capacityCleanupBatch(total)
	if limit == 0 {
		return 0, nil
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, length(ai_content_json)
		FROM sessions
		WHERE `+eligible+`
		ORDER BY julianday(updated_at) ASC, id ASC
		LIMIT ?`, limit)
	if err != nil {
		return 0, fmt.Errorf("select session content to trim: %w", err)
	}
	type candidate struct {
		id     string
		length int64
	}
	candidates := make([]candidate, 0, limit)
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.length); err != nil {
			_ = rows.Close()
			return 0, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	statement, err := transaction.PrepareContext(ctx, `
		UPDATE sessions
		SET ai_content_json = CASE
			WHEN json_valid(ai_content_json) THEN json_patch(
				json_remove(
					ai_content_json,
					'$.request_preview',
					'$.response_preview',
					'$.request_structure',
					'$.response_structure'
				),
				'{"truncated":true}'
			)
			ELSE '{"truncated":true}'
		END
		WHERE id=?`)
	if err != nil {
		return 0, err
	}
	var trimmed int64
	for _, item := range candidates {
		result, updateErr := statement.ExecContext(ctx, item.id)
		if updateErr != nil {
			_ = statement.Close()
			return 0, updateErr
		}
		count, _ := result.RowsAffected()
		trimmed += count
	}
	if err := statement.Close(); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return trimmed, nil
}

func capacityCleanupBatch(total int64) int64 {
	if total <= 0 {
		return 0
	}
	return max(int64(1), (total+storagepolicy.CleanupDivisor-1)/
		storagepolicy.CleanupDivisor)
}

// compactLocked releases free pages without creating a second database copy
// when incremental auto-vacuum is available. Databases from older releases
// retain the one-time full compaction fallback until their next maintenance
// has migrated them.
func (store *SQLiteDB) compactLocked(ctx context.Context) error {
	var mode int
	if err := store.db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	if mode == 2 {
		// PRAGMA incremental_vacuum is row-producing. Drain the result set
		// explicitly so the SQLite driver completes every truncation step
		// before the following WAL checkpoint.
		rows, err := store.db.QueryContext(context.WithoutCancel(ctx), `PRAGMA incremental_vacuum`)
		if err != nil {
			return err
		}
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		return rows.Close()
	}
	_, err := store.db.ExecContext(context.WithoutCancel(ctx), `VACUUM`)
	return err
}

// deleteSessionQuery selects session IDs first and removes exactly those rows
// from the primary and analytics stores. This keeps manual retention and
// capacity cleanup consistent with the session list without adding a
// dashboard-time table scan.
func (store *SQLiteDB) deleteSessionQuery(
	ctx context.Context,
	selectQuery string,
	arguments ...any,
) (int64, error) {
	rows, err := store.db.QueryContext(ctx, selectQuery, arguments...)
	if err != nil {
		return 0, err
	}
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(sessionIDs) == 0 {
		return 0, nil
	}
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	statement, err := transaction.PrepareContext(ctx, `DELETE FROM sessions WHERE id=?`)
	if err != nil {
		return 0, err
	}
	var deleted int64
	for _, sessionID := range sessionIDs {
		result, deleteErr := statement.ExecContext(ctx, sessionID)
		if deleteErr != nil {
			_ = statement.Close()
			return 0, deleteErr
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := statement.Close(); err != nil {
		return 0, err
	}
	if store.analytics != nil {
		if err := markAnalyticsReconcileNeeded(transaction); err != nil {
			return 0, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	if store.analytics != nil {
		if err := store.analytics.removeSessions(sessionIDs); err != nil {
			return deleted, err
		}
		if err := store.clearAnalyticsReconcileNeeded(ctx); err != nil {
			return deleted, fmt.Errorf("clear analytics reconciliation marker: %w", err)
		}
	}
	return deleted, nil
}

const analyticsReconcileMarker = "analytics_reconcile_needed"

func markAnalyticsReconcileNeeded(transaction *sql.Tx) error {
	if transaction == nil {
		return nil
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES(?, 'required')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`, analyticsReconcileMarker); err != nil {
		return fmt.Errorf("mark session analytics reconciliation: %w", err)
	}
	return nil
}

func (store *SQLiteDB) analyticsReconcileNeededLocked(ctx context.Context) (bool, error) {
	if store == nil || store.db == nil {
		return false, nil
	}
	var value string
	err := store.db.QueryRowContext(
		ctx,
		`SELECT value FROM migration_state WHERE key=?`,
		analyticsReconcileMarker,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read session analytics reconciliation marker: %w", err)
	}
	return value != "", nil
}

func (store *SQLiteDB) clearAnalyticsReconcileNeeded(ctx context.Context) error {
	if store == nil || store.db == nil {
		return nil
	}
	if _, err := store.db.ExecContext(
		ctx,
		`DELETE FROM migration_state WHERE key=?`,
		analyticsReconcileMarker,
	); err != nil {
		return err
	}
	return nil
}

// reconcileAnalyticsLocked repairs an upgrade or an interrupted
// cross-database update, then clears the durable primary-side marker only
// after the derived store committed successfully. The caller holds store.mu.
func (store *SQLiteDB) reconcileAnalyticsLocked(ctx context.Context) (int, error) {
	if store == nil || store.analytics == nil {
		return 0, nil
	}
	needed, err := store.analyticsReconcileNeededLocked(ctx)
	if err != nil {
		return 0, err
	}
	reconciled, err := store.analytics.reconcileSessions(
		ctx, store.db, time.Now().UTC(), needed,
	)
	if err != nil {
		return 0, err
	}
	if needed {
		if err := store.clearAnalyticsReconcileNeeded(ctx); err != nil {
			return reconciled, fmt.Errorf("clear analytics reconciliation marker: %w", err)
		}
	}
	return reconciled, nil
}

func (store *SQLiteDB) RunMaintenance(ctx context.Context, interval time.Duration, report func(MaintenanceResult, error)) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	run := func() {
		if ctx.Err() != nil {
			return
		}
		result, err := store.Maintain(ctx)
		if report != nil && (err != nil ||
			result.BeforeBytes != result.AfterBytes ||
			result.DeletedSessions > 0 ||
			result.TrimmedSessions > 0) {
			report(result, err)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func (store *SQLiteDB) fileBytesLocked() (int64, error) {
	paths := []string{store.path, store.path + "-wal"}
	if store.analytics != nil {
		paths = append(paths, store.analytics.path, store.analytics.path+"-wal")
	}
	return fileBytes(paths)
}

func (store *SQLiteDB) Close() error {
	if store == nil || store.db == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var err error
	if store.readDB != nil {
		err = store.readDB.Close()
	}
	if closeErr := store.db.Close(); err == nil {
		err = closeErr
	}
	if store.analytics != nil {
		if analyticsErr := store.analytics.Close(); err == nil {
			err = analyticsErr
		}
	}
	return err
}

func quoteSQLiteString(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}
