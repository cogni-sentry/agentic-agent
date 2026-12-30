package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/storagepolicy"

	_ "modernc.org/sqlite"
)

const (
	DefaultRetention              = 7 * 24 * time.Hour
	DefaultDatabaseMaxBytes       = storagepolicy.SQLiteBytes
	DefaultDatabaseRetainSessions = 0
	DefaultAnalyticsWindow        = 24 * time.Hour

	resourceBucketSize = 15 * time.Minute
	resourceSampleGap  = 15 * time.Second
)

type SQLiteOptions struct {
	MaxBytes       int64
	Retention      time.Duration
	RetainSessions int
	AnalyticsPath  string
}

// AnalyticsSnapshot contains only data read from the dedicated analytics
// database. Its query path never reads the session, policy or asset tables.
type AnalyticsSnapshot struct {
	GeneratedAt time.Time         `json:"generated_at"`
	WindowHours int               `json:"window_hours"`
	Traffic     TrafficAnalytics  `json:"traffic"`
	Resources   ResourceAnalytics `json:"resources"`
	Assets      AIAssetAnalytics  `json:"assets"`
}

type TrafficAnalytics struct {
	Sessions         int64               `json:"sessions"`
	AISessions       int64               `json:"ai_sessions"`
	NonAISessions    int64               `json:"non_ai_sessions"`
	ActiveSessions   int64               `json:"active_sessions"`
	Bytes            int64               `json:"bytes"`
	AIBytes          int64               `json:"ai_bytes"`
	RetainedSessions int64               `json:"retained_sessions"`
	RetainedAI       int64               `json:"retained_ai_sessions"`
	RetainedNonAI    int64               `json:"retained_non_ai_sessions"`
	Series           []TrafficTimeBucket `json:"series"`
	Flows            []TrafficFlow       `json:"flows"`
}

// TrafficFlow is an incremental analytics row used by the terminal traffic
// Sankey. Every session in the reported window contributes to exactly one
// route so grouping in the UI can fold tails without losing traffic volume.
type TrafficFlow struct {
	App          string `json:"app"`
	AppKey       string `json:"app_key"`
	Route        string `json:"route"`
	Target       string `json:"target"`
	TargetKey    string `json:"target_key"`
	Kind         string `json:"kind"`
	TrafficClass string `json:"traffic_class"`
	Sessions     int64  `json:"sessions"`
	Active       int64  `json:"active_sessions"`
	Bytes        int64  `json:"bytes"`
}

type TrafficTimeBucket struct {
	Start   time.Time `json:"start"`
	AI      int64     `json:"ai"`
	NonAI   int64     `json:"non_ai"`
	Bytes   int64     `json:"bytes"`
	AIBytes int64     `json:"ai_bytes"`
}

type ResourceAnalytics struct {
	BucketSeconds int                  `json:"bucket_seconds"`
	Series        []ResourceTimeBucket `json:"series"`
}

type ResourceTimeBucket struct {
	Start            time.Time `json:"start"`
	CPUPercent       float64   `json:"cpu_percent"`
	MemoryBytes      uint64    `json:"memory_bytes"`
	MemoryTotalBytes uint64    `json:"memory_total_bytes"`
	DiskUsedBytes    uint64    `json:"disk_used_bytes"`
	DiskTotalBytes   uint64    `json:"disk_total_bytes"`
	DiskPercent      float64   `json:"disk_percent"`
	Samples          int       `json:"samples"`
}

type AIAssetAnalytics struct {
	CapturedAt time.Time        `json:"captured_at,omitempty"`
	Total      int              `json:"total"`
	Agents     int              `json:"agents"`
	MCP        int              `json:"mcp"`
	Skills     int              `json:"skills"`
	Services   int              `json:"services"`
	Other      int              `json:"other"`
	Running    int              `json:"running"`
	Protected  int              `json:"protected"`
	Risky      int              `json:"risky"`
	Kinds      []AnalyticsCount `json:"kinds"`
}

type AnalyticsCount struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

type AnalyticsDB struct {
	db        *sql.DB
	readDB    *sql.DB
	path      string
	maxBytes  int64
	retention time.Duration
	mu        sync.Mutex
}

func openAnalytics(path string, options SQLiteOptions) (*AnalyticsDB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("analytics database path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("create analytics directory: %w", err)
	}
	database, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("open analytics sqlite: %w", err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	maxBytes := options.MaxBytes
	if maxBytes <= 0 || maxBytes > DefaultDatabaseMaxBytes {
		maxBytes = DefaultDatabaseMaxBytes
	}
	retention := options.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}
	store := &AnalyticsDB{
		db: database, path: absolute, maxBytes: maxBytes, retention: retention,
	}
	if err := store.initialize(); err != nil {
		_ = database.Close()
		return nil, err
	}
	readOnly, err := sql.Open(
		"sqlite",
		"file:"+absolute+"?mode=ro&_pragma=busy_timeout(5000)",
	)
	if err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("open analytics reader: %w", err)
	}
	readOnly.SetMaxOpenConns(4)
	readOnly.SetMaxIdleConns(4)
	store.readDB = readOnly
	return store, nil
}

func (store *AnalyticsDB) readDatabase() *sql.DB {
	if store == nil {
		return nil
	}
	if store.readDB != nil {
		return store.readDB
	}
	return store.db
}

func (store *AnalyticsDB) initialize() error {
	statements := []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA synchronous=NORMAL`,
		`PRAGMA busy_timeout=5000`,
		`CREATE TABLE IF NOT EXISTS traffic_hourly (
			bucket_start INTEGER NOT NULL,
			traffic_class TEXT NOT NULL,
			sessions INTEGER NOT NULL DEFAULT 0,
			active_sessions INTEGER NOT NULL DEFAULT 0,
			bytes INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(bucket_start, traffic_class)
		)`,
		`CREATE TABLE IF NOT EXISTS session_facts (
			session_id TEXT PRIMARY KEY,
			bucket_start INTEGER NOT NULL,
			traffic_class TEXT NOT NULL,
			active INTEGER NOT NULL DEFAULT 0,
			bytes INTEGER NOT NULL DEFAULT 0,
			app_key TEXT NOT NULL DEFAULT '',
			app_label TEXT NOT NULL DEFAULT '',
			route TEXT NOT NULL DEFAULT '',
			target_key TEXT NOT NULL DEFAULT '',
			target_label TEXT NOT NULL DEFAULT '',
			target_kind TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS session_facts_bucket ON session_facts(bucket_start)`,
		// Session facts are high-cardinality. Keep their dashboard grouping
		// incrementally so opening the UI never has to GROUP BY the complete
		// retained history on every poll.
		`CREATE TABLE IF NOT EXISTS traffic_flow_totals (
			app_key TEXT NOT NULL,
			app_label TEXT NOT NULL,
			route TEXT NOT NULL,
			target_key TEXT NOT NULL,
			target_label TEXT NOT NULL,
			target_kind TEXT NOT NULL,
			traffic_class TEXT NOT NULL,
			sessions INTEGER NOT NULL DEFAULT 0,
			active_sessions INTEGER NOT NULL DEFAULT 0,
			bytes INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (
				app_key, app_label, route, target_key, target_label,
				target_kind, traffic_class
			)
		)`,
		`CREATE TRIGGER IF NOT EXISTS session_facts_insert_flow
		 AFTER INSERT ON session_facts
		 BEGIN
			INSERT INTO traffic_flow_totals(
				app_key, app_label, route, target_key, target_label,
				target_kind, traffic_class, sessions, active_sessions, bytes
			) VALUES (
				NEW.app_key, NEW.app_label, NEW.route, NEW.target_key, NEW.target_label,
				NEW.target_kind, NEW.traffic_class, 1, NEW.active, NEW.bytes
			)
			ON CONFLICT(
				app_key, app_label, route, target_key, target_label,
				target_kind, traffic_class
			) DO UPDATE SET
				sessions = sessions + 1,
				active_sessions = active_sessions + excluded.active_sessions,
				bytes = bytes + excluded.bytes;
		 END`,
		`CREATE TRIGGER IF NOT EXISTS session_facts_delete_flow
		 AFTER DELETE ON session_facts
		 BEGIN
			UPDATE traffic_flow_totals SET
				sessions = sessions - 1,
				active_sessions = active_sessions - OLD.active,
				bytes = bytes - OLD.bytes
			WHERE app_key=OLD.app_key AND app_label=OLD.app_label
			  AND route=OLD.route AND target_key=OLD.target_key
			  AND target_label=OLD.target_label AND target_kind=OLD.target_kind
			  AND traffic_class=OLD.traffic_class;
			DELETE FROM traffic_flow_totals
			WHERE sessions=0 AND app_key=OLD.app_key AND app_label=OLD.app_label
			  AND route=OLD.route AND target_key=OLD.target_key
			  AND target_label=OLD.target_label AND target_kind=OLD.target_kind
			  AND traffic_class=OLD.traffic_class;
		 END`,
		`CREATE TRIGGER IF NOT EXISTS session_facts_update_flow
		 AFTER UPDATE ON session_facts
		 BEGIN
			UPDATE traffic_flow_totals SET
				sessions = sessions - 1,
				active_sessions = active_sessions - OLD.active,
				bytes = bytes - OLD.bytes
			WHERE app_key=OLD.app_key AND app_label=OLD.app_label
			  AND route=OLD.route AND target_key=OLD.target_key
			  AND target_label=OLD.target_label AND target_kind=OLD.target_kind
			  AND traffic_class=OLD.traffic_class;
			DELETE FROM traffic_flow_totals
			WHERE sessions=0 AND app_key=OLD.app_key AND app_label=OLD.app_label
			  AND route=OLD.route AND target_key=OLD.target_key
			  AND target_label=OLD.target_label AND target_kind=OLD.target_kind
			  AND traffic_class=OLD.traffic_class;
			INSERT INTO traffic_flow_totals(
				app_key, app_label, route, target_key, target_label,
				target_kind, traffic_class, sessions, active_sessions, bytes
			) VALUES (
				NEW.app_key, NEW.app_label, NEW.route, NEW.target_key, NEW.target_label,
				NEW.target_kind, NEW.traffic_class, 1, NEW.active, NEW.bytes
			)
			ON CONFLICT(
				app_key, app_label, route, target_key, target_label,
				target_kind, traffic_class
			) DO UPDATE SET
				sessions = sessions + 1,
				active_sessions = active_sessions + excluded.active_sessions,
				bytes = bytes + excluded.bytes;
		 END`,
		`CREATE TABLE IF NOT EXISTS resource_buckets (
			bucket_start INTEGER PRIMARY KEY,
			samples INTEGER NOT NULL,
			cpu_sum REAL NOT NULL,
			cpu_max REAL NOT NULL,
			memory_sum REAL NOT NULL,
			memory_max INTEGER NOT NULL,
			memory_total INTEGER NOT NULL DEFAULT 0,
			disk_used_max INTEGER NOT NULL,
			disk_total INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS resource_state (
			id INTEGER PRIMARY KEY CHECK(id=1),
			sampled_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS asset_state (
			id INTEGER PRIMARY KEY CHECK(id=1),
			captured_at INTEGER NOT NULL,
			total INTEGER NOT NULL,
			agents INTEGER NOT NULL,
			mcp INTEGER NOT NULL,
			skills INTEGER NOT NULL,
			services INTEGER NOT NULL,
			other INTEGER NOT NULL,
			running INTEGER NOT NULL,
			protected INTEGER NOT NULL,
			risky INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS asset_kinds (
			kind TEXT PRIMARY KEY,
			count INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS migration_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := store.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize analytics sqlite: %w", err)
		}
	}
	if err := store.ensureSessionFactColumns(); err != nil {
		return err
	}
	if err := store.migrateProductDiskMetric(); err != nil {
		return err
	}
	if err := store.initializeTrafficFlowTotals(); err != nil {
		return err
	}
	for _, path := range []string{store.path, store.path + "-wal", store.path + "-shm"} {
		if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secure analytics sqlite file %s: %w", path, err)
		}
	}
	return nil
}

// initializeTrafficFlowTotals establishes the aggregate once for databases
// created before it existed. Triggers maintain it from then on, including
// migrations and retention deletes that update session_facts directly.
func (store *AnalyticsDB) initializeTrafficFlowTotals() error {
	var migrated string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key='traffic_flow_totals_v1'`,
	).Scan(&migrated)
	if err == nil && migrated == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read traffic flow aggregate migration: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin traffic flow aggregate migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM traffic_flow_totals`); err != nil {
		return fmt.Errorf("reset traffic flow aggregate: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO traffic_flow_totals(
			app_key, app_label, route, target_key, target_label,
			target_kind, traffic_class, sessions, active_sessions, bytes
		)
		SELECT app_key, app_label, route, target_key, target_label,
		       target_kind, traffic_class, COUNT(*), COALESCE(SUM(active), 0),
		       COALESCE(SUM(bytes), 0)
		FROM session_facts
		GROUP BY app_key, app_label, route, target_key, target_label,
		         target_kind, traffic_class
	`); err != nil {
		return fmt.Errorf("build traffic flow aggregate: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('traffic_flow_totals_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("record traffic flow aggregate migration: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit traffic flow aggregate migration: %w", err)
	}
	return nil
}

// Older releases recorded whole-volume capacity in resource_buckets. Those
// values are not terminal usage and cannot be converted safely, so invalidate
// that historical series once and start a clean product-data timeline.
func (store *AnalyticsDB) migrateProductDiskMetric() error {
	var migrated string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key='resource_product_disk_v1'`,
	).Scan(&migrated)
	if err == nil && migrated == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read resource disk migration state: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin resource disk migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM resource_buckets`); err != nil {
		return fmt.Errorf("clear legacy host disk resource buckets: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM resource_state`); err != nil {
		return fmt.Errorf("clear legacy resource sampler state: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('resource_product_disk_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("save resource disk migration state: %w", err)
	}
	return transaction.Commit()
}

// migrateBinaryTrafficClassification removes the historical ambiguous class
// from the dedicated analytics database. Traffic that did not match a known
// model message schema is non-AI. Hourly deltas are regrouped before the
// legacy rows are deleted so totals and active counts remain exact.
func (store *AnalyticsDB) migrateBinaryTrafficClassification() error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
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
		return fmt.Errorf("begin binary traffic analytics migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`
		UPDATE session_facts SET traffic_class = CASE
			WHEN LOWER(TRIM(traffic_class))='ai' THEN 'ai'
			ELSE 'non_ai'
		END
	`); err != nil {
		return fmt.Errorf("normalize session analytics traffic class: %w", err)
	}
	if _, err := transaction.Exec(`DROP TABLE IF EXISTS temp.traffic_hourly_binary`); err != nil {
		return fmt.Errorf("reset temporary binary traffic table: %w", err)
	}
	if _, err := transaction.Exec(`
		CREATE TEMP TABLE traffic_hourly_binary AS
		SELECT bucket_start,
		       CASE WHEN LOWER(TRIM(traffic_class))='ai' THEN 'ai' ELSE 'non_ai' END AS traffic_class,
		       SUM(sessions) AS sessions,
		       SUM(active_sessions) AS active_sessions,
		       SUM(bytes) AS bytes
		FROM traffic_hourly
		GROUP BY bucket_start,
		         CASE WHEN LOWER(TRIM(traffic_class))='ai' THEN 'ai' ELSE 'non_ai' END
	`); err != nil {
		return fmt.Errorf("group binary traffic rollups: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM traffic_hourly`); err != nil {
		return fmt.Errorf("clear legacy traffic rollups: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO traffic_hourly(
			bucket_start, traffic_class, sessions, active_sessions, bytes
		)
		SELECT bucket_start, traffic_class, sessions, active_sessions, bytes
		FROM temp.traffic_hourly_binary
	`); err != nil {
		return fmt.Errorf("restore binary traffic rollups: %w", err)
	}
	if _, err := transaction.Exec(`DROP TABLE temp.traffic_hourly_binary`); err != nil {
		return fmt.Errorf("drop temporary binary traffic table: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('binary_traffic_class_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("save binary traffic migration state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit binary traffic analytics migration: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) ensureSessionFactColumns() error {
	rows, err := store.db.Query(`PRAGMA table_info(session_facts)`)
	if err != nil {
		return fmt.Errorf("inspect session analytics schema: %w", err)
	}
	existing := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		existing[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name, definition := range map[string]string{
		"app_key":      "TEXT NOT NULL DEFAULT ''",
		"app_label":    "TEXT NOT NULL DEFAULT ''",
		"route":        "TEXT NOT NULL DEFAULT ''",
		"target_key":   "TEXT NOT NULL DEFAULT ''",
		"target_label": "TEXT NOT NULL DEFAULT ''",
		"target_kind":  "TEXT NOT NULL DEFAULT ''",
	} {
		if existing[name] {
			continue
		}
		if _, err := store.db.Exec(`ALTER TABLE session_facts ADD COLUMN ` + name + ` ` + definition); err != nil {
			return fmt.Errorf("add session analytics column %s: %w", name, err)
		}
	}
	return nil
}

func normalizeTrafficClass(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "ai") {
		return "ai"
	}
	return "non_ai"
}

func isNetworkTrafficSession(session *Session) bool {
	if session == nil {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(session.LocalRoute), "local_history") &&
		!strings.EqualFold(strings.TrimSpace(session.Route), "local_history")
}

const nonAIClassificationReason = "no known large-language-model message format matched the bounded inspection sample"

// normalizeSessionClassification keeps only deterministic binary results at
// persistence and API boundaries. It also repairs rows written by older
// releases that exposed an uncertain class.
func normalizeSessionClassification(session *Session) {
	if session == nil {
		return
	}
	originalClass := strings.ToLower(strings.TrimSpace(session.TrafficClass))
	originalConfidence := strings.TrimSpace(session.ClassificationConfidence)
	if originalClass == "ai" {
		session.TrafficClass = "ai"
		session.ClassificationConfidence = "confirmed"
		return
	}
	session.TrafficClass = "non_ai"
	session.ClassificationConfidence = "confirmed"
	session.ClassificationEvidence = nil
	session.AIContent = nil
	if originalClass != "non_ai" ||
		strings.TrimSpace(session.ClassificationReason) == "" ||
		!strings.EqualFold(originalConfidence, "confirmed") {
		session.ClassificationReason = nonAIClassificationReason
	}
}

type sessionFlowMetadata struct {
	appKey, appLabel, route, targetKey, targetLabel, targetKind string
}

func flowMetadataForSession(session *Session) sessionFlowMetadata {
	if session == nil {
		return sessionFlowMetadata{
			appKey: "unknown", appLabel: "来源待识别",
			route: "unknown", targetKey: "unknown", targetLabel: "目标待识别",
			targetKind: "unknown",
		}
	}
	appKey, appLabel := flowApplicationIdentity(session.Process)
	if appKey == "" {
		appKey = "unknown"
		appLabel = "来源待识别"
	}
	if appKey == "unknown" || appLabel == "" || appLabel == "unknown" ||
		appLabel == "未知应用" || appLabel == "来源待识别" {
		appKey, appLabel = "unknown", "来源待识别"
	}
	route := strings.TrimSpace(session.LocalRoute)
	if route == "" {
		route = strings.TrimSpace(session.Route)
	}
	if route == "" {
		route = "unknown"
	}
	target := normalizeFlowTarget(session.Host)
	if target == "" {
		target = normalizeFlowTarget(session.Destination)
	}
	if target == "" {
		target = "目标待识别"
		return sessionFlowMetadata{
			appKey: appKey, appLabel: appLabel, route: route,
			targetKey: "unknown", targetLabel: target, targetKind: "unknown",
		}
	}
	if strings.EqualFold(target, "unknown") || target == "未知目标" || target == "目标待识别" {
		target = "目标待识别"
		return sessionFlowMetadata{
			appKey: appKey, appLabel: appLabel, route: route,
			targetKey: "unknown", targetLabel: target, targetKind: "unknown",
		}
	}
	kind := trafficTargetKind(session)
	return sessionFlowMetadata{
		appKey: appKey, appLabel: appLabel, route: route,
		targetKey: target, targetLabel: target, targetKind: kind,
	}
}

// flowApplicationIdentity uses the same application boundary as process
// policy: helpers and scripts inside an .app bundle roll up to the bundle,
// while standalone programs use their executable path. It deliberately does
// not prefer a process name because names vary between observation paths and
// split one application into several traffic nodes.
func flowApplicationIdentity(process ProcessInfo) (string, string) {
	executable := strings.TrimSpace(process.Executable)
	if programPath := strings.TrimSpace(processProgramPath(executable)); programPath != "" {
		label := strings.TrimSpace(processProgramName(process))
		if label == "" {
			label = flowExecutableLabel(executable)
		}
		return "program:" + strings.ToLower(programPath), label
	}
	if appID := strings.ToLower(strings.TrimSpace(process.AppID)); appID != "" && appID != "unknown" {
		label := strings.TrimSpace(process.Name)
		if label == "" {
			label = appID
		}
		return "appid:" + appID, label
	}
	if name := strings.TrimSpace(process.Name); name != "" {
		return "name:" + strings.ToLower(name), name
	}
	return "", ""
}

func flowExecutableLabel(value string) string {
	value = strings.TrimRight(strings.TrimSpace(value), `/\`)
	if index := strings.LastIndexAny(value, `/\`); index >= 0 {
		value = value[index+1:]
	}
	if strings.Contains(value, ".app/") {
		return value
	}
	return value
}

// normalizeFlowTarget removes representation-only differences. Hostnames are
// lower-cased and lose a trailing dot plus the common HTTP(S) default ports.
// IP literals retain a non-HTTP port because that port can identify a distinct
// direct service, while a bare IPv6 literal is never truncated at a colon.
func normalizeFlowTarget(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	if host, port, err := net.SplitHostPort(lower); err == nil {
		if net.ParseIP(host) != nil {
			return lower
		}
		host = strings.TrimSuffix(host, ".")
		if port == "" || port == "80" || port == "443" {
			return host
		}
		return host + ":" + port
	}
	if ip := strings.Trim(lower, "[]"); net.ParseIP(ip) != nil {
		return ip
	}
	return strings.TrimSuffix(lower, ".")
}

func hasFlowProtocolToken(value string, tokens ...string) bool {
	fields := strings.FieldsFunc(strings.ToLower(value), func(current rune) bool {
		switch current {
		case '/', '\\', '.', '-', ':', '_', '?', '&', '=', ' ', '\t', '\r', '\n':
			return true
		default:
			return false
		}
	})
	for _, field := range fields {
		for _, token := range tokens {
			if field == token {
				return true
			}
		}
	}
	return false
}

func hasFlowProtocolPhrase(value, phrase string) bool {
	value, phrase = strings.ToLower(value), strings.ToLower(phrase)
	for offset := 0; offset < len(value); {
		index := strings.Index(value[offset:], phrase)
		if index < 0 {
			return false
		}
		index += offset
		beforeOK := index == 0 || !isProtocolWordByte(value[index-1])
		after := index + len(phrase)
		afterOK := after == len(value) || !isProtocolWordByte(value[after])
		if beforeOK && afterOK {
			return true
		}
		offset = index + len(phrase)
	}
	return false
}

func isProtocolWordByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

func sessionHasFlowProtocolEvidence(
	session *Session,
	tokens []string,
	phrases []string,
) bool {
	values := []string{
		session.Protocol, session.Path, session.ClassificationReason,
		session.Host, session.Destination,
	}
	values = append(values, session.ClassificationEvidence...)
	for _, value := range values {
		if hasFlowProtocolToken(value, tokens...) {
			return true
		}
		for _, phrase := range phrases {
			if hasFlowProtocolPhrase(value, phrase) {
				return true
			}
		}
	}
	return false
}

func trafficTargetKind(session *Session) string {
	if session == nil {
		return "unknown"
	}
	target := normalizeFlowTarget(session.Host)
	if target == "" {
		target = normalizeFlowTarget(session.Destination)
	}
	if target == "" || target == "unknown" || target == "未知目标" || target == "目标待识别" {
		return "unknown"
	}
	switch {
	case sessionHasFlowProtocolEvidence(
		session,
		[]string{"mcp", "modelcontextprotocol"},
		[]string{"model context protocol"},
	):
		return "mcp"
	case sessionHasFlowProtocolEvidence(
		session,
		[]string{"a2a", "agentcard"},
		[]string{"agent-card", "agent card"},
	):
		return "agent"
	case sessionHasFlowProtocolEvidence(
		session,
		[]string{"rag", "retrieval", "retrieve", "vectordb", "vectorstore"},
		[]string{"knowledge base", "vector store"},
	):
		return "rag"
	}
	if isIPFlowTarget(target) {
		return "ip"
	}
	if !strings.EqualFold(session.TrafficClass, "ai") {
		return "site"
	}
	if session.AIContent != nil && strings.TrimSpace(session.AIContent.Model) != "" {
		return "model"
	}
	if strings.EqualFold(session.Protocol, "embedding_http") ||
		strings.EqualFold(session.Protocol, "llm_http") {
		return "model"
	}
	return "ai_service"
}

func isIPFlowTarget(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	return net.ParseIP(value) != nil
}

func (store *AnalyticsDB) UpsertSession(session *Session) error {
	return store.UpsertSessions([]*Session{session})
}

// UpsertSessions updates a complete queue flush in one transaction. A
// network-wide capture can finish dozens of short-lived sessions in the same
// five-second persistence window; committing each derived fact separately was
// doing the same database fsync work as saving each live session row.
func (store *AnalyticsDB) UpsertSessions(sessions []*Session) error {
	if store == nil || len(sessions) == 0 {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin session analytics: %w", err)
	}
	defer transaction.Rollback()
	for _, session := range sessions {
		if session == nil || session.ID == "" || session.StartedAt.IsZero() {
			continue
		}
		// Local transcript replay is security evidence, not a network flow.
		// Counting it here inflated AI session counts and bytes and mixed
		// synthetic local-history targets into network rankings.
		if !isNetworkTrafficSession(session) {
			continue
		}
		if err := upsertSessionTransaction(transaction, session); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit session analytics: %w", err)
	}
	return nil
}

// migrateNetworkTrafficOnly removes synthetic local-history rows written by
// older releases from traffic facts and rebuilds both derived aggregates from
// actual network sessions. The underlying security findings remain intact;
// only connectivity and byte analytics are corrected.
func (store *AnalyticsDB) migrateNetworkTrafficOnly() error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var migrated string
	err := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key='network_traffic_only_v1'`,
	).Scan(&migrated)
	if err == nil && migrated == "complete" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read network traffic migration state: %w", err)
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin network traffic migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`
		DELETE FROM session_facts
		WHERE LOWER(TRIM(route))='local_history'
	`); err != nil {
		return fmt.Errorf("remove local history from traffic facts: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM traffic_hourly`); err != nil {
		return fmt.Errorf("clear network traffic rollups: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO traffic_hourly(
			bucket_start, traffic_class, sessions, active_sessions, bytes
		)
		SELECT bucket_start, traffic_class, COUNT(*), COALESCE(SUM(active), 0),
		       COALESCE(SUM(bytes), 0)
		FROM session_facts
		GROUP BY bucket_start, traffic_class
	`); err != nil {
		return fmt.Errorf("rebuild network traffic rollups: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM traffic_flow_totals`); err != nil {
		return fmt.Errorf("clear traffic flow totals: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO traffic_flow_totals(
			app_key, app_label, route, target_key, target_label,
			target_kind, traffic_class, sessions, active_sessions, bytes
		)
		SELECT app_key, app_label, route, target_key, target_label,
		       target_kind, traffic_class, COUNT(*), COALESCE(SUM(active), 0),
		       COALESCE(SUM(bytes), 0)
		FROM session_facts
		GROUP BY app_key, app_label, route, target_key, target_label,
		         target_kind, traffic_class
	`); err != nil {
		return fmt.Errorf("rebuild network traffic flow totals: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('network_traffic_only_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("save network traffic migration state: %w", err)
	}
	return transaction.Commit()
}

func upsertSessionTransaction(transaction *sql.Tx, session *Session) error {
	bucket := session.StartedAt.UTC().Truncate(time.Hour).Unix()
	class := normalizeTrafficClass(session.TrafficClass)
	active := 0
	if session.State == "active" {
		active = 1
	}
	bytes := session.RequestBytes + session.ResponseBytes
	meta := flowMetadataForSession(session)

	var oldBucket int64
	var oldClass string
	var oldActive, oldBytes int64
	err := transaction.QueryRow(
		`SELECT bucket_start, traffic_class, active, bytes FROM session_facts WHERE session_id=?`,
		session.ID,
	).Scan(&oldBucket, &oldClass, &oldActive, &oldBytes)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := addTrafficDelta(transaction, bucket, class, 1, int64(active), bytes); err != nil {
			return err
		}
	case err != nil:
		return fmt.Errorf("read session analytics fact: %w", err)
	default:
		if oldBucket != bucket || oldClass != class {
			if err := addTrafficDelta(transaction, oldBucket, oldClass, -1, -oldActive, -oldBytes); err != nil {
				return err
			}
			if err := addTrafficDelta(transaction, bucket, class, 1, int64(active), bytes); err != nil {
				return err
			}
		} else if err := addTrafficDelta(
			transaction, bucket, class, 0, int64(active)-oldActive, bytes-oldBytes,
		); err != nil {
			return err
		}
	}
	if _, err := transaction.Exec(
		`INSERT INTO session_facts(
			session_id, bucket_start, traffic_class, active, bytes,
			app_key, app_label, route, target_key, target_label, target_kind
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(session_id) DO UPDATE SET
		   bucket_start=excluded.bucket_start, traffic_class=excluded.traffic_class,
		   active=excluded.active, bytes=excluded.bytes,
		   app_key=excluded.app_key, app_label=excluded.app_label, route=excluded.route,
		   target_key=excluded.target_key, target_label=excluded.target_label,
		   target_kind=excluded.target_kind`,
		session.ID, bucket, class, active, bytes,
		meta.appKey, meta.appLabel, meta.route,
		meta.targetKey, meta.targetLabel, meta.targetKind,
	); err != nil {
		return fmt.Errorf("save session analytics fact: %w", err)
	}
	return nil
}

func removeSessionFact(transaction *sql.Tx, sessionID string) error {
	var bucket int64
	var class string
	var active, bytes int64
	err := transaction.QueryRow(
		`SELECT bucket_start, traffic_class, active, bytes FROM session_facts WHERE session_id=?`,
		sessionID,
	).Scan(&bucket, &class, &active, &bytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read session analytics fact for deletion: %w", err)
	}
	if err := addTrafficDelta(transaction, bucket, class, -1, -active, -bytes); err != nil {
		return err
	}
	if _, err := transaction.Exec(`DELETE FROM session_facts WHERE session_id=?`, sessionID); err != nil {
		return fmt.Errorf("delete session analytics fact: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) removeSessions(sessionIDs []string) error {
	if store == nil || len(sessionIDs) == 0 {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin session analytics removal: %w", err)
	}
	defer transaction.Rollback()
	for _, sessionID := range sessionIDs {
		if err := removeSessionFact(transaction, sessionID); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit session analytics removal: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) RemoveSession(sessionID string) error {
	return store.removeSessions([]string{sessionID})
}

func (store *AnalyticsDB) RemoveClosedSessions() error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	rows, err := store.db.Query(`SELECT session_id FROM session_facts WHERE active=0`)
	if err != nil {
		return fmt.Errorf("list closed session analytics facts: %w", err)
	}
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			_ = rows.Close()
			return err
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(sessionIDs) == 0 {
		return nil
	}
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin closed session analytics removal: %w", err)
	}
	defer transaction.Rollback()
	for _, sessionID := range sessionIDs {
		if err := removeSessionFact(transaction, sessionID); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit closed session analytics removal: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) hasActiveSessions() (bool, error) {
	if store == nil {
		return false, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var active int64
	if err := store.db.QueryRow(
		`SELECT COALESCE(SUM(active), 0) FROM session_facts`,
	).Scan(&active); err != nil {
		return false, fmt.Errorf("query active session analytics facts: %w", err)
	}
	return active > 0, nil
}

// backfillSessions reconciles facts that existed before the dedicated
// analytics database was introduced. Runs once per analytics database and
// uses the same per-session upsert as live updates, so a partially populated
// analytics file is repaired without double-counting.
func (store *AnalyticsDB) backfillSessions(
	ctx context.Context,
	primary *sql.DB,
	now time.Time,
) (int, error) {
	return store.reconcileSessions(ctx, primary, now, false)
}

// reconcileSessions makes the derived session facts converge to the primary
// session table. Normal operation writes a durable reconciliation marker in
// the primary database before saving or deleting a session. A transient
// analytics failure or a crash between the two databases therefore leaves
// that marker behind and this pass repairs both missing and orphaned facts on
// the next maintenance cycle.
func (store *AnalyticsDB) reconcileSessions(
	ctx context.Context,
	primary *sql.DB,
	now time.Time,
	force bool,
) (int, error) {
	if store == nil || primary == nil {
		return 0, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin analytics backfill: %w", err)
	}
	defer transaction.Rollback()
	fullReconcile := force
	if !force {
		rows, stateErr := transaction.QueryContext(
			ctx,
			`SELECT key, value FROM migration_state
			 WHERE key IN ('sessions_backfill_v1', 'session_facts_reconcile_v2')`,
		)
		if stateErr != nil {
			return 0, fmt.Errorf("read analytics migration state: %w", stateErr)
		}
		complete := make(map[string]bool, 2)
		for rows.Next() {
			var key, value string
			if scanErr := rows.Scan(&key, &value); scanErr != nil {
				_ = rows.Close()
				return 0, fmt.Errorf("scan analytics migration state: %w", scanErr)
			}
			complete[key] = value == "complete"
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("iterate analytics migration state: %w", err)
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}
		if complete["sessions_backfill_v1"] && complete["session_facts_reconcile_v2"] {
			return 0, nil
		}
		// The v2 migration also performs a full inverse reconciliation so
		// installations that already ran the old backfill remove analytics
		// facts whose primary session was deleted by an older release.
		fullReconcile = !complete["session_facts_reconcile_v2"]
	}
	cutoff := now.UTC().Add(-store.retention).Format(time.RFC3339Nano)
	rows, err := primary.QueryContext(ctx, `
		SELECT id, state, protocol, route, destination, process_json, host, path,
		       request_bytes, response_bytes, classification_json, ai_content_json, started_at
		FROM sessions
		WHERE state='active' OR julianday(started_at)>=julianday(?)
	`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("read sessions for analytics backfill: %w", err)
	}
	defer rows.Close()
	count := 0
	primaryIDs := make(map[string]struct{})
	for rows.Next() {
		session := &Session{}
		var processJSON, classificationJSON, aiContentJSON, startedAt string
		if err := rows.Scan(
			&session.ID,
			&session.State,
			&session.Protocol,
			&session.Route,
			&session.Destination,
			&processJSON,
			&session.Host,
			&session.Path,
			&session.RequestBytes,
			&session.ResponseBytes,
			&classificationJSON,
			&aiContentJSON,
			&startedAt,
		); err != nil {
			return 0, fmt.Errorf("scan session analytics backfill: %w", err)
		}
		if strings.TrimSpace(processJSON) != "" {
			if err := json.Unmarshal([]byte(processJSON), &session.Process); err != nil {
				return 0, fmt.Errorf("decode backfill process for %s: %w", session.ID, err)
			}
		}
		if strings.TrimSpace(classificationJSON) != "" {
			var classification struct {
				TrafficClass        string   `json:"traffic_class"`
				Confidence          string   `json:"confidence"`
				Reason              string   `json:"reason"`
				Evidence            []string `json:"evidence"`
				Route               string   `json:"route"`
				LocalRoute          string   `json:"local_route"`
				ClassificationRoute string   `json:"classification_route"`
			}
			if err := json.Unmarshal([]byte(classificationJSON), &classification); err != nil {
				return 0, fmt.Errorf("decode backfill classification for %s: %w", session.ID, err)
			}
			session.TrafficClass = classification.TrafficClass
			session.ClassificationConfidence = classification.Confidence
			session.ClassificationReason = classification.Reason
			session.ClassificationEvidence = classification.Evidence
			if classification.Route != "" {
				session.Route = classification.Route
			} else if classification.ClassificationRoute != "" {
				session.Route = classification.ClassificationRoute
			}
			session.LocalRoute = classification.LocalRoute
		}
		if strings.TrimSpace(aiContentJSON) != "" && aiContentJSON != "{}" {
			var content AIContent
			if err := json.Unmarshal([]byte(aiContentJSON), &content); err != nil {
				return 0, fmt.Errorf("decode backfill AI content for %s: %w", session.ID, err)
			}
			if strings.TrimSpace(content.Model) != "" {
				session.AIContent = &content
			}
		}
		session.StartedAt, err = time.Parse(time.RFC3339Nano, startedAt)
		if err != nil {
			return 0, fmt.Errorf("decode backfill session start for %s: %w", session.ID, err)
		}
		normalizeSessionClassification(session)
		if !isNetworkTrafficSession(session) {
			continue
		}
		primaryIDs[session.ID] = struct{}{}
		if err := upsertSessionTransaction(transaction, session); err != nil {
			return 0, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate session analytics backfill: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	removed := 0
	if fullReconcile {
		analyticsRows, queryErr := transaction.QueryContext(
			ctx, `SELECT session_id FROM session_facts`,
		)
		if queryErr != nil {
			return 0, fmt.Errorf("read session analytics facts for reconciliation: %w", queryErr)
		}
		orphans := make([]string, 0)
		for analyticsRows.Next() {
			var sessionID string
			if scanErr := analyticsRows.Scan(&sessionID); scanErr != nil {
				_ = analyticsRows.Close()
				return 0, fmt.Errorf("scan session analytics fact for reconciliation: %w", scanErr)
			}
			if _, exists := primaryIDs[sessionID]; !exists {
				orphans = append(orphans, sessionID)
			}
		}
		if err := analyticsRows.Err(); err != nil {
			_ = analyticsRows.Close()
			return 0, fmt.Errorf("iterate session analytics facts for reconciliation: %w", err)
		}
		if err := analyticsRows.Close(); err != nil {
			return 0, err
		}
		for _, sessionID := range orphans {
			if err := removeSessionFact(transaction, sessionID); err != nil {
				return 0, err
			}
			removed++
		}
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO migration_state(key, value) VALUES('sessions_backfill_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return 0, fmt.Errorf("save analytics migration state: %w", err)
	}
	if fullReconcile {
		if _, err := transaction.ExecContext(ctx, `
			INSERT INTO migration_state(key, value) VALUES('session_facts_reconcile_v2', 'complete')
			ON CONFLICT(key) DO UPDATE SET value=excluded.value
		`); err != nil {
			return 0, fmt.Errorf("save session reconciliation migration state: %w", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, fmt.Errorf("commit analytics backfill: %w", err)
	}
	return count + removed, nil
}

// backfillTrafficMetadata populates the app/route/destination dimensions used
// by the traffic Sankey. Version 5 also repairs facts written while the
// session was still being enriched: the source row is authoritative when it
// remains in the primary retention window. It never changes traffic counters.
func (store *AnalyticsDB) backfillTrafficMetadata(
	ctx context.Context,
	primary *sql.DB,
	now time.Time,
) (int, error) {
	if store == nil || primary == nil {
		return 0, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var migrated string
	err := store.db.QueryRowContext(
		ctx,
		`SELECT value FROM migration_state WHERE key='traffic_metadata_v5'`,
	).Scan(&migrated)
	if err == nil && migrated == "complete" {
		return 0, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read traffic metadata migration state: %w", err)
	}
	cutoff := now.Add(-store.retention).UTC().Format(time.RFC3339Nano)
	rows, err := primary.QueryContext(ctx, `
		SELECT id, protocol, route, destination, process_json, host, path,
		       classification_json, ai_content_json
		FROM sessions
		WHERE state='active' OR julianday(started_at)>=julianday(?)
	`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("read sessions for traffic metadata: %w", err)
	}
	defer rows.Close()
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin traffic metadata migration: %w", err)
	}
	defer transaction.Rollback()
	count := 0
	for rows.Next() {
		session := &Session{}
		var processJSON, classificationJSON, aiContentJSON string
		if err := rows.Scan(
			&session.ID, &session.Protocol, &session.Route, &session.Destination, &processJSON,
			&session.Host, &session.Path, &classificationJSON, &aiContentJSON,
		); err != nil {
			return 0, fmt.Errorf("scan traffic metadata session: %w", err)
		}
		if strings.TrimSpace(processJSON) != "" {
			if err := json.Unmarshal([]byte(processJSON), &session.Process); err != nil {
				return 0, fmt.Errorf("decode traffic metadata process: %w", err)
			}
		}
		if strings.TrimSpace(classificationJSON) != "" {
			var classification struct {
				TrafficClass string   `json:"traffic_class"`
				Evidence     []string `json:"evidence"`
				LocalRoute   string   `json:"local_route"`
			}
			if err := json.Unmarshal([]byte(classificationJSON), &classification); err != nil {
				return 0, fmt.Errorf("decode traffic metadata classification: %w", err)
			}
			session.TrafficClass = classification.TrafficClass
			session.ClassificationEvidence = classification.Evidence
			session.LocalRoute = classification.LocalRoute
			normalizeSessionClassification(session)
		}
		if strings.TrimSpace(aiContentJSON) != "" && aiContentJSON != "{}" {
			var content AIContent
			if err := json.Unmarshal([]byte(aiContentJSON), &content); err != nil {
				return 0, fmt.Errorf("decode traffic metadata AI content: %w", err)
			}
			if strings.TrimSpace(content.Model) != "" {
				session.AIContent = &content
			}
		}
		meta := flowMetadataForSession(session)
		if _, err := transaction.ExecContext(ctx, `
			UPDATE session_facts SET
				app_key=?, app_label=?, route=?, target_key=?, target_label=?, target_kind=?
			WHERE session_id=?`,
			meta.appKey, meta.appLabel, meta.route,
			meta.targetKey, meta.targetLabel, meta.targetKind,
			session.ID,
		); err != nil {
			return 0, fmt.Errorf("update traffic metadata: %w", err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO migration_state(key, value) VALUES('traffic_metadata_v5', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return 0, fmt.Errorf("save traffic metadata migration state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return 0, fmt.Errorf("commit traffic metadata migration: %w", err)
	}
	return count, nil
}

func addTrafficDelta(
	transaction *sql.Tx,
	bucket int64,
	class string,
	sessions, active, bytes int64,
) error {
	if sessions == 0 && active == 0 && bytes == 0 {
		return nil
	}
	_, err := transaction.Exec(
		`INSERT INTO traffic_hourly(bucket_start, traffic_class, sessions, active_sessions, bytes)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(bucket_start, traffic_class) DO UPDATE SET
		   sessions=MAX(0, traffic_hourly.sessions + excluded.sessions),
		   active_sessions=MAX(0, traffic_hourly.active_sessions + excluded.active_sessions),
		   bytes=MAX(0, traffic_hourly.bytes + excluded.bytes)`,
		bucket, class, sessions, active, bytes,
	)
	if err != nil {
		return fmt.Errorf("update traffic rollup: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) RecordResources(resources ResourceSnapshot, sampledAt time.Time) error {
	if store == nil {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.recordResourcesLocked(resources, sampledAt)
}

// TryRecordResources records an optional snapshot-time sample only when the
// analytics writer is idle. A dashboard read must never wait behind session
// rollups; the dedicated sampler will record the next interval.
func (store *AnalyticsDB) TryRecordResources(
	resources ResourceSnapshot,
	sampledAt time.Time,
) error {
	if store == nil || !store.mu.TryLock() {
		return nil
	}
	defer store.mu.Unlock()
	return store.recordResourcesLocked(resources, sampledAt)
}

func (store *AnalyticsDB) recordResourcesLocked(
	resources ResourceSnapshot,
	sampledAt time.Time,
) error {
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	sampledAt = sampledAt.UTC()
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin resource analytics: %w", err)
	}
	defer transaction.Rollback()
	var last int64
	err = transaction.QueryRow(`SELECT sampled_at FROM resource_state WHERE id=1`).Scan(&last)
	elapsed := sampledAt.Sub(time.Unix(last, 0))
	if err == nil && elapsed >= 0 && elapsed < resourceSampleGap {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read resource sample state: %w", err)
	}
	bucket := sampledAt.Truncate(resourceBucketSize).Unix()
	cpu := resources.CPUPercent
	if cpu < 0 {
		cpu = 0
	}
	_, err = transaction.Exec(
		`INSERT INTO resource_buckets(
			bucket_start, samples, cpu_sum, cpu_max, memory_sum, memory_max,
			memory_total, disk_used_max, disk_total
		 ) VALUES(?, 1, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(bucket_start) DO UPDATE SET
		   samples=resource_buckets.samples+1,
		   cpu_sum=resource_buckets.cpu_sum+excluded.cpu_sum,
		   cpu_max=MAX(resource_buckets.cpu_max, excluded.cpu_max),
		   memory_sum=resource_buckets.memory_sum+excluded.memory_sum,
		   memory_max=MAX(resource_buckets.memory_max, excluded.memory_max),
		   memory_total=MAX(resource_buckets.memory_total, excluded.memory_total),
		   disk_used_max=MAX(resource_buckets.disk_used_max, excluded.disk_used_max),
		   disk_total=MAX(resource_buckets.disk_total, excluded.disk_total)`,
		bucket, cpu, cpu, float64(resources.ResidentBytes), resources.ResidentBytes,
		resources.MemoryTotalBytes, resources.DiskUsedBytes, resources.DiskTotalBytes,
	)
	if err != nil {
		return fmt.Errorf("update resource rollup: %w", err)
	}
	if _, err := transaction.Exec(
		`INSERT INTO resource_state(id, sampled_at) VALUES(1, ?)
		 ON CONFLICT(id) DO UPDATE SET sampled_at=excluded.sampled_at`,
		sampledAt.Unix(),
	); err != nil {
		return fmt.Errorf("save resource sample state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit resource analytics: %w", err)
	}
	return nil
}

func classifyAnalyticsAsset(asset AssetSummary) string {
	value := strings.ToLower(strings.Join([]string{
		asset.AssetType, asset.Category, asset.AssetClass,
	}, " "))
	switch {
	case strings.Contains(value, "mcp"):
		return "mcp"
	case strings.Contains(value, "skill"):
		return "skill"
	case strings.Contains(value, "service"),
		strings.Contains(value, "network_session"):
		return "service"
	case strings.Contains(value, "ide_extension"),
		strings.Contains(value, "editor_extension"),
		strings.Contains(value, "browser_extension"):
		return "other"
	case strings.Contains(value, "agent"),
		strings.Contains(value, "application"),
		strings.Contains(value, "extension"),
		strings.Contains(value, "runtime"),
		strings.Contains(value, "model"):
		return "agent"
	default:
		return "other"
	}
}

func (store *AnalyticsDB) RefreshAssets(assets []AssetSummary, skillCount int, capturedAt time.Time) error {
	if store == nil {
		return nil
	}
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	counts := map[string]int{}
	running, protected, risky := 0, 0, 0
	assetTotal := 0
	for _, asset := range assets {
		kind := classifyAnalyticsAsset(asset)
		counts[kind]++
		// Skills are independent configuration objects. They have their own
		// denominator and must not inflate the asset total or governance counts.
		if kind == "skill" {
			continue
		}
		assetTotal++
		if asset.Running {
			running++
		}
		if asset.ProxyEnabled {
			protected++
		}
		if asset.Risk != nil && len(asset.Risk.AuditSignals) > 0 {
			risky++
		}
	}
	// Discovery releases differ on whether a Skill is materialized as a
	// standalone asset or only reported by SkillScanSnapshot. The larger
	// value preserves both layouts without double-counting the same capacity.
	counts["skill"] = max(counts["skill"], max(0, skillCount))
	store.mu.Lock()
	defer store.mu.Unlock()
	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin asset analytics: %w", err)
	}
	defer transaction.Rollback()
	_, err = transaction.Exec(
		`INSERT INTO asset_state(
			id, captured_at, total, agents, mcp, skills, services, other,
			running, protected, risky
		 ) VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   captured_at=excluded.captured_at, total=excluded.total,
		   agents=excluded.agents, mcp=excluded.mcp, skills=excluded.skills,
		   services=excluded.services, other=excluded.other,
		   running=excluded.running, protected=excluded.protected, risky=excluded.risky`,
		capturedAt.Unix(), assetTotal, counts["agent"], counts["mcp"], counts["skill"],
		counts["service"], counts["other"], running, protected, risky,
	)
	if err != nil {
		return fmt.Errorf("update asset analytics: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM asset_kinds`); err != nil {
		return fmt.Errorf("clear asset kind analytics: %w", err)
	}
	for kind, count := range counts {
		if _, err := transaction.Exec(
			`INSERT INTO asset_kinds(kind, count) VALUES(?, ?)`, kind, count,
		); err != nil {
			return fmt.Errorf("update asset kind analytics: %w", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit asset analytics: %w", err)
	}
	return nil
}

func (store *AnalyticsDB) Snapshot(window time.Duration, now time.Time) (AnalyticsSnapshot, error) {
	if store == nil {
		return AnalyticsSnapshot{}, nil
	}
	if window <= 0 {
		window = DefaultAnalyticsWindow
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	windowHours := max(1, int(window/time.Hour))
	result := AnalyticsSnapshot{
		GeneratedAt: now,
		WindowHours: windowHours,
		Traffic: TrafficAnalytics{
			Series: make([]TrafficTimeBucket, windowHours),
			Flows:  make([]TrafficFlow, 0),
		},
		Resources: ResourceAnalytics{
			BucketSeconds: int(resourceBucketSize / time.Second),
			Series:        make([]ResourceTimeBucket, 0, windowHours*4),
		},
		Assets: AIAssetAnalytics{Kinds: make([]AnalyticsCount, 0, 5)},
	}
	firstHour := now.Truncate(time.Hour).Add(-time.Duration(windowHours-1) * time.Hour)
	for index := range result.Traffic.Series {
		result.Traffic.Series[index].Start = firstHour.Add(time.Duration(index) * time.Hour)
	}

	db := store.readDatabase()
	rows, err := db.Query(
		`SELECT bucket_start, traffic_class, sessions, active_sessions, bytes
		 FROM traffic_hourly ORDER BY bucket_start`,
	)
	if err != nil {
		return result, fmt.Errorf("query traffic analytics: %w", err)
	}
	indexByHour := make(map[int64]int, len(result.Traffic.Series))
	for index, bucket := range result.Traffic.Series {
		indexByHour[bucket.Start.Unix()] = index
	}
	for rows.Next() {
		var bucket int64
		var class string
		var sessions, active, bytes int64
		if err := rows.Scan(&bucket, &class, &sessions, &active, &bytes); err != nil {
			_ = rows.Close()
			return result, err
		}
		result.Traffic.RetainedSessions += sessions
		switch normalizeTrafficClass(class) {
		case "ai":
			result.Traffic.RetainedAI += sessions
		default:
			result.Traffic.RetainedNonAI += sessions
		}
		index, ok := indexByHour[bucket]
		if !ok {
			continue
		}
		result.Traffic.Sessions += sessions
		result.Traffic.ActiveSessions += active
		result.Traffic.Bytes += bytes
		switch normalizeTrafficClass(class) {
		case "ai":
			result.Traffic.AISessions += sessions
			result.Traffic.AIBytes += bytes
			result.Traffic.Series[index].AI += sessions
			result.Traffic.Series[index].AIBytes += bytes
		default:
			result.Traffic.NonAISessions += sessions
			result.Traffic.Series[index].NonAI += sessions
		}
		result.Traffic.Series[index].Bytes += bytes
	}
	if err := rows.Close(); err != nil {
		return result, err
	}
	rows, err = db.Query(
		`SELECT
			COALESCE(NULLIF(app_key, ''), 'unknown') AS app_key,
			COALESCE(NULLIF(app_label, ''), '来源待识别') AS app_label,
			COALESCE(NULLIF(route, ''), 'unknown') AS route,
			COALESCE(NULLIF(target_key, ''), 'unknown') AS target_key,
			COALESCE(NULLIF(target_label, ''), '目标待识别') AS target_label,
			COALESCE(NULLIF(target_kind, ''), 'unknown') AS target_kind,
			traffic_class, COUNT(*) AS sessions,
			COALESCE(SUM(active), 0) AS active_sessions,
			COALESCE(SUM(bytes), 0) AS bytes
		 FROM session_facts
		 WHERE bucket_start>=?
		 GROUP BY app_key, app_label, route, target_key, target_label,
		          target_kind, traffic_class
		 HAVING sessions>0
		 ORDER BY bytes DESC, sessions DESC, app_label, target_label`,
		firstHour.Unix(),
	)
	if err != nil {
		return result, fmt.Errorf("query traffic flow analytics: %w", err)
	}
	for rows.Next() {
		var flow TrafficFlow
		if err := rows.Scan(
			&flow.AppKey, &flow.App, &flow.Route,
			&flow.TargetKey, &flow.Target, &flow.Kind,
			&flow.TrafficClass,
			&flow.Sessions, &flow.Active, &flow.Bytes,
		); err != nil {
			_ = rows.Close()
			return result, err
		}
		flow.TrafficClass = normalizeTrafficClass(flow.TrafficClass)
		result.Traffic.Flows = append(result.Traffic.Flows, flow)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return result, err
	}
	if err := rows.Close(); err != nil {
		return result, err
	}

	resourceStart := now.Add(-window).Truncate(resourceBucketSize).Unix()
	rows, err = db.Query(
		`SELECT bucket_start, samples, cpu_sum, cpu_max, memory_sum, memory_max,
		        memory_total, disk_used_max, disk_total
		 FROM resource_buckets WHERE bucket_start>=? ORDER BY bucket_start`,
		resourceStart,
	)
	if err != nil {
		return result, fmt.Errorf("query resource analytics: %w", err)
	}
	for rows.Next() {
		var bucket ResourceTimeBucket
		var start int64
		var cpuSum, cpuMax, memorySum float64
		var memoryMax, memoryTotal, diskUsed, diskTotal int64
		if err := rows.Scan(
			&start, &bucket.Samples, &cpuSum, &cpuMax, &memorySum, &memoryMax,
			&memoryTotal, &diskUsed, &diskTotal,
		); err != nil {
			_ = rows.Close()
			return result, err
		}
		bucket.Start = time.Unix(start, 0).UTC()
		if bucket.Samples > 0 {
			bucket.CPUPercent = cpuSum / float64(bucket.Samples)
			bucket.MemoryBytes = uint64(memorySum / float64(bucket.Samples))
		}
		bucket.MemoryTotalBytes = uint64(memoryTotal)
		bucket.DiskUsedBytes = uint64(diskUsed)
		bucket.DiskTotalBytes = uint64(diskTotal)
		if diskTotal > 0 {
			bucket.DiskPercent = float64(diskUsed) / float64(diskTotal) * 100
		}
		result.Resources.Series = append(result.Resources.Series, bucket)
	}
	if err := rows.Close(); err != nil {
		return result, err
	}

	var capturedAtUnix int64
	err = db.QueryRow(
		`SELECT captured_at, total, agents, mcp, skills, services, other,
		        running, protected, risky FROM asset_state WHERE id=1`,
	).Scan(
		&capturedAtUnix, &result.Assets.Total, &result.Assets.Agents,
		&result.Assets.MCP, &result.Assets.Skills, &result.Assets.Services,
		&result.Assets.Other, &result.Assets.Running, &result.Assets.Protected,
		&result.Assets.Risky,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, fmt.Errorf("query asset analytics: %w", err)
	}
	if capturedAtUnix > 0 {
		result.Assets.CapturedAt = time.Unix(capturedAtUnix, 0).UTC()
	}
	rows, err = db.Query(`SELECT kind, count FROM asset_kinds ORDER BY kind`)
	if err != nil {
		return result, fmt.Errorf("query asset kinds: %w", err)
	}
	for rows.Next() {
		var item AnalyticsCount
		if err := rows.Scan(&item.Kind, &item.Count); err != nil {
			_ = rows.Close()
			return result, err
		}
		result.Assets.Kinds = append(result.Assets.Kinds, item)
	}
	if err := rows.Close(); err != nil {
		return result, err
	}
	return result, nil
}

func (store *AnalyticsDB) Maintain(ctx context.Context, now time.Time) (MaintenanceResult, error) {
	result := MaintenanceResult{BackupPath: store.path}
	if store == nil {
		return result, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	store.mu.Lock()
	defer store.mu.Unlock()
	before, err := fileBytes([]string{store.path, store.path + "-wal"})
	if err != nil {
		return result, err
	}
	result.BeforeBytes = before
	if _, err := store.pruneLocked(ctx, now); err != nil {
		return result, err
	}
	after, err := fileBytes([]string{store.path, store.path + "-wal"})
	if err != nil {
		return result, err
	}
	if after > store.maxBytes {
		after, _, err = store.trimCapacityLocked(ctx, store.maxBytes)
		if err != nil {
			return result, err
		}
	}
	result.AfterBytes = after
	return result, nil
}

// pruneLocked applies time retention and compacts only when it removed data.
// SQLiteDB calls this before enforcing the shared capacity across both files.
func (store *AnalyticsDB) pruneLocked(ctx context.Context, now time.Time) (bool, error) {
	cutoff := now.Add(-store.retention).Unix()
	changed := false
	for _, statement := range []string{
		`DELETE FROM traffic_hourly WHERE bucket_start<? AND active_sessions=0`,
		`DELETE FROM session_facts WHERE bucket_start<? AND active=0`,
		`DELETE FROM resource_buckets WHERE bucket_start<?`,
	} {
		deleted, err := store.db.ExecContext(context.WithoutCancel(ctx), statement, cutoff)
		if err != nil {
			return false, fmt.Errorf("prune analytics sqlite: %w", err)
		}
		if count, _ := deleted.RowsAffected(); count > 0 {
			changed = true
		}
	}
	if changed {
		if _, err := store.db.ExecContext(context.WithoutCancel(ctx), `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return false, err
		}
		if _, err := store.db.ExecContext(context.WithoutCancel(ctx), `VACUUM`); err != nil {
			return false, fmt.Errorf("vacuum analytics sqlite: %w", err)
		}
	}
	return changed, nil
}

func (store *AnalyticsDB) prune(ctx context.Context, now time.Time) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.pruneLocked(ctx, now)
}

// trimCapacityLocked removes the oldest fifth of each eligible analytics class
// when the shared capacity is exceeded. The caller holds store.mu.
func (store *AnalyticsDB) trimCapacityLocked(ctx context.Context, limit int64) (int64, bool, error) {
	current, err := fileBytes([]string{store.path, store.path + "-wal"})
	if err != nil {
		return 0, false, err
	}
	if current <= limit {
		return current, false, nil
	}
	removed := int64(0)
	for _, cleanup := range []struct {
		countQuery string
		deleteSQL  string
	}{
		{
			countQuery: `SELECT COUNT(*) FROM traffic_hourly WHERE active_sessions=0`,
			deleteSQL: `DELETE FROM traffic_hourly WHERE rowid IN (
			   SELECT rowid FROM traffic_hourly WHERE active_sessions=0
			   ORDER BY bucket_start ASC LIMIT ?
			 )`,
		},
		{
			countQuery: `SELECT COUNT(*) FROM session_facts WHERE active=0`,
			deleteSQL: `DELETE FROM session_facts WHERE session_id IN (
			   SELECT session_id FROM session_facts WHERE active=0
			   ORDER BY bucket_start ASC LIMIT ?
			 )`,
		},
		{
			countQuery: `SELECT COUNT(*) FROM resource_buckets`,
			deleteSQL: `DELETE FROM resource_buckets WHERE rowid IN (
			   SELECT rowid FROM resource_buckets
			   ORDER BY bucket_start ASC LIMIT ?
			 )`,
		},
	} {
		var total int64
		if queryErr := store.db.QueryRowContext(
			context.WithoutCancel(ctx), cleanup.countQuery,
		).Scan(&total); queryErr != nil {
			return current, false, fmt.Errorf("count analytics capacity data: %w", queryErr)
		}
		batch := capacityCleanupBatch(total)
		if batch == 0 {
			continue
		}
		deleted, deleteErr := store.db.ExecContext(
			context.WithoutCancel(ctx), cleanup.deleteSQL, batch,
		)
		if deleteErr != nil {
			return current, false, fmt.Errorf("enforce analytics capacity: %w", deleteErr)
		}
		count, _ := deleted.RowsAffected()
		removed += count
	}
	if removed == 0 {
		return current, false, nil
	}
	if _, err := store.db.ExecContext(
		context.WithoutCancel(ctx), `PRAGMA wal_checkpoint(TRUNCATE)`,
	); err != nil {
		return current, true, err
	}
	if _, err := store.db.ExecContext(
		context.WithoutCancel(ctx), `VACUUM`,
	); err != nil {
		return current, true, fmt.Errorf("compact analytics after capacity cleanup: %w", err)
	}
	current, err = fileBytes([]string{store.path, store.path + "-wal"})
	if err != nil {
		return current, true, err
	}
	return current, true, nil
}

func (store *AnalyticsDB) trimCapacity(ctx context.Context, limit int64) (int64, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.trimCapacityLocked(ctx, limit)
}

func (store *AnalyticsDB) FileBytes() (int64, error) {
	if store == nil {
		return 0, nil
	}
	return fileBytes([]string{store.path, store.path + "-wal"})
}

func (store *AnalyticsDB) Close() error {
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
	return err
}

func fileBytes(paths []string) (int64, error) {
	var total int64
	for _, path := range paths {
		info, err := os.Stat(path)
		if err == nil {
			total += info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			return total, err
		}
	}
	return total, nil
}
