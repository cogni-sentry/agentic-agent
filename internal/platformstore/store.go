package platformstore

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"agentic-agent/internal/flows"
	"agentic-agent/internal/observability"
	"agentic-agent/internal/protocol"
)

const (
	defaultUsername            = "admin"
	defaultAdminPasswordEnv    = "AGENTICGUARD_PLATFORM_ADMIN_PASSWORD"
	minimumAdminPasswordLength = 12
	passwordRounds             = 210_000
	// Conversation transcripts are a bounded UI recovery cache. Complete
	// request and response evidence remains in the payload audit log.
	MaxConversationTranscriptBytes = 8 << 20
	maxLoadAIUsageEventsPerFlow    = 2048
)

type Store struct {
	db                database
	backend           string
	contentCipher     *evidenceContentCipher
	contentHashes     sync.Map
	contentHashesOnce sync.Once
	// statsMu prevents a burst of dashboard readers and the background
	// reconciler from issuing the same expensive aggregate concurrently.
	statsMu       sync.Mutex
	sandboxSyncMu sync.Mutex
}

func Open(dataSource string) (*Store, error) {
	dataSource = strings.TrimSpace(dataSource)
	if dataSource == "" {
		return nil, errors.New("platform PostgreSQL data source is required")
	}
	config, err := pgx.ParseConfig(dataSource)
	if err != nil {
		return nil, fmt.Errorf("parse platform PostgreSQL data source: %w", err)
	}
	config.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(48)
	db.SetMaxIdleConns(24)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	store := &Store{db: &platformDB{DB: db}, backend: "postgresql"}
	if err := store.initialize(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initialize() error {
	if _, err := s.db.Exec(`CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		return fmt.Errorf("enable pg_trgm extension: %w", err)
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS gateway_config (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_stat_snapshots (
			scope TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			revision BIGINT NOT NULL DEFAULT 0,
			computed_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_stat_revisions (
			scope TEXT PRIMARY KEY,
			revision BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_terminals (
			terminal_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_flows (
			flow_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			state TEXT NOT NULL DEFAULT '',
			active_requests INTEGER NOT NULL DEFAULT 0,
			open_network_sessions INTEGER NOT NULL DEFAULT 0,
			ai_model_calls BIGINT NOT NULL DEFAULT 0,
			ai_reported_calls BIGINT NOT NULL DEFAULT 0,
			ai_estimated_calls BIGINT NOT NULL DEFAULT 0,
			ai_prompt_tokens BIGINT NOT NULL DEFAULT 0,
			ai_completion_tokens BIGINT NOT NULL DEFAULT 0,
			ai_cached_tokens BIGINT NOT NULL DEFAULT 0,
			ai_reasoning_tokens BIGINT NOT NULL DEFAULT 0,
			ai_total_tokens BIGINT NOT NULL DEFAULT 0,
			ai_estimated_tokens BIGINT NOT NULL DEFAULT 0,
			ai_accounting_version INTEGER NOT NULL DEFAULT 0,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_chat_sessions (
			flow_id TEXT NOT NULL,
			chat_session_id TEXT NOT NULL,
			payload BYTEA NOT NULL,
			state TEXT NOT NULL DEFAULT '',
			active_requests INTEGER NOT NULL DEFAULT 0,
			updated_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (flow_id, chat_session_id),
			FOREIGN KEY (flow_id) REFERENCES gateway_flows(flow_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_sessions (
			network_session_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			state TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_flow_api_events (
			flow_id TEXT NOT NULL,
			event_key TEXT NOT NULL,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(flow_id, event_key),
			FOREIGN KEY (flow_id) REFERENCES gateway_flows(flow_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_ai_usage_events (
			event_id TEXT PRIMARY KEY,
			flow_id TEXT NOT NULL,
			recorded_at TIMESTAMPTZ NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			calls BIGINT NOT NULL DEFAULT 1,
			prompt_tokens BIGINT NOT NULL DEFAULT 0,
			completion_tokens BIGINT NOT NULL DEFAULT 0,
			cached_tokens BIGINT NOT NULL DEFAULT 0,
			reasoning_tokens BIGINT NOT NULL DEFAULT 0,
			total_tokens BIGINT NOT NULL DEFAULT 0,
			reported BOOLEAN NOT NULL DEFAULT FALSE,
			estimated BOOLEAN NOT NULL DEFAULT FALSE,
			FOREIGN KEY (flow_id) REFERENCES gateway_flows(flow_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_conversation_transcripts (
			chat_session_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_tool_exchanges (
			exchange_id TEXT PRIMARY KEY,
			source_session_id TEXT NOT NULL,
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			turn_id TEXT NOT NULL,
			call_id TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			asset_kind TEXT NOT NULL DEFAULT '',
			arguments TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL DEFAULT '',
			result_status TEXT NOT NULL DEFAULT '',
			pair_status TEXT NOT NULL DEFAULT '',
			context TEXT NOT NULL DEFAULT '',
			relations_json TEXT NOT NULL DEFAULT '[]',
			sequence INTEGER NOT NULL DEFAULT 0,
			fingerprint TEXT NOT NULL,
			source_updated_at TIMESTAMPTZ NOT NULL,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			analyzed_at TIMESTAMPTZ,
			analysis_version TEXT NOT NULL DEFAULT '',
			existing_risk TEXT NOT NULL DEFAULT '',
			existing_findings INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_analysis_runs (
			run_id TEXT PRIMARY KEY,
			dedupe_key TEXT NOT NULL DEFAULT '',
			trigger TEXT NOT NULL,
			status TEXT NOT NULL,
			scope_kind TEXT NOT NULL DEFAULT '',
			scope_value TEXT NOT NULL DEFAULT '',
			range_start TIMESTAMPTZ NOT NULL,
			range_end TIMESTAMPTZ NOT NULL,
			exchange_count INTEGER NOT NULL DEFAULT 0,
			analyzed_exchange_count INTEGER NOT NULL DEFAULT 0,
			finding_count INTEGER NOT NULL DEFAULT 0,
			risk_level TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			categories_json TEXT NOT NULL DEFAULT '[]',
			model TEXT NOT NULL DEFAULT '',
			prompt_version TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			started_at TIMESTAMPTZ NOT NULL,
			completed_at TIMESTAMPTZ
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_run_exchanges (
			run_id TEXT NOT NULL,
			exchange_id TEXT NOT NULL,
			PRIMARY KEY(run_id, exchange_id),
			FOREIGN KEY(run_id) REFERENCES sandbox_analysis_runs(run_id) ON DELETE CASCADE,
			FOREIGN KEY(exchange_id) REFERENCES sandbox_tool_exchanges(exchange_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_analysis_findings (
			finding_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			exchange_id TEXT NOT NULL DEFAULT '',
			source_session_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			exchange_ids_json TEXT NOT NULL DEFAULT '[]',
			intent TEXT NOT NULL DEFAULT '',
			capabilities_json TEXT NOT NULL DEFAULT '[]',
			impact TEXT NOT NULL DEFAULT '',
			harm TEXT NOT NULL DEFAULT '',
			security_issues_json TEXT NOT NULL DEFAULT '[]',
			categories_json TEXT NOT NULL DEFAULT '[]',
			evidence_json TEXT NOT NULL DEFAULT '[]',
			hypothesis TEXT NOT NULL DEFAULT '',
			attack_entry TEXT NOT NULL DEFAULT '',
			confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
			risk_level TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			FOREIGN KEY(run_id) REFERENCES sandbox_analysis_runs(run_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_analysis_relations (
			relation_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			source_exchange_id TEXT NOT NULL,
			target_exchange_id TEXT NOT NULL,
			source_entity_key TEXT NOT NULL DEFAULT '',
			target_entity_key TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
			reason TEXT NOT NULL DEFAULT '',
			evidence_json TEXT NOT NULL DEFAULT '[]',
			inferred_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			FOREIGN KEY(run_id) REFERENCES sandbox_analysis_runs(run_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_analysis_entities (
			entity_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL,
			exchange_id TEXT NOT NULL,
			entity_kind TEXT NOT NULL,
			entity_key TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
			evidence_json TEXT NOT NULL DEFAULT '[]',
			inferred_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			FOREIGN KEY(run_id) REFERENCES sandbox_analysis_runs(run_id) ON DELETE CASCADE,
			FOREIGN KEY(exchange_id) REFERENCES sandbox_tool_exchanges(exchange_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_posture_snapshots (
			snapshot_id TEXT PRIMARY KEY,
			bucket_start TIMESTAMPTZ NOT NULL,
			bucket_end TIMESTAMPTZ NOT NULL,
			scope_kind TEXT NOT NULL DEFAULT 'platform',
			scope_value TEXT NOT NULL DEFAULT '',
			exchange_count INTEGER NOT NULL DEFAULT 0,
			run_count INTEGER NOT NULL DEFAULT 0,
			finding_count INTEGER NOT NULL DEFAULT 0,
			high_count INTEGER NOT NULL DEFAULT 0,
			medium_count INTEGER NOT NULL DEFAULT 0,
			low_count INTEGER NOT NULL DEFAULT 0,
			review_count INTEGER NOT NULL DEFAULT 0,
			block_count INTEGER NOT NULL DEFAULT 0,
			not_evaluable_count INTEGER NOT NULL DEFAULT 0,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_session_topologies (
			topology_id TEXT PRIMARY KEY,
			chat_session_id TEXT NOT NULL,
			scope_key TEXT NOT NULL DEFAULT '',
			payload BYTEA NOT NULL,
			flow_ids TEXT NOT NULL DEFAULT '[]',
			node_count INTEGER NOT NULL DEFAULT 0,
			edge_count INTEGER NOT NULL DEFAULT 0,
			tool_count INTEGER NOT NULL DEFAULT 0,
			risk_level TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_topology_tool_calls (
			node_id TEXT PRIMARY KEY,
			topology_id TEXT NOT NULL,
			chat_session_id TEXT NOT NULL,
			scope_key TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			call_id TEXT NOT NULL DEFAULT '',
			pair_id TEXT NOT NULL DEFAULT '',
			pair_status TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			tool_name TEXT NOT NULL DEFAULT '',
			label TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			risk_count INTEGER NOT NULL DEFAULT 0,
			sequence INTEGER NOT NULL DEFAULT 0,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_topology_nodes (
			node_id TEXT PRIMARY KEY,
			node_type TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			search_text TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			first_seen TIMESTAMPTZ NOT NULL,
			last_seen TIMESTAMPTZ NOT NULL,
			payload BYTEA NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_topology_relations (
			relation_id TEXT PRIMARY KEY,
			source_node_id TEXT NOT NULL,
			target_node_id TEXT NOT NULL,
			relation_kind TEXT NOT NULL,
			protocol TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			source_session_id TEXT NOT NULL DEFAULT '',
			a2a_task_id TEXT NOT NULL DEFAULT '',
			mcp_request_id TEXT NOT NULL DEFAULT '',
			first_seen TIMESTAMPTZ NOT NULL,
			last_seen TIMESTAMPTZ NOT NULL,
			call_count BIGINT NOT NULL DEFAULT 1,
			payload BYTEA NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_topology_calls (
			call_id TEXT PRIMARY KEY,
			exchange_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			chat_session_id TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL,
			operation TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			observed_at TIMESTAMPTZ NOT NULL,
			payload BYTEA NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_topology_gaps (
			gap_id TEXT PRIMARY KEY,
			exchange_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL DEFAULT '',
			code TEXT NOT NULL,
			observed_at TIMESTAMPTZ NOT NULL,
			payload BYTEA NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_agent_inventory (
			terminal_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			scanned_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_adr_batches (
			batch_id TEXT PRIMARY KEY,
			terminal_id TEXT NOT NULL,
			app_id TEXT NOT NULL DEFAULT '',
			team_id TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			collector TEXT NOT NULL DEFAULT 'adr',
			platform TEXT NOT NULL DEFAULT 'linux',
			collector_version TEXT NOT NULL DEFAULT '',
			event_count INTEGER NOT NULL,
			uncompressed_bytes BIGINT NOT NULL,
			compressed_bytes BIGINT NOT NULL,
			sha256 TEXT NOT NULL,
			started_at TIMESTAMPTZ NOT NULL,
			ended_at TIMESTAMPTZ NOT NULL,
			received_at TIMESTAMPTZ NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			payload BYTEA NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_batches_pending
			ON gateway_adr_batches(status, received_at)`,
		`ALTER TABLE gateway_adr_batches
			ADD COLUMN IF NOT EXISTS collector TEXT NOT NULL DEFAULT 'adr'`,
		`ALTER TABLE gateway_adr_batches
			ADD COLUMN IF NOT EXISTS platform TEXT NOT NULL DEFAULT 'linux'`,
		`ALTER TABLE gateway_adr_batches
			ADD COLUMN IF NOT EXISTS collector_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_adr_batches
			ADD COLUMN IF NOT EXISTS runtime_indexed_at TIMESTAMPTZ`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_batches_runtime_backfill
			ON gateway_adr_batches(received_at DESC)
			WHERE runtime_indexed_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_batches_ended
			ON gateway_adr_batches(ended_at DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_adr_runtime_events (
			event_id TEXT PRIMARY KEY,
			batch_id TEXT NOT NULL REFERENCES gateway_adr_batches(batch_id) ON DELETE CASCADE,
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			collector TEXT NOT NULL DEFAULT '',
			collector_key TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			platform_key TEXT NOT NULL DEFAULT '',
			collector_version TEXT NOT NULL DEFAULT '',
			event_index INTEGER NOT NULL,
			event_type TEXT NOT NULL DEFAULT '',
			event_type_key TEXT NOT NULL DEFAULT '',
			category TEXT NOT NULL DEFAULT '',
			phase TEXT NOT NULL DEFAULT '',
			process_json JSONB,
			fields_json JSONB,
			syscall_json JSONB,
			event_json JSONB NOT NULL,
			object TEXT NOT NULL DEFAULT '',
			search_text TEXT NOT NULL DEFAULT '',
			occurred_at TIMESTAMPTZ NOT NULL,
			received_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_occurred
			ON gateway_adr_runtime_events(occurred_at DESC, event_id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_type
			ON gateway_adr_runtime_events(event_type_key, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_collector
			ON gateway_adr_runtime_events(collector_key, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_platform
			ON gateway_adr_runtime_events(platform_key, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_terminal
			ON gateway_adr_runtime_events(lower(terminal_id), occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_events_search
			ON gateway_adr_runtime_events USING GIN(search_text gin_trgm_ops)`,
		`CREATE TABLE IF NOT EXISTS gateway_adr_runtime_hourly (
			bucket_start TIMESTAMPTZ NOT NULL,
			terminal_id TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL DEFAULT '',
			category TEXT NOT NULL DEFAULT '',
			collector TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			event_count BIGINT NOT NULL,
			last_occurred_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(bucket_start, terminal_id, event_type, category, collector, platform)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_hourly_bucket
			ON gateway_adr_runtime_hourly(bucket_start)`,
		`CREATE TABLE IF NOT EXISTS gateway_adr_runtime_batch_hours (
			batch_id TEXT NOT NULL REFERENCES gateway_adr_batches(batch_id) ON DELETE CASCADE,
			bucket_start TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(batch_id, bucket_start)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_runtime_batch_hours_bucket
			ON gateway_adr_runtime_batch_hours(bucket_start)`,
		`CREATE TABLE IF NOT EXISTS gateway_adr_detection_alerts (
			alert_id TEXT PRIMARY KEY,
			batch_id TEXT NOT NULL,
			terminal_id TEXT NOT NULL,
			event_index INTEGER NOT NULL DEFAULT 0,
			rule_id TEXT NOT NULL,
			rule_name TEXT NOT NULL DEFAULT '',
			alert_type TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT 'review',
			description TEXT NOT NULL DEFAULT '',
			attack_stage TEXT NOT NULL DEFAULT '',
			attack_id TEXT NOT NULL DEFAULT '',
			evidence_json TEXT NOT NULL DEFAULT '[]',
			payload BYTEA NOT NULL DEFAULT ''::bytea,
			occurred_at TIMESTAMPTZ NOT NULL,
			received_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_seen
			ON gateway_adr_detection_alerts(received_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_occurred
			ON gateway_adr_detection_alerts(occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_risk_occurred
			ON gateway_adr_detection_alerts(risk_level, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_rule_occurred
			ON gateway_adr_detection_alerts(rule_id, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_terminal_occurred
			ON gateway_adr_detection_alerts(terminal_id, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_stage_occurred
			ON gateway_adr_detection_alerts(attack_stage, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_detection_alerts_batch
			ON gateway_adr_detection_alerts(batch_id, rule_id, event_index)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_adr_batches_received
			ON gateway_adr_batches(received_at DESC)`,
		`UPDATE gateway_adr_batches SET status='stored' WHERE status='pending'`,
		`CREATE TABLE IF NOT EXISTS gateway_intrusion_rule_settings (
			rule_id TEXT PRIMARY KEY,
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_network_asset_catalog (
			terminal_id TEXT PRIMARY KEY,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_proxy_policies (
			terminal_id TEXT PRIMARY KEY,
			revision TEXT NOT NULL,
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_terminal_tags (
			tag_id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			color TEXT NOT NULL DEFAULT 'blue',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_terminal_tags_name
			ON gateway_terminal_tags (lower(name))`,
		`CREATE TABLE IF NOT EXISTS gateway_terminal_tag_assignments (
			terminal_id TEXT NOT NULL,
			tag_id TEXT NOT NULL REFERENCES gateway_terminal_tags(tag_id) ON DELETE CASCADE,
			assigned_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(terminal_id, tag_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_terminal_tag_assignments_tag
			ON gateway_terminal_tag_assignments (tag_id, terminal_id)`,
		`CREATE TABLE IF NOT EXISTS terminal_credentials (
			credential_id TEXT PRIMARY KEY,
			terminal_id TEXT NOT NULL,
			display_name TEXT NOT NULL DEFAULT '',
			gateway_address TEXT NOT NULL,
			gateway_server_name TEXT NOT NULL,
			certificate_serial TEXT NOT NULL,
			certificate_fingerprint TEXT NOT NULL UNIQUE,
			status TEXT NOT NULL DEFAULT 'active',
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			last_downloaded_at TIMESTAMPTZ,
			download_count BIGINT NOT NULL DEFAULT 0,
			revoked_at TIMESTAMPTZ,
			revoked_by TEXT NOT NULL DEFAULT '',
			revoke_reason TEXT NOT NULL DEFAULT '',
			package_sha256 TEXT NOT NULL,
			package_size BIGINT NOT NULL,
			client_certificate_pem TEXT NOT NULL DEFAULT '',
			client_key_encoding TEXT NOT NULL DEFAULT '',
			client_key_version TEXT NOT NULL DEFAULT '',
			client_key_nonce BYTEA,
			client_key_ciphertext BYTEA NOT NULL,
			distribution_password_encoding TEXT NOT NULL DEFAULT '',
			distribution_password_version TEXT NOT NULL DEFAULT '',
			distribution_password_nonce BYTEA,
			distribution_password_ciphertext BYTEA NOT NULL DEFAULT '',
			encrypted_package BYTEA NOT NULL
		)`,
		`ALTER TABLE terminal_credentials
			ADD COLUMN IF NOT EXISTS distribution_password_encoding TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE terminal_credentials
			ADD COLUMN IF NOT EXISTS distribution_password_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE terminal_credentials
			ADD COLUMN IF NOT EXISTS distribution_password_nonce BYTEA`,
		`ALTER TABLE terminal_credentials
			ADD COLUMN IF NOT EXISTS distribution_password_ciphertext BYTEA NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_terminal_credentials_terminal
			ON terminal_credentials (terminal_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_terminal_credentials_status
			ON terminal_credentials (status, created_at DESC)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_terminal_credentials_active_terminal
			ON terminal_credentials (terminal_id) WHERE status = 'active'`,
		`CREATE TABLE IF NOT EXISTS gateway_skill_scan_policies (
			terminal_id TEXT PRIMARY KEY,
			auto_scan BOOLEAN NOT NULL DEFAULT FALSE,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`ALTER TABLE gateway_skill_scan_policies
			ALTER COLUMN auto_scan SET DEFAULT FALSE`,
		`CREATE TABLE IF NOT EXISTS gateway_skill_scan_records (
			terminal_id TEXT NOT NULL,
			skill_id TEXT NOT NULL,
			status TEXT NOT NULL,
			risk_level TEXT NOT NULL DEFAULT '',
			payload BYTEA NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(terminal_id, skill_id)
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_login_audits (
			id BIGSERIAL PRIMARY KEY,
			occurred_at TIMESTAMPTZ NOT NULL,
			username TEXT NOT NULL DEFAULT '',
			outcome TEXT NOT NULL,
			remote_address TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			session_hash TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS security_audit_results (
			audit_id TEXT PRIMARY KEY,
			storage_version INTEGER NOT NULL DEFAULT 0,
			job_id TEXT NOT NULL,
			analysis_unit_id TEXT NOT NULL DEFAULT '',
			analysis_trace_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL,
			chat_session_id TEXT NOT NULL,
			terminal_id TEXT NOT NULL,
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			direction TEXT NOT NULL,
			risk_level TEXT NOT NULL,
			action TEXT NOT NULL,
			decision_action TEXT NOT NULL DEFAULT '',
			decision_source TEXT NOT NULL DEFAULT '',
			enforcement_mode TEXT NOT NULL DEFAULT '',
			enforcement_status TEXT NOT NULL DEFAULT '',
			enforcement_target TEXT NOT NULL DEFAULT '',
			passed BOOLEAN NOT NULL DEFAULT FALSE,
			reason TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			latency_ms INTEGER NOT NULL DEFAULT 0,
			audited_at TIMESTAMPTZ NOT NULL,
			categories_json TEXT NOT NULL DEFAULT '[]',
			conversation_count INTEGER NOT NULL DEFAULT 0,
			normalized_conversation_scope TEXT NOT NULL DEFAULT '',
			latest_message_at TIMESTAMPTZ,
			latest_prompt TEXT NOT NULL DEFAULT '',
			latest_response TEXT NOT NULL DEFAULT '',
			evidence_preview TEXT NOT NULL DEFAULT '',
			latest_prompt_hash TEXT NOT NULL DEFAULT '',
			latest_response_hash TEXT NOT NULL DEFAULT '',
			evidence_preview_hash TEXT NOT NULL DEFAULT '',
			model_call_count INTEGER NOT NULL DEFAULT 0,
			billable_model_call_count INTEGER NOT NULL DEFAULT 0,
			model_budget_exceeded BOOLEAN NOT NULL DEFAULT FALSE,
			coverage_status TEXT NOT NULL DEFAULT '',
			input_mode TEXT NOT NULL DEFAULT '',
			coverage_reasons_json TEXT NOT NULL DEFAULT '[]',
			history_summary_used BOOLEAN NOT NULL DEFAULT FALSE,
			source_message_count INTEGER NOT NULL DEFAULT 0,
			incremental_overlap_count INTEGER NOT NULL DEFAULT 0,
			analyzed_message_count INTEGER NOT NULL DEFAULT 0,
			total_message_count INTEGER NOT NULL DEFAULT 0,
			semantic_probe_count INTEGER NOT NULL DEFAULT 0,
			semantic_candidate_count INTEGER NOT NULL DEFAULT 0,
			semantic_hit_count INTEGER NOT NULL DEFAULT 0,
			semantic_direct_allow_count INTEGER NOT NULL DEFAULT 0,
			semantic_direct_alert_count INTEGER NOT NULL DEFAULT 0,
			semantic_fallback_count INTEGER NOT NULL DEFAULT 0,
			model_calls_saved INTEGER NOT NULL DEFAULT 0,
			semantic_total_ms INTEGER NOT NULL DEFAULT 0,
			payload BYTEA NOT NULL
		)`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS storage_version INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS analysis_unit_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS analysis_trace_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS normalized_conversation_scope TEXT NOT NULL DEFAULT ''`,
		`UPDATE security_audit_results
			SET normalized_conversation_scope = COALESCE(convert_from(payload, 'UTF8')::jsonb->>'normalized_conversation_scope', '')
			WHERE normalized_conversation_scope = ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS decision_action TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS decision_source TEXT NOT NULL DEFAULT ''`,
		`UPDATE security_audit_results
			SET decision_source = COALESCE(
				convert_from(payload, 'UTF8')::jsonb->>'decision_source', ''
			)
			WHERE decision_source = ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS enforcement_mode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS enforcement_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS enforcement_target TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS model_call_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS billable_model_call_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS model_budget_exceeded BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS reaudit_of TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS superseded_by TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS coverage_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS input_mode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS coverage_reasons_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS history_summary_used BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS source_message_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS incremental_overlap_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS analyzed_message_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS total_message_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_probe_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_candidate_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_hit_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_direct_allow_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_direct_alert_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_fallback_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS model_calls_saved INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS semantic_total_ms INTEGER NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS security_audit_hourly_metrics (
			bucket_start TIMESTAMPTZ PRIMARY KEY,
			audits BIGINT NOT NULL DEFAULT 0,
			high BIGINT NOT NULL DEFAULT 0,
			medium BIGINT NOT NULL DEFAULT 0,
			low BIGINT NOT NULL DEFAULT 0,
			unknown BIGINT NOT NULL DEFAULT 0,
			blocked BIGINT NOT NULL DEFAULT 0,
			errors BIGINT NOT NULL DEFAULT 0,
			regex_hits BIGINT NOT NULL DEFAULT 0,
			regex_direct_hits BIGINT NOT NULL DEFAULT 0,
			regex_confirm_hits BIGINT NOT NULL DEFAULT 0,
			semantic_probes BIGINT NOT NULL DEFAULT 0,
			semantic_candidates BIGINT NOT NULL DEFAULT 0,
			semantic_hits BIGINT NOT NULL DEFAULT 0,
			semantic_direct_allows BIGINT NOT NULL DEFAULT 0,
			semantic_direct_alerts BIGINT NOT NULL DEFAULT 0,
			semantic_fallbacks BIGINT NOT NULL DEFAULT 0,
			model_calls_saved BIGINT NOT NULL DEFAULT 0,
			semantic_total_ms BIGINT NOT NULL DEFAULT 0
		)`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS review BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS not_evaluable BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS coverage_partial BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS slow_over_30 BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS slow_over_180 BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS budget_exceeded BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_hourly_metrics
			ADD COLUMN IF NOT EXISTS latency_ms BIGINT NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS security_audit_dimension_hourly_metrics (
			bucket_start TIMESTAMPTZ NOT NULL,
			dimension TEXT NOT NULL,
			name TEXT NOT NULL,
			audits BIGINT NOT NULL DEFAULT 0,
			high BIGINT NOT NULL DEFAULT 0,
			medium BIGINT NOT NULL DEFAULT 0,
			low BIGINT NOT NULL DEFAULT 0,
			errors BIGINT NOT NULL DEFAULT 0,
			last_audited TIMESTAMPTZ,
			PRIMARY KEY(bucket_start, dimension, name)
		)`,
		`CREATE TABLE IF NOT EXISTS security_audit_category_hourly_metrics (
			bucket_start TIMESTAMPTZ NOT NULL,
			category TEXT NOT NULL,
			audits BIGINT NOT NULL DEFAULT 0,
			high BIGINT NOT NULL DEFAULT 0,
			medium BIGINT NOT NULL DEFAULT 0,
			low BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY(bucket_start, category)
		)`,
		`CREATE TABLE IF NOT EXISTS security_audit_scope_hourly_metrics (
			bucket_start TIMESTAMPTZ NOT NULL,
			scope_kind TEXT NOT NULL,
			scope_value TEXT NOT NULL,
			terminal_id TEXT NOT NULL DEFAULT '',
			audits BIGINT NOT NULL DEFAULT 0,
			high_medium BIGINT NOT NULL DEFAULT 0,
			errors BIGINT NOT NULL DEFAULT 0,
			last_audited TIMESTAMPTZ,
			PRIMARY KEY(bucket_start, scope_kind, scope_value, terminal_id)
		)`,
		`CREATE OR REPLACE FUNCTION update_security_audit_hourly_metrics_fn()
		RETURNS trigger AS $$
		BEGIN
			IF TG_OP IN ('UPDATE','DELETE') THEN
				UPDATE security_audit_hourly_metrics SET
					audits=audits-1,
					high=high-CASE WHEN OLD.risk_level='high' THEN 1 ELSE 0 END,
					medium=medium-CASE WHEN OLD.risk_level='medium' THEN 1 ELSE 0 END,
					low=low-CASE WHEN OLD.risk_level='low' THEN 1 ELSE 0 END,
					unknown=unknown-CASE WHEN OLD.risk_level NOT IN ('high','medium','low') THEN 1 ELSE 0 END,
					blocked=blocked-CASE WHEN OLD.action='block' THEN 1 ELSE 0 END,
					errors=errors-CASE WHEN OLD.error<>'' OR OLD.action='error' THEN 1 ELSE 0 END,
					regex_hits=regex_hits-CASE WHEN OLD.categories_json LIKE '%"direct_rule:%'
						OR OLD.categories_json LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
					regex_direct_hits=regex_direct_hits-CASE WHEN OLD.categories_json LIKE '%"direct_rule:%' THEN 1 ELSE 0 END,
					regex_confirm_hits=regex_confirm_hits-CASE WHEN OLD.categories_json LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
					semantic_probes=semantic_probes-OLD.semantic_probe_count,
					semantic_candidates=semantic_candidates-OLD.semantic_candidate_count,
					semantic_hits=semantic_hits-OLD.semantic_hit_count,
					semantic_direct_allows=semantic_direct_allows-OLD.semantic_direct_allow_count,
					semantic_direct_alerts=semantic_direct_alerts-OLD.semantic_direct_alert_count,
					semantic_fallbacks=semantic_fallbacks-OLD.semantic_fallback_count,
					model_calls_saved=model_calls_saved-OLD.model_calls_saved,
					semantic_total_ms=semantic_total_ms-OLD.semantic_total_ms
				WHERE bucket_start=date_trunc('hour', OLD.audited_at);
			END IF;
			IF TG_OP IN ('INSERT','UPDATE') THEN
				INSERT INTO security_audit_hourly_metrics(
					bucket_start, audits, high, medium, low, unknown, blocked, errors,
					regex_hits, regex_direct_hits, regex_confirm_hits,
					semantic_probes, semantic_candidates, semantic_hits,
					semantic_direct_allows, semantic_direct_alerts,
					semantic_fallbacks, model_calls_saved, semantic_total_ms
				) VALUES(
					date_trunc('hour', NEW.audited_at), 1,
					CASE WHEN NEW.risk_level='high' THEN 1 ELSE 0 END,
					CASE WHEN NEW.risk_level='medium' THEN 1 ELSE 0 END,
					CASE WHEN NEW.risk_level='low' THEN 1 ELSE 0 END,
					CASE WHEN NEW.risk_level NOT IN ('high','medium','low') THEN 1 ELSE 0 END,
					CASE WHEN NEW.action='block' THEN 1 ELSE 0 END,
					CASE WHEN NEW.error<>'' OR NEW.action='error' THEN 1 ELSE 0 END,
					CASE WHEN NEW.categories_json LIKE '%"direct_rule:%'
						OR NEW.categories_json LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
					CASE WHEN NEW.categories_json LIKE '%"direct_rule:%' THEN 1 ELSE 0 END,
					CASE WHEN NEW.categories_json LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
					NEW.semantic_probe_count, NEW.semantic_candidate_count, NEW.semantic_hit_count,
					NEW.semantic_direct_allow_count, NEW.semantic_direct_alert_count,
					NEW.semantic_fallback_count, NEW.model_calls_saved, NEW.semantic_total_ms
				)
				ON CONFLICT(bucket_start) DO UPDATE SET
					audits=security_audit_hourly_metrics.audits+EXCLUDED.audits,
					high=security_audit_hourly_metrics.high+EXCLUDED.high,
					medium=security_audit_hourly_metrics.medium+EXCLUDED.medium,
					low=security_audit_hourly_metrics.low+EXCLUDED.low,
					unknown=security_audit_hourly_metrics.unknown+EXCLUDED.unknown,
					blocked=security_audit_hourly_metrics.blocked+EXCLUDED.blocked,
					errors=security_audit_hourly_metrics.errors+EXCLUDED.errors,
					regex_hits=security_audit_hourly_metrics.regex_hits+EXCLUDED.regex_hits,
					regex_direct_hits=security_audit_hourly_metrics.regex_direct_hits+EXCLUDED.regex_direct_hits,
					regex_confirm_hits=security_audit_hourly_metrics.regex_confirm_hits+EXCLUDED.regex_confirm_hits,
					semantic_probes=security_audit_hourly_metrics.semantic_probes+EXCLUDED.semantic_probes,
					semantic_candidates=security_audit_hourly_metrics.semantic_candidates+EXCLUDED.semantic_candidates,
					semantic_hits=security_audit_hourly_metrics.semantic_hits+EXCLUDED.semantic_hits,
					semantic_direct_allows=security_audit_hourly_metrics.semantic_direct_allows+EXCLUDED.semantic_direct_allows,
					semantic_direct_alerts=security_audit_hourly_metrics.semantic_direct_alerts+EXCLUDED.semantic_direct_alerts,
					semantic_fallbacks=security_audit_hourly_metrics.semantic_fallbacks+EXCLUDED.semantic_fallbacks,
					model_calls_saved=security_audit_hourly_metrics.model_calls_saved+EXCLUDED.model_calls_saved,
					semantic_total_ms=security_audit_hourly_metrics.semantic_total_ms+EXCLUDED.semantic_total_ms;
			END IF;
			RETURN NULL;
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS update_security_audit_hourly_metrics ON security_audit_results`,
		`CREATE TRIGGER update_security_audit_hourly_metrics
		 AFTER INSERT OR UPDATE OR DELETE ON security_audit_results
		 FOR EACH ROW EXECUTE FUNCTION update_security_audit_hourly_metrics_fn()`,
		`CREATE OR REPLACE FUNCTION apply_security_audit_rollup_fn(r JSONB, sign INTEGER)
		RETURNS void AS $$
		DECLARE
			bucket TIMESTAMPTZ;
		BEGIN
			bucket := date_trunc('hour', (r->>'audited_at')::timestamptz);
			INSERT INTO security_audit_hourly_metrics(
				bucket_start, audits, high, medium, low, unknown, blocked, errors,
				review, not_evaluable, coverage_partial, slow_over_30,
				slow_over_180, budget_exceeded, latency_ms,
				regex_hits, regex_direct_hits, regex_confirm_hits,
				semantic_probes, semantic_candidates, semantic_hits,
				semantic_direct_allows, semantic_direct_alerts,
				semantic_fallbacks, model_calls_saved, semantic_total_ms
			) VALUES(
				bucket, sign,
				sign*CASE WHEN r->>'risk_level'='high' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='medium' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='low' THEN 1 ELSE 0 END,
				sign*CASE WHEN NOT (r->>'risk_level' IN ('high','medium','low')) THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'action'='block' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'error','')<>'' OR r->>'action'='error' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'action'='review' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'action'='not_evaluable'
					OR (r->>'decision_action'='not_evaluable' AND r->>'action'<>'error') THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'coverage_status'='partial' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE((r->>'latency_ms')::bigint,0)>30000 THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE((r->>'latency_ms')::bigint,0)>180000 THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE((r->>'model_budget_exceeded')::boolean,false) THEN 1 ELSE 0 END,
				sign*COALESCE((r->>'latency_ms')::bigint,0),
				sign*CASE WHEN COALESCE(r->>'categories_json','') LIKE '%"direct_rule:%'
					OR COALESCE(r->>'categories_json','') LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'categories_json','') LIKE '%"direct_rule:%' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'categories_json','') LIKE '%"confirm_rule:%' THEN 1 ELSE 0 END,
				sign*COALESCE((r->>'semantic_probe_count')::bigint,0),
				sign*COALESCE((r->>'semantic_candidate_count')::bigint,0),
				sign*COALESCE((r->>'semantic_hit_count')::bigint,0),
				sign*COALESCE((r->>'semantic_direct_allow_count')::bigint,0),
				sign*COALESCE((r->>'semantic_direct_alert_count')::bigint,0),
				sign*COALESCE((r->>'semantic_fallback_count')::bigint,0),
				sign*COALESCE((r->>'model_calls_saved')::bigint,0),
				sign*COALESCE((r->>'semantic_total_ms')::bigint,0)
			)
			ON CONFLICT(bucket_start) DO UPDATE SET
				audits=security_audit_hourly_metrics.audits+EXCLUDED.audits,
				high=security_audit_hourly_metrics.high+EXCLUDED.high,
				medium=security_audit_hourly_metrics.medium+EXCLUDED.medium,
				low=security_audit_hourly_metrics.low+EXCLUDED.low,
				unknown=security_audit_hourly_metrics.unknown+EXCLUDED.unknown,
				blocked=security_audit_hourly_metrics.blocked+EXCLUDED.blocked,
				errors=security_audit_hourly_metrics.errors+EXCLUDED.errors,
				review=security_audit_hourly_metrics.review+EXCLUDED.review,
				not_evaluable=security_audit_hourly_metrics.not_evaluable+EXCLUDED.not_evaluable,
				coverage_partial=security_audit_hourly_metrics.coverage_partial+EXCLUDED.coverage_partial,
				slow_over_30=security_audit_hourly_metrics.slow_over_30+EXCLUDED.slow_over_30,
				slow_over_180=security_audit_hourly_metrics.slow_over_180+EXCLUDED.slow_over_180,
				budget_exceeded=security_audit_hourly_metrics.budget_exceeded+EXCLUDED.budget_exceeded,
				latency_ms=security_audit_hourly_metrics.latency_ms+EXCLUDED.latency_ms,
				regex_hits=security_audit_hourly_metrics.regex_hits+EXCLUDED.regex_hits,
				regex_direct_hits=security_audit_hourly_metrics.regex_direct_hits+EXCLUDED.regex_direct_hits,
				regex_confirm_hits=security_audit_hourly_metrics.regex_confirm_hits+EXCLUDED.regex_confirm_hits,
				semantic_probes=security_audit_hourly_metrics.semantic_probes+EXCLUDED.semantic_probes,
				semantic_candidates=security_audit_hourly_metrics.semantic_candidates+EXCLUDED.semantic_candidates,
				semantic_hits=security_audit_hourly_metrics.semantic_hits+EXCLUDED.semantic_hits,
				semantic_direct_allows=security_audit_hourly_metrics.semantic_direct_allows+EXCLUDED.semantic_direct_allows,
				semantic_direct_alerts=security_audit_hourly_metrics.semantic_direct_alerts+EXCLUDED.semantic_direct_alerts,
				semantic_fallbacks=security_audit_hourly_metrics.semantic_fallbacks+EXCLUDED.semantic_fallbacks,
				model_calls_saved=security_audit_hourly_metrics.model_calls_saved+EXCLUDED.model_calls_saved,
				semantic_total_ms=security_audit_hourly_metrics.semantic_total_ms+EXCLUDED.semantic_total_ms;

			INSERT INTO security_audit_dimension_hourly_metrics(
				bucket_start, dimension, name, audits, high, medium, low, errors,
				last_audited
			)
			SELECT bucket, d.dimension, d.name, sign,
				sign*CASE WHEN r->>'risk_level'='high' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='medium' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='low' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'error','')<>'' OR r->>'action'='error' THEN 1 ELSE 0 END,
				CASE WHEN sign>0 THEN (r->>'audited_at')::timestamptz ELSE NULL END
			FROM (VALUES
				('agent', NULLIF(trim(r->>'agent_type'),'')),
				('action', COALESCE(NULLIF(trim(r->>'action'),''),'unknown')),
				('direction', COALESCE(NULLIF(trim(r->>'direction'),''),'unknown')),
				('domain', COALESCE(NULLIF(trim(r->>'domain'),''),'unknown')),
				('terminal', NULLIF(trim(r->>'terminal_id'),''))
			) AS d(dimension,name)
			WHERE d.name IS NOT NULL
			ON CONFLICT(bucket_start, dimension, name) DO UPDATE SET
				audits=security_audit_dimension_hourly_metrics.audits+EXCLUDED.audits,
				high=security_audit_dimension_hourly_metrics.high+EXCLUDED.high,
				medium=security_audit_dimension_hourly_metrics.medium+EXCLUDED.medium,
				low=security_audit_dimension_hourly_metrics.low+EXCLUDED.low,
				errors=security_audit_dimension_hourly_metrics.errors+EXCLUDED.errors,
				last_audited=GREATEST(
					security_audit_dimension_hourly_metrics.last_audited,
					EXCLUDED.last_audited
				);

			INSERT INTO security_audit_dimension_hourly_metrics(
				bucket_start, dimension, name, audits, high, medium, low, errors,
				last_audited
			)
			SELECT bucket, 'coverage_reason', trim(reason), sign,
				sign*CASE WHEN r->>'risk_level'='high' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='medium' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='low' THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'error','')<>'' OR r->>'action'='error' THEN 1 ELSE 0 END,
				CASE WHEN sign>0 THEN (r->>'audited_at')::timestamptz ELSE NULL END
			FROM jsonb_array_elements_text(
				CASE WHEN jsonb_typeof(COALESCE((r->>'coverage_reasons_json')::jsonb,'[]'::jsonb))='array'
					THEN COALESCE((r->>'coverage_reasons_json')::jsonb,'[]'::jsonb)
					ELSE '[]'::jsonb END
			) AS reason
			WHERE trim(reason)<>''
			ON CONFLICT(bucket_start, dimension, name) DO UPDATE SET
				audits=security_audit_dimension_hourly_metrics.audits+EXCLUDED.audits,
				last_audited=GREATEST(
					security_audit_dimension_hourly_metrics.last_audited,
					EXCLUDED.last_audited
				);

			INSERT INTO security_audit_category_hourly_metrics(
				bucket_start, category, audits, high, medium, low
			)
			SELECT bucket, trim(category), sign,
				sign*CASE WHEN r->>'risk_level'='high' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='medium' THEN 1 ELSE 0 END,
				sign*CASE WHEN r->>'risk_level'='low' THEN 1 ELSE 0 END
			FROM jsonb_array_elements_text(
				CASE WHEN jsonb_typeof(COALESCE((r->>'categories_json')::jsonb,'[]'::jsonb))='array'
					THEN COALESCE((r->>'categories_json')::jsonb,'[]'::jsonb)
					ELSE '[]'::jsonb END
			) AS category
			WHERE trim(category)<>''
			ON CONFLICT(bucket_start, category) DO UPDATE SET
				audits=security_audit_category_hourly_metrics.audits+EXCLUDED.audits,
				high=security_audit_category_hourly_metrics.high+EXCLUDED.high,
				medium=security_audit_category_hourly_metrics.medium+EXCLUDED.medium,
				low=security_audit_category_hourly_metrics.low+EXCLUDED.low;

			INSERT INTO security_audit_scope_hourly_metrics(
				bucket_start, scope_kind, scope_value, terminal_id,
				audits, high_medium, errors, last_audited
			)
			SELECT bucket, d.kind, d.value, COALESCE(NULLIF(trim(r->>'terminal_id'),''),''),
				sign,
				sign*CASE WHEN r->>'risk_level' IN ('high','medium') THEN 1 ELSE 0 END,
				sign*CASE WHEN COALESCE(r->>'error','')<>'' OR r->>'action'='error' THEN 1 ELSE 0 END,
				CASE WHEN sign>0 THEN (r->>'audited_at')::timestamptz ELSE NULL END
			FROM (VALUES
				('session', NULLIF(trim(COALESCE(NULLIF(r->>'chat_session_id',''), r->>'flow_id')),'')),
				('agent', NULLIF(trim(r->>'agent_type'),''))
			) AS d(kind,value)
			WHERE d.value IS NOT NULL
			ON CONFLICT(bucket_start, scope_kind, scope_value, terminal_id) DO UPDATE SET
				audits=security_audit_scope_hourly_metrics.audits+EXCLUDED.audits,
				high_medium=security_audit_scope_hourly_metrics.high_medium+EXCLUDED.high_medium,
				errors=security_audit_scope_hourly_metrics.errors+EXCLUDED.errors,
				last_audited=GREATEST(
					security_audit_scope_hourly_metrics.last_audited,
					EXCLUDED.last_audited
				);
		END;
		$$ LANGUAGE plpgsql`,
		`CREATE OR REPLACE FUNCTION update_security_audit_rollup_fn()
		RETURNS trigger AS $$
		BEGIN
			IF TG_OP IN ('UPDATE','DELETE') AND COALESCE(OLD.superseded_by,'')='' THEN
				PERFORM apply_security_audit_rollup_fn(to_jsonb(OLD), -1);
			END IF;
			IF TG_OP IN ('INSERT','UPDATE') AND COALESCE(NEW.superseded_by,'')='' THEN
				PERFORM apply_security_audit_rollup_fn(to_jsonb(NEW), 1);
			END IF;
			RETURN NULL;
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS update_security_audit_hourly_metrics ON security_audit_results`,
		`DROP TRIGGER IF EXISTS update_security_audit_rollup ON security_audit_results`,
		`CREATE TRIGGER update_security_audit_rollup
		 AFTER INSERT OR UPDATE OR DELETE ON security_audit_results
		 FOR EACH ROW EXECUTE FUNCTION update_security_audit_rollup_fn()`,
		`DO $$
		BEGIN
			IF NOT EXISTS (
				SELECT 1 FROM gateway_config WHERE key='security_audit_rollup_version'
			) THEN
				DELETE FROM security_audit_hourly_metrics;
				DELETE FROM security_audit_dimension_hourly_metrics;
				DELETE FROM security_audit_category_hourly_metrics;
				DELETE FROM security_audit_scope_hourly_metrics;
				PERFORM apply_security_audit_rollup_fn(to_jsonb(result), 1)
				FROM security_audit_results result
				WHERE COALESCE(result.superseded_by,'')='';
				INSERT INTO gateway_config(key,value,updated_at)
				VALUES('security_audit_rollup_version','1',now())
				ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at;
			END IF;
		END;
		$$`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS latest_prompt_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS latest_response_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS evidence_preview_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_results ADD COLUMN IF NOT EXISTS latest_message_at TIMESTAMPTZ`,
		`CREATE TABLE IF NOT EXISTS security_audit_jobs (
			job_id TEXT PRIMARY KEY,
			flow_id TEXT NOT NULL,
			chat_session_id TEXT NOT NULL,
			status TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			payload BYTEA NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL,
			started_at TIMESTAMPTZ,
			finished_at TIMESTAMPTZ
		)`,
		`UPDATE security_audit_results AS result
		 SET latest_message_at = job.created_at
		 FROM security_audit_jobs AS job
		 WHERE result.job_id = job.job_id
		   AND result.latest_message_at IS NULL
		   AND result.conversation_count > 0`,
		`CREATE TABLE IF NOT EXISTS security_audit_evidence (
			audit_id TEXT NOT NULL,
			evidence_index INTEGER NOT NULL,
			segment_id TEXT NOT NULL DEFAULT '',
			message_id TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT '',
			event TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			source_kind TEXT NOT NULL DEFAULT '',
			rule_id TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			evidence_start INTEGER NOT NULL DEFAULT 0,
			evidence_end INTEGER NOT NULL DEFAULT 0,
			evidence_hash TEXT NOT NULL DEFAULT '',
			content_hash TEXT NOT NULL DEFAULT '',
			signals_json TEXT NOT NULL DEFAULT '[]',
			facts_json TEXT NOT NULL DEFAULT '[]',
			text TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(audit_id, evidence_index),
			FOREIGN KEY (audit_id) REFERENCES security_audit_results(audit_id) ON DELETE CASCADE
		)`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS message_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS tool_use_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS event TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS tool_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS source_kind TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS rule_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS evidence_start INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS evidence_end INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS evidence_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_audit_evidence ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS security_audit_finding_evidence_refs (
			audit_id TEXT NOT NULL,
			finding_index INTEGER NOT NULL,
			ref_index INTEGER NOT NULL,
			message_id TEXT NOT NULL,
			tool_use_id TEXT NOT NULL DEFAULT '',
			source_kind TEXT NOT NULL DEFAULT '',
			evidence_start INTEGER NOT NULL DEFAULT 0,
			evidence_end INTEGER NOT NULL DEFAULT 0,
			evidence_hash TEXT NOT NULL,
			quote_hash TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(audit_id, finding_index, ref_index),
			FOREIGN KEY (audit_id) REFERENCES security_audit_results(audit_id) ON DELETE CASCADE
		)`,
		`ALTER TABLE security_audit_finding_evidence_refs ADD COLUMN IF NOT EXISTS quote_hash TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS security_audit_messages (
			audit_id TEXT NOT NULL,
			message_index INTEGER NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			content_hash TEXT NOT NULL DEFAULT '',
			event TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(audit_id, message_index),
			FOREIGN KEY (audit_id) REFERENCES security_audit_results(audit_id) ON DELETE CASCADE
		)`,
		`ALTER TABLE security_audit_messages ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS security_audit_content_objects (
			object_hash TEXT PRIMARY KEY,
			encoding TEXT NOT NULL,
			key_version TEXT NOT NULL DEFAULT '',
			nonce BYTEA,
			content BYTEA NOT NULL,
			byte_length INTEGER NOT NULL,
			ref_count BIGINT NOT NULL DEFAULT 1,
			created_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_content_objects_last_seen
		 ON security_audit_content_objects(last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_messages_content_hash
		 ON security_audit_messages(content_hash) WHERE content_hash <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_evidence_content_hash
		 ON security_audit_evidence(content_hash) WHERE content_hash <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_finding_refs_quote_hash
		 ON security_audit_finding_evidence_refs(quote_hash) WHERE quote_hash <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_results_latest_prompt_hash
		 ON security_audit_results(latest_prompt_hash) WHERE latest_prompt_hash <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_results_latest_response_hash
		 ON security_audit_results(latest_response_hash) WHERE latest_response_hash <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_results_evidence_preview_hash
		 ON security_audit_results(evidence_preview_hash) WHERE evidence_preview_hash <> ''`,
		`CREATE TABLE IF NOT EXISTS security_audit_evidence_access (
			access_id BIGSERIAL PRIMARY KEY,
			audit_id TEXT NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			remote_address TEXT NOT NULL DEFAULT '',
			purpose TEXT NOT NULL DEFAULT 'audit_detail',
			accessed_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_evidence_access_audit
		 ON security_audit_evidence_access(audit_id, accessed_at DESC)`,
		`CREATE TABLE IF NOT EXISTS security_history_summary_tasks (
			task_id TEXT PRIMARY KEY,
			chat_session_id TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TIMESTAMPTZ NOT NULL,
			last_error TEXT NOT NULL DEFAULT '',
			payload BYTEA NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_history_summary_tasks_pending
		 ON security_history_summary_tasks(status, next_attempt_at, created_at)`,
		`CREATE TABLE IF NOT EXISTS security_history_summaries (
			chat_session_id TEXT PRIMARY KEY,
			summary_json TEXT NOT NULL,
			source_group_ids_json TEXT NOT NULL DEFAULT '[]',
			source_message_count INTEGER NOT NULL DEFAULT 0,
			model TEXT NOT NULL DEFAULT '',
			prompt_version TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_history_summary_versions (
			summary_id TEXT PRIMARY KEY,
			chat_session_id TEXT NOT NULL,
			parent_summary_id TEXT NOT NULL DEFAULT '',
			summary_kind TEXT NOT NULL DEFAULT 'delta',
			aggregated_from_summary_ids_json TEXT NOT NULL DEFAULT '[]',
			version INTEGER NOT NULL DEFAULT 1,
			active BOOLEAN NOT NULL DEFAULT TRUE,
			summary_json TEXT NOT NULL,
			source_group_ids_json TEXT NOT NULL DEFAULT '[]',
			delta_source_group_ids_json TEXT NOT NULL DEFAULT '[]',
			covered_source_group_ids_json TEXT NOT NULL DEFAULT '[]',
			delta_source_message_count INTEGER NOT NULL DEFAULT 0,
			covered_source_message_count INTEGER NOT NULL DEFAULT 0,
			source_message_count INTEGER NOT NULL DEFAULT 0,
			source_tokens INTEGER NOT NULL DEFAULT 0,
			source_turns INTEGER NOT NULL DEFAULT 0,
			summary_hash TEXT NOT NULL DEFAULT '',
			source_hash TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			prompt_version TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`ALTER TABLE security_history_summary_versions
		 ADD COLUMN IF NOT EXISTS source_hash TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_history_summary_versions_active
		 ON security_history_summary_versions(chat_session_id, active, created_at, summary_id)`,
		`INSERT INTO security_history_summary_versions(
			summary_id, chat_session_id, parent_summary_id, summary_kind,
			aggregated_from_summary_ids_json, version, active, summary_json,
			source_group_ids_json, delta_source_group_ids_json,
			covered_source_group_ids_json, delta_source_message_count,
			covered_source_message_count, source_message_count, source_tokens,
			source_turns, summary_hash, source_hash, model, prompt_version, created_at
		)
		SELECT
			'legacy-' || md5(chat_session_id || summary_json),
			chat_session_id,
			COALESCE(summary_json::jsonb->>'previous_summary_id',''),
			'delta',
			'[]',
			1,
			TRUE,
			summary_json,
			source_group_ids_json,
			COALESCE(summary_json::jsonb->'delta_source_group_ids','[]'::jsonb)::text,
			source_group_ids_json,
			COALESCE((summary_json::jsonb->>'delta_source_message_count')::int, source_message_count),
			COALESCE((summary_json::jsonb->>'covered_source_message_count')::int, source_message_count),
			source_message_count,
			COALESCE((summary_json::jsonb->>'source_tokens')::int, 0),
			COALESCE((summary_json::jsonb->>'source_turns')::int, 0),
			md5(summary_json),
			'',
			model,
			prompt_version,
			created_at
		FROM security_history_summaries h
		WHERE NOT EXISTS (
			SELECT 1 FROM security_history_summary_versions v
			WHERE v.chat_session_id=h.chat_session_id
		)`,
		`CREATE TABLE IF NOT EXISTS security_audit_source_state (
			chat_session_id TEXT PRIMARY KEY,
			message_count INTEGER NOT NULL DEFAULT 0,
			fingerprints_json TEXT NOT NULL DEFAULT '[]',
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_alert_events (
			alert_id TEXT PRIMARY KEY,
			fingerprint TEXT NOT NULL UNIQUE,
			source TEXT NOT NULL DEFAULT '',
			chat_session_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			occurrence_count BIGINT NOT NULL DEFAULT 1,
			risk_level TEXT NOT NULL,
			decision_action TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'new',
			owner TEXT NOT NULL DEFAULT '',
			sla_due_at TIMESTAMPTZ,
			resolution TEXT NOT NULL DEFAULT '',
			resolution_reason TEXT NOT NULL DEFAULT '',
			latest_decision_id TEXT NOT NULL DEFAULT '',
			latest_enforcement_id TEXT NOT NULL DEFAULT '',
			categories_json TEXT NOT NULL DEFAULT '[]',
			rule_ids_json TEXT NOT NULL DEFAULT '[]',
			fact_ids_json TEXT NOT NULL DEFAULT '[]',
			decision_ids_json TEXT NOT NULL DEFAULT '[]',
			evidence_refs_json TEXT NOT NULL DEFAULT '[]',
			policy_version TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_alert_events_last_seen
		 ON security_alert_events(last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_alert_events_status
		 ON security_alert_events(status, last_seen_at DESC)`,
		`ALTER TABLE security_alert_events ADD COLUMN IF NOT EXISTS canonical_incident_id TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_security_alert_events_incident
		 ON security_alert_events(canonical_incident_id, last_seen_at DESC)`,
		`UPDATE security_alert_events
		 SET sla_due_at=created_at +
			CASE risk_level WHEN 'high' THEN INTERVAL '4 hours'
				WHEN 'medium' THEN INTERVAL '24 hours'
				ELSE INTERVAL '72 hours' END
		 WHERE sla_due_at IS NULL`,
		`CREATE TABLE IF NOT EXISTS gateway_finding_states (
			finding_id TEXT PRIMARY KEY,
			status TEXT NOT NULL DEFAULT 'new',
			owner TEXT NOT NULL DEFAULT '',
			due_at TIMESTAMPTZ,
			note TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_finding_events (
			event_id BIGSERIAL PRIMARY KEY,
			finding_id TEXT NOT NULL,
			from_status TEXT NOT NULL DEFAULT '',
			to_status TEXT NOT NULL,
			owner TEXT NOT NULL DEFAULT '',
			due_at TIMESTAMPTZ,
			note TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_finding_events_id
		 ON gateway_finding_events(finding_id, created_at DESC, event_id DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_policy_heads (
			policy_kind TEXT PRIMARY KEY,
			next_revision BIGINT NOT NULL DEFAULT 1,
			published_revision BIGINT NOT NULL DEFAULT 0,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS gateway_policy_revisions (
			revision_id TEXT PRIMARY KEY,
			policy_kind TEXT NOT NULL,
			revision BIGINT NOT NULL,
			status TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			payload BYTEA NOT NULL,
			payload_sha256 TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			published_by TEXT NOT NULL DEFAULT '',
			published_at TIMESTAMPTZ,
			source_revision BIGINT,
			UNIQUE(policy_kind, revision)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_policy_revisions_kind
		 ON gateway_policy_revisions(policy_kind, revision DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_access_metadata (
			kind TEXT NOT NULL,
			entity_id TEXT NOT NULL,
			owner TEXT NOT NULL DEFAULT '',
			business_unit TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			signing_enabled BOOLEAN NOT NULL DEFAULT FALSE,
			updated_by TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(kind, entity_id)
		)`,
		`ALTER TABLE gateway_access_metadata
		 ADD COLUMN IF NOT EXISTS signing_enabled BOOLEAN NOT NULL DEFAULT FALSE`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_metadata_owner
			 ON gateway_access_metadata(kind, owner)`,
		`CREATE TABLE IF NOT EXISTS gateway_access_identity_aliases (
				alias_aid TEXT PRIMARY KEY,
				canonical_aid TEXT NOT NULL,
				reason TEXT NOT NULL DEFAULT '',
				created_by TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMPTZ NOT NULL,
				updated_at TIMESTAMPTZ NOT NULL
			)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_identity_aliases_canonical
			 ON gateway_access_identity_aliases(canonical_aid, updated_at DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_access_revocations (
			revocation_id TEXT PRIMARY KEY,
			scope TEXT NOT NULL,
			target_id TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_revocations_target
			 ON gateway_access_revocations(scope, target_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_access_approval_grants (
				approval_id TEXT PRIMARY KEY,
				aid TEXT NOT NULL,
				action TEXT NOT NULL,
				resource_id TEXT NOT NULL DEFAULT '',
				host TEXT NOT NULL DEFAULT '',
				reason TEXT NOT NULL DEFAULT '',
				created_by TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMPTZ NOT NULL,
				expires_at TIMESTAMPTZ NOT NULL
			)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_approval_grants_subject
			 ON gateway_access_approval_grants(aid, action, expires_at DESC)`,
		`CREATE TABLE IF NOT EXISTS gateway_access_decisions (
			decision_id TEXT PRIMARY KEY,
			occurred_at TIMESTAMPTZ NOT NULL,
			terminal_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			tid TEXT NOT NULL DEFAULT '',
			aid TEXT NOT NULL DEFAULT '',
			iid TEXT NOT NULL DEFAULT '',
			eid TEXT NOT NULL DEFAULT '',
			identity_name TEXT NOT NULL DEFAULT '',
				identity_type TEXT NOT NULL DEFAULT '',
				app_id TEXT NOT NULL DEFAULT '',
				process_path TEXT NOT NULL DEFAULT '',
				process_start TEXT NOT NULL DEFAULT '',
				executable_sha256 TEXT NOT NULL DEFAULT '',
				boot_id TEXT NOT NULL DEFAULT '',
				action TEXT NOT NULL DEFAULT '',
			resource_id TEXT NOT NULL DEFAULT '',
			resource_name TEXT NOT NULL DEFAULT '',
			resource_type TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			decision TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			matched_rules_json TEXT NOT NULL DEFAULT '[]',
			policy_mode TEXT NOT NULL DEFAULT '',
			policy_revision TEXT NOT NULL DEFAULT '',
			latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
			trace_json TEXT NOT NULL DEFAULT '{}'
		)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_decisions_time
		 ON gateway_access_decisions(occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_decisions_result
		 ON gateway_access_decisions(decision, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_decisions_identity
		 ON gateway_access_decisions(aid, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_access_decisions_terminal
			 ON gateway_access_decisions(terminal_id, occurred_at DESC)`,
		`ALTER TABLE gateway_access_decisions
			 ADD COLUMN IF NOT EXISTS process_start TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_access_decisions
			 ADD COLUMN IF NOT EXISTS executable_sha256 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_access_decisions
			 ADD COLUMN IF NOT EXISTS boot_id TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS security_terminal_policies (
			terminal_id TEXT PRIMARY KEY,
			block_on_risk BOOLEAN NOT NULL DEFAULT FALSE,
			quarantined BOOLEAN NOT NULL DEFAULT FALSE,
			reason TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS llm_token_usage (
			usage_id BIGSERIAL PRIMARY KEY,
			recorded_at TIMESTAMPTZ NOT NULL,
			session_id TEXT NOT NULL DEFAULT '',
			chat_session_id TEXT NOT NULL DEFAULT '',
			run_id TEXT NOT NULL DEFAULT '',
			call_group_id TEXT NOT NULL DEFAULT '',
			analysis_type TEXT NOT NULL DEFAULT '',
			direction TEXT NOT NULL DEFAULT '',
			stage TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			prompt_tokens INTEGER NOT NULL DEFAULT 0,
			completion_tokens INTEGER NOT NULL DEFAULT 0,
			cached_tokens INTEGER NOT NULL DEFAULT 0,
			reasoning_tokens INTEGER NOT NULL DEFAULT 0,
			total_tokens INTEGER NOT NULL DEFAULT 0,
			latency_ms INTEGER NOT NULL DEFAULT 0,
			status_code INTEGER NOT NULL DEFAULT 0,
			success BOOLEAN NOT NULL DEFAULT TRUE
		)`,
		`CREATE TABLE IF NOT EXISTS llm_token_usage_hourly_metrics (
			bucket_start TIMESTAMPTZ NOT NULL,
			session_key TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			stage TEXT NOT NULL DEFAULT '',
			analysis_type TEXT NOT NULL DEFAULT '',
			direction TEXT NOT NULL DEFAULT '',
			success BOOLEAN NOT NULL DEFAULT TRUE,
			calls BIGINT NOT NULL DEFAULT 0,
			prompt_tokens BIGINT NOT NULL DEFAULT 0,
			completion_tokens BIGINT NOT NULL DEFAULT 0,
			cached_tokens BIGINT NOT NULL DEFAULT 0,
			reasoning_tokens BIGINT NOT NULL DEFAULT 0,
			total_tokens BIGINT NOT NULL DEFAULT 0,
			latency_ms BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY(
				bucket_start, session_key, model, stage, analysis_type, direction, success
			)
		)`,
		`CREATE OR REPLACE FUNCTION update_llm_token_usage_hourly_metrics_fn()
		RETURNS trigger AS $$
		DECLARE
			sign INTEGER;
			row_value RECORD;
		BEGIN
			IF TG_OP = 'DELETE' THEN
				row_value := OLD;
				sign := -1;
			ELSIF TG_OP = 'UPDATE' THEN
				UPDATE llm_token_usage_hourly_metrics SET
					calls=calls-1,
					prompt_tokens=prompt_tokens-OLD.prompt_tokens,
					completion_tokens=completion_tokens-OLD.completion_tokens,
					cached_tokens=cached_tokens-OLD.cached_tokens,
					reasoning_tokens=reasoning_tokens-OLD.reasoning_tokens,
					total_tokens=total_tokens-OLD.total_tokens,
					latency_ms=latency_ms-OLD.latency_ms
				WHERE bucket_start=date_trunc('hour', OLD.recorded_at)
				  AND session_key=trim(COALESCE(NULLIF(OLD.chat_session_id,''), OLD.session_id))
				  AND model=trim(OLD.model) AND stage=trim(OLD.stage)
				  AND analysis_type=trim(OLD.analysis_type)
				  AND direction=trim(OLD.direction) AND success=OLD.success;
				row_value := NEW;
				sign := 1;
			ELSE
				row_value := NEW;
				sign := 1;
			END IF;
			INSERT INTO llm_token_usage_hourly_metrics(
				bucket_start, session_key, model, stage, analysis_type, direction,
				success, calls, prompt_tokens, completion_tokens, cached_tokens,
				reasoning_tokens, total_tokens, latency_ms
			) VALUES(
				date_trunc('hour', row_value.recorded_at),
				trim(COALESCE(NULLIF(row_value.chat_session_id,''), row_value.session_id)),
				trim(row_value.model), trim(row_value.stage), trim(row_value.analysis_type),
				trim(row_value.direction), row_value.success, sign,
				sign*row_value.prompt_tokens, sign*row_value.completion_tokens,
				sign*row_value.cached_tokens, sign*row_value.reasoning_tokens,
				sign*row_value.total_tokens, sign*row_value.latency_ms
			)
			ON CONFLICT(
				bucket_start, session_key, model, stage, analysis_type, direction, success
			) DO UPDATE SET
				calls=llm_token_usage_hourly_metrics.calls+EXCLUDED.calls,
				prompt_tokens=llm_token_usage_hourly_metrics.prompt_tokens+EXCLUDED.prompt_tokens,
				completion_tokens=llm_token_usage_hourly_metrics.completion_tokens+EXCLUDED.completion_tokens,
				cached_tokens=llm_token_usage_hourly_metrics.cached_tokens+EXCLUDED.cached_tokens,
				reasoning_tokens=llm_token_usage_hourly_metrics.reasoning_tokens+EXCLUDED.reasoning_tokens,
				total_tokens=llm_token_usage_hourly_metrics.total_tokens+EXCLUDED.total_tokens,
				latency_ms=llm_token_usage_hourly_metrics.latency_ms+EXCLUDED.latency_ms;
			RETURN NULL;
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS update_llm_token_usage_hourly_metrics ON llm_token_usage`,
		`CREATE TRIGGER update_llm_token_usage_hourly_metrics
		 AFTER INSERT OR UPDATE OR DELETE ON llm_token_usage
		 FOR EACH ROW EXECUTE FUNCTION update_llm_token_usage_hourly_metrics_fn()`,
		`DO $$
		BEGIN
			IF NOT EXISTS (
				SELECT 1 FROM gateway_config WHERE key='llm_token_usage_aggregate_version'
			) THEN
				INSERT INTO llm_token_usage_hourly_metrics(
					bucket_start, session_key, model, stage, analysis_type, direction,
					success, calls, prompt_tokens, completion_tokens, cached_tokens,
					reasoning_tokens, total_tokens, latency_ms
				)
				SELECT date_trunc('hour', recorded_at),
					trim(COALESCE(NULLIF(chat_session_id,''), session_id)),
					trim(model), trim(stage), trim(analysis_type), trim(direction),
					success, count(*), COALESCE(sum(prompt_tokens),0),
					COALESCE(sum(completion_tokens),0), COALESCE(sum(cached_tokens),0),
					COALESCE(sum(reasoning_tokens),0), COALESCE(sum(total_tokens),0),
					COALESCE(sum(latency_ms),0)
				FROM llm_token_usage
				GROUP BY 1,2,3,4,5,6,7
				ON CONFLICT(
					bucket_start, session_key, model, stage, analysis_type, direction, success
				) DO UPDATE SET
					calls=EXCLUDED.calls,
					prompt_tokens=EXCLUDED.prompt_tokens,
					completion_tokens=EXCLUDED.completion_tokens,
					cached_tokens=EXCLUDED.cached_tokens,
					reasoning_tokens=EXCLUDED.reasoning_tokens,
					total_tokens=EXCLUDED.total_tokens,
					latency_ms=EXCLUDED.latency_ms;
				INSERT INTO gateway_config(key,value,updated_at)
				VALUES('llm_token_usage_aggregate_version','1',now())
				ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at;
			END IF;
		END;
		$$`,
		`CREATE TABLE IF NOT EXISTS sessions (
			session_id TEXT PRIMARY KEY,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL,
			payload BYTEA NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_events (
			event_id BIGSERIAL PRIMARY KEY,
			event_time TIMESTAMPTZ NOT NULL,
			kind TEXT NOT NULL,
			session_id TEXT NOT NULL,
			payload BYTEA NOT NULL
		)`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS call_id_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS source_event_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS event_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS original_tool_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS canonical_tool_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS capability TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS arguments_raw_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS result_raw_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS content_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS content_size INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS content_ref TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS normalization_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS normalization_warnings_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS analysis_disposition TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS coverage_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS result_received_at TIMESTAMPTZ`,
		`ALTER TABLE sandbox_tool_exchanges ADD COLUMN IF NOT EXISTS pending_deadline TIMESTAMPTZ`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS taxonomy_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS normalization_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS trigger_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS seed_event_ids_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS enforcement_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS verdict_conflict BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS detail_missing BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS recall_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS analysis_path TEXT NOT NULL DEFAULT 'model'`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS model_call_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS prompt_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS completion_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS cached_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS total_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS recommended_action TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS exchange_fingerprint TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS authorization_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS authorization_evidence_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS taxonomy_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS enforcement_status TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS sandbox_turns (
			source_session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'collecting',
			content_version INTEGER NOT NULL DEFAULT 1,
			exchange_count INTEGER NOT NULL DEFAULT 0,
			paired_count INTEGER NOT NULL DEFAULT 0,
			pending_count INTEGER NOT NULL DEFAULT 0,
			orphan_count INTEGER NOT NULL DEFAULT 0,
			unavailable_count INTEGER NOT NULL DEFAULT 0,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			completed_at TIMESTAMPTZ,
			run_id TEXT NOT NULL DEFAULT '',
			run_count INTEGER NOT NULL DEFAULT 0,
			run_content_version INTEGER NOT NULL DEFAULT 0,
			auto_eligible BOOLEAN NOT NULL DEFAULT TRUE,
			PRIMARY KEY(source_session_id, turn_id)
		)`,
		`ALTER TABLE sandbox_turns ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_turns ADD COLUMN IF NOT EXISTS auto_eligible BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE sandbox_turns ADD COLUMN IF NOT EXISTS run_content_version INTEGER NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS security_session_state (
			chat_session_id TEXT PRIMARY KEY,
			session_lineage_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			conversation_version BIGINT NOT NULL DEFAULT 0,
			last_request_hash TEXT NOT NULL DEFAULT '',
			last_request_fingerprints_json TEXT NOT NULL DEFAULT '[]',
			last_request_messages_json TEXT NOT NULL DEFAULT '[]',
			last_response_key TEXT NOT NULL DEFAULT '',
			last_response_hash TEXT NOT NULL DEFAULT '',
			last_response_states_json TEXT NOT NULL DEFAULT '[]',
			last_response_messages_json TEXT NOT NULL DEFAULT '[]',
			last_exchange_id TEXT NOT NULL DEFAULT '',
			pending_tool_count INTEGER NOT NULL DEFAULT 0,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_session_pending_tool_calls (
			chat_session_id TEXT NOT NULL,
			call_id TEXT NOT NULL,
			tool_name TEXT NOT NULL DEFAULT '',
			call_exchange_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			arguments TEXT NOT NULL DEFAULT '',
			arguments_hash TEXT NOT NULL DEFAULT '',
			call_sequence INTEGER NOT NULL DEFAULT 0,
			message_json TEXT NOT NULL DEFAULT '{}',
			content_version INTEGER NOT NULL DEFAULT 1,
			normalization_version TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'awaiting_result',
			wait_deadline TIMESTAMPTZ NOT NULL,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(chat_session_id, call_id),
			FOREIGN KEY(chat_session_id) REFERENCES security_session_state(chat_session_id)
				ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS security_session_tool_pairs (
			chat_session_id TEXT NOT NULL,
			call_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			call_exchange_id TEXT NOT NULL DEFAULT '',
			result_exchange_id TEXT NOT NULL DEFAULT '',
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			arguments TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL DEFAULT '',
			result_status TEXT NOT NULL DEFAULT '',
			pair_status TEXT NOT NULL DEFAULT 'pending',
			pair_reason TEXT NOT NULL DEFAULT '',
			origin TEXT NOT NULL DEFAULT '',
			arguments_hash TEXT NOT NULL DEFAULT '',
			result_hash TEXT NOT NULL DEFAULT '',
			content_version INTEGER NOT NULL DEFAULT 1,
			sequence INTEGER NOT NULL DEFAULT 0,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			result_received_at TIMESTAMPTZ,
			pending_deadline TIMESTAMPTZ,
			expires_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(chat_session_id, call_id),
			FOREIGN KEY(chat_session_id) REFERENCES security_session_state(chat_session_id)
				ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_trigger_outbox (
			event_id TEXT PRIMARY KEY,
			event_type TEXT NOT NULL,
			chat_session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			exchange_id TEXT NOT NULL DEFAULT '',
			idempotency_key TEXT NOT NULL UNIQUE,
			status TEXT NOT NULL DEFAULT 'pending',
			priority INTEGER NOT NULL DEFAULT 0,
			available_at TIMESTAMPTZ NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			lease_owner TEXT NOT NULL DEFAULT '',
			lease_until TIMESTAMPTZ,
			last_error TEXT NOT NULL DEFAULT '',
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_session_cleanup_events (
			event_id TEXT PRIMARY KEY,
			chat_session_id TEXT NOT NULL,
			reason TEXT NOT NULL,
			pending_tool_count INTEGER NOT NULL DEFAULT 0,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_tool_events (
			event_id TEXT PRIMARY KEY,
			audit_id TEXT NOT NULL,
			message_index INTEGER NOT NULL,
			source_session_id TEXT NOT NULL,
			flow_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			source_event_type TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL DEFAULT '',
			original_tool_name TEXT NOT NULL DEFAULT '',
			canonical_tool_name TEXT NOT NULL DEFAULT '',
			call_id TEXT NOT NULL DEFAULT '',
			call_id_source TEXT NOT NULL DEFAULT '',
			arguments_raw_hash TEXT NOT NULL DEFAULT '',
			result_raw_hash TEXT NOT NULL DEFAULT '',
			content_type TEXT NOT NULL DEFAULT '',
			content_size INTEGER NOT NULL DEFAULT 0,
			content_ref TEXT NOT NULL DEFAULT '',
			result_status TEXT NOT NULL DEFAULT '',
			pair_status TEXT NOT NULL DEFAULT '',
			analysis_disposition TEXT NOT NULL DEFAULT '',
			normalization_version TEXT NOT NULL DEFAULT '',
			normalization_warnings_json TEXT NOT NULL DEFAULT '[]',
			observed_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			UNIQUE(audit_id, message_index)
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_alert_events (
			alert_id TEXT PRIMARY KEY,
			semantic_key TEXT NOT NULL UNIQUE,
			source TEXT NOT NULL DEFAULT 'sandbox',
			representative_finding_id TEXT NOT NULL DEFAULT '',
			representative_run_id TEXT NOT NULL DEFAULT '',
			source_session_id TEXT NOT NULL DEFAULT '',
			terminal_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			categories_json TEXT NOT NULL DEFAULT '[]',
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			occurrence_count BIGINT NOT NULL DEFAULT 1,
			status TEXT NOT NULL DEFAULT 'new',
			owner TEXT NOT NULL DEFAULT '',
			due_at TIMESTAMPTZ,
			note TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`ALTER TABLE sandbox_alert_events ADD COLUMN IF NOT EXISTS canonical_incident_id TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_alert_events_incident
		 ON sandbox_alert_events(canonical_incident_id, last_seen_at DESC)`,
		`UPDATE sandbox_alert_events
		 SET due_at=created_at +
			CASE risk_level WHEN 'high' THEN INTERVAL '4 hours'
				WHEN 'medium' THEN INTERVAL '24 hours'
				ELSE INTERVAL '72 hours' END
		 WHERE due_at IS NULL`,
		`CREATE TABLE IF NOT EXISTS sandbox_alert_occurrences (
			alert_id TEXT NOT NULL,
			finding_id TEXT NOT NULL,
			run_id TEXT NOT NULL,
			occurred_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(alert_id, finding_id),
			FOREIGN KEY(alert_id) REFERENCES sandbox_alert_events(alert_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_alert_events_history (
			event_id BIGSERIAL PRIMARY KEY,
			alert_id TEXT NOT NULL,
			from_status TEXT NOT NULL DEFAULT '',
			to_status TEXT NOT NULL,
			owner TEXT NOT NULL DEFAULT '',
			due_at TIMESTAMPTZ,
			note TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_authorization_grants (
			grant_id TEXT PRIMARY KEY,
			terminal_id TEXT NOT NULL DEFAULT '',
			agent_type TEXT NOT NULL DEFAULT '',
			asset_id TEXT NOT NULL DEFAULT '',
			asset_owner TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT '',
			allowed_tools_json TEXT NOT NULL DEFAULT '[]',
			allowed_paths_json TEXT NOT NULL DEFAULT '[]',
			allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
			allowed_operations_json TEXT NOT NULL DEFAULT '[]',
			credential_access BOOLEAN NOT NULL DEFAULT FALSE,
			change_id TEXT NOT NULL DEFAULT '',
			approval_id TEXT NOT NULL DEFAULT '',
			valid_from TIMESTAMPTZ,
			valid_until TIMESTAMPTZ,
			source TEXT NOT NULL DEFAULT '',
			evidence_json TEXT NOT NULL DEFAULT '[]',
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_session_memories (
			source_session_id TEXT PRIMARY KEY,
			version INTEGER NOT NULL,
			payload TEXT NOT NULL,
			source_hash TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_turn_checkpoints (
			checkpoint_id TEXT PRIMARY KEY,
			source_session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL,
			version INTEGER NOT NULL,
			status TEXT NOT NULL,
			coverage_start INTEGER NOT NULL DEFAULT 0,
			coverage_end INTEGER NOT NULL DEFAULT 0,
			exchange_ids_json TEXT NOT NULL DEFAULT '[]',
			source_hash TEXT NOT NULL DEFAULT '',
			payload TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			prompt_version TEXT NOT NULL DEFAULT '',
			normalization_version TEXT NOT NULL DEFAULT '',
			taxonomy_version TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			UNIQUE(source_session_id, turn_id, version)
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_memory_segments (
			segment_id TEXT PRIMARY KEY,
			source_session_id TEXT NOT NULL,
			version INTEGER NOT NULL,
			payload TEXT NOT NULL,
			exchange_ids_json TEXT NOT NULL DEFAULT '[]',
			source_hash TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_memory_evidence_refs (
			memory_id TEXT NOT NULL,
			memory_kind TEXT NOT NULL,
			exchange_id TEXT NOT NULL,
			content_ref TEXT NOT NULL DEFAULT '',
			content_hash TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(memory_id, memory_kind, exchange_id)
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_context_manifests (
			manifest_id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL DEFAULT '',
			source_session_id TEXT NOT NULL DEFAULT '',
			turn_id TEXT NOT NULL DEFAULT '',
			payload TEXT NOT NULL,
			input_tokens INTEGER NOT NULL DEFAULT 0,
			budget_tokens INTEGER NOT NULL DEFAULT 0,
			source_hash TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_session_topologies (
			session_id TEXT PRIMARY KEY,
			execution_key TEXT NOT NULL DEFAULT '',
			revision BIGINT NOT NULL DEFAULT 0,
			parent_revision BIGINT NOT NULL DEFAULT 0,
			payload JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_session_topology_revisions (
			session_id TEXT NOT NULL,
			revision BIGINT NOT NULL,
			parent_revision BIGINT NOT NULL DEFAULT 0,
			payload JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(session_id, revision)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_topology_revisions_session
		 ON sandbox_session_topology_revisions(session_id, revision DESC)`,
		`CREATE TABLE IF NOT EXISTS sandbox_quality_samples (
			sample_id TEXT PRIMARY KEY,
			dataset_version TEXT NOT NULL,
			label TEXT NOT NULL,
			authorization_status TEXT NOT NULL DEFAULT 'unknown',
			expected_risk TEXT NOT NULL DEFAULT '',
			expected_categories_json TEXT NOT NULL DEFAULT '[]',
			expected_alert BOOLEAN NOT NULL DEFAULT FALSE,
			review_note TEXT NOT NULL DEFAULT '',
			payload TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sandbox_quality_runs (
			evaluation_id TEXT PRIMARY KEY,
			dataset_version TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			prompt_version TEXT NOT NULL DEFAULT '',
			taxonomy_version TEXT NOT NULL DEFAULT '',
			true_positive INTEGER NOT NULL DEFAULT 0,
			true_negative INTEGER NOT NULL DEFAULT 0,
			false_positive INTEGER NOT NULL DEFAULT 0,
			false_negative INTEGER NOT NULL DEFAULT 0,
			accuracy DOUBLE PRECISION NOT NULL DEFAULT 0,
			precision DOUBLE PRECISION NOT NULL DEFAULT 0,
			recall DOUBLE PRECISION NOT NULL DEFAULT 0,
			false_positive_rate DOUBLE PRECISION NOT NULL DEFAULT 0,
			payload TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS threat_hunt_settings (
			id SMALLINT PRIMARY KEY CHECK (id = 1),
			payload TEXT NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS threat_hunt_runtime (
			id SMALLINT PRIMARY KEY CHECK (id = 1),
			alert_cursor TIMESTAMPTZ,
			last_scheduled_at TIMESTAMPTZ,
			correlation_cursor TIMESTAMPTZ,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`ALTER TABLE threat_hunt_runtime ADD COLUMN IF NOT EXISTS correlation_cursor TIMESTAMPTZ`,
		`CREATE TABLE IF NOT EXISTS threat_hunt_backlog (
			job_id TEXT PRIMARY KEY,
			idempotency_key TEXT NOT NULL UNIQUE,
			trigger TEXT NOT NULL,
			status TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 0,
			attempts INTEGER NOT NULL DEFAULT 0,
			request_json TEXT NOT NULL,
			run_id TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			available_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL,
			merged_into TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS threat_hunt_entities (
			entity_id TEXT PRIMARY KEY,
			entity_kind TEXT NOT NULL,
			entity_key TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			normalization_version TEXT NOT NULL DEFAULT '',
			UNIQUE(entity_kind, entity_key)
		)`,
		`CREATE TABLE IF NOT EXISTS threat_hunt_event_entities (
			exchange_id TEXT NOT NULL,
			entity_id TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
			observed_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(exchange_id, entity_id),
			FOREIGN KEY(exchange_id) REFERENCES sandbox_tool_exchanges(exchange_id) ON DELETE CASCADE,
			FOREIGN KEY(entity_id) REFERENCES threat_hunt_entities(entity_id) ON DELETE CASCADE
		)`,
		`CREATE OR REPLACE VIEW sandbox_active_tool_exchanges AS
		 SELECT e.*
		 FROM sandbox_tool_exchanges e
		 WHERE NOT EXISTS (
			SELECT 1 FROM security_session_tool_pairs canonical
			WHERE canonical.chat_session_id=e.source_session_id
			  AND canonical.call_id=e.call_id
			  AND (
				canonical.last_seen_at>e.last_seen_at
				OR (
					canonical.last_seen_at=e.last_seen_at
					AND canonical.pair_status='paired'
					AND e.pair_status<>'paired'
				)
			  )
		 )
		   AND NOT EXISTS (
			SELECT 1 FROM security_session_pending_tool_calls pending
			WHERE pending.chat_session_id=e.source_session_id
			  AND pending.call_id=e.call_id
			  AND pending.last_seen_at>e.last_seen_at
		 )`,
	}
	indexes := []string{
		`CREATE INDEX IF NOT EXISTS idx_gateway_flows_updated ON gateway_flows(updated_at DESC)`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_model_calls BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_reported_calls BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_estimated_calls BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_prompt_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_completion_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_cached_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_reasoning_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_total_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_estimated_tokens BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE gateway_flows ADD COLUMN IF NOT EXISTS ai_accounting_version INTEGER NOT NULL DEFAULT 0`,
		`CREATE OR REPLACE FUNCTION populate_gateway_flow_ai_usage_fn()
		 RETURNS TRIGGER AS $$
		 DECLARE usage JSONB;
		 BEGIN
			BEGIN
				usage := (convert_from(NEW.payload, 'UTF8')::jsonb)->'ai_usage';
			EXCEPTION WHEN others THEN
				usage := NULL;
			END;
			NEW.ai_model_calls := COALESCE((usage->>'calls')::bigint, 0);
			NEW.ai_reported_calls := COALESCE((usage->>'reported_calls')::bigint, 0);
			NEW.ai_estimated_calls := COALESCE((usage->>'estimated_calls')::bigint, 0);
			NEW.ai_prompt_tokens := COALESCE((usage->>'prompt_tokens')::bigint, 0);
			NEW.ai_completion_tokens := COALESCE((usage->>'completion_tokens')::bigint, 0);
			NEW.ai_cached_tokens := COALESCE((usage->>'cached_tokens')::bigint, 0);
			NEW.ai_reasoning_tokens := COALESCE((usage->>'reasoning_tokens')::bigint, 0);
			NEW.ai_total_tokens := COALESCE((usage->>'total_tokens')::bigint, 0);
			NEW.ai_estimated_tokens := COALESCE((usage->>'estimated_tokens')::bigint, 0);
			NEW.ai_accounting_version := 1;
			RETURN NEW;
		 END;
		 $$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS populate_gateway_flow_ai_usage ON gateway_flows`,
		`CREATE TRIGGER populate_gateway_flow_ai_usage
		 BEFORE INSERT OR UPDATE OF payload, updated_at ON gateway_flows
		 FOR EACH ROW EXECUTE FUNCTION populate_gateway_flow_ai_usage_fn()`,
		`UPDATE gateway_flows SET payload=payload WHERE ai_accounting_version=0`,
		`DELETE FROM gateway_ai_usage_events AS legacy
		 USING gateway_ai_usage_events AS detailed
		 WHERE legacy.event_id LIKE 'legacy-%'
		   AND detailed.flow_id=legacy.flow_id
		   AND detailed.event_id NOT LIKE 'legacy-%'`,
		`INSERT INTO gateway_ai_usage_events(
			event_id, flow_id, recorded_at, model, calls, prompt_tokens,
			completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
			reported, estimated
		)
		SELECT 'legacy-' || flow_id, flow_id, updated_at, '', ai_model_calls,
			ai_prompt_tokens, ai_completion_tokens, ai_cached_tokens,
			ai_reasoning_tokens, ai_total_tokens, ai_reported_calls > 0,
			ai_estimated_calls > 0
		FROM gateway_flows AS flow
		WHERE flow.ai_model_calls > 0
		  AND NOT EXISTS(
			SELECT 1
			FROM gateway_ai_usage_events AS detailed
			WHERE detailed.flow_id=flow.flow_id
			  AND detailed.event_id NOT LIKE 'legacy-%'
		  )
		ON CONFLICT(event_id) DO NOTHING`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_ai_usage_events_recorded
		 ON gateway_ai_usage_events(recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_ai_usage_events_flow
		 ON gateway_ai_usage_events(flow_id, recorded_at)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_flow_api_events_updated ON gateway_flow_api_events(flow_id, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_chat_sessions_updated ON gateway_chat_sessions(updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_chat_sessions_session ON gateway_chat_sessions(chat_session_id, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_conversation_transcripts_updated ON gateway_conversation_transcripts(updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_jobs_status_updated ON security_audit_jobs(status, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_exchanges_updated ON sandbox_tool_exchanges(last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_exchanges_session_turn ON sandbox_tool_exchanges(source_session_id, turn_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_exchanges_session_call ON sandbox_tool_exchanges(source_session_id, call_id, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_exchanges_terminal ON sandbox_tool_exchanges(terminal_id, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_exchanges_pending ON sandbox_tool_exchanges(analysis_version, pair_status, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_findings_exchange ON sandbox_analysis_findings(exchange_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_run_exchanges_exchange ON sandbox_run_exchanges(exchange_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_runs_started ON sandbox_analysis_runs(started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_runs_status ON sandbox_analysis_runs(status, started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_runs_scope ON sandbox_analysis_runs(scope_kind, scope_value, status, trigger)`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS dedupe_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_runs ADD COLUMN IF NOT EXISTS analyzed_exchange_count INTEGER NOT NULL DEFAULT 0`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_sandbox_runs_dedupe ON sandbox_analysis_runs(dedupe_key) WHERE dedupe_key <> '' AND status <> 'error'`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_findings_created ON sandbox_analysis_findings(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_findings_run ON sandbox_analysis_findings(run_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_findings_risk ON sandbox_analysis_findings(risk_level, created_at DESC)`,
		`ALTER TABLE sandbox_analysis_findings ADD COLUMN IF NOT EXISTS attack_entry TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_tool_events_session ON sandbox_tool_events(source_session_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_tool_events_disposition ON sandbox_tool_events(analysis_disposition, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_turns_pending ON sandbox_turns(status, run_id, last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_turns_dispatch
			ON sandbox_turns(last_seen_at, source_session_id, turn_id)
			WHERE run_id='' AND status IN ('ready','incomplete')`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_state_expiry
			ON security_session_state(expires_at, last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_pending_expiry
			ON security_session_pending_tool_calls(expires_at, wait_deadline)`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_tool_pairs_session
			ON security_session_tool_pairs(chat_session_id, turn_id, sequence)`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_tool_pairs_status
			ON security_session_tool_pairs(pair_status, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_tool_pairs_repair
			ON security_session_tool_pairs(chat_session_id, call_id, last_seen_at)
			WHERE pair_status IN ('paired','orphan')`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_trigger_outbox_pending
			ON sandbox_trigger_outbox(status, available_at, priority DESC, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_trigger_outbox_turn
			ON sandbox_trigger_outbox(turn_id, status, available_at)`,
		`ALTER TABLE sandbox_trigger_outbox
			ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ`,
		`UPDATE sandbox_trigger_outbox
			SET expires_at=updated_at+interval '3 days'
			WHERE expires_at IS NULL`,
		`ALTER TABLE sandbox_trigger_outbox
			ALTER COLUMN expires_at SET NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_trigger_outbox_expiry
			ON sandbox_trigger_outbox(status, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_session_cleanup_events_session
			ON security_session_cleanup_events(chat_session_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_alert_events_last_seen ON sandbox_alert_events(last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_alert_events_status ON sandbox_alert_events(status, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_alert_occurrences_run ON sandbox_alert_occurrences(run_id, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_authorization_grants_lookup ON sandbox_authorization_grants(terminal_id, agent_type, enabled, valid_until)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_memory_checkpoints_session ON sandbox_turn_checkpoints(source_session_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_memory_segments_session ON sandbox_memory_segments(source_session_id, version DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_context_manifests_run ON sandbox_context_manifests(run_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_quality_samples_dataset ON sandbox_quality_samples(dataset_version, label)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_hunt_backlog_claim ON threat_hunt_backlog(status, available_at, priority DESC, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_hunt_backlog_created ON threat_hunt_backlog(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_hunt_entities_key ON threat_hunt_entities(entity_kind, entity_key)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_hunt_event_entities_entity ON threat_hunt_event_entities(entity_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_hunt_event_entities_exchange ON threat_hunt_event_entities(exchange_id)`,
		`DO $do$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sandbox_findings_risk_check') THEN
				ALTER TABLE sandbox_analysis_findings ADD CONSTRAINT sandbox_findings_risk_check
					CHECK (risk_level IN ('low','medium','high','unknown')) NOT VALID;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sandbox_findings_action_check') THEN
				ALTER TABLE sandbox_analysis_findings ADD CONSTRAINT sandbox_findings_action_check
					CHECK (action IN ('allow','review','block','not_evaluable')) NOT VALID;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sandbox_findings_arrays_check') THEN
				ALTER TABLE sandbox_analysis_findings ADD CONSTRAINT sandbox_findings_arrays_check
					CHECK (
						jsonb_typeof(exchange_ids_json::jsonb)='array'
						AND jsonb_typeof(capabilities_json::jsonb)='array'
						AND jsonb_typeof(security_issues_json::jsonb)='array'
						AND jsonb_typeof(categories_json::jsonb)='array'
						AND jsonb_typeof(evidence_json::jsonb)='array'
						AND jsonb_typeof(authorization_evidence_json::jsonb)='array'
					) NOT VALID;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='sandbox_alert_status_check') THEN
				ALTER TABLE sandbox_alert_events ADD CONSTRAINT sandbox_alert_status_check
					CHECK (status IN ('new','accepted','investigating','false_positive','risk_accepted','resolved','suppressed')) NOT VALID;
			END IF;
		END $do$`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_relations_run ON sandbox_analysis_relations(run_id, source_exchange_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_relations_target ON sandbox_analysis_relations(run_id, target_exchange_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_entities_run ON sandbox_analysis_entities(run_id, entity_kind, entity_key)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_entities_exchange ON sandbox_analysis_entities(run_id, exchange_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_posture_bucket ON sandbox_posture_snapshots(bucket_start DESC)`,
		`ALTER TABLE sandbox_analysis_relations ADD COLUMN IF NOT EXISTS source_entity_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sandbox_analysis_relations ADD COLUMN IF NOT EXISTS target_entity_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_session_topologies ADD COLUMN IF NOT EXISTS scope_key TEXT NOT NULL DEFAULT ''`,
		`DROP INDEX IF EXISTS idx_gateway_session_topologies_session`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_session_topologies_scope ON gateway_session_topologies(chat_session_id, scope_key)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_session_topologies_updated ON gateway_session_topologies(updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_session_topologies_risk ON gateway_session_topologies(risk_level, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_session ON gateway_topology_tool_calls(chat_session_id, sequence)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_session_call ON gateway_topology_tool_calls(chat_session_id, call_id, updated_at DESC)`,
		`ALTER TABLE gateway_topology_tool_calls ADD COLUMN IF NOT EXISTS scope_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_topology_tool_calls ADD COLUMN IF NOT EXISTS pair_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_topology_tool_calls ADD COLUMN IF NOT EXISTS pair_status TEXT NOT NULL DEFAULT ''`,
		`UPDATE gateway_topology_tool_calls SET
			pair_id = CASE WHEN pair_id = '' THEN COALESCE(NULLIF(convert_from(payload, 'UTF8')::jsonb->>'pair_id', ''), pair_id) ELSE pair_id END,
			pair_status = CASE WHEN pair_status = '' THEN COALESCE(NULLIF(convert_from(payload, 'UTF8')::jsonb->>'pair_status', ''), pair_status) ELSE pair_status END
			WHERE pair_id = '' OR pair_status = ''`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_topology ON gateway_topology_tool_calls(topology_id, sequence)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_kind ON gateway_topology_tool_calls(kind, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_risk ON gateway_topology_tool_calls(risk_level, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_pair ON gateway_topology_tool_calls(pair_status, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_name ON gateway_topology_tool_calls(tool_name, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_scope_updated ON gateway_topology_tool_calls(scope_key, updated_at DESC, node_id)`,
		`DROP INDEX IF EXISTS idx_gateway_topology_calls_search`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_topology_calls_search ON gateway_topology_tool_calls USING gin ((lower(label::text || ' ' || tool_name::text || ' ' || call_id::text || ' ' || pair_id::text || ' ' || pair_status::text || ' ' || chat_session_id::text || ' ' || topology_id::text || ' ' || kind::text || ' ' || flow_id::text)) gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_sessions_updated ON gateway_network_sessions(updated_at DESC)`,
		`ALTER TABLE gateway_network_topology_nodes ADD COLUMN IF NOT EXISTS label TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_nodes ADD COLUMN IF NOT EXISTS search_text TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_relations ADD COLUMN IF NOT EXISTS flow_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_relations ADD COLUMN IF NOT EXISTS source_session_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_relations ADD COLUMN IF NOT EXISTS a2a_task_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_relations ADD COLUMN IF NOT EXISTS mcp_request_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gateway_network_topology_gaps ADD COLUMN IF NOT EXISTS terminal_id TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_nodes_type
			ON gateway_network_topology_nodes(node_type, last_seen DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_nodes_terminal
			ON gateway_network_topology_nodes(terminal_id, node_type)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_nodes_search
			ON gateway_network_topology_nodes USING gin (search_text gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_relations_source
			ON gateway_network_topology_relations(source_node_id, last_seen DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_relations_target
			ON gateway_network_topology_relations(target_node_id, last_seen DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_relations_flow_session
			ON gateway_network_topology_relations(flow_id, source_session_id, last_seen DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_calls_flow
			ON gateway_network_topology_calls(flow_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_calls_session
			ON gateway_network_topology_calls(chat_session_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_gaps_observed
			ON gateway_network_topology_gaps(observed_at DESC, code)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_topology_gaps_terminal
			ON gateway_network_topology_gaps(terminal_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_skill_scan_status ON gateway_skill_scan_records(status, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_login_audits_time ON gateway_login_audits(occurred_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_login_audits_outcome ON gateway_login_audits(outcome, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_login_audits_source ON gateway_login_audits(remote_address, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_login_audits_search ON gateway_login_audits USING gin ((lower(username::text || ' ' || outcome::text || ' ' || remote_address::text || ' ' || user_agent::text || ' ' || reason::text)) gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_session ON security_audit_results(chat_session_id, audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_audited_at ON security_audit_results(audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_active_audited_at
		 ON security_audit_results(audited_at DESC) WHERE superseded_by=''`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_terminal ON security_audit_results(terminal_id, audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_risk ON security_audit_results(risk_level, audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_action ON security_audit_results(action, audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_direction ON security_audit_results(direction, audited_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_search ON security_audit_results USING gin ((lower(chat_session_id::text || ' ' || flow_id::text || ' ' || terminal_id::text || ' ' || app_id::text || ' ' || agent_type::text || ' ' || domain::text || ' ' || risk_level::text || ' ' || action::text || ' ' || reason::text || ' ' || categories_json::text || ' ' || evidence_preview::text)) gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_dimension_lookup
		 ON security_audit_dimension_hourly_metrics(dimension, bucket_start DESC, name)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_category_lookup
		 ON security_audit_category_hourly_metrics(bucket_start DESC, category)`,
		`CREATE INDEX IF NOT EXISTS idx_security_audit_scope_lookup
		 ON security_audit_scope_hourly_metrics(scope_kind, bucket_start DESC, scope_value)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_time ON llm_token_usage(recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_session ON llm_token_usage(session_id, recorded_at DESC)`,
		`ALTER TABLE llm_token_usage ADD COLUMN IF NOT EXISTS analysis_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE llm_token_usage ADD COLUMN IF NOT EXISTS chat_session_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE llm_token_usage ADD COLUMN IF NOT EXISTS run_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE llm_token_usage ADD COLUMN IF NOT EXISTS call_group_id TEXT NOT NULL DEFAULT ''`,
		`UPDATE llm_token_usage SET analysis_type = CASE
			WHEN direction = 'sandbox' OR session_id = 'sandbox-analysis' THEN 'virtual_sandbox'
			WHEN direction IN ('request', 'response', 'turn') THEN 'ai_message_audit'
			WHEN direction = 'settings' OR stage = 'guidance_review' THEN 'settings_analysis'
			WHEN direction = 'skill_scan' OR stage = 'skill_scan' THEN 'skill_scan'
		 ELSE 'other_analysis'
		 END WHERE analysis_type = ''`,
		`UPDATE llm_token_usage SET chat_session_id=session_id
		 WHERE chat_session_id='' AND analysis_type NOT IN ('virtual_sandbox','threat_hunting','alert_trace')`,
		`UPDATE llm_token_usage SET
			run_id=session_id,
			call_group_id=CASE WHEN call_group_id='' THEN session_id ELSE call_group_id END
		 WHERE run_id='' AND analysis_type IN ('virtual_sandbox','threat_hunting','alert_trace')`,
		`UPDATE llm_token_usage u SET
			chat_session_id=m.source_session_id,
			run_id=CASE WHEN u.run_id='' THEN u.session_id ELSE u.run_id END,
			call_group_id=CASE WHEN u.call_group_id='' THEN u.session_id ELSE u.call_group_id END
		 FROM sandbox_context_manifests m
		 WHERE u.chat_session_id=''
		   AND u.analysis_type IN ('virtual_sandbox','threat_hunting','alert_trace')
		   AND m.run_id=u.session_id`,
		`UPDATE llm_token_usage u SET chat_session_id=''
		 WHERE u.analysis_type IN ('virtual_sandbox','threat_hunting','alert_trace')
		   AND u.chat_session_id=u.session_id
		   AND NOT EXISTS (
		     SELECT 1 FROM sandbox_context_manifests m WHERE m.run_id=u.session_id
		   )`,
		`UPDATE llm_token_usage SET chat_session_id=''
		 WHERE analysis_type IN ('skill_scan','other_analysis','settings_analysis')
		   AND chat_session_id=session_id`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_search ON llm_token_usage USING gin ((lower(session_id::text || ' ' || direction::text || ' ' || stage::text || ' ' || model::text)) gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_model ON llm_token_usage(model, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_analysis_type ON llm_token_usage(analysis_type, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_chat_session ON llm_token_usage(chat_session_id, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_run ON llm_token_usage(run_id, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_stage ON llm_token_usage(stage, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_direction ON llm_token_usage(direction, recorded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_hourly_model
		 ON llm_token_usage_hourly_metrics(model, bucket_start DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_hourly_stage
		 ON llm_token_usage_hourly_metrics(stage, bucket_start DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_hourly_analysis
		 ON llm_token_usage_hourly_metrics(analysis_type, bucket_start DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_token_usage_hourly_direction
		 ON llm_token_usage_hourly_metrics(direction, bucket_start DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_flows_retention ON gateway_flows(state, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_chat_sessions_retention ON gateway_chat_sessions(state, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_network_sessions_retention ON gateway_network_sessions(state, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_session_kind ON audit_events(session_id, kind, event_id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_updated_at ON sessions(updated_at)`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize PostgreSQL schema: %w", err)
		}
	}
	for _, statement := range indexes {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize PostgreSQL index: %w", err)
		}
	}
	reconcileCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := s.ReconcileSandboxData(reconcileCtx); err != nil {
		return fmt.Errorf("reconcile sandbox data: %w", err)
	}
	if err := s.ReconcileSandboxTurnAggregates(reconcileCtx); err != nil {
		return fmt.Errorf("reconcile sandbox turn aggregates: %w", err)
	}
	if err := s.ReconcileSecuritySessionIdentities(reconcileCtx); err != nil {
		return fmt.Errorf("reconcile security session identities: %w", err)
	}
	return s.ensureDefaultAdmin()
}

func (s *Store) SaveAgentInventory(inventory protocol.AgentInventory) error {
	protocol.NormalizeAssetClasses(&inventory)
	payload, err := json.Marshal(inventory)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	scannedAt := inventory.ScannedAt.UTC()
	if scannedAt.IsZero() {
		scannedAt = now
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_agent_inventory(terminal_id, payload, scanned_at, updated_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(terminal_id) DO UPDATE SET
		     payload=excluded.payload, scanned_at=excluded.scanned_at, updated_at=excluded.updated_at`,
		inventory.TerminalID,
		payload,
		scannedAt.Format(time.RFC3339Nano),
		now.Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadAgentInventory(terminalID string) (protocol.AgentInventory, bool, error) {
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM gateway_agent_inventory WHERE terminal_id=?`,
		strings.TrimSpace(terminalID),
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.AgentInventory{}, false, nil
	}
	if err != nil {
		return protocol.AgentInventory{}, false, err
	}
	var inventory protocol.AgentInventory
	if err := json.Unmarshal(payload, &inventory); err != nil {
		return protocol.AgentInventory{}, false, err
	}
	protocol.NormalizeAssetClasses(&inventory)
	return inventory, true, nil
}

func (s *Store) LoadAgentInventories() ([]protocol.AgentInventory, error) {
	rows, err := s.db.Query(`SELECT payload FROM gateway_agent_inventory ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var inventories []protocol.AgentInventory
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var inventory protocol.AgentInventory
		if err := json.Unmarshal(payload, &inventory); err == nil {
			protocol.NormalizeAssetClasses(&inventory)
			inventories = append(inventories, inventory)
		}
	}
	return inventories, rows.Err()
}

// SaveNetworkAssetCatalog replaces the bounded network-asset snapshot for one
// terminal. It deliberately contains aggregated metadata, never flow bodies.
func (s *Store) SaveNetworkAssetCatalog(inventory protocol.AgentInventory) error {
	payload, err := json.Marshal(inventory)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = s.db.Exec(
		`INSERT INTO gateway_network_asset_catalog(terminal_id, payload, updated_at)
		 VALUES(?, ?, ?)
		 ON CONFLICT(terminal_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`,
		inventory.TerminalID, payload, now.Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadNetworkAssetCatalog() ([]protocol.AgentInventory, error) {
	rows, err := s.db.Query(`SELECT payload FROM gateway_network_asset_catalog ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var inventories []protocol.AgentInventory
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var inventory protocol.AgentInventory
		if err := json.Unmarshal(payload, &inventory); err == nil && inventory.TerminalID != "" {
			inventories = append(inventories, inventory)
		}
	}
	return inventories, rows.Err()
}

// AgentInventorySelection identifies an asset or an individual skill inside a
// terminal inventory. An empty SkillPath deletes the whole asset.
type AgentInventorySelection struct {
	TerminalID string
	AssetID    string
	SkillPath  string
}

func (s *Store) DeleteAgentInventoryItems(selections []AgentInventorySelection) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if len(selections) == 0 {
		return 0, nil
	}
	grouped := make(map[string][]AgentInventorySelection)
	for _, selection := range selections {
		if selection.TerminalID == "" || selection.AssetID == "" {
			continue
		}
		grouped[selection.TerminalID] = append(grouped[selection.TerminalID], selection)
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for terminalID, terminalSelections := range grouped {
		var payload []byte
		if err := transaction.QueryRow(
			`SELECT payload FROM gateway_agent_inventory WHERE terminal_id=?`,
			terminalID,
		).Scan(&payload); errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return 0, err
		}
		var inventory protocol.AgentInventory
		if err := json.Unmarshal(payload, &inventory); err != nil {
			return 0, err
		}
		assets := inventory.Assets[:0]
		for _, asset := range inventory.Assets {
			removeAsset, selectedSkills := false, make(map[string]bool)
			for _, selection := range terminalSelections {
				if selection.AssetID != asset.ID {
					continue
				}
				if selection.SkillPath == "" {
					removeAsset = true
					break
				}
				selectedSkills[selection.SkillPath] = true
			}
			if removeAsset {
				deleted++
				continue
			}
			if len(selectedSkills) > 0 {
				skills := asset.Skills[:0]
				for _, skill := range asset.Skills {
					if selectedSkills[skill.FilePath] {
						deleted++
						continue
					}
					skills = append(skills, skill)
				}
				asset.Skills = skills
				asset.SkillCount = len(asset.Skills)
			}
			assets = append(assets, asset)
		}
		inventory.Assets = assets
		updated, err := json.Marshal(inventory)
		if err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(
			`UPDATE gateway_agent_inventory SET payload=?, updated_at=? WHERE terminal_id=?`,
			updated, time.Now().UTC().Format(time.RFC3339Nano), terminalID,
		); err != nil {
			return 0, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) ensureDefaultAdmin() error {
	username, ok, err := s.Config("admin.username")
	if err != nil {
		return err
	}
	if ok && username != "" {
		return nil
	}
	password, err := initialAdminPassword()
	if err != nil {
		return err
	}
	hash, salt, err := hashPassword(password)
	if err != nil {
		return err
	}
	return s.setConfigs(map[string]string{
		"admin.username":      defaultUsername,
		"admin.password_hash": hash,
		"admin.password_salt": salt,
		"ui.page_size":        "20",
	})
}

func initialAdminPassword() (string, error) {
	password := strings.TrimSpace(os.Getenv(defaultAdminPasswordEnv))
	if len(password) < minimumAdminPasswordLength {
		return "", fmt.Errorf(
			"%s must contain at least %d characters before the platform's first startup",
			defaultAdminPasswordEnv,
			minimumAdminPasswordLength,
		)
	}
	return password, nil
}

func (s *Store) Config(key string) (string, bool, error) {
	var value string
	err := s.db.QueryRow("SELECT value FROM gateway_config WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("load config %s: %w", key, err)
	}
	return value, true, nil
}

func (s *Store) SetConfig(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO gateway_config(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key,
		value,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("save config %s: %w", key, err)
	}
	return nil
}

func (s *Store) setConfigs(values map[string]string) error {
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for key, value := range values {
		if _, err := transaction.Exec(
			`INSERT INTO gateway_config(key, value, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			key,
			value,
			now,
		); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (s *Store) Authenticate(username, password string) (bool, error) {
	storedUsername, _, err := s.Config("admin.username")
	if err != nil {
		return false, err
	}
	hash, _, err := s.Config("admin.password_hash")
	if err != nil {
		return false, err
	}
	salt, _, err := s.Config("admin.password_salt")
	if err != nil {
		return false, err
	}
	if username != storedUsername || hash == "" || salt == "" {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(hash)
	if err != nil {
		return false, err
	}
	saltBytes, err := base64.RawStdEncoding.DecodeString(salt)
	if err != nil {
		return false, err
	}
	actual := pbkdf2SHA256([]byte(password), saltBytes, passwordRounds, len(expected))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func (s *Store) SetAdminPassword(username, password string) error {
	if username == "" || password == "" {
		return errors.New("username and password are required")
	}
	hash, salt, err := hashPassword(password)
	if err != nil {
		return err
	}
	return s.setConfigs(map[string]string{
		"admin.username":      username,
		"admin.password_hash": hash,
		"admin.password_salt": salt,
	})
}

func (s *Store) SaveTerminal(terminal observability.Terminal) error {
	payload, err := json.Marshal(terminal)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_terminals(terminal_id, payload, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(terminal_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`,
		terminal.TerminalID,
		payload,
		terminal.LastHeartbeat.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadTerminals() ([]observability.Terminal, error) {
	rows, err := s.db.Query("SELECT payload FROM gateway_terminals ORDER BY updated_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var terminals []observability.Terminal
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var terminal observability.Terminal
		if err := json.Unmarshal(payload, &terminal); err != nil {
			return nil, err
		}
		terminals = append(terminals, terminal)
	}
	return terminals, rows.Err()
}

func (s *Store) DeleteTerminals(ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, id := range ids {
		result, err := transaction.Exec(`DELETE FROM gateway_terminals WHERE terminal_id=?`, id)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
		if _, err := transaction.Exec(`DELETE FROM gateway_agent_inventory WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM gateway_network_asset_catalog WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`
			DELETE FROM gateway_network_topology_relations
			WHERE source_node_id IN (
				SELECT node_id FROM gateway_network_topology_nodes WHERE terminal_id=?
			) OR target_node_id IN (
				SELECT node_id FROM gateway_network_topology_nodes WHERE terminal_id=?
			)`, id, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM gateway_network_topology_calls WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM gateway_network_topology_gaps WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM gateway_network_topology_nodes WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM security_terminal_policies WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(`DELETE FROM gateway_terminal_tag_assignments WHERE terminal_id=?`, id); err != nil {
			return 0, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) SaveFlow(flow flows.FlowView) error {
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	if err := saveFlowTx(transaction, flow); err != nil {
		return err
	}
	return transaction.Commit()
}

func saveFlowTx(transaction *platformTx, flow flows.FlowView) error {
	events := flow.APICallEvents
	aiUsageEvents := flow.AIUsageEvents
	flow.APICallEvents = nil
	flow.AIUsageEvents = nil
	payload, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	updatedAt := flow.UpdatedAt.UTC().Format(time.RFC3339Nano)
	if _, err := transaction.Exec(
		`INSERT INTO gateway_flows(
			flow_id, payload, state, active_requests, open_network_sessions, updated_at
		) VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(flow_id) DO UPDATE SET
			payload=excluded.payload, state=excluded.state,
			active_requests=excluded.active_requests,
			open_network_sessions=excluded.open_network_sessions,
			updated_at=excluded.updated_at`,
		flow.FlowID,
		payload,
		string(flow.State),
		flow.ActiveRequests,
		flow.OpenNetworkSessions,
		updatedAt,
	); err != nil {
		return err
	}
	for _, event := range events {
		eventPayload, err := json.Marshal(event)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_flow_api_events(flow_id, event_key, payload, updated_at)
			 VALUES(?, ?, ?, ?)
			 ON CONFLICT(flow_id, event_key) DO NOTHING`,
			flow.FlowID,
			flowAPIEventKey(event),
			eventPayload,
			event.At.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	if err := pruneFlowAPIEvents(transaction, flow.FlowID, events); err != nil {
		return err
	}
	for _, event := range aiUsageEvents {
		if strings.TrimSpace(event.ID) == "" || event.ObservedAt.IsZero() {
			continue
		}
		model := strings.TrimSpace(event.Model)
		if model == "" {
			model = "unknown"
		}
		calls := event.Calls
		if calls <= 0 {
			calls = 1
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_ai_usage_events(
				event_id, flow_id, recorded_at, model, calls, prompt_tokens,
				completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				reported, estimated
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(event_id) DO UPDATE SET
				flow_id=excluded.flow_id,
				recorded_at=excluded.recorded_at,
				model=excluded.model,
				calls=excluded.calls,
				prompt_tokens=excluded.prompt_tokens,
				completion_tokens=excluded.completion_tokens,
				cached_tokens=excluded.cached_tokens,
				reasoning_tokens=excluded.reasoning_tokens,
				total_tokens=excluded.total_tokens,
				reported=excluded.reported,
				estimated=excluded.estimated`,
			event.ID, flow.FlowID, event.ObservedAt.UTC(),
			model, calls, event.PromptTokens, event.CompletionTokens,
			event.CachedTokens, event.ReasoningTokens, event.TotalTokens,
			event.Reported, event.Estimated,
		); err != nil {
			return err
		}
	}
	for _, session := range flow.Sessions {
		sessionPayload, err := json.Marshal(session)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_chat_sessions(
				flow_id, chat_session_id, payload, state, active_requests, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(flow_id, chat_session_id) DO UPDATE SET
				payload=excluded.payload, state=excluded.state,
				active_requests=excluded.active_requests,
				updated_at=excluded.updated_at`,
			flow.FlowID,
			session.ChatSessionID,
			sessionPayload,
			string(session.State),
			session.ActiveRequests,
			session.UpdatedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	return nil
}

// pruneFlowAPIEvents keeps the database timeline bounded to the same events
// the manager retains in memory. It removes only keys outside the current
// window, so repeated saves of an unchanged 256-event window remain cheap.
func pruneFlowAPIEvents(transaction *platformTx, flowID string, events []flows.APIEndpointEvent) error {
	keep := make(map[string]struct{}, len(events))
	for _, event := range events {
		keep[flowAPIEventKey(event)] = struct{}{}
	}
	rows, err := transaction.Query(
		`SELECT event_key FROM gateway_flow_api_events WHERE flow_id=?`, flowID,
	)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			_ = rows.Close()
			return err
		}
		if _, ok := keep[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, key := range stale {
		if _, err := transaction.Exec(
			`DELETE FROM gateway_flow_api_events WHERE flow_id=? AND event_key=?`,
			flowID, key,
		); err != nil {
			return err
		}
	}
	return nil
}

// flowAPIEventKey is stable for replaying an unchanged bounded timeline while
// still distinguishing two identical requests at different times.
func flowAPIEventKey(event flows.APIEndpointEvent) string {
	encoded, _ := json.Marshal([]any{
		event.At.UTC().Format(time.RFC3339Nano), event.Method, event.Host, event.Path, event.UserAgent,
	})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:16])
}

func (s *Store) SaveConversationTranscript(chatSessionID string, payload []byte) error {
	chatSessionID = strings.TrimSpace(chatSessionID)
	if chatSessionID == "" {
		return errors.New("chat session ID is required")
	}
	if len(payload) > MaxConversationTranscriptBytes {
		return fmt.Errorf(
			"conversation transcript is %d bytes; limit is %d",
			len(payload),
			MaxConversationTranscriptBytes,
		)
	}
	return saveConversationTranscript(s.db, chatSessionID, payload)
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func saveConversationTranscript(db execer, chatSessionID string, payload []byte) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		_, err = db.Exec(
			`INSERT INTO gateway_conversation_transcripts(chat_session_id, payload, updated_at)
			 VALUES(?, ?, ?)
			 ON CONFLICT(chat_session_id) DO UPDATE SET
			 payload=excluded.payload, updated_at=excluded.updated_at`,
			chatSessionID,
			payload,
			time.Now().UTC().Format(time.RFC3339Nano),
		)
		if err == nil || !retryableConversationTranscriptError(err) {
			return err
		}
		time.Sleep(time.Duration(50<<attempt) * time.Millisecond)
	}
	return err
}

func retryableConversationTranscriptError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, sql.ErrConnDone) ||
		pgconn.SafeToRetry(err) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"bad connection",
		"connection reset by peer",
		"broken pipe",
		"unexpected eof",
		"conn closed",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Store) LoadConversationTranscript(chatSessionID string) ([]byte, bool, error) {
	var payload []byte
	err := s.db.QueryRow(
		`SELECT payload FROM gateway_conversation_transcripts WHERE chat_session_id=?`,
		strings.TrimSpace(chatSessionID),
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return payload, true, nil
}

func (s *Store) LoadFlows() ([]flows.FlowView, error) {
	rows, err := s.db.Query("SELECT payload FROM gateway_flows ORDER BY updated_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]flows.FlowView, 0)
	flowIndex := make(map[string]int)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var flow flows.FlowView
		if err := json.Unmarshal(payload, &flow); err != nil {
			return nil, err
		}
		flowIndex[flow.FlowID] = len(result)
		result = append(result, flow)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return result, nil
	}
	eventRows, err := s.db.Query(`SELECT flow_id, payload FROM gateway_flow_api_events ORDER BY flow_id, updated_at ASC`)
	if err != nil {
		return nil, err
	}
	defer eventRows.Close()
	for eventRows.Next() {
		var flowID string
		var payload []byte
		if err := eventRows.Scan(&flowID, &payload); err != nil {
			return nil, err
		}
		index, ok := flowIndex[flowID]
		if !ok {
			continue
		}
		var event flows.APIEndpointEvent
		if err := json.Unmarshal(payload, &event); err == nil {
			result[index].APICallEvents = append(result[index].APICallEvents, event)
		}
	}
	if err := eventRows.Err(); err != nil {
		return nil, err
	}
	usageRows, err := s.db.Query(`
		SELECT flow_id, event_id, recorded_at, model, calls, prompt_tokens,
			completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
			reported, estimated
		FROM (
			SELECT flow_id, event_id, recorded_at, model, calls, prompt_tokens,
				completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				reported, estimated,
				row_number() OVER (
					PARTITION BY flow_id ORDER BY recorded_at DESC, event_id DESC
				) AS event_rank
			FROM gateway_ai_usage_events
		) ranked_usage
		WHERE event_rank <= ?
		ORDER BY flow_id, recorded_at, event_id`,
		maxLoadAIUsageEventsPerFlow,
	)
	if err != nil {
		return nil, err
	}
	defer usageRows.Close()
	for usageRows.Next() {
		var flowID string
		var event flows.AIUsageEvent
		if err := usageRows.Scan(
			&flowID, &event.ID, &event.ObservedAt, &event.Model, &event.Calls,
			&event.PromptTokens, &event.CompletionTokens, &event.CachedTokens,
			&event.ReasoningTokens, &event.TotalTokens, &event.Reported, &event.Estimated,
		); err != nil {
			return nil, err
		}
		index, ok := flowIndex[flowID]
		if !ok {
			continue
		}
		result[index].AIUsageEvents = append(result[index].AIUsageEvents, event)
	}
	return result, usageRows.Err()
}

func (s *Store) loadFlowAPIEvents(flowID string) ([]flows.APIEndpointEvent, error) {
	rows, err := s.db.Query(
		`SELECT payload FROM gateway_flow_api_events WHERE flow_id=? ORDER BY updated_at ASC`,
		flowID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]flows.APIEndpointEvent, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var event flows.APIEndpointEvent
		if err := json.Unmarshal(payload, &event); err == nil {
			events = append(events, event)
		}
	}
	return events, rows.Err()
}

func (s *Store) DeleteFlows(flowIDs []string) (int64, error) {
	if len(flowIDs) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, flowID := range flowIDs {
		if _, err := transaction.Exec(
			`DELETE FROM gateway_topology_tool_calls
			 WHERE topology_id IN (
				SELECT topology_id FROM gateway_session_topologies
				WHERE chat_session_id IN (
					SELECT chat_session_id FROM gateway_chat_sessions WHERE flow_id=?
				)
			 )`,
			flowID,
		); err != nil {
			return 0, err
		}
		if _, err := transaction.Exec(
			`DELETE FROM gateway_session_topologies
			 WHERE chat_session_id IN (
				SELECT chat_session_id FROM gateway_chat_sessions WHERE flow_id=?
			 )`,
			flowID,
		); err != nil {
			return 0, err
		}
		result, err := transaction.Exec("DELETE FROM gateway_flows WHERE flow_id = ?", flowID)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := s.pruneOrphanTopologies(transaction); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) DeleteChatSessions(flowID string, chatSessionIDs []string) (int64, error) {
	if len(chatSessionIDs) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, sessionID := range chatSessionIDs {
		result, err := transaction.Exec(
			"DELETE FROM gateway_chat_sessions WHERE flow_id = ? AND chat_session_id = ?",
			flowID,
			sessionID,
		)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := s.pruneOrphanTopologies(transaction); err != nil {
		return 0, err
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) SaveNetworkSession(session observability.NetworkSession) error {
	payload, err := json.Marshal(session)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO gateway_network_sessions(
			network_session_id, payload, state, updated_at
		) VALUES(?, ?, ?, ?)
		 ON CONFLICT(network_session_id) DO UPDATE SET
			payload=excluded.payload, state=excluded.state,
			updated_at=excluded.updated_at`,
		session.NetworkSessionID,
		payload,
		string(session.State),
		session.LastActivity.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) LoadNetworkSessions() ([]observability.NetworkSession, error) {
	rows, err := s.db.Query("SELECT payload FROM gateway_network_sessions ORDER BY updated_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []observability.NetworkSession
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var session observability.NetworkSession
		if err := json.Unmarshal(payload, &session); err != nil {
			return nil, err
		}
		result = append(result, session)
	}
	return result, rows.Err()
}

func (s *Store) DeleteNetworkSessions(ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer transaction.Rollback()
	var deleted int64
	for _, id := range ids {
		result, err := transaction.Exec("DELETE FROM gateway_network_sessions WHERE network_session_id = ?", id)
		if err != nil {
			return 0, err
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := transaction.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func hashPassword(password string) (string, string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	hash := pbkdf2SHA256([]byte(password), salt, passwordRounds, 32)
	return base64.RawStdEncoding.EncodeToString(hash),
		base64.RawStdEncoding.EncodeToString(salt),
		nil
}

func pbkdf2SHA256(password, salt []byte, rounds, length int) []byte {
	result := make([]byte, 0, length)
	var block uint32 = 1
	saltBlock := make([]byte, len(salt)+4)
	copy(saltBlock, salt)
	for len(result) < length {
		binary.BigEndian.PutUint32(saltBlock[len(salt):], block)
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(saltBlock)
		u := mac.Sum(nil)
		value := append([]byte(nil), u...)
		for iteration := 1; iteration < rounds; iteration++ {
			mac.Reset()
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for index := range value {
				value[index] ^= u[index]
			}
		}
		result = append(result, value...)
		block++
	}
	return result[:length]
}
