package telemetry

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSessionAnalyticsReconciliationRepairsMissingAndOrphanedFacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	now := time.Now().UTC()
	for _, id := range []string{"missing-analytics", "orphaned-analytics"} {
		session := &Session{
			ID: id, TrafficClass: "ai", State: "closed",
			StartedAt: now.Add(-time.Hour), UpdatedAt: now,
			Protocol: "llm_http", Host: "api.deepseek.com",
			Path: "/v1/responses", LocalRoute: "local_ai_gateway",
			Process: ProcessInfo{AppID: "com.openai.codex", Name: "Codex"},
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate drift left by an older build: one primary session lost its
	// derived fact, while another primary session was deleted without removing
	// its analytics fact.
	if _, err := database.analytics.db.Exec(
		`DELETE FROM session_facts WHERE session_id=?`,
		"missing-analytics",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(
		`DELETE FROM sessions WHERE id=?`,
		"orphaned-analytics",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(
		`INSERT OR REPLACE INTO migration_state(key, value) VALUES(?, 'required')`,
		analyticsReconcileMarker,
	); err != nil {
		t.Fatal(err)
	}

	reconciled, err := database.reconcileAnalyticsLocked(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if reconciled < 2 {
		t.Fatalf("reconciled = %d, want missing repair and orphan removal", reconciled)
	}
	total, ai, _, err := database.SessionCounts()
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || ai != 1 {
		t.Fatalf(
			"primary counts after reconciliation total=%d ai=%d, want 1/1",
			total, ai,
		)
	}
	var facts int
	if err := database.analytics.db.QueryRow(
		`SELECT COUNT(*) FROM session_facts`,
	).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 1 {
		t.Fatalf("analytics facts = %d, want 1", facts)
	}
	snapshot, err := database.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Traffic.Flows) != 1 {
		t.Fatalf("traffic flows = %#v", snapshot.Traffic.Flows)
	}
	flow := snapshot.Traffic.Flows[0]
	if flow.App != "Codex" || flow.Route != "local_ai_gateway" ||
		flow.Target != "api.deepseek.com" || flow.Kind != "model" {
		t.Fatalf("reconciliation degraded traffic attribution: %#v", flow)
	}
}
