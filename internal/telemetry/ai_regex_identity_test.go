package telemetry

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
)

func currentAIRegexResultForTest() aimatch.Result {
	return aimatch.Result{
		SchemaVersion:      aimatch.ResultSchemaVersion,
		EngineVersion:      aimatch.EngineVersion,
		NormalizerVersion:  aimatch.NormalizerVersion,
		RulesetVersion:     aimatch.CurrentRulesetVersion(),
		RulesetFingerprint: aimatch.CurrentRuleFingerprint(),
		Status:             aimatch.CoverageComplete,
	}
}

func TestAIRegexResultsWithOldRuleIdentityAreIsolatedFromCurrentSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Now().UTC()
	oldResult := aimatch.Result{
		SchemaVersion:      aimatch.ResultSchemaVersion,
		CaptureID:          "legacy:request",
		Direction:          aimatch.DirectionRequest,
		EngineVersion:      "aimatch-engine-v2",
		NormalizerVersion:  "decoded-units-v2",
		RulesetVersion:     "builtin-owasp-2026-v8",
		RulesetFingerprint: "old-bundle",
		Status:             aimatch.CoverageComplete,
		Matches: []aimatch.Match{{
			RuleID: "owasp.safety_policy_bypass", RuleVersion: 4,
			Category: "prompt_injection", EvidenceClass: "candidate",
			Severity: "high", UnitID: "unit-1", UnitKind: aimatch.UnitText,
			MatchedText: "synthetic legacy false positive",
		}},
	}
	session := &Session{
		ID: "legacy-session", Mode: "local_mitm", Protocol: "https",
		State: "closed", TrafficClass: "ai", Host: "api.example.test",
		StartedAt: now, UpdatedAt: now,
		AIContent: &AIContent{RequestMatch: &oldResult},
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}

	// The raw row remains auditable and is not destructively rewritten.
	var raw string
	if err := database.db.QueryRow(
		`SELECT ai_content_json FROM sessions WHERE id=?`, session.ID,
	).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var persisted AIContent
	if err := json.Unmarshal([]byte(raw), &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.RequestMatch == nil ||
		persisted.RequestMatch.Status != aimatch.CoverageComplete ||
		len(persisted.RequestMatch.Matches) != 1 {
		t.Fatalf("historical result was altered in storage: %#v", persisted.RequestMatch)
	}

	loaded, err := database.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].AIContent == nil ||
		loaded[0].AIContent.RequestMatch == nil {
		t.Fatalf("loaded sessions = %#v", loaded)
	}
	result := loaded[0].AIContent.RequestMatch
	if result.Status != aimatch.CoverageIncomplete ||
		result.Reason != staleAIRegexReason || len(result.Matches) != 0 ||
		result.RulesetVersion != oldResult.RulesetVersion {
		t.Fatalf("legacy result was not isolated: %#v", result)
	}

	store := NewStore(1, now, "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	snapshot := store.Snapshot(ResourceSnapshot{})
	if snapshot.AIRegex.EngineVersion != aimatch.EngineVersion ||
		snapshot.AIRegex.NormalizerVersion != aimatch.NormalizerVersion ||
		snapshot.AIRegex.RulesetVersion != aimatch.CurrentRulesetVersion() ||
		snapshot.AIRegex.RulesetFingerprint != aimatch.CurrentRuleFingerprint() {
		t.Fatalf("snapshot rule identity = %#v", snapshot.AIRegex)
	}
	for _, item := range snapshot.Sessions {
		if item.ID != session.ID || item.AIContent == nil ||
			item.AIContent.RequestMatch == nil {
			continue
		}
		if item.AIContent.RequestMatch.Status != aimatch.CoverageIncomplete ||
			item.AIContent.RequestMatch.Reason != staleAIRegexReason ||
			len(item.AIContent.RequestMatch.Matches) != 0 {
			t.Fatalf("snapshot exposed legacy matches as current: %#v", item.AIContent.RequestMatch)
		}
		return
	}
	t.Fatal("legacy session was missing from snapshot")
}

func TestCurrentAIRegexResultRetainsMatchesAndIdentity(t *testing.T) {
	result := currentAIRegexResultForTest()
	result.CaptureID = "current:request"
	result.Matches = []aimatch.Match{{RuleID: "secret.provider-token"}}
	normalized := normalizeCurrentAIRegexResult(&result)
	if normalized != &result || normalized.Status != aimatch.CoverageComplete ||
		len(normalized.Matches) != 1 ||
		normalized.RulesetFingerprint != aimatch.CurrentRuleFingerprint() {
		t.Fatalf("current result changed: %#v", normalized)
	}
}

func TestInMemorySnapshotIsolatesStaleRegexMatchesAfterRuleUpgrade(t *testing.T) {
	now := time.Now().UTC()
	store := NewStore(1, now, "", "", "", "", nil)
	oldResult := aimatch.Result{
		EngineVersion:      "aimatch-engine-v2",
		NormalizerVersion:  "decoded-units-v2",
		RulesetVersion:     "builtin-owasp-2026-v8",
		RulesetFingerprint: "old-bundle",
		Status:             aimatch.CoverageComplete,
		Matches:            []aimatch.Match{{RuleID: "owasp.safety_policy_bypass"}},
	}
	store.sessions["live-stale"] = &Session{
		ID: "live-stale", TrafficClass: "ai", State: "closed",
		StartedAt: now, UpdatedAt: now,
		AIContent: &AIContent{RequestMatch: &oldResult},
	}
	snapshot := store.Snapshot(ResourceSnapshot{})
	if len(snapshot.Sessions) != 1 ||
		snapshot.Sessions[0].AIContent == nil ||
		snapshot.Sessions[0].AIContent.RequestMatch == nil {
		t.Fatalf("snapshot = %#v", snapshot.Sessions)
	}
	result := snapshot.Sessions[0].AIContent.RequestMatch
	if result.Status != aimatch.CoverageIncomplete ||
		result.Reason != staleAIRegexReason || len(result.Matches) != 0 {
		t.Fatalf("stale in-memory result was exposed as current: %#v", result)
	}
	if oldResult.Status != aimatch.CoverageComplete || len(oldResult.Matches) != 1 {
		t.Fatalf("snapshot mutated the retained historical result: %#v", oldResult)
	}
}
