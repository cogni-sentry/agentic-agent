package telemetry

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAttachSQLiteClearsLegacyDomainOnlyAIClassification(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	now := time.Now().UTC()
	legacy := &Session{
		ID: "legacy-domain-only", Mode: "local_mitm", Protocol: "https",
		State: "closed", Host: "fe-static.deepseek.com",
		TrafficClass: "ai", ClassificationConfidence: "confirmed",
		ClassificationReason: "AI protocol, schema or destination signature",
		ClassificationEvidence: []string{
			"AI provider host", "AI semantic host label",
		},
		AIContent: &AIContent{RequestPreview: "static page content"},
		StartedAt: now, UpdatedAt: now,
	}
	contentBacked := &Session{
		ID: "content-backed", Mode: "local_mitm", Protocol: "https",
		State: "closed", Host: "api.deepseek.com",
		TrafficClass: "ai", ClassificationConfidence: "confirmed",
		ClassificationReason:   "AI protocol, schema or destination signature",
		ClassificationEvidence: []string{"AI model request schema", "AI provider host"},
		StartedAt:              now, UpdatedAt: now,
	}
	for _, session := range []*Session{legacy, contentBacked} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.ReplaceAssets([]AssetSummary{{
		ID: "network-ai:fe-static.deepseek.com", Name: "fe-static.deepseek.com",
		DiscoverySource: "terminal_network",
		Details: map[string]string{
			"classification_version": "2",
			"classification_reason":  "AI provider host",
		},
	}}, now); err != nil {
		t.Fatal(err)
	}

	store := NewStore(1, now, "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	sessions := store.Snapshot(ResourceSnapshot{}).Sessions
	byID := make(map[string]Session, len(sessions))
	for _, session := range sessions {
		byID[session.ID] = session
	}
	corrected := byID[legacy.ID]
	if corrected.TrafficClass != "non_ai" ||
		corrected.ClassificationReason != "legacy domain/path-only AI classification cleared" ||
		corrected.AIContent != nil ||
		len(corrected.ClassificationEvidence) != 0 {
		t.Fatalf("legacy session was not corrected: %#v", corrected)
	}
	if kept := byID[contentBacked.ID]; kept.TrafficClass != "ai" {
		t.Fatalf("content-backed AI session was cleared: %#v", kept)
	}
	for _, asset := range store.Assets() {
		if asset.ID == "network-ai:fe-static.deepseek.com" {
			t.Fatalf("legacy network AI asset survived load: %#v", asset)
		}
	}
	persistedAssets, _, err := database.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range persistedAssets {
		if asset.ID == "network-ai:fe-static.deepseek.com" {
			t.Fatalf("legacy network AI asset was not removed from SQLite: %#v", asset)
		}
	}

	reloaded, err := database.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range reloaded {
		if session.ID == legacy.ID && session.TrafficClass != "non_ai" {
			t.Fatalf("legacy correction was not persisted: %#v", session)
		}
	}
}

func TestLegacyDomainEvidenceDetectorPreservesContentSignals(t *testing.T) {
	for _, evidence := range []string{
		"AI JSON-RPC method",
		"AI model request schema",
		"AI conversation tool schema",
		"AI multimodal content schema",
		"role=user",
		"messages+role",
	} {
		session := &Session{
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationEvidence: []string{"AI provider host", evidence},
		}
		if clearLegacyDomainOnlyAIClassification(session) {
			t.Fatalf("content evidence %q was treated as domain-only", evidence)
		}
	}
}

func TestBinaryTrafficMigrationRewritesPrimaryAndAnalyticsExactlyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	session := &Session{
		ID: "legacy-ambiguous", Mode: "local_mitm", Route: "local_direct",
		Protocol: "https", State: "closed", Destination: "fe-static.deepseek.com:443",
		TrafficClass: "non_ai", ClassificationConfidence: "confirmed",
		StartedAt: now, UpdatedAt: now,
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`
		UPDATE sessions SET
			classification_json=?, ai_content_json=?
		WHERE id=?`,
		`{"traffic_class":"uncertain","confidence":"ambiguous","reason":"needs more inspection","evidence":["guess"],"local_route":"local_direct"}`,
		`{"request_preview":"must be removed"}`,
		session.ID,
	); err != nil {
		t.Fatal(err)
	}
	bucket := now.Truncate(time.Hour).Unix()
	if _, err := database.analytics.db.Exec(`DELETE FROM traffic_hourly`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.analytics.db.Exec(`DELETE FROM session_facts`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.analytics.db.Exec(`
		INSERT INTO session_facts(
			session_id,bucket_start,traffic_class,active,bytes,
			app_key,app_label,route,target_key,target_label,target_kind
		) VALUES
			('legacy-ambiguous',?,'uncertain',0,30,'app','App','local_direct','host','host','site'),
			('known-ai',?,'ai',0,10,'app','App','local_ai_gateway','model','model','model'),
			('known-non-ai',?,'non_ai',0,20,'app','App','local_direct','site','site','site')
	`, bucket, bucket, bucket); err != nil {
		t.Fatal(err)
	}
	if _, err := database.analytics.db.Exec(`
		INSERT INTO traffic_hourly(bucket_start,traffic_class,sessions,active_sessions,bytes)
		VALUES(?, 'uncertain', 1, 0, 30), (?, 'ai', 1, 0, 10), (?, 'non_ai', 1, 0, 20)
	`, bucket, bucket, bucket); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`DELETE FROM migration_state WHERE key='binary_traffic_class_v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.analytics.db.Exec(`DELETE FROM migration_state WHERE key='binary_traffic_class_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	sessions, err := reopened.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 ||
		sessions[0].TrafficClass != "non_ai" ||
		sessions[0].ClassificationConfidence != "confirmed" ||
		sessions[0].ClassificationReason != nonAIClassificationReason ||
		len(sessions[0].ClassificationEvidence) != 0 ||
		sessions[0].AIContent != nil {
		t.Fatalf("migrated primary session = %#v", sessions)
	}
	var ambiguous int
	if err := reopened.db.QueryRow(
		`SELECT COUNT(*) FROM sessions WHERE classification_json LIKE '%uncertain%'
		   OR json_extract(classification_json,'$.confidence')='ambiguous'`,
	).Scan(&ambiguous); err != nil {
		t.Fatal(err)
	}
	if ambiguous != 0 {
		t.Fatalf("primary database retained %d ambiguous sessions", ambiguous)
	}
	if err := reopened.analytics.db.QueryRow(
		`SELECT COUNT(*) FROM session_facts WHERE traffic_class='uncertain'`,
	).Scan(&ambiguous); err != nil {
		t.Fatal(err)
	}
	if ambiguous != 0 {
		t.Fatalf("analytics retained %d ambiguous session facts", ambiguous)
	}
	if err := reopened.analytics.db.QueryRow(
		`SELECT COUNT(*) FROM traffic_hourly WHERE traffic_class='uncertain'`,
	).Scan(&ambiguous); err != nil {
		t.Fatal(err)
	}
	if ambiguous != 0 {
		t.Fatalf("analytics retained %d ambiguous hourly rows", ambiguous)
	}
	analytics, err := reopened.analytics.Snapshot(24*time.Hour, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if analytics.Traffic.Sessions != 3 ||
		analytics.Traffic.AISessions != 1 ||
		analytics.Traffic.NonAISessions != 2 ||
		analytics.Traffic.Bytes != 60 {
		t.Fatalf("migrated analytics = %#v", analytics.Traffic)
	}
}

func TestLiveClassificationBoundaryNeverPersistsAmbiguousState(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	id := "live-binary"
	store.Begin(BeginOptions{ID: id, Mode: "local_mitm", Protocol: "https"})
	store.SetClassification(
		id, "uncertain", "ambiguous",
		"needs more inspection", []string{"guess"}, "local_direct",
	)
	session := store.Snapshot(ResourceSnapshot{}).Sessions[0]
	if session.TrafficClass != "non_ai" ||
		session.ClassificationConfidence != "confirmed" ||
		session.ClassificationReason != nonAIClassificationReason ||
		len(session.ClassificationEvidence) != 0 {
		t.Fatalf("live ambiguous result leaked: %#v", session)
	}
}
