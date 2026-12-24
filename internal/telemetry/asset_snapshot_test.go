package telemetry

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssetsSnapshotDoesNotShareMutableMapsWithNetworkUpdates(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	store.ReplaceAssets([]AssetSummary{{
		ID:      "network-ai:api.example.test",
		Name:    "api.example.test",
		Details: map[string]string{"host": "api.example.test"},
	}}, time.Now())

	snapshot := store.Assets()
	store.RecordNetworkAIAsset(
		"api.example.test",
		"Example",
		"openai",
		ProcessInfo{Name: "Test", Executable: "/Applications/Test.app/Contents/MacOS/Test"},
		"confirmed model request",
		[]string{"messages"},
		time.Now().UTC(),
	)

	if version := snapshot[0].Details["classification_version"]; version != "" {
		t.Fatalf("asset snapshot shared Details with a later network update: %q", version)
	}
}

func TestUpdateAssetMetadataPreservesLastObservationTime(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	observedAt := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	store.ReplaceAssets([]AssetSummary{{
		ID: "deepseek-harness", Name: "deepseek-harness",
	}}, observedAt)
	assets := store.Assets()
	assets[0].LocalSessions = []AssetLocalSession{{
		ID: "session-old", UpdatedAt: observedAt.Add(-time.Hour),
	}}
	store.UpdateAssetMetadata(assets)

	updated := store.Assets()[0]
	if len(updated.LocalSessions) != 0 || !updated.LastSeen.Equal(observedAt) ||
		!store.AssetScanTime().Equal(observedAt) {
		t.Fatalf("metadata update changed observation time: %#v", updated)
	}
}

func TestAssetSnapshotDropsDuplicateLocalConversationContent(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	content := &AIContentStructure{
		Format: "doubao-indexeddb",
		Messages: []AIMessagePreview{
			{Role: "user", Content: "本地问题"},
			{Role: "assistant", Content: "本地回答", ToolCalls: []string{"lookup"}},
		},
	}
	store.ReplaceAssets([]AssetSummary{{
		ID: "doubao", Name: "doubao-pro",
		LocalSessions: []AssetLocalSession{{
			ID: "local-conversation", Source: "doubao-indexeddb",
			UserMessages: 1, AssistantMessages: 1, Content: content,
		}},
	}}, time.Now())

	first := store.Assets()
	if len(first[0].LocalSessions) != 0 {
		t.Fatalf("asset catalog retained a duplicate conversation copy: %#v", first[0].LocalSessions)
	}
}

func TestSQLiteInitializationRemovesLegacyAssetConversationCopies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	database.mu.Lock()
	_, err = database.db.Exec(
		`INSERT INTO asset_catalog(id, payload, last_seen) VALUES(?, ?, ?)`,
		"legacy-agent",
		`{"id":"legacy-agent","name":"legacy-agent","local_sessions":[{"id":"duplicate","content":"private"}]}`,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	database.mu.Unlock()
	if err != nil {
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
	assets, _, err := reopened.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || len(assets[0].LocalSessions) != 0 {
		t.Fatalf("legacy asset conversation copy survived migration: %#v", assets)
	}
	var payload string
	if err := reopened.db.QueryRow(
		`SELECT CAST(payload AS TEXT) FROM asset_catalog WHERE id='legacy-agent'`,
	).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, "local_sessions") {
		t.Fatalf("asset payload still contains a duplicate transcript: %s", payload)
	}
}
