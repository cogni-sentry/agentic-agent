package telemetry

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalConversationStatePersistsVersionedDigestWithoutRawIdentity(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"), SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	stateKey := "local-conversation-v1\x00workbuddy\x00/Users/private-profile\x00session-private"
	digest := sha256.Sum256([]byte("conversation content"))
	updated := time.Date(2026, 12, 20, 6, 30, 0, 0, time.UTC)
	if err := store.SaveLocalConversationState(
		stateKey, LocalConversationIngestionState{
			Digest: digest, RulesetVersion: "builtin-test-v1", UpdatedAt: updated,
		},
	); err != nil {
		t.Fatal(err)
	}
	var storedKey string
	if err := database.db.QueryRow(
		`SELECT state_key FROM local_conversation_state`,
	).Scan(&storedKey); err != nil {
		t.Fatal(err)
	}
	if storedKey == stateKey || len(storedKey) != sha256.Size*2 {
		t.Fatalf("stored state key was not an opaque digest: %q", storedKey)
	}
	loaded, found, err := store.LoadLocalConversationState(stateKey)
	if err != nil || !found || loaded.Digest != digest ||
		loaded.RulesetVersion != "builtin-test-v1" ||
		!loaded.UpdatedAt.Equal(updated) {
		t.Fatalf("loaded state = %#v found=%v err=%v", loaded, found, err)
	}
	if missing, found, err := store.LoadLocalConversationState("missing"); err != nil ||
		found || missing != (LocalConversationIngestionState{}) {
		t.Fatalf("missing state = %#v found=%v err=%v", missing, found, err)
	}
}
