package telemetry

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"
)

func TestAIAuditWatermarkPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("stable request prefix"))
	now := time.Now().UTC().Truncate(time.Microsecond)
	stateKey := "session\x00api.example.test\x00/v1/responses\x00messages"
	watermark := AIAuditWatermark{
		MessageCount:             12,
		PrefixDigest:             sum[:],
		KnownFingerprints:        map[string]int{"known-one": 2},
		ClassificationClass:      "ai",
		ClassificationConfidence: "confirmed",
		ClassificationReason:     "Responses message schema",
		ClassificationEvidence:   []string{"messages+role"},
		ClassificationProvider:   "api.example.test",
		ClassificationProtocol:   "responses",
		RulesetVersion:           "rules-v1",
		UpdatedAt:                now,
	}
	if err := store.SaveAIAuditWatermark(stateKey, watermark); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	restoredStore := NewStore(2, time.Now(), "", "", "", "", nil)
	if err := restoredStore.AttachSQLite(reopened); err != nil {
		t.Fatal(err)
	}
	defer restoredStore.Close()
	loaded, found, err := restoredStore.LoadAIAuditWatermark(stateKey)
	if err != nil || !found {
		t.Fatalf("load watermark found=%v err=%v", found, err)
	}
	if loaded.MessageCount != watermark.MessageCount ||
		!bytes.Equal(loaded.PrefixDigest, watermark.PrefixDigest) ||
		loaded.KnownFingerprints["known-one"] != 2 ||
		loaded.ClassificationClass != watermark.ClassificationClass ||
		loaded.ClassificationProvider != watermark.ClassificationProvider ||
		loaded.RulesetVersion != watermark.RulesetVersion ||
		!loaded.UpdatedAt.Equal(watermark.UpdatedAt) ||
		len(loaded.ClassificationEvidence) != 1 ||
		loaded.ClassificationEvidence[0] != "messages+role" {
		t.Fatalf("restored watermark = %#v", loaded)
	}
	if err := restoredStore.ClearAIAuditWatermarks(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := restoredStore.LoadAIAuditWatermark(stateKey); err != nil || found {
		t.Fatalf("cleared watermark found=%v err=%v", found, err)
	}
}
