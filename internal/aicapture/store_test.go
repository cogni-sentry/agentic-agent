package aicapture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStorePrunesExpiredAndOrphanCapturesButKeepsPendingReferences(t *testing.T) {
	directory := t.TempDir()
	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)
	staleOrphan := filepath.Join(directory, ".stream-123.part")
	staleCapture := filepath.Join(directory, "stale.bin")
	referenced := filepath.Join(directory, "pending.bin")
	for _, path := range []string{staleOrphan, staleCapture, referenced} {
		if err := os.WriteFile(path, []byte("capture"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	pending := `{"request_capture_file":` + quoteJSON(referenced) + `}`
	if err := os.WriteFile(filepath.Join(directory, ".ai-audit-pending.json"), []byte(pending), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(directory); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleOrphan); !os.IsNotExist(err) {
		t.Fatalf("stale stream part was retained: %v", err)
	}
	if _, err := os.Stat(staleCapture); !os.IsNotExist(err) {
		t.Fatalf("expired unreferenced capture was retained: %v", err)
	}
	if _, err := os.Stat(referenced); err != nil {
		t.Fatalf("pending outbox capture was removed: %v", err)
	}
}

func TestStoreEnforcesCaptureCapacity(t *testing.T) {
	directory := t.TempDir()
	store, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, 3)
	base := time.Now().UTC().Add(-30 * time.Minute)
	for index, name := range []string{"oldest.bin", "middle.bin", "newest.bin"} {
		path := filepath.Join(directory, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(100 << 20); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		_ = file.Close()
		modTime := base.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	store.pruneCaptures(time.Now().UTC().Add(time.Minute))
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("oldest capture was not removed to satisfy capacity: %v", err)
	}
	for _, path := range paths[1:] {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("newer capture %s was removed: %v", path, err)
		}
	}
}

func TestStoreWriteNeverPrunesTheJustPublishedCapture(t *testing.T) {
	directory := t.TempDir()
	store, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	paths := make([]string, 0, 3)
	for index, name := range []string{"referenced-a.bin", "referenced-b.bin", "referenced-c.bin"} {
		path := filepath.Join(directory, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(100 << 20); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		_ = file.Close()
		modTime := now.Add(time.Duration(index-3) * time.Minute)
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	for index, path := range paths {
		pending := `{"request_capture_file":` + quoteJSON(path) + `}`
		if err := os.WriteFile(
			filepath.Join(directory, ".ai-audit-pending-"+string(rune('a'+index))+".json"),
			[]byte(pending),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
	}
	store.lastPrune.Store(0)
	capture, err := store.Write("new-complete-capture", strings.NewReader("complete body"))
	if err != nil {
		t.Fatal(err)
	}
	captureFile, err := store.Open(capture.ID)
	if err != nil {
		t.Fatalf("just-published complete capture was pruned: %v", err)
	}
	if err := captureFile.Close(); err != nil {
		t.Fatalf("close just-published complete capture: %v", err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("referenced capture %s was pruned: %v", path, err)
		}
	}
}

func TestStoreRemovesPendingDocumentByLogicalKey(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const (
		kind = "test-outbox"
		key  = "flow:phase"
	)
	if err := store.WritePending(kind, key, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	documents, err := store.ListPending(kind)
	if err != nil || len(documents) != 1 {
		t.Fatalf("pending documents = %#v, err=%v", documents, err)
	}
	if err := store.RemovePendingKey(kind, key); err != nil {
		t.Fatal(err)
	}
	documents, err = store.ListPending(kind)
	if err != nil || len(documents) != 0 {
		t.Fatalf("pending documents after removal = %#v, err=%v", documents, err)
	}
	if err := store.RemovePendingKey(kind, key); err != nil {
		t.Fatalf("idempotent removal failed: %v", err)
	}
}

func quoteJSON(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}
