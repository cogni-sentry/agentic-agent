package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStringListFlagRequiresExistingRegularFileAndDeduplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var values stringListFlag
	if err := values.Set(path); err != nil {
		t.Fatal(err)
	}
	if err := values.Set(path); err != nil {
		t.Fatal(err)
	}
	if len(values.values()) != 1 || values.values()[0] != path {
		t.Fatalf("values = %#v", values.values())
	}
	if err := values.Set(t.TempDir()); err == nil {
		t.Fatal("directory was accepted")
	}
	if err := values.Set(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file was accepted")
	}
	if pairs := values.pairs("--asset-api-source"); len(pairs) != 2 || pairs[0] != "--asset-api-source" {
		t.Fatalf("pairs = %#v", pairs)
	}
}
