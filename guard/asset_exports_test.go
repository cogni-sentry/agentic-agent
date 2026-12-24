package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAssetExportFlagsValidateAuthorizedDirectories(t *testing.T) {
	root := t.TempDir()
	var values assetExportFlags
	if err := values.Set("identity=" + root); err != nil {
		t.Fatal(err)
	}
	if values.roots()["identity"] != root {
		t.Fatalf("roots = %#v", values.roots())
	}
	if pairs := values.pairs(); len(pairs) != 2 || pairs[0] != "--asset-export" || pairs[1] != "identity="+root {
		t.Fatalf("pairs = %#v", pairs)
	}
	if err := values.Set("unsupported=" + root); err == nil {
		t.Fatal("unsupported surface accepted")
	}
	if err := values.Set("identity=" + filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing export directory accepted")
	}
	if err := values.Set("identity"); err == nil {
		t.Fatal("missing export path accepted")
	}
}

func TestAssetExportFlagsRejectDuplicateSurfaceWithDifferentPaths(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	var values assetExportFlags
	if err := values.Set("gateway=" + first); err != nil {
		t.Fatal(err)
	}
	if err := values.Set("gateway=" + second); err == nil {
		t.Fatal("duplicate surface accepted")
	}
	if err := values.Set("gateway=" + first); err != nil {
		t.Fatalf("idempotent duplicate rejected: %v", err)
	}
}

func TestAssetExportFlagsRejectRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var values assetExportFlags
	if err := values.Set("cloud=" + path); err == nil {
		t.Fatal("regular file accepted as export directory")
	}
}
