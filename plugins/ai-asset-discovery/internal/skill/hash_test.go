package skill

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestHashDirectoryCoversSupportingPayload(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte("---\nname: demo\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "scripts", "run.py")
	if err := os.WriteFile(script, []byte("print('one')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := HashDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || len(first) != 64 {
		t.Fatalf("hash is not stable: %q %q", first, second)
	}
	if err := os.WriteFile(script, []byte("print('two')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := HashDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if after == first {
		t.Fatal("supporting-file payload change did not alter the skill hash")
	}
}

func TestHashCacheInvalidatesWhenMetadataChanges(t *testing.T) {
	root := t.TempDir()
	skillFile := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillFile, []byte("---\nname: cached\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := &HashCache{}
	first, err := cache.DirectoryDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cache.DirectoryDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || len(cache.entries) != 1 {
		t.Fatalf("cached digest = %q %q entries=%d", first, second, len(cache.entries))
	}
	if err := os.WriteFile(skillFile, []byte("---\nname: changed\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := cache.DirectoryDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	if changed == first {
		t.Fatal("metadata change did not invalidate cached skill digest")
	}
}

func TestHashDirectoryUsesMetadataDigestForLargeSkill(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte("---\nname: large\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var large string
	for index := 0; index < 7; index++ {
		large = filepath.Join(root, fmt.Sprintf("model-%d.bin", index))
		file, err := os.Create(large)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(5 << 20); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := HashDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(digest) != 64 {
		t.Fatalf("metadata digest = %q", digest)
	}
	if err := os.WriteFile(large, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := HashDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if changed == digest {
		t.Fatal("large skill metadata change did not alter digest")
	}
}

func TestHashDirectorySupportsLargeTemplateCollections(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte("---\nname: large-tree\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 10_000; index++ {
		path := filepath.Join(root, "templates", fmt.Sprintf("%05d.txt", index))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := HashDirectory(root)
	if err != nil {
		t.Fatalf("large template collection should be hashable under the safety budget: %v", err)
	}
	if len(digest) != 64 {
		t.Fatalf("digest = %q", digest)
	}
}

func TestScanPathSetsContentHash(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"),
		[]byte("---\nname: short\ndescription: valid\n---\nUse this skill.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	skills := NewDiscoverer().ScanPath(root, &model.SkillRule{MaxDepth: 2, MaxSizeKB: 100})
	if len(skills) != 1 || skills[0].ContentHash == "" ||
		skills[0].ContentStatus != "complete" {
		t.Fatalf("skill hash = %#v", skills)
	}
}
