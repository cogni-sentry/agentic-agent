package skill

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	maxHashedSkillFiles        = 25_000
	maxHashedSkillFile         = 20 << 20
	maxHashedSkillBytes        = 100 << 20
	maxContentHashedSkillBytes = 32 << 20
)

type hashFileEntry struct {
	path       string
	relative   string
	executable bool
	size       int64
	modified   int64
}

type hashCacheEntry struct {
	signature string
	digest    string
}

// HashCache avoids reading unchanged Skill file bodies on every full scan.
// The metadata signature covers every file path, size, mode and mtime, so
// normal edits invalidate the cached digest without hashing 100 MiB each scan.
type HashCache struct {
	mu      sync.Mutex
	entries map[string]hashCacheEntry
}

// HashDirectory returns a deterministic content hash for a skill folder.
// Supporting files are included, so a payload added beside SKILL.md changes
// the identity even when the documented version does not move.
func HashDirectory(root string) (string, error) {
	files, signature, total, err := skillFileEntries(root)
	if err != nil {
		return "", err
	}
	if total > maxContentHashedSkillBytes {
		return metadataDigest(signature), nil
	}
	return hashFileEntries(files, signature)
}

// DirectoryDigest returns a cached content digest for root.
func (cache *HashCache) DirectoryDigest(root string) (string, error) {
	files, signature, total, err := skillFileEntries(root)
	if err != nil {
		return "", err
	}
	cache.mu.Lock()
	entry, found := cache.entries[root]
	cache.mu.Unlock()
	if found && entry.signature == signature {
		return entry.digest, nil
	}
	var digest string
	if total > maxContentHashedSkillBytes {
		digest = metadataDigest(signature)
	} else {
		digest, err = hashFileEntries(files, signature)
		if err != nil {
			return "", err
		}
	}
	cache.mu.Lock()
	if cache.entries == nil {
		cache.entries = make(map[string]hashCacheEntry)
	}
	if len(cache.entries) >= 512 {
		clear(cache.entries)
	}
	cache.entries[root] = hashCacheEntry{signature: signature, digest: digest}
	cache.mu.Unlock()
	return digest, nil
}

func skillFileEntries(root string) ([]hashFileEntry, string, int64, error) {
	var files []hashFileEntry
	var total int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if len(files) >= maxHashedSkillFiles {
			return fmt.Errorf("skill folder exceeds %d files", maxHashedSkillFiles)
		}
		if info.Size() > maxHashedSkillFile {
			return fmt.Errorf("skill file exceeds %d bytes", maxHashedSkillFile)
		}
		total += info.Size()
		if total > maxHashedSkillBytes {
			return fmt.Errorf("skill folder exceeds %d bytes", maxHashedSkillBytes)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "." || filepath.IsAbs(relative) ||
			relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("skill file escapes its root")
		}
		files = append(files, hashFileEntry{
			path:       path,
			relative:   filepath.ToSlash(relative),
			executable: info.Mode().Perm()&0o111 != 0,
			size:       info.Size(),
			modified:   info.ModTime().UnixNano(),
		})
		return nil
	})
	if err != nil {
		return nil, "", 0, err
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].relative < files[j].relative
	})
	signature := sha256.New()
	for _, entry := range files {
		executable := "0"
		if entry.executable {
			executable = "1"
		}
		_, _ = fmt.Fprintf(signature, "%s\n%s\n%d\n%d\n", entry.relative, executable, entry.size, entry.modified)
	}
	return files, hex.EncodeToString(signature.Sum(nil)), total, nil
}

func metadataDigest(signature string) string {
	digest := sha256.Sum256([]byte("metadata\n" + signature))
	return hex.EncodeToString(digest[:])
}

func hashFileEntries(files []hashFileEntry, signature string) (string, error) {
	digest := sha256.New()
	_, _ = io.WriteString(digest, signature+"\n")
	for _, entry := range files {
		executable := "0"
		if entry.executable {
			executable = "1"
		}
		_, _ = io.WriteString(digest, entry.relative+"\n"+executable+"\n")
		file, err := os.Open(entry.path)
		if err != nil {
			return "", err
		}
		written, copyErr := io.Copy(digest, io.LimitReader(file, entry.size+1))
		closeErr := file.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		if written != entry.size {
			return "", fmt.Errorf("skill file changed while hashing")
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
