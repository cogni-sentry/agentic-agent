// Package aicapture stores complete AI request and response bodies on disk.
// Captures are published under a content identity only after writing and
// fsync complete; callers must never substitute a bounded preview for a
// missing or partial capture.
package aicapture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agentic-agent/internal/storagepolicy"
)

var ErrIdentityConflict = errors.New("AI capture identity conflicts with existing content")

const (
	captureRetention     = time.Hour
	captureMaxBytes      = storagepolicy.CaptureBytes
	orphanStageRetention = 10 * time.Minute
	capturePruneInterval = 30 * time.Second
	capturePressureGrace = time.Minute
)

type Capture struct {
	ID     string
	Path   string
	Bytes  int64
	SHA256 string
}

type Store struct {
	dir       string
	lastPrune atomic.Int64
	pruneMu   sync.Mutex
}

// PruneResult reports the physical bytes affected by one capture maintenance
// pass. Capture and pending counts include expired and pressure-triggered
// removals; the result never includes capture contents.
type PruneResult struct {
	BeforeBytes    int64
	AfterBytes     int64
	RemovedCapture int
	RemovedPending int
	RemovedStages  int
}

func New(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("AI capture directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create AI capture directory: %w", err)
	}
	store := &Store{dir: dir}
	store.pruneCaptures(time.Now().UTC())
	return store, nil
}

func (store *Store) key(id string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(id)))
	return hex.EncodeToString(sum[:])
}

func (store *Store) path(id string) string {
	return filepath.Join(store.dir, store.key(id)+".bin")
}

func (store *Store) Write(id string, source io.Reader) (Capture, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Capture{}, errors.New("AI capture ID is required")
	}
	file, err := os.CreateTemp(store.dir, ".capture-*.part")
	if err != nil {
		return Capture{}, fmt.Errorf("create AI capture: %w", err)
	}
	partPath := file.Name()
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hash), source)
	if copyErr != nil {
		return Capture{}, fmt.Errorf("write AI capture: %w", copyErr)
	}
	if err := file.Sync(); err != nil {
		return Capture{}, fmt.Errorf("sync AI capture: %w", err)
	}
	if err := file.Close(); err != nil {
		return Capture{}, fmt.Errorf("close AI capture: %w", err)
	}
	if err := os.Chmod(partPath, 0o600); err != nil {
		return Capture{}, fmt.Errorf("secure AI capture: %w", err)
	}
	capture := Capture{
		ID: id, Path: store.path(id), Bytes: written,
		SHA256: hex.EncodeToString(hash.Sum(nil)),
	}
	if _, err := os.Stat(capture.Path); err == nil {
		existing, openErr := store.Open(id)
		if openErr != nil {
			return Capture{}, openErr
		}
		_ = existing.Close()
		existingCapture, statErr := store.Describe(id)
		if statErr != nil {
			return Capture{}, statErr
		}
		if existingCapture.Bytes != capture.Bytes || existingCapture.SHA256 != capture.SHA256 {
			return Capture{}, ErrIdentityConflict
		}
		return existingCapture, nil
	}
	// Reclaim expired/orphaned captures before publishing this complete body.
	// Pruning after publication can delete the just-written, not-yet-referenced
	// capture when older outbox-referenced captures already exceed the soft
	// cache limit, breaking complete-message inspection and reporting.
	store.pruneCaptures(time.Now().UTC())
	if err := os.Rename(partPath, capture.Path); err != nil {
		return Capture{}, fmt.Errorf("publish AI capture: %w", err)
	}
	cleanup = false
	return capture, nil
}

func (store *Store) pruneCaptures(now time.Time) {
	_ = store.pruneCapturesWithPolicy(now, false)
}

func (store *Store) pruneCapturesWithPolicy(now time.Time, force bool) PruneResult {
	var result PruneResult
	store.pruneMu.Lock()
	defer store.pruneMu.Unlock()
	nowUnix := now.Unix()
	previous := store.lastPrune.Load()
	if !force && previous != 0 &&
		nowUnix-previous < int64(capturePruneInterval/time.Second) {
		return result
	}
	store.lastPrune.Store(nowUnix)
	entries, err := os.ReadDir(store.dir)
	if err != nil {
		return result
	}
	referenced := store.captureReferences(entries)
	type candidate struct {
		path       string
		size       int64
		modTime    time.Time
		references []captureReference
	}
	var totalBytes int64
	candidates := make([]candidate, 0)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		path := filepath.Join(store.dir, entry.Name())
		// Both immutable capture writes and streaming decode stages use a
		// temporary .part file. Count their physical footprint, but do not
		// remove a recent stage that an active request may still be using.
		if strings.HasSuffix(entry.Name(), ".part") {
			result.BeforeBytes += info.Size()
			totalBytes += info.Size()
			if info.ModTime().Before(now.Add(-orphanStageRetention)) {
				if os.Remove(path) == nil {
					totalBytes -= info.Size()
					result.RemovedStages++
				}
			}
			continue
		}
		result.BeforeBytes += info.Size()
		totalBytes += info.Size()
		if !strings.HasSuffix(entry.Name(), ".bin") {
			continue
		}
		references := referenced[filepath.Clean(path)]
		if len(references) == 0 && info.ModTime().Before(now.Add(-captureRetention)) {
			if os.Remove(path) == nil {
				totalBytes -= info.Size()
				result.RemovedCapture++
			}
			continue
		}
		candidates = append(candidates, candidate{
			path: path, size: info.Size(), modTime: info.ModTime(),
			references: references,
		})
	}
	result.AfterBytes = totalBytes
	if totalBytes <= captureMaxBytes {
		return result
	}
	removalTarget := (totalBytes + storagepolicy.CleanupDivisor - 1) /
		storagepolicy.CleanupDivisor
	var removed int64
	sort.Slice(candidates, func(left, right int) bool {
		return candidates[left].modTime.Before(candidates[right].modTime)
	})
	for _, item := range candidates {
		if removed >= removalTarget {
			break
		}
		if item.modTime.After(now.Add(-capturePressureGrace)) {
			continue
		}
		// Remove the capture first. If that fails, retain its pending report so
		// a transient filesystem error cannot silently discard an audit entry
		// whose referenced content still exists.
		if os.Remove(item.path) != nil {
			continue
		}
		totalBytes -= item.size
		removed += item.size
		result.RemovedCapture++
		for _, pending := range item.references {
			if os.Remove(filepath.Join(store.dir, pending.name)) != nil {
				continue
			}
			totalBytes -= pending.size
			removed += pending.size
			result.RemovedPending++
		}
	}
	result.AfterBytes = totalBytes
	return result
}

type captureReference struct {
	name string
	size int64
}

func (store *Store) captureReferences(entries []os.DirEntry) map[string][]captureReference {
	index := make(map[string]map[string]int64)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(store.dir, entry.Name()))
		if err != nil {
			continue
		}
		var value struct {
			RequestCaptureFile  string `json:"request_capture_file"`
			ResponseCaptureFile string `json:"response_capture_file"`
		}
		if json.Unmarshal(data, &value) != nil {
			continue
		}
		for _, path := range []string{value.RequestCaptureFile, value.ResponseCaptureFile} {
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			if !filepath.IsAbs(path) {
				path = filepath.Join(store.dir, path)
			}
			path = filepath.Clean(path)
			if index[path] == nil {
				index[path] = make(map[string]int64)
			}
			index[path][entry.Name()] = info.Size()
		}
	}
	result := make(map[string][]captureReference, len(index))
	for path, documents := range index {
		for name, size := range documents {
			result[path] = append(result[path], captureReference{name: name, size: size})
		}
	}
	return result
}

// PruneNow applies the storage-pressure policy immediately instead of waiting
// for the next published capture. The oldest 20% of eligible capture bytes are
// removed; pending outbox documents that reference those captures are removed
// in the same pass so recovery never observes a dangling file.
func (store *Store) PruneNow() PruneResult {
	var result PruneResult
	if store == nil {
		return result
	}
	return store.pruneCapturesWithPolicy(time.Now().UTC(), true)
}

func (store *Store) Describe(id string) (Capture, error) {
	path := store.path(id)
	file, err := os.Open(path)
	if err != nil {
		return Capture{}, err
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, file)
	if err != nil {
		return Capture{}, err
	}
	return Capture{
		ID: id, Path: path, Bytes: written,
		SHA256: hex.EncodeToString(hash.Sum(nil)),
	}, nil
}

func (store *Store) Open(id string) (*os.File, error) {
	return os.Open(store.path(id))
}

// Stage creates a private temporary file in the capture directory. Callers
// remove it after either publishing a complete capture or recording a gap.
func (store *Store) Stage() (*os.File, error) {
	return os.CreateTemp(store.dir, ".stream-*.part")
}

type PendingDocument struct {
	Key     string
	Data    []byte
	ModTime time.Time
}

// WritePending durably stores a report or other recovery document. The key is
// hashed for the filename and remains available inside the document payload.
func (store *Store) WritePending(kind, key string, data []byte) error {
	path := filepath.Join(store.dir, "."+kind+"-"+store.key(key)+".json")
	file, err := os.CreateTemp(store.dir, "."+kind+"-*.part")
	if err != nil {
		return err
	}
	part := file.Name()
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(part)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Chmod(part, 0o600); err != nil {
		return err
	}
	if err := os.Rename(part, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (store *Store) ListPending(kind string) ([]PendingDocument, error) {
	entries, err := os.ReadDir(store.dir)
	if err != nil {
		return nil, err
	}
	prefix := "." + kind + "-"
	documents := make([]PendingDocument, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) ||
			!strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(store.dir, entry.Name()))
		if err != nil {
			continue
		}
		documents = append(documents, PendingDocument{
			Key: entry.Name(), Data: data, ModTime: info.ModTime(),
		})
	}
	return documents, nil
}

func (store *Store) RemovePending(kind, fileKey string) error {
	if !strings.HasPrefix(fileKey, "."+kind+"-") ||
		!strings.HasSuffix(fileKey, ".json") || filepath.Base(fileKey) != fileKey {
		return errors.New("invalid pending document key")
	}
	err := os.Remove(filepath.Join(store.dir, fileKey))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RemovePendingKey removes the document written for an exact logical key
// without listing and decoding every pending document. Outbox acknowledgement
// is on the hot path; a full directory scan there grows with queue depth.
func (store *Store) RemovePendingKey(kind, key string) error {
	if strings.TrimSpace(kind) == "" ||
		strings.ContainsAny(kind, `/\`) ||
		strings.TrimSpace(key) == "" {
		return errors.New("invalid pending document key")
	}
	err := os.Remove(filepath.Join(
		store.dir, "."+kind+"-"+store.key(key)+".json",
	))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
