package connectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	LabelAgent = "agent"
	LabelLLM   = "llm"
)

// Entity is one asset fact on a non-endpoint surface. Key is the stable,
// surface-specific identifier; Label is the strongest behaviour the evidence
// proves; Evidence explains why the entity is present.
type Entity struct {
	Key      string            `json:"key"`
	Kind     string            `json:"kind"`
	Label    string            `json:"label"`
	Name     string            `json:"name,omitempty"`
	Platform string            `json:"platform"`
	Evidence string            `json:"evidence"`
	Details  map[string]string `json:"details,omitempty"`
}

// Result is a complete, bounded read of one export. Issues are non-fatal gaps:
// an unreadable file or a truncated record must not masquerade as a clean
// negative result.
type Result struct {
	Entities     []Entity `json:"entities"`
	Issues       []string `json:"issues,omitempty"`
	ScannedFiles []string `json:"scanned_files,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
}

type surface string

const (
	SurfaceIdentity surface = "identity"
	SurfaceGateway  surface = "gateway"
	SurfaceLowcode  surface = "lowcode"
	SurfaceSaaS     surface = "saas"
	SurfaceCloud    surface = "cloud"
	SurfaceCode     surface = "code"
	SurfaceNetwork  surface = "network"
)

const (
	maxExportFileBytes = 64 << 20
	maxJSONLLines      = 250000
	maxJSONLLineBytes  = 4 << 20
)

// Scan dispatches one surface. root is the materialized case directory (the
// directory that contains inputs) or a live export directory. The connector
// only reads files below root.
func Scan(surfaceName, root string) (Result, error) {
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return Result{}, err
	}
	info, err := os.Stat(cleanRoot)
	if err != nil {
		return Result{}, err
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("%s is not a directory", root)
	}
	switch surface(surfaceName) {
	case SurfaceIdentity:
		return scanIdentity(cleanRoot)
	case SurfaceGateway:
		return scanGateway(cleanRoot)
	case SurfaceLowcode:
		return scanLowcode(cleanRoot)
	case SurfaceSaaS:
		return scanSaaS(cleanRoot)
	case SurfaceCloud:
		return scanCloud(cleanRoot)
	case SurfaceCode:
		return scanCode(cleanRoot)
	case SurfaceNetwork:
		return scanActiveNetwork(cleanRoot)
	default:
		return Result{}, fmt.Errorf("unsupported asset surface %q", surfaceName)
	}
}

func newResult() Result {
	return Result{Entities: []Entity{}}
}

func (r *Result) issue(format string, args ...any) {
	r.Issues = append(r.Issues, fmt.Sprintf(format, args...))
}

func (r *Result) add(entity Entity) {
	entity.Key = strings.TrimSpace(entity.Key)
	if entity.Key == "" || entity.Label == "" {
		return
	}
	entity.Platform = strings.TrimSpace(entity.Platform)
	if entity.Name == "" {
		entity.Name = entity.Key
	}
	if entity.Evidence == "" {
		entity.Evidence = entity.Label + " evidence on " + entity.Platform
	}
	r.Entities = append(r.Entities, entity)
}

func (r *Result) finish() Result {
	seen := make(map[string]int, len(r.Entities))
	deduped := r.Entities[:0]
	for _, entity := range r.Entities {
		key := strings.TrimSpace(entity.Key)
		if key == "" {
			continue
		}
		index, found := seen[key]
		if !found {
			seen[key] = len(deduped)
			deduped = append(deduped, entity)
			continue
		}
		// Keep the stronger label when the same key was reached through two
		// independent sub-exports (for example an app and its grants).
		if deduped[index].Label != LabelAgent && entity.Label == LabelAgent {
			deduped[index] = entity
		}
	}
	sort.Strings(r.ScannedFiles)
	r.Entities = deduped
	return *r
}

func readFile(root, relative string) ([]byte, error) {
	path, err := safeJoin(root, relative)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", relative)
	}
	if info.Size() > maxExportFileBytes {
		return nil, fmt.Errorf("%s exceeds the export read budget", relative)
	}
	return os.ReadFile(path)
}

func readOptional(root, relative string) ([]byte, bool, error) {
	data, err := readFile(root, relative)
	if err == nil {
		return data, true, nil
	}
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	return nil, false, err
}

func safeJoin(root, relative string) (string, error) {
	relative = filepath.FromSlash(strings.TrimSpace(relative))
	if relative == "" || filepath.IsAbs(relative) {
		return "", fmt.Errorf("unsafe export path %q", relative)
	}
	clean := filepath.Clean(relative)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe export path %q", relative)
	}
	path := filepath.Join(root, clean)
	resolvedRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved != resolvedRoot && !strings.HasPrefix(resolved, resolvedRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("export path %q escapes the scan root", relative)
	}
	return resolved, nil
}

func decodeJSON(data []byte, target any) error {
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("invalid JSON export: %w", err)
	}
	return nil
}

func decodeJSONLines(data []byte, visit func(json.RawMessage) error) (int, error) {
	lines := 0
	start := 0
	for start < len(data) {
		end := start
		for end < len(data) && data[end] != '\n' {
			end++
		}
		line := data[start:end]
		start = end + 1
		if len(line) > maxJSONLLineBytes {
			return lines, fmt.Errorf("JSONL record %d exceeds %d bytes", lines+1, maxJSONLLineBytes)
		}
		line = []byte(strings.TrimSpace(string(line)))
		if len(line) == 0 {
			continue
		}
		lines++
		if lines > maxJSONLLines {
			return lines, fmt.Errorf("JSONL export exceeds %d records", maxJSONLLines)
		}
		if err := visit(json.RawMessage(line)); err != nil {
			return lines, fmt.Errorf("JSONL record %d: %w", lines, err)
		}
	}
	return lines, nil
}

func exportHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:12])
}

func lowerTrim(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func containsFold(values []string, target string) bool {
	target = lowerTrim(target)
	for _, value := range values {
		if lowerTrim(value) == target {
			return true
		}
	}
	return false
}
