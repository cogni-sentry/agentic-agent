package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

const recursiveGlobMaxDepth = 12

const (
	defaultFileRuleMaxFiles    = 20000
	defaultFileRuleMaxBytes    = 512 << 20
	defaultContentScanMaxBytes = 1 << 20
)

type fileScanBudget struct {
	maxFiles     int
	maxBytes     int64
	maxFileBytes int64
	files        int
	bytes        int64
	truncated    bool
	reason       string
}

func newFileScanBudget(rule model.FileRule) *fileScanBudget {
	budget := &fileScanBudget{
		maxFiles: rule.MaxFiles, maxBytes: rule.MaxBytes, maxFileBytes: rule.MaxFileSize,
	}
	if budget.maxFiles <= 0 {
		budget.maxFiles = defaultFileRuleMaxFiles
	}
	if budget.maxBytes <= 0 {
		budget.maxBytes = defaultFileRuleMaxBytes
	}
	if budget.maxFileBytes <= 0 {
		budget.maxFileBytes = 16 << 20
	}
	return budget
}

func (budget *fileScanBudget) consumeFile(path string, size int64) bool {
	if budget.files >= budget.maxFiles {
		budget.truncated, budget.reason = true, "file count budget reached"
		return false
	}
	if size > budget.maxFileBytes {
		budget.truncated, budget.reason = true, "single file exceeds size budget"
		return false
	}
	if budget.bytes+size > budget.maxBytes {
		budget.truncated, budget.reason = true, "byte budget reached"
		return false
	}
	budget.files++
	budget.bytes += size
	return true
}

// FileScanner scans filesystem for agent evidence.
type FileScanner struct {
	pace         func(context.Context)
	paceCounter  int
	paceInterval int
}

// NewFileScanner creates a new FileScanner.
func NewFileScanner() *FileScanner {
	return &FileScanner{paceInterval: 1}
}

// SetCPUPacer installs a cooperative pacing callback used inside long walks.
func (fs *FileScanner) SetCPUPacer(pace func(context.Context)) {
	fs.pace = pace
	fs.paceCounter = 0
}

func (fs *FileScanner) paceScan(ctx context.Context) {
	if fs == nil || fs.pace == nil {
		return
	}
	fs.paceCounter++
	if fs.paceInterval <= 0 || fs.paceCounter >= fs.paceInterval {
		fs.paceCounter = 0
		fs.pace(ctx)
	}
}

// Scan scans filesystem paths defined in rules and returns matched agents.
func (fs *FileScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	results, _ := fs.ScanWithDiagnostics(rules)
	return results, nil
}

// ScanWithDiagnostics scans filesystem rules and reports a coverage issue
// whenever a bounded walk stops before exhausting the matched tree. A clean
// result with a truncated subtree must not be treated as complete evidence.
func (fs *FileScanner) ScanWithDiagnostics(rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	return fs.ScanContextWithDiagnostics(context.Background(), rules)
}

// ScanContextWithDiagnostics stops starting new filesystem walks at the
// caller's deadline while preserving evidence collected before cancellation.
func (fs *FileScanner) ScanContextWithDiagnostics(ctx context.Context, rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	return fs.scanContextWithDiagnostics(ctx, rules, false)
}

// ScanQuickWithDiagnostics recognizes direct files and existing application
// directories without following recursive globs or large directory trees.
func (fs *FileScanner) ScanQuickWithDiagnostics(ctx context.Context, rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	return fs.scanContextWithDiagnostics(ctx, rules, true)
}

func (fs *FileScanner) scanContextWithDiagnostics(ctx context.Context, rules []model.AgentRule, quick bool) ([]model.DiscoveredAgent, []model.ScanIssue) {
	var results []model.DiscoveredAgent
	var issues []model.ScanIssue

	for _, rule := range rules {
		if len(rule.Files) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			issues = append(issues, model.ScanIssue{
				Surface: "filesystem", Status: "truncated", Reason: err.Error(),
			})
			break
		}
		matched, ruleIssues := fs.matchFilesWithDiagnosticsContext(ctx, rule, quick)
		issues = append(issues, ruleIssues...)
		if matched != nil {
			results = append(results, *matched)
		}
	}
	return results, issues
}

func (fs *FileScanner) matchFiles(rule model.AgentRule) *model.DiscoveredAgent {
	matched, _ := fs.matchFilesWithDiagnostics(rule)
	return matched
}

func (fs *FileScanner) matchFilesWithDiagnostics(rule model.AgentRule) (*model.DiscoveredAgent, []model.ScanIssue) {
	return fs.matchFilesWithDiagnosticsContext(context.Background(), rule, false)
}

func (fs *FileScanner) matchFilesWithDiagnosticsContext(ctx context.Context, rule model.AgentRule, quick bool) (*model.DiscoveredAgent, []model.ScanIssue) {
	var evidences []model.FileEvidence
	var issues []model.ScanIssue
	hasRequired := false

	for _, fr := range rule.Files {
		if err := ctx.Err(); err != nil {
			issues = append(issues, model.ScanIssue{
				Surface: "filesystem", Path: fr.Path, Status: "truncated", Reason: err.Error(),
			})
			break
		}
		if !PlatformPathEligible(fr.OS, fr.Path) {
			continue
		}

		expandedPath, err := config.ExpandPath(fr.Path)
		if err != nil {
			continue
		}

		if strings.Contains(expandedPath, "**") {
			if quick {
				continue
			}
			budget := newFileScanBudget(fr)
			matches, err := expandRecursiveGlobContextWithBudget(ctx, expandedPath, fr.MaxDepth, budget, fs.paceScan)
			if err != nil {
				if fr.Required {
					return nil, issues
				}
				continue
			}
			if budget.truncated {
				issues = append(issues, model.ScanIssue{
					Surface: "filesystem", Path: expandedPath, Status: "truncated",
					Reason: budget.reason,
				})
			}
			if len(matches) == 0 {
				if fr.Required {
					return nil, issues
				}
				continue
			}
			for _, match := range matches {
				evidences = append(evidences, model.FileEvidence{
					Path:       match,
					RuleSource: rule.Name,
					MatchType:  "file",
				})
			}
			if fr.Required {
				hasRequired = true
			}
			continue
		}

		info, err := os.Stat(expandedPath)
		if err != nil {
			// If this file is required but missing, skip the rule entirely
			if fr.Required {
				return nil, issues
			}
			continue
		}

		isDir := info.IsDir()
		if fr.FileType == "directory" && !isDir {
			continue
		}
		if fr.FileType == "file" && isDir {
			continue
		}

		// For directories with max_depth, walk the tree and collect evidence
		if isDir && fr.MaxDepth > 0 {
			if quick {
				evidences = append(evidences, model.FileEvidence{
					Path: expandedPath, RuleSource: rule.Name, MatchType: fr.FileType,
				})
				if fr.Required {
					hasRequired = true
				}
				continue
			}
			budget := newFileScanBudget(fr)
			subFiles, err := fs.walkDirContextWithBudget(ctx, expandedPath, fr.MaxDepth, budget)
			if err != nil {
				if fr.Required {
					return nil, issues
				}
				continue
			}
			if budget.truncated {
				issues = append(issues, model.ScanIssue{
					Surface: "filesystem", Path: expandedPath, Status: "truncated",
					Reason: budget.reason,
				})
			}
			contentMatched := false
			for _, sf := range subFiles {
				subEvidence := model.FileEvidence{
					Path:       sf,
					RuleSource: rule.Name,
					MatchType:  "file",
				}
				// Check content on walked files if contains is specified
				if fr.Contains != "" {
					if c, matched := fs.checkFileContent(sf, fr.Contains); matched {
						subEvidence.Content = c
						contentMatched = true
					} else {
						continue
					}
				}
				evidences = append(evidences, subEvidence)
			}
			if fr.Contains != "" && !contentMatched {
				if fr.Required {
					return nil, issues
				}
				continue
			}
			if fr.Required {
				hasRequired = true
			}
			continue
		}

		evidence := model.FileEvidence{
			Path:       expandedPath,
			RuleSource: rule.Name,
			MatchType:  fr.FileType,
		}

		// Check content if specified (non-walked files only, directories handled above)
		if fr.Contains != "" && !isDir {
			if content, matched := fs.checkFileContent(expandedPath, fr.Contains); matched {
				evidence.Content = content
			} else {
				if fr.Required {
					return nil, issues
				}
				continue
			}
		}

		evidences = append(evidences, evidence)
		if fr.Required {
			hasRequired = true
		}
	}

	if len(evidences) == 0 {
		return nil, issues
	}

	// Must have at least one required match if any required rules exist
	hasRequiredRule := false
	for _, fr := range rule.Files {
		if fr.Required {
			hasRequiredRule = true
			break
		}
	}
	if hasRequiredRule && !hasRequired {
		return nil, issues
	}

	return &model.DiscoveredAgent{
		Name:        rule.Name,
		DisplayName: rule.DisplayName,
		Confidence:  model.Confidence(rule.MinConfidence),
		AssetType:   model.AssetTypeFile,
		Category:    rule.Category,
		Files:       evidences,
	}, issues
}

// expandRecursiveGlob expands the supported ** glob form without walking
// anywhere else. The static prefix before the first wildcard is the only tree
// entered, and maxDepth (or recursiveGlobMaxDepth) bounds the descent.
func expandRecursiveGlob(pattern string, maxDepth int) ([]string, error) {
	return expandRecursiveGlobWithBudget(pattern, maxDepth, newFileScanBudget(model.FileRule{}))
}

func expandRecursiveGlobWithBudget(pattern string, maxDepth int, budget *fileScanBudget) ([]string, error) {
	return expandRecursiveGlobContextWithBudget(context.Background(), pattern, maxDepth, budget, nil)
}

func expandRecursiveGlobContextWithBudget(
	ctx context.Context,
	pattern string,
	maxDepth int,
	budget *fileScanBudget,
	pace func(context.Context),
) ([]string, error) {
	normalized := filepath.ToSlash(pattern)
	if !strings.Contains(normalized, "**") {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}
		return existingPaths(matches), nil
	}
	if maxDepth <= 0 {
		maxDepth = recursiveGlobMaxDepth
	}

	root := staticGlobRoot(pattern)
	if root == "" {
		return nil, fmt.Errorf("recursive glob %q has no static root", pattern)
	}
	info, err := os.Stat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return existingPaths([]string{root}), nil
	}

	rootSlash := filepath.ToSlash(root)
	patternSlash := normalized
	var matches []string
	if budget == nil {
		budget = newFileScanBudget(model.FileRule{})
	}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if pace != nil {
			pace(ctx)
		}
		if ctx.Err() != nil {
			budget.truncated, budget.reason = true, "filesystem scan deadline reached"
			return filepath.SkipAll
		}
		if walkErr != nil {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		if relative == "." {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(relative), "/") + 1
		if entry.IsDir() && depth >= maxDepth {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			// FIFOs, sockets, devices and symlinks must never be counted as
			// regular evidence files. Opening a FIFO without a writer blocks
			// the entire inventory indefinitely.
			return nil
		}
		if globPathMatch(patternSlash, rootSlash+"/"+filepath.ToSlash(relative)) {
			info, err := entry.Info()
			if err != nil || !budget.consumeFile(path, info.Size()) {
				return nil
			}
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	return matches, nil
}

func existingPaths(paths []string) []string {
	result := make([]string, 0, len(paths))
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			result = append(result, path)
		}
	}
	return result
}

// staticGlobRoot returns the deepest literal directory before a wildcard.
func staticGlobRoot(pattern string) string {
	cleaned := filepath.Clean(pattern)
	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	literal := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.ContainsAny(part, "*?[") {
			break
		}
		literal = append(literal, part)
	}
	if len(literal) == 0 {
		return ""
	}
	root := strings.Join(literal, "/")
	if strings.HasPrefix(cleaned, "/") {
		root = "/" + strings.TrimPrefix(root, "/")
	}
	if root == "" {
		return ""
	}
	if info, err := os.Stat(root); err == nil && info.IsDir() {
		return root
	}
	return filepath.Dir(root)
}

// globPathMatch is a path-aware matcher for the subset used by rules:
// "**/" spans zero or more directories, "*" stays within one segment, and
// "?" matches one non-separator character.
func globPathMatch(pattern, path string) bool {
	patternParts := strings.Split(filepath.ToSlash(pattern), "/")
	pathParts := strings.Split(filepath.ToSlash(path), "/")
	var match func(pi, si int) bool
	match = func(pi, si int) bool {
		if pi == len(patternParts) {
			return si == len(pathParts)
		}
		if patternParts[pi] == "**" {
			if match(pi+1, si) {
				return true
			}
			return si < len(pathParts) && match(pi, si+1)
		}
		if si >= len(pathParts) {
			return false
		}
		ok, err := filepath.Match(patternParts[pi], pathParts[si])
		return err == nil && ok && match(pi+1, si+1)
	}
	return match(0, 0)
}

func (fs *FileScanner) checkFileContent(path, contains string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()
	data := make([]byte, defaultContentScanMaxBytes)
	read, err := file.Read(data)
	if err != nil && read == 0 {
		return "", false
	}
	data = data[:read]
	content := string(data)
	if strings.Contains(content, contains) {
		return content, true
	}
	return "", false
}

func (fs *FileScanner) walkDir(root string, maxDepth int) ([]string, error) {
	return fs.walkDirWithBudget(root, maxDepth, newFileScanBudget(model.FileRule{}))
}

func (fs *FileScanner) walkDirWithBudget(root string, maxDepth int, budget *fileScanBudget) ([]string, error) {
	return fs.walkDirContextWithBudget(context.Background(), root, maxDepth, budget)
}

func (fs *FileScanner) walkDirContextWithBudget(ctx context.Context, root string, maxDepth int, budget *fileScanBudget) ([]string, error) {
	var files []string
	if budget == nil {
		budget = newFileScanBudget(model.FileRule{})
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		fs.paceScan(ctx)
		if ctx.Err() != nil {
			budget.truncated, budget.reason = true, "filesystem scan deadline reached"
			return filepath.SkipAll
		}
		if err != nil {
			return nil // skip errors
		}
		rel, _ := filepath.Rel(root, path)
		depth := len(strings.Split(rel, string(filepath.Separator)))
		if depth > maxDepth && d.IsDir() {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			if !d.Type().IsRegular() {
				return nil
			}
			info, statErr := d.Info()
			if statErr != nil || !budget.consumeFile(path, info.Size()) {
				return nil
			}
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
