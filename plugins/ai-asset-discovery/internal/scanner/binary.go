package scanner

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

// BinaryScanner detects agents via CLI binaries present in configured search
// paths. Under privileged execution, binaries outside trusted system paths are
// inventoried read-only without executing them for version extraction.
type BinaryScanner struct {
	execPolicy ExecutionPolicy
}

// NewBinaryScanner creates a new BinaryScanner.
func NewBinaryScanner() *BinaryScanner {
	return &BinaryScanner{}
}

// SetExecutionPolicy configures search directories and privileged execution
// boundaries for binary lookups and version queries.
func (bs *BinaryScanner) SetExecutionPolicy(policy ExecutionPolicy) {
	if bs != nil {
		bs.execPolicy = policy
	}
}

// Scan runs binary-in-PATH detection for all rules with BinaryRule configured.
func (bs *BinaryScanner) Scan(rules []model.AgentRule) []model.DiscoveredAgent {
	return bs.ScanContext(context.Background(), rules)
}

// ScanContext runs binary-in-PATH detection while honoring parent context cancellation.
func (bs *BinaryScanner) ScanContext(ctx context.Context, rules []model.AgentRule) []model.DiscoveredAgent {
	if ctx == nil {
		ctx = context.Background()
	}
	var results []model.DiscoveredAgent
	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}
		if rule.Binary == nil {
			continue
		}
		matched := bs.scanBinaryRule(ctx, rule)
		results = append(results, matched...)
	}
	return results
}

func (bs *BinaryScanner) scanBinaryRule(ctx context.Context, rule model.AgentRule) []model.DiscoveredAgent {
	br := rule.Binary
	var results []model.DiscoveredAgent

	for _, pp := range br.Names {
		if ctx.Err() != nil {
			break
		}
		candidate := pp.Value

		// For regex patterns, walk configured search directories to find matches.
		if pp.Type == "regex" {
			found := bs.findInPath(pp)
			for _, fp := range found {
				agent := bs.buildAgent(ctx, rule, fp, br)
				results = append(results, agent)
			}
			continue
		}

		// Read-only lookup across explicit search directories without mutating PATH.
		binaryPath, ok := bs.execPolicy.LookupReadOnly(candidate)
		if !ok {
			continue
		}
		absPath, err := filepath.Abs(binaryPath)
		if err != nil {
			absPath = binaryPath
		}
		agent := bs.buildAgent(ctx, rule, absPath, br)
		results = append(results, agent)
	}

	return results
}

func (bs *BinaryScanner) buildAgent(ctx context.Context, rule model.AgentRule, binaryPath string, br *model.BinaryRule) model.DiscoveredAgent {
	binName := filepath.Base(binaryPath)

	agent := model.DiscoveredAgent{
		Name:        rule.Name,
		DisplayName: rule.DisplayName,
		Confidence:  model.Confidence(rule.MinConfidence),
		AssetType:   model.AssetTypeBinary,
		Category:    rule.Category,
		Binary: &model.BinaryInfo{
			Name: binName,
			Path: binaryPath,
		},
	}

	// Only execute the binary for version extraction when permitted by the
	// execution policy, preserving argv[0] while executing the canonical path.
	if br.VersionFlag != "" && br.VersionRegex != "" {
		if target, ok := bs.execPolicy.ResolveTrustedTarget(binaryPath); ok {
			if ver := bs.getVersion(ctx, target, br.VersionFlag, br.VersionRegex); ver != "" {
				agent.Binary.Version = ver
				agent.Version = ver
			}
		}
	}

	return agent
}

func (bs *BinaryScanner) getVersion(parentCtx context.Context, target trustedCommandTarget, flag, versionRegex string) string {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()

	cmd := bs.execPolicy.NewCommand(ctx, target, "", flag)
	// Capture bounded stdout and stderr — many CLI tools write version
	// info to stderr (Python packages, Rust CLIs, etc.).
	stdout := newLimitedBuffer(maxCommandOutputBytes)
	stderr := newLimitedBuffer(maxCommandOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	_ = cmd.Run()

	// Try stdout first, fall back to stderr.
	output := strings.TrimSpace(stdout.String())
	if output == "" {
		output = strings.TrimSpace(stderr.String())
	}
	if output == "" {
		return ""
	}

	re, err := regexp.Compile(versionRegex)
	if err != nil {
		return ""
	}

	matches := re.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func (bs *BinaryScanner) findInPath(pp model.PatternRule) []string {
	re, err := regexp.Compile(pp.Value)
	if err != nil {
		return nil
	}

	// Walk configured search directories using os.ReadDir (avoiding glob
	// metacharacter issues in directory names) and match executable filenames.
	var found []string
	seen := make(map[string]bool)
	for _, dir := range bs.execPolicy.EffectiveSearchPaths() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			base := entry.Name()
			if !re.MatchString(base) {
				continue
			}
			full := filepath.Join(dir, base)
			if !isExecutableFileForPolicy(full, bs.execPolicy.IsPrivileged()) {
				continue
			}
			abs, err := filepath.Abs(full)
			if err != nil {
				abs = full
			}
			cleaned := filepath.Clean(abs)
			if seen[cleaned] {
				continue
			}
			seen[cleaned] = true
			found = append(found, cleaned)
		}
	}
	return found
}
