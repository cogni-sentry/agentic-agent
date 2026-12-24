package scanner

import (
	"context"
	"encoding/json"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

// PackageScanner detects agents via installed packages (npm, pip, apt, etc.).
type PackageScanner struct {
	cache        map[string][]pkgInfo // per-manager package list cache
	staticIssues []model.ScanIssue    // truncation/cancellation diagnostics from static metadata scans
	cacheMu      sync.Mutex
	warmMu       sync.Mutex                // serializes warmCache so cancelled runs can retry cleanly
	warmed       bool                      // set to true only after an uncancelled warmCache completes
	managers     map[string]PackageManager // manager definitions (built-in + rule-defined)
	lowImpact    bool
	homeDir      string
	homeOnly     bool
	execPolicy   ExecutionPolicy
}

// NewPackageScanner creates a new PackageScanner with built-in defaults.
func NewPackageScanner() *PackageScanner {
	return &PackageScanner{
		cache:    make(map[string][]pkgInfo),
		managers: defaultPackageManagers(),
	}
}

func (ps *PackageScanner) SetLowImpact(enabled bool) {
	if ps != nil {
		ps.lowImpact = enabled
	}
}

func (ps *PackageScanner) resetCacheLocked() {
	ps.cacheMu.Lock()
	ps.cache = make(map[string][]pkgInfo)
	ps.staticIssues = nil
	ps.warmed = false
	ps.cacheMu.Unlock()
}

// SetExecutionPolicy configures search directories and privileged execution
// boundaries for package manager queries.
func (ps *PackageScanner) SetExecutionPolicy(policy ExecutionPolicy) {
	if ps == nil {
		return
	}
	ps.warmMu.Lock()
	defer ps.warmMu.Unlock()
	ps.execPolicy = policy
	ps.resetCacheLocked()
}

// SetHomeDir configures the user profile directory scanned via read-only
// static package metadata files (node_modules, site-packages, .cargo).
func (ps *PackageScanner) SetHomeDir(homeDir string) {
	if ps == nil {
		return
	}
	ps.warmMu.Lock()
	defer ps.warmMu.Unlock()
	ps.homeDir = strings.TrimSpace(homeDir)
	ps.resetCacheLocked()
}

func (ps *PackageScanner) SetHomeOnly(enabled bool) {
	if ps == nil {
		return
	}
	ps.warmMu.Lock()
	defer ps.warmMu.Unlock()
	ps.homeOnly = enabled
	ps.resetCacheLocked()
}

func (ps *PackageScanner) effectiveHomeDir() string {
	if ps != nil && ps.homeDir != "" {
		return ps.homeDir
	}
	if home, err := config.HomeDirectory(); err == nil {
		return strings.TrimSpace(home)
	}
	return ""
}

// PackageManager defines how to query a specific package manager.
type PackageManager struct {
	Name         string   // npm, pip, apt, brew, cargo, gem, etc.
	Command      string   // the executable to run
	ListCmd      []string // args to list installed packages
	OutputFormat string   // parsing strategy: json_npm, json_pip, text_apt, etc.
	Timeout      int      // timeout in seconds (default 3)
}

// SetManagers replaces the scanner's manager definitions with the given set.
// Called by the engine when custom package_managers are defined in rules.
func (ps *PackageScanner) SetManagers(mgrs map[string]PackageManager) {
	ps.managers = mgrs
}

// RegisterManager adds or replaces a single package manager definition.
func (ps *PackageScanner) RegisterManager(name string, mgr PackageManager) {
	if ps.managers == nil {
		ps.managers = make(map[string]PackageManager)
	}
	mgr.Name = name
	ps.managers[name] = mgr
}

// defaultPackageManagers returns the built-in package manager definitions.
// These serve as defaults when no custom package_managers are specified in rules.
func defaultPackageManagers() map[string]PackageManager {
	return map[string]PackageManager{
		"npm":  {Name: "npm", Command: "npm", ListCmd: []string{"list", "-g", "--depth=0", "--json"}, OutputFormat: "json_npm", Timeout: 3},
		"pip":  {Name: "pip", Command: "pip", ListCmd: []string{"list", "--format=json"}, OutputFormat: "json_pip", Timeout: 3},
		"pip3": {Name: "pip3", Command: "pip3", ListCmd: []string{"list", "--format=json"}, OutputFormat: "json_pip", Timeout: 3},
		"apt":  {Name: "apt", Command: "apt", ListCmd: []string{"list", "--installed"}, OutputFormat: "text_apt", Timeout: 3},
		"dpkg-query": {
			Name: "dpkg-query", Command: "dpkg-query",
			ListCmd: []string{"-W", "-f=${binary:Package}\t${Version}\n"}, OutputFormat: "text_tab", Timeout: 3,
		},
		"rpm": {
			Name: "rpm", Command: "rpm",
			ListCmd: []string{"-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"}, OutputFormat: "text_tab", Timeout: 3,
		},
		"pacman": {Name: "pacman", Command: "pacman", ListCmd: []string{"-Q"}, OutputFormat: "text_generic", Timeout: 3},
		"snap":   {Name: "snap", Command: "snap", ListCmd: []string{"list"}, OutputFormat: "text_generic", Timeout: 3},
		"brew":   {Name: "brew", Command: "brew", ListCmd: []string{"list", "--versions"}, OutputFormat: "text_brew", Timeout: 3},
		"cargo":  {Name: "cargo", Command: "cargo", ListCmd: []string{"install", "--list"}, OutputFormat: "text_cargo", Timeout: 3},
		"gem":    {Name: "gem", Command: "gem", ListCmd: []string{"list", "--local"}, OutputFormat: "text_gem", Timeout: 3},
	}
}

// Scan runs package detection for all rules that have PackageRule configured.
func (ps *PackageScanner) Scan(rules []model.AgentRule) []model.DiscoveredAgent {
	assets, _ := ps.ScanContextWithDiagnostics(context.Background(), rules)
	return assets
}

// ScanWithDiagnostics inventories package-backed assets and reports package
// databases that the rules asked for but the endpoint did not provide.
func (ps *PackageScanner) ScanWithDiagnostics(rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	return ps.ScanContextWithDiagnostics(context.Background(), rules)
}

// ScanContextWithDiagnostics is the context-aware form of ScanWithDiagnostics.
func (ps *PackageScanner) ScanContextWithDiagnostics(ctx context.Context, rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	if ctx == nil {
		ctx = context.Background()
	}
	requested := packageManagersForRules(rules)
	if len(requested) == 0 {
		// Most endpoint rulesets identify packages through process, binary or
		// file evidence. Starting every available package manager and walking
		// all static package metadata would be pure overhead without a consumer.
		return nil, nil
	}
	ps.warmCache(ctx, requested)

	var results []model.DiscoveredAgent
	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}
		if rule.Package == nil {
			continue
		}
		matched := ps.scanPackageRule(ctx, rule)
		results = append(results, matched...)
	}
	var issues []model.ScanIssue
	ps.cacheMu.Lock()
	issues = append(issues, ps.staticIssues...)
	ps.cacheMu.Unlock()

	managerNames := make([]string, 0, len(requested))
	for name := range requested {
		managerNames = append(managerNames, name)
	}
	sort.Strings(managerNames)
	for _, name := range managerNames {
		manager, ok := ps.managers[name]
		if !ok {
			issues = append(issues, model.ScanIssue{
				Surface: "package_manager", Path: name, Status: "unavailable",
				Reason: "rule references an unknown package manager",
			})
			continue
		}
		if !packageManagerApplicable(name, runtime.GOOS) {
			continue
		}
		// An optional package manager that is not installed means there are no
		// packages from that ecosystem, not that the endpoint scan was partial.
		// Treating every absent ecosystem as incomplete made Windows coverage
		// permanently false because apt and brew are intentionally unavailable.
		if _, ok := ps.execPolicy.LookupReadOnly(manager.Command); !ok {
			continue
		}
	}
	return results, issues
}

func packageManagersForRules(rules []model.AgentRule) map[string]bool {
	requested := make(map[string]bool)
	for _, rule := range rules {
		if rule.Package == nil {
			continue
		}
		for _, manager := range rule.Package.Managers {
			manager = strings.ToLower(strings.TrimSpace(manager))
			if manager != "" {
				requested[manager] = true
			}
		}
	}
	return requested
}

func packageManagerApplicable(name, goos string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "apt", "apt-get", "dpkg":
		return goos == "linux"
	case "dpkg-query", "rpm", "pacman", "snap":
		return goos == "linux"
	case "brew":
		return goos == "darwin" || goos == "linux"
	case "choco", "winget", "scoop":
		return goos == "windows"
	default:
		return true
	}
}

// warmCache reads static user-profile package metadata and runs only the
// trusted package manager list commands referenced by at least one rule. If
// ctx is cancelled before completion, warmed stays false so a subsequent call
// with a live context can recover instead of freezing an empty/partial cache.
func (ps *PackageScanner) warmCache(ctx context.Context, requested map[string]bool) {
	ps.warmMu.Lock()
	defer ps.warmMu.Unlock()

	ps.cacheMu.Lock()
	alreadyWarmed := ps.warmed
	ps.cacheMu.Unlock()
	if alreadyWarmed {
		return
	}

	staticRes := scanStaticUserPackages(ctx, ps.effectiveHomeDir())

	// Collect available managers permitted by the execution policy.
	// Privileged scans skip user-home / non-root/writable package managers
	// and rely on static metadata for user-space ecosystems.
	type mgrEntry struct {
		key    string
		mgr    PackageManager
		target trustedCommandTarget
	}
	var available []mgrEntry
	for key, mgr := range ps.managers {
		if ps.homeOnly {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if !requested[strings.ToLower(strings.TrimSpace(key))] {
			continue
		}
		if target, ok := ps.execPolicy.LookupTrustedTarget(mgr.Command); ok {
			available = append(available, mgrEntry{key: strings.ToLower(key), mgr: mgr, target: target})
		}
	}

	// Run trusted list commands in parallel (or sequentially in low-impact mode).
	type listResult struct {
		key  string
		pkgs []pkgInfo
	}
	resultCh := make(chan listResult, len(available))
	var wg sync.WaitGroup

	for _, entry := range available {
		if ps.lowImpact {
			resultCh <- listResult{key: entry.key, pkgs: ps.queryPackageManager(ctx, entry.mgr, entry.target)}
			continue
		}
		wg.Add(1)
		go func(entry mgrEntry) {
			defer wg.Done()
			pkgs := ps.queryPackageManager(ctx, entry.mgr, entry.target)
			resultCh <- listResult{key: entry.key, pkgs: pkgs}
		}(entry)
	}

	if ps.lowImpact || len(available) == 0 {
		close(resultCh)
	} else {
		go func() {
			wg.Wait()
			close(resultCh)
		}()
	}

	nextCache := make(map[string][]pkgInfo, len(available)+len(staticRes.packages))
	for r := range resultCh {
		nextCache[r.key] = mergePackageLists(nextCache[r.key], r.pkgs)
	}
	for key, pkgs := range staticRes.packages {
		nextCache[key] = mergePackageLists(nextCache[key], pkgs)
	}

	ps.cacheMu.Lock()
	ps.cache = nextCache
	ps.staticIssues = append([]model.ScanIssue(nil), staticRes.issues...)
	if ctx.Err() == nil {
		ps.warmed = true
	}
	ps.cacheMu.Unlock()
}

func (ps *PackageScanner) queryPackageManager(parentCtx context.Context, mgr PackageManager, target trustedCommandTarget) []pkgInfo {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return nil
	}
	validated, ok := ps.execPolicy.ResolveTrustedTarget(target.originalPath)
	if !ok {
		return nil
	}
	timeoutSec := mgr.Timeout
	if timeoutSec <= 0 {
		timeoutSec = 3
	}
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := ps.execPolicy.NewCommand(ctx, validated, ps.effectiveHomeDir(), mgr.ListCmd...)
	// Capture bounded stdout and stderr. Package managers sometimes exit
	// with non-zero status while still producing valid output on stdout
	// (e.g. pip deprecation warnings, npm peer-dependency warnings).
	stdout := newLimitedBuffer(maxCommandOutputBytes)
	stderr := newLimitedBuffer(maxCommandOutputBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	_ = cmd.Run()

	output := stdout.String()
	if output == "" {
		// Some tools (rare) may write structured data to stderr.
		output = stderr.String()
	}
	if output == "" {
		return nil
	}

	return parsePackageList(mgr.OutputFormat, output)
}

func (ps *PackageScanner) scanPackageRule(ctx context.Context, rule model.AgentRule) []model.DiscoveredAgent {
	pr := rule.Package
	var results []model.DiscoveredAgent
	emitted := make(map[string]bool)

	for _, mgrName := range pr.Managers {
		key := strings.ToLower(mgrName)
		mgr, ok := ps.managers[key]
		if !ok {
			continue
		}

		// Query packages (merged trusted command output + static user metadata).
		pkgs := ps.listPackages(ctx, key, mgr)
		for _, pkg := range pkgs {
			if !ps.matchPackage(pkg.Name, pr.Packages) {
				continue
			}
			dedupeKey := strings.ToLower(pkg.Name) + "@" + pkg.Version
			if emitted[dedupeKey] {
				continue
			}
			emitted[dedupeKey] = true

			agent := model.DiscoveredAgent{
				Name:        rule.Name,
				DisplayName: rule.DisplayName,
				Version:     pkg.Version,
				Confidence:  model.Confidence(rule.MinConfidence),
				AssetType:   model.AssetTypePackage,
				Category:    rule.Category,
				Package: &model.PackageInfo{
					Name:    pkg.Name,
					Version: pkg.Version,
					Manager: mgrName,
					Scope:   "global",
				},
			}

			// Try version extraction via regex if configured
			if pr.VersionRegex != "" && agent.Version == "" {
				if ver := ps.extractVersion(pkg.Version, pr.VersionRegex); ver != "" {
					agent.Version = ver
				}
			}

			results = append(results, agent)
		}
	}
	return results
}

type pkgInfo struct {
	Name    string
	Version string
}

func (ps *PackageScanner) listPackages(ctx context.Context, key string, mgr PackageManager) []pkgInfo {
	if key == "" {
		key = strings.ToLower(mgr.Name)
	}
	ps.cacheMu.Lock()
	if pkgs, ok := ps.cache[key]; ok || ps.warmed {
		ps.cacheMu.Unlock()
		return pkgs
	}
	ps.cacheMu.Unlock()

	// Fallback: if warmCache wasn't called, query synchronously (trusted command + single-ecosystem static metadata).
	var pkgs []pkgInfo
	if !ps.homeOnly {
		if target, ok := ps.execPolicy.LookupTrustedTarget(mgr.Command); ok {
			pkgs = ps.queryPackageManager(ctx, mgr, target)
		}
	}
	if staticPkgs := scanStaticPackagesForManager(ctx, ps.effectiveHomeDir(), key); len(staticPkgs) > 0 {
		pkgs = mergePackageLists(pkgs, staticPkgs)
	}
	if ctx.Err() == nil {
		ps.cacheMu.Lock()
		if ps.cache == nil {
			ps.cache = make(map[string][]pkgInfo)
		}
		ps.cache[key] = pkgs
		ps.cacheMu.Unlock()
	}
	return pkgs
}

func (ps *PackageScanner) parseNPMList(output string) []pkgInfo {
	return parseNPMList(output)
}

// parseNPMList parses `npm list` output (JSON or tree-view format).
func parseNPMList(output string) []pkgInfo {
	// npm list -g --depth=0 --json produces JSON output.
	// Try JSON first, then fall back to tree-view format.

	// ── JSON format ──
	if pkgs := parseNPMJSON(output); len(pkgs) > 0 {
		return pkgs
	}

	// ── Tree-view format ──
	// Lines look like:
	//   ├── @scope/package@1.2.3
	//   └── package@1.2.3
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Strip Unicode tree-drawing prefix (├──  or └── ).
		// Use TrimLeft with rune set because the prefix contains multi-byte characters.
		const treeChars = "├─└─│ "
		// Check first rune for tree-drawing chars (not first byte — these are multi-byte UTF-8).
		first, _ := utf8.DecodeRuneInString(line)
		if first != '├' && first != '└' {
			continue
		}
		rest := strings.TrimLeft(line, treeChars)
		// Find the last @ — version never contains @.
		lastAt := strings.LastIndex(rest, "@")
		if lastAt >= 0 && lastAt < len(rest)-1 {
			pkgs = append(pkgs, pkgInfo{
				Name:    rest[:lastAt],
				Version: rest[lastAt+1:],
			})
		}
	}
	return pkgs
}

// parseNPMJSON parses `npm list --json` output.
// The JSON shape is { "dependencies": { "pkg": { "version": "..." }, ... } }.
func parseNPMJSON(output string) []pkgInfo {
	// Quick heuristic: JSON starts with { or [.
	trimmed := strings.TrimSpace(output)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil
	}

	var root struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return nil
	}

	pkgs := make([]pkgInfo, 0, len(root.Dependencies))
	for name, dep := range root.Dependencies {
		if name != "" {
			pkgs = append(pkgs, pkgInfo{Name: name, Version: dep.Version})
		}
	}
	return pkgs
}

func parsePipList(output string) []pkgInfo {
	var raw []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(output), &raw); err != nil {
		return nil
	}
	pkgs := make([]pkgInfo, 0, len(raw))
	for _, r := range raw {
		if r.Name != "" {
			pkgs = append(pkgs, pkgInfo{Name: r.Name, Version: r.Version})
		}
	}
	return pkgs
}

func parseAptList(output string) []pkgInfo {
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		// apt list format: "package/stable,now 1.2.3 amd64"
		if !strings.Contains(line, "/") {
			continue
		}
		parts := strings.SplitN(line, "/", 2)
		name := parts[0]
		rest := parts[1]
		fields := strings.Fields(rest)
		version := ""
		// "package/stable,now 1.2.3 amd64": distribution metadata is field 0
		// and the installed version is field 1.
		if len(fields) >= 2 {
			version = fields[1]
		} else if len(fields) == 1 && !strings.Contains(fields[0], ",") {
			version = fields[0]
		}
		if name != "" {
			pkgs = append(pkgs, pkgInfo{Name: name, Version: version})
		}
	}
	return pkgs
}

func parseTabSeparatedList(output string) []pkgInfo {
	var pkgs []pkgInfo
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "\t")
		if len(parts) >= 2 && strings.TrimSpace(parts[0]) != "" {
			pkgs = append(pkgs, pkgInfo{
				Name: strings.TrimSpace(parts[0]), Version: strings.TrimSpace(parts[1]),
			})
		}
	}
	return pkgs
}

func parseBrewList(output string) []pkgInfo {
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		// brew list --versions: "package 1.2.3 1.1.0"
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			pkgs = append(pkgs, pkgInfo{Name: parts[0], Version: parts[1]})
		}
	}
	return pkgs
}

func parseCargoList(output string) []pkgInfo {
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		// cargo install --list: "package v1.2.3:"
		line = strings.TrimSpace(line)
		if strings.Contains(line, " v") && strings.HasSuffix(line, ":") {
			line = strings.TrimSuffix(line, ":")
			nameVer := strings.SplitN(line, " v", 2)
			if len(nameVer) == 2 {
				pkgs = append(pkgs, pkgInfo{Name: nameVer[0], Version: nameVer[1]})
			}
		}
	}
	return pkgs
}

func parseGemList(output string) []pkgInfo {
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		// gem list --local: "package (1.2.3, 1.1.0)"
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, " ("); idx > 0 {
			name := line[:idx]
			rest := line[idx+2:]
			if endIdx := strings.Index(rest, ")"); endIdx > 0 {
				versions := rest[:endIdx]
				firstVersion := strings.Split(versions, ",")[0]
				pkgs = append(pkgs, pkgInfo{Name: name, Version: strings.TrimSpace(firstVersion)})
			}
		}
	}
	return pkgs
}

func parseGenericList(output string) []pkgInfo {
	var pkgs []pkgInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			pkgs = append(pkgs, pkgInfo{Name: parts[0], Version: parts[1]})
		}
	}
	return pkgs
}

// parsePackageList dispatches to the appropriate parser based on output_format.
// This is the single entry point for parsing package manager output — no
// manager-specific logic is hardcoded in the scanner, everything is driven
// by the output_format field from the manager definition.
func parsePackageList(format, output string) []pkgInfo {
	switch format {
	case "json_npm":
		return parseNPMList(output)
	case "json_pip":
		return parsePipList(output)
	case "text_apt":
		return parseAptList(output)
	case "text_brew":
		return parseBrewList(output)
	case "text_cargo":
		return parseCargoList(output)
	case "text_gem":
		return parseGemList(output)
	case "text_generic":
		return parseGenericList(output)
	case "text_tab":
		return parseTabSeparatedList(output)
	default:
		// Unknown format — try JSON first (most common), then generic text.
		if pkgs := parseNPMList(output); len(pkgs) > 0 {
			return pkgs
		}
		if pkgs := parsePipList(output); len(pkgs) > 0 {
			return pkgs
		}
		return parseGenericList(output)
	}
}

func (ps *PackageScanner) matchPackage(name string, patterns []model.PackagePattern) bool {
	for _, p := range patterns {
		switch p.Type {
		case "exact":
			if name == p.Name {
				return true
			}
		case "regex":
			re, err := regexp.Compile(p.Name)
			if err != nil {
				continue
			}
			if re.MatchString(name) {
				return true
			}
		default:
			if name == p.Name {
				return true
			}
		}
	}
	return false
}

func (ps *PackageScanner) extractVersion(text, versionRegex string) string {
	re, err := regexp.Compile(versionRegex)
	if err != nil {
		return ""
	}
	matches := re.FindStringSubmatch(text)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}
