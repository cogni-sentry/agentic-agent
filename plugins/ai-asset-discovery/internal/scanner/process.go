package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

// ProcessScanner scans running processes and matches against rules.
type ProcessScanner struct {
	config       model.DiscoveryConfig
	snapshot     []model.ProcessInfo
	mu           sync.Mutex
	diagnostics  []model.ScanIssue
	regexCache   sync.Map
	lowImpact    bool
	paceMu       sync.Mutex
	pace         func(context.Context)
	paceCounter  int
	paceInterval int
}

func (ps *ProcessScanner) SetLowImpact(enabled bool) {
	if ps != nil {
		ps.lowImpact = enabled
	}
}

// SetCPUPacer installs a cooperative pacing callback used during process
// enumeration so a large /proc table cannot create a one-minute CPU spike.
func (ps *ProcessScanner) SetCPUPacer(pace func(context.Context)) {
	if ps != nil {
		ps.paceMu.Lock()
		ps.pace = pace
		ps.paceCounter = 0
		ps.paceMu.Unlock()
	}
}

func (ps *ProcessScanner) paceScan(ctx context.Context) {
	if ps == nil {
		return
	}
	ps.paceMu.Lock()
	pace := ps.pace
	if pace == nil {
		ps.paceMu.Unlock()
		return
	}
	ps.paceCounter++
	if ps.paceInterval <= 0 {
		ps.paceInterval = 1
	}
	shouldPace := false
	if ps.paceCounter >= ps.paceInterval {
		ps.paceCounter = 0
		shouldPace = true
	}
	ps.paceMu.Unlock()
	if shouldPace {
		pace(ctx)
	}
}

func (ps *ProcessScanner) concurrency() int {
	if ps.lowImpact {
		return 1
	}
	return max(1, runtime.NumCPU())
}

// Diagnostics returns scanner-level coverage gaps accumulated by the last
// process listing and clears them for the next run. A name-only fallback must
// not look like a complete native inventory.
func (ps *ProcessScanner) Diagnostics() []model.ScanIssue {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	items := append([]model.ScanIssue(nil), ps.diagnostics...)
	ps.diagnostics = nil
	return items
}

func (ps *ProcessScanner) addDiagnostic(issue model.ScanIssue) {
	ps.mu.Lock()
	ps.diagnostics = append(ps.diagnostics, issue)
	ps.mu.Unlock()
}

// NewProcessScanner creates a new ProcessScanner.
func NewProcessScanner() *ProcessScanner {
	return &ProcessScanner{paceInterval: 1}
}

func (scanner *ProcessScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

// SetSnapshot makes the scanner operate on a caller-supplied process table
// instead of the host. Guard uses it for its normal live scan; the offline
// benchmark/diagnostic path uses it to replay an osquery snapshot without
// executing or probing any of the recorded commands.
func (scanner *ProcessScanner) SetSnapshot(procs []model.ProcessInfo) {
	scanner.snapshot = slices.Clone(procs)
}

// HasSnapshot reports whether this scanner is replaying a captured process
// table rather than reading the host.
func (scanner *ProcessScanner) HasSnapshot() bool { return scanner.snapshot != nil }

// CaptureProcesses reads the caller's process table without matching any rule.
// It is the live-runtime entry for benchmark and forensic callers that need
// the same native listing the engine uses, with real PIDs (a captured snapshot
// must keep them so results translate to the processes the caller started).
func CaptureProcesses() ([]model.ProcessInfo, error) {
	return NewProcessScanner().listProcesses(context.Background())
}

// Scan scans all processes and returns matched agents.
func (ps *ProcessScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	agents, _, err := ps.ScanWithTable(rules, true, nil)
	return agents, err
}

// ScanSnapshot matches an injected process table. It must never fall back to
// the host process list: that would leak unrelated assets into a replay.
func (ps *ProcessScanner) ScanSnapshot(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	if ps.snapshot == nil {
		return nil, nil
	}
	return ps.ScanLightweight(rules, nil)
}

// ScanLightweight matches processes without launching lsof. Cached process
// metadata is reused for PIDs observed during the last full scan.
func (ps *ProcessScanner) ScanLightweight(rules []model.AgentRule, hints map[int]model.ProcessInfo) ([]model.DiscoveredAgent, error) {
	agents, _, err := ps.ScanWithTable(rules, false, hints)
	return agents, err
}

// ReviewCandidates returns probable AI software that did not match a catalog
// rule. These are triage items, not assets. At least two independent signals
// are required so a directory named "ai" does not become a finding.
func (ps *ProcessScanner) ReviewCandidates() ([]model.ReviewItem, error) {
	procs, err := ps.listProcesses(context.Background())
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	return reviewCandidatesForProcesses(ps.filterProcesses(procs), ps.config.Review), nil
}

func reviewCandidatesForProcesses(
	procs []model.ProcessInfo,
	config model.ReviewDiscoveryConfig,
) []model.ReviewItem {
	byPath := make(map[string]model.ReviewItem)
	for _, proc := range procs {
		path := strings.TrimSpace(proc.Executable)
		if path == "" {
			path = firstCommandToken(proc.CmdLine)
		}
		searchable := strings.ToLower(strings.Join([]string{
			proc.Name, proc.CmdLine, proc.Executable, proc.CWD,
		}, "\x00"))
		score := 0
		var signals []string
		addSignal := func(points int, signal string) {
			score += points
			signals = append(signals, signal)
		}
		for _, signal := range config.Signals {
			value := strings.ToLower(strings.TrimSpace(signal.Value))
			matched := false
			switch strings.ToLower(strings.TrimSpace(signal.Match)) {
			case "delimited", "word":
				matched = containsDelimitedMarker(searchable, value)
			default:
				matched = value != "" && strings.Contains(searchable, value)
			}
			if matched {
				addSignal(max(1, signal.Weight), value)
			}
		}
		minimum := config.MinimumScore
		if minimum <= 0 {
			minimum = 1
		}
		if score < minimum || searchable == "" {
			continue
		}
		key := strings.ToLower(path + "\x00" + proc.Name)
		if existing, ok := byPath[key]; !ok || score > existing.Score {
			name := strings.TrimSpace(proc.Name)
			if name == "" {
				name = filepath.Base(path)
			}
			byPath[key] = model.ReviewItem{
				Name: name, Path: path, Score: score, Signals: uniqueSorted(signals),
			}
		}
	}
	result := make([]model.ReviewItem, 0, len(byPath))
	for _, item := range byPath {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Score == result[j].Score {
			return result[i].Name < result[j].Name
		}
		return result[i].Score > result[j].Score
	})
	return result
}

func containsDelimitedMarker(value, marker string) bool {
	for offset := 0; offset < len(value); {
		index := strings.Index(value[offset:], marker)
		if index < 0 {
			return false
		}
		index += offset
		beforeOK := index == 0 || !isWordByte(value[index-1])
		after := index + len(marker)
		afterOK := after == len(value) || !isWordByte(value[after])
		if beforeOK && afterOK {
			return true
		}
		offset = index + 1
	}
	return false
}

func isWordByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' || value == '_'
}

// ProcessTable is one successful enumeration before asset matching or deduplication.
// Paths and parent links come from the same pass; command arguments remain private.
type ProcessTable struct {
	Paths      map[int]string
	Parents    map[int]int
	ObservedAt time.Time
}

// ScanWithTable matches assets and captures their underlying process enumeration.
func (ps *ProcessScanner) ScanWithTable(rules []model.AgentRule, enrich bool, hints map[int]model.ProcessInfo) ([]model.DiscoveredAgent, *ProcessTable, error) {
	return ps.ScanWithTableContext(context.Background(), rules, enrich, hints)
}

// ScanWithTableContext runs enumeration and matching under the caller's
// deadline. Low-impact pacing is applied by the discovery engine at phase
// boundaries so one central CPU budget governs the complete scan.
func (ps *ProcessScanner) ScanWithTableContext(
	ctx context.Context,
	rules []model.AgentRule,
	enrich bool,
	hints map[int]model.ProcessInfo,
) ([]model.DiscoveredAgent, *ProcessTable, error) {
	procs := append([]model.ProcessInfo(nil), ps.snapshot...)
	if ps.snapshot == nil {
		var err error
		procs, err = ps.listProcesses(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("list processes: %w", err)
		}
	}
	table := &ProcessTable{Paths: make(map[int]string, len(procs)), Parents: make(map[int]int, len(procs)), ObservedAt: time.Now().UTC()}
	for _, proc := range procs {
		if proc.PID <= 0 {
			continue
		}
		table.Parents[proc.PID] = proc.PPID
		if filepath.IsAbs(proc.Executable) {
			table.Paths[proc.PID] = proc.Executable
		}
	}
	procs = ps.filterProcesses(procs)

	for i := range procs {
		if hint, ok := hints[procs[i].PID]; ok && hint.Name == procs[i].Name {
			if procs[i].Executable == "" {
				procs[i].Executable = hint.Executable
			}
			if procs[i].CWD == "" {
				procs[i].CWD = hint.CWD
			}
		}
	}

	if enrich && ps.snapshot == nil {
		// Process metadata such as executable and working directory is expensive
		// to obtain on macOS. Match the cheap name/cmdline fields first and only
		// enrich processes that can still match a process rule.
		candidates := ps.processCandidates(rules, procs)
		ps.enrichCandidateProcesses(ctx, procs, candidates)
	}

	var results []model.DiscoveredAgent
	for _, rule := range rules {
		if rule.Process == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		matched := ps.matchProcesses(rule, procs)
		results = append(results, matched...)
	}
	return results, table, nil
}

// filterProcesses removes the discovery process, its descendants, and shell
// wrappers before process enrichment. This avoids launching lsof for processes
// that can never contribute an asset result.
func (ps *ProcessScanner) filterProcesses(procs []model.ProcessInfo) []model.ProcessInfo {
	// Filter out our own process, its descendants, and the parent shell
	// to avoid self-detection (e.g. python3 subprocess spawned by discovery
	// whose cmdline contains agent names like "codex").
	selfPID := os.Getpid()
	// Build a set of PIDs to exclude: self + all descendants.
	excludedPIDs := make(map[int]bool)
	excludedPIDs[selfPID] = true
	// Mark descendants iteratively (children of excluded PIDs).
	for changed := true; changed; {
		changed = false
		for _, p := range procs {
			if excludedPIDs[p.PPID] && !excludedPIDs[p.PID] {
				excludedPIDs[p.PID] = true
				changed = true
			}
		}
	}
	filtered := make([]model.ProcessInfo, 0, len(procs))
	for _, p := range procs {
		// Skip ourselves and all descendant processes
		if excludedPIDs[p.PID] {
			continue
		}
		// Skip bash/shell processes whose cmdline contains "/discovery"
		// (the parent wrapper that launched discovery)
		if isShellWrapper(p) {
			continue
		}
		if isRemoteAgentTransport(p, ps.config.Process) {
			continue
		}
		if isAgentFrameworkHelper(p, ps.config.Process) {
			continue
		}
		filtered = append(filtered, p)
	}
	return filtered
}

// processCandidates conservatively finds PIDs whose executable or working
// directory may change the result of a process rule. Rules that only inspect
// the name/cmdline are matched exactly using the initial ps snapshot.
func (ps *ProcessScanner) processCandidates(rules []model.AgentRule, procs []model.ProcessInfo) map[int]struct{} {
	candidates := make(map[int]struct{})
	for _, rule := range rules {
		if rule.Process == nil {
			continue
		}
		for _, proc := range procs {
			if ps.couldMatchAfterEnrichment(rule.Process, proc) {
				candidates[proc.PID] = struct{}{}
			}
		}
	}
	return candidates
}

func (ps *ProcessScanner) couldMatchAfterEnrichment(pr *model.ProcessRule, proc model.ProcessInfo) bool {
	if pr == nil {
		return false
	}
	hasName := len(pr.NamePatterns) > 0
	hasCmd := len(pr.CmdPatterns) > 0
	hasExe := len(pr.ExePatterns) > 0
	hasDir := len(pr.DirPatterns) > 0
	if !hasName && !hasCmd && !hasExe && !hasDir {
		return false
	}

	if len(ps.evaluateProcess(pr, proc)) > 0 {
		return true
	}
	if !hasExe && !hasDir {
		return false
	}

	// OR rules can match through the not-yet-populated executable or working
	// directory. AND rules can only do so when every populated cheap field hit.
	if pr.MatchLogic != "and" {
		return true
	}
	if hasName && !ps.matchesAnyPattern(pr.NamePatterns, proc.Name) {
		return false
	}
	if hasCmd && !ps.matchesAnyPattern(pr.CmdPatterns, proc.CmdLine) {
		return false
	}
	return true
}

func (ps *ProcessScanner) matchesAnyPattern(patterns []model.PatternRule, value string) bool {
	for _, pattern := range patterns {
		if ps.matchPattern(pattern, value) {
			return true
		}
	}
	return false
}

// isShellWrapper returns true if the process is a shell that wraps discovery.
func isShellWrapper(p model.ProcessInfo) bool {
	base := strings.ToLower(filepath.Base(p.Name))
	// Unix shells
	if base == "bash" || base == "sh" || base == "dash" || base == "zsh" {
		if strings.Contains(p.CmdLine, "/discovery") || strings.Contains(p.CmdLine, "discovery ") {
			return true
		}
	}
	// Windows shells
	if base == "powershell" || base == "pwsh" || base == "cmd" {
		if strings.Contains(p.CmdLine, "discovery") || strings.Contains(p.CmdLine, "go run") {
			return true
		}
	}
	return false
}

// isRemoteAgentTransport removes SSH/SCP wrappers whose command line merely
// mentions an agent. Codex uses such processes to proxy remote app-server
// sessions; they are transport helpers, not a local Codex installation.
func isRemoteAgentTransport(p model.ProcessInfo, config model.ProcessFilterConfig) bool {
	base := strings.ToLower(filepath.Base(p.Name))
	if !containsFold(config.RemoteTransportProcesses, base) {
		return false
	}
	for _, marker := range config.RemoteAgentMentions {
		if matchWord(p.CmdLine, marker) {
			return true
		}
	}
	return false
}

// isAgentFrameworkHelper filters browser and crash-reporting subprocesses that
// inherit an application path containing an agent name. The executable main
// process remains visible and is the correct target for process policy.
func isAgentFrameworkHelper(p model.ProcessInfo, config model.ProcessFilterConfig) bool {
	lowerCmd := strings.ToLower(p.CmdLine)
	for _, marker := range config.HelperPathMarkers {
		if marker != "" && strings.Contains(lowerCmd, strings.ToLower(marker)) {
			// Electron applications also carry standalone agent runtimes below
			// Contents/Resources. Keep an executable whose basename is itself an
			// agent runtime, while still filtering utility children such as
			// cua_node, crash handlers and renderer services.
			if strings.EqualFold(filepath.ToSlash(marker), "/contents/resources/") &&
				isNamedAgentRuntime(p, config) &&
				!strings.Contains(lowerCmd, "--type=") &&
				!strings.Contains(lowerCmd, "crashpad_handler") {
				continue
			}
			return true
		}
	}
	if strings.Contains(lowerCmd, "--type=") {
		for _, marker := range config.HelperExecutableMarkers {
			if strings.Contains(lowerCmd, marker) {
				return true
			}
		}
	}
	return false
}

func isNamedAgentRuntime(process model.ProcessInfo, config model.ProcessFilterConfig) bool {
	executable := strings.TrimSpace(process.Executable)
	if executable == "" {
		fields := strings.Fields(process.CmdLine)
		if len(fields) > 0 {
			executable = fields[0]
		}
	}
	base := strings.ToLower(filepath.Base(filepath.FromSlash(executable)))
	if base == "" {
		base = strings.ToLower(strings.TrimSpace(process.Name))
	}
	for _, name := range config.RemoteAgentMentions {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && (base == name || strings.HasPrefix(base, name+"-")) {
			return true
		}
	}
	return false
}

// isIDEExtensionProcess returns true if the process executable or cmdline
// indicates it's a subprocess of an IDE extension (VS Code, Cursor, Windsurf,
// etc.). This prevents false positives where non-IDE rules match extension
// helper processes (e.g., chatgpt rule matching OpenAI extension's codex.exe).
// Detection is platform-agnostic: looks for "/extensions/" in the path,
// which works on Windows (backslash normalized to forward slash) and Unix.
func isIDEExtensionProcess(proc model.ProcessInfo, config model.ProcessFilterConfig) bool {
	// Check executable path for IDE extension directories
	pathsToCheck := []string{proc.Executable, proc.CmdLine, proc.CWD}
	for _, p := range pathsToCheck {
		if p == "" {
			continue
		}
		// Normalize separators for cross-platform matching
		normalized := filepath.ToSlash(p)
		lower := strings.ToLower(normalized)
		for _, ideMarker := range config.IDEExtensionMarkers {
			if strings.Contains(lower, ideMarker) {
				return true
			}
		}
	}
	return false
}

func firstNonEmptyPath(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// processIdentity keeps a running process stable across PIDs when the native
// executable path is available. Multiple simultaneous instances are still
// PID-scoped, because each one is a distinct runtime asset. The name-only
// Windows fallback deliberately gets no path identity.
func processIdentity(ruleName string, process model.ProcessInfo, pidScoped bool) string {
	if pidScoped && process.PID > 0 {
		return fmt.Sprintf("%s:pid:%d", ruleName, process.PID)
	}
	if path := strings.TrimSpace(process.Executable); path != "" {
		return strings.ToLower(filepath.Clean(path))
	}
	return ruleName
}

// processInstallPath is only persisted for a native process record with a
// real executable path. A Windows tasklist fallback exposes just an image
// name, which is not an installation location and must not become an asset ID.
func processInstallPath(process model.ProcessInfo) string {
	if process.EvidenceQuality == model.ProcessEvidenceNameOnly {
		return ""
	}
	return strings.TrimSpace(process.Executable)
}

func (ps *ProcessScanner) matchProcesses(rule model.AgentRule, procs []model.ProcessInfo) []model.DiscoveredAgent {
	pr := rule.Process
	type candidate struct {
		process model.ProcessInfo
		matches []string
	}
	matched := make([]candidate, 0, len(procs))
	for _, proc := range procs {
		// Cross-platform guard: processes spawned from IDE extension directories
		// should only be matched against ide_extension rules. Without this,
		// a CLI agent rule whose cmdline/name contains "chatgpt" would falsely
		// match the ChatGPT VS Code extension's helper process (codex.exe or
		// equivalent on macOS/Linux).
		if rule.Category != "ide_extension" && isIDEExtensionProcess(proc, ps.config.Process) {
			continue
		}
		matches := ps.evaluateProcess(pr, proc)
		if len(matches) == 0 {
			continue
		}
		matched = append(matched, candidate{process: proc, matches: matches})
	}
	parents := make(map[int]int, len(procs))
	processesByPID := make(map[int]model.ProcessInfo, len(procs))
	matchedPIDs := make(map[int]bool, len(matched))
	for _, proc := range procs {
		parents[proc.PID] = proc.PPID
		processesByPID[proc.PID] = proc
	}
	for _, item := range matched {
		matchedPIDs[item.process.PID] = true
	}
	launcherPIDs := make(map[int]bool)
	for _, item := range matched {
		ancestor := parents[item.process.PID]
		seen := make(map[int]bool)
		for ancestor > 0 && !seen[ancestor] {
			seen[ancestor] = true
			if matchedPIDs[ancestor] && isProcessLauncher(processesByPID[ancestor]) {
				launcherPIDs[ancestor] = true
			}
			ancestor = parents[ancestor]
		}
	}
	withoutLaunchers := matched[:0]
	for _, item := range matched {
		if !launcherPIDs[item.process.PID] {
			withoutLaunchers = append(withoutLaunchers, item)
		}
	}
	matched = withoutLaunchers
	if len(matched) == 0 {
		return nil
	}

	// Chromium and Electron applications commonly create many helper processes
	// from the same executable. Runtime inventory should describe the installed
	// application once, not create a new asset for every PID refresh. Processes
	// without native executable metadata remain PID-scoped because they cannot
	// be merged safely.
	type candidateGroup struct {
		key        string
		candidates []candidate
	}
	groups := make([]candidateGroup, 0, len(matched))
	groupIndex := make(map[string]int, len(matched))
	for _, item := range matched {
		key := processCandidateGroupKey(item.process)
		index, found := groupIndex[key]
		if !found {
			index = len(groups)
			groupIndex[key] = index
			groups = append(groups, candidateGroup{key: key})
		}
		groups[index].candidates = append(groups[index].candidates, item)
	}

	results := make([]model.DiscoveredAgent, 0, len(groups))
	for _, group := range groups {
		best := group.candidates[0]
		for _, item := range group.candidates[1:] {
			if len(item.matches) > len(best.matches) ||
				len(item.matches) == len(best.matches) && item.process.PID < best.process.PID {
				best = item
			}
		}
		proc, matches := best.process, best.matches
		proc = ps.effectiveProcessExecutable(pr, proc)
		pidScoped := strings.HasPrefix(group.key, "pid:") && len(groups) > 1

		agent := model.DiscoveredAgent{
			Name:        rule.Name,
			DisplayName: rule.DisplayName,
			Confidence:  model.Confidence(rule.MinConfidence),
			AssetType:   model.AssetTypeProcess,
			Category:    rule.Category,
			Process:     &proc,
			InstallPath: processInstallPath(proc),
		}
		if pidScoped && proc.PID > 0 {
			agent.Name = fmt.Sprintf("%s:pid:%d", rule.Name, proc.PID)
		}
		if proc.EvidenceQuality != model.ProcessEvidenceNameOnly {
			agent.Identity = processIdentity(rule.Name, proc, pidScoped)
		}

		if proc.EvidenceQuality == model.ProcessEvidenceNameOnly {
			// A Windows tasklist fallback exposes only PID and image name. Keep
			// the observation reviewable, but never treat it as equivalent to a
			// native process record with command line and executable path.
			agent.Confidence = model.ConfidencePossible
			agent.ConfidenceReason = "name-only process evidence from Windows tasklist fallback"
		}

		// Only primary executable/name evidence can confirm an asset. A process
		// command line often contains paths of launched applications (including
		// AgenticGuard's own Steer arguments); multiple command-line substrings
		// are useful evidence but must never promote a helper to "confirmed".
		if proc.EvidenceQuality != model.ProcessEvidenceNameOnly && matchesPrimaryExecutable(ps, pr, proc) {
			if agent.Confidence == model.ConfidenceGhost {
				agent.Confidence = model.ConfidencePossible
			} else {
				agent.Confidence = model.ConfidenceConfirmed
			}
		} else if agent.Confidence == model.ConfidenceGhost && len(matches) > 0 {
			agent.Confidence = model.ConfidencePossible
		}

		// Extract version if configured
		if pr.VersionRegex != "" {
			if ver := ps.extractVersion(proc, pr.VersionRegex); ver != "" {
				agent.Version = ver
			}
		}

		results = append(results, agent)
	}
	return results
}

// effectiveProcessExecutable replaces a generic language-runtime image with
// the concrete script/tool argument that matched the rule. This keeps an npm
// CLI identified by its actual launcher path instead of attributing the asset
// to node, python, bun or another shared host binary.
func (ps *ProcessScanner) effectiveProcessExecutable(
	rule *model.ProcessRule,
	proc model.ProcessInfo,
) model.ProcessInfo {
	if rule == nil || !isRuntimeLauncher(portablePathBase(proc.Executable)) {
		return proc
	}
	for _, candidate := range primaryProcessExecutableCandidates(proc)[1:] {
		if !filepath.IsAbs(candidate) {
			continue
		}
		base := portablePathBase(candidate)
		if base == "" || base == "." || isRuntimeLauncher(base) {
			continue
		}
		matched := ps.matchesAnyPattern(rule.NamePatterns, base) ||
			ps.matchesAnyPattern(rule.ExePatterns, candidate) ||
			ps.matchesAnyPattern(rule.CmdPatterns, candidate)
		if !matched {
			continue
		}
		proc.Executable = candidate
		proc.Name = filepath.Base(candidate)
		return proc
	}
	return proc
}

func isProcessLauncher(proc model.ProcessInfo) bool {
	base := portablePathBase(firstNonEmptyPath(proc.Executable, proc.Name))
	if isRuntimeLauncher(base) {
		return true
	}
	switch base {
	case "sh", "bash", "dash", "zsh", "fish", "cmd", "powershell", "pwsh":
		return true
	default:
		return false
	}
}

func processCandidateGroupKey(proc model.ProcessInfo) string {
	if proc.EvidenceQuality != model.ProcessEvidenceNameOnly {
		path := strings.TrimSpace(proc.Executable)
		if path == "" && filepath.IsAbs(strings.TrimSpace(proc.Name)) {
			path = strings.TrimSpace(proc.Name)
		}
		if path != "" {
			return "path:" + strings.ToLower(filepath.Clean(path))
		}
	}
	if proc.PID > 0 {
		return fmt.Sprintf("pid:%d", proc.PID)
	}
	return "unknown"
}

func matchesPrimaryExecutable(ps *ProcessScanner, pr *model.ProcessRule, proc model.ProcessInfo) bool {
	if pr == nil {
		return false
	}
	for _, candidate := range primaryProcessExecutableCandidates(proc) {
		value := portablePathBase(candidate)
		if value == "" || value == "." || value == "dyld" {
			continue
		}
		for _, group := range [][]model.PatternRule{
			pr.NamePatterns, pr.CmdPatterns, pr.ExePatterns,
		} {
			if ps.matchesAnyPattern(group, value) {
				return true
			}
		}
	}
	return false
}

// primaryProcessExecutableCandidates returns only command-line positions that
// can actually launch the matched product. Shells and scripting hosts commonly
// carry unrelated paths later in their command text; those mentions are
// evidence for review, not proof that the host process is the referenced AI
// application. Known language/runtime launchers are the exception: their first
// script or tool argument is the effective executable for Node and Python
// agents.
func primaryProcessExecutableCandidates(proc model.ProcessInfo) []string {
	values := make([]string, 0, 4)
	seen := make(map[string]bool)
	add := func(value string) {
		value = strings.TrimSpace(strings.Trim(value, `"'`))
		if value == "" {
			return
		}
		key := strings.ToLower(filepath.Clean(value))
		if seen[key] {
			return
		}
		seen[key] = true
		values = append(values, value)
	}

	add(proc.Executable)
	arguments := splitCommandLine(proc.CmdLine)
	if len(arguments) > 0 {
		add(arguments[0])
	}
	add(proc.Name)

	if len(arguments) < 2 || !isRuntimeLauncher(portablePathBase(arguments[0])) {
		return values
	}
	for index := 1; index < len(arguments); index++ {
		argument := strings.TrimSpace(strings.Trim(arguments[index], `"'`))
		if argument == "" {
			continue
		}
		if argument == "-m" || argument == "--module" {
			if index+1 < len(arguments) {
				add(strings.Trim(arguments[index+1], `"'`))
			}
			break
		}
		if argument == "run" || argument == "tool" || argument == "exec" {
			continue
		}
		if strings.HasPrefix(argument, "-") {
			continue
		}
		add(argument)
		break
	}
	return values
}

func isRuntimeLauncher(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".exe")
	switch name {
	case "python", "python3", "pythonw", "py",
		"node", "nodejs", "bun", "deno",
		"ruby", "php", "java", "dotnet",
		"uv", "uvx", "npx", "pnpx", "bunx", "pipx":
		return true
	default:
		return false
	}
}

// splitCommandLine handles the quoting needed to identify the executable and
// first script argument. Backslashes are preserved because they are path
// separators on Windows, not escape characters.
func splitCommandLine(commandLine string) []string {
	var arguments []string
	var current strings.Builder
	var quote rune
	flush := func() {
		if current.Len() > 0 {
			arguments = append(arguments, current.String())
			current.Reset()
		}
	}
	for _, character := range commandLine {
		if quote != 0 {
			if character == quote {
				quote = 0
				continue
			}
			current.WriteRune(character)
			continue
		}
		switch character {
		case '\'', '"':
			quote = character
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			current.WriteRune(character)
		}
	}
	flush()
	return arguments
}

// portablePathBase handles both native separators and Unix-style fixtures on
// Windows. filepath.Base on Windows does not split a slash-delimited macOS path,
// which previously made primary-executable confidence platform-dependent.
func portablePathBase(value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	value = strings.ReplaceAll(value, `\`, "/")
	value = strings.TrimRight(value, "/")
	if index := strings.LastIndex(value, "/"); index >= 0 {
		value = value[index+1:]
	}
	return strings.TrimSpace(value)
}

func firstCommandToken(commandLine string) string {
	commandLine = strings.TrimSpace(commandLine)
	if commandLine == "" {
		return ""
	}
	if commandLine[0] == '"' || commandLine[0] == '\'' {
		quote := commandLine[0]
		if end := strings.IndexByte(commandLine[1:], quote); end >= 0 {
			return commandLine[1 : end+1]
		}
	}
	if token, _, found := strings.Cut(commandLine, " "); found {
		return token
	}
	return commandLine
}

func (ps *ProcessScanner) evaluateProcess(pr *model.ProcessRule, proc model.ProcessInfo) []string {
	// If all pattern groups are empty, skip — nothing to match against.
	if len(pr.NamePatterns) == 0 && len(pr.CmdPatterns) == 0 &&
		len(pr.ExePatterns) == 0 && len(pr.DirPatterns) == 0 {
		return nil
	}

	var matches []string

	// Helper to check patterns
	checkPatterns := func(patterns []model.PatternRule, fieldValue, fieldName string) bool {
		for _, p := range patterns {
			values := []string{fieldValue}
			if p.Primary && fieldName == "cmd" {
				values = primaryProcessExecutableCandidates(proc)
			}
			for _, value := range values {
				if ps.matchPattern(p, value) {
					matches = append(matches, fmt.Sprintf("%s:%s=%s", fieldName, p.Type, p.Value))
					return true
				}
			}
		}
		return false
	}

	// Track whether each field was actively checked (had patterns)
	hasName := len(pr.NamePatterns) > 0
	hasCmd := len(pr.CmdPatterns) > 0
	hasExe := len(pr.ExePatterns) > 0
	hasDir := len(pr.DirPatterns) > 0

	nameHit := !hasName
	cmdHit := !hasCmd
	exeHit := !hasExe
	dirHit := !hasDir

	if hasName {
		nameHit = checkPatterns(pr.NamePatterns, proc.Name, "name")
	}
	if hasCmd {
		cmdHit = checkPatterns(pr.CmdPatterns, proc.CmdLine, "cmd")
	}
	if hasExe {
		exeHit = checkPatterns(pr.ExePatterns, proc.Executable, "exe")
	}
	if hasDir {
		dirHit = checkPatterns(pr.DirPatterns, proc.CWD, "cwd")
	}

	if pr.MatchLogic == "and" {
		if nameHit && cmdHit && exeHit && dirHit {
			return matches
		}
		return nil
	}

	// MatchLogic "or" (default)
	if nameHit || cmdHit || exeHit || dirHit {
		return matches
	}
	return nil
}

func (ps *ProcessScanner) matchPattern(p model.PatternRule, value string) bool {
	switch p.Type {
	case "exact":
		return strings.EqualFold(value, p.Value)
	case "word":
		return matchWord(value, p.Value)
	case "contains":
		return strings.Contains(strings.ToLower(value), strings.ToLower(p.Value))
	case "regex":
		re, err := ps.compiledRegex(p.Value)
		if err != nil {
			return false
		}
		return re.MatchString(value)
	default:
		return strings.Contains(strings.ToLower(value), strings.ToLower(p.Value))
	}
}

func (ps *ProcessScanner) compiledRegex(pattern string) (*regexp.Regexp, error) {
	if cached, ok := ps.regexCache.Load(pattern); ok {
		return cached.(*regexp.Regexp), nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	actual, _ := ps.regexCache.LoadOrStore(pattern, compiled)
	return actual.(*regexp.Regexp), nil
}

// matchWord checks if s contains word as a whole word (delimited by
// non-alphanumeric characters, string boundaries, or case transitions).
func matchWord(s, word string) bool {
	sLower := strings.ToLower(s)
	wLower := strings.ToLower(word)
	if sLower == wLower {
		return true
	}
	idx := 0
	for {
		i := strings.Index(sLower[idx:], wLower)
		if i < 0 {
			return false
		}
		pos := idx + i
		// Check left boundary
		if pos > 0 {
			prev := sLower[pos-1]
			if isWordChar(prev) {
				// Check for CamelCase transition: prev is lowercase,
				// word starts with uppercase (e.g. "openClaw" matches "Claw")
				if !(isLower(prev) && isUpper(s[pos])) {
					idx = pos + 1
					continue
				}
			}
		}
		// Check right boundary
		end := pos + len(wLower)
		if end < len(sLower) {
			next := sLower[end]
			if isWordChar(next) {
				idx = pos + 1
				continue
			}
		}
		return true
	}
}

func isWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isLower(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isUpper(c byte) bool {
	return c >= 'A' && c <= 'Z'
}

func (ps *ProcessScanner) extractVersion(proc model.ProcessInfo, versionRegex string) string {
	re, err := regexp.Compile(versionRegex)
	if err != nil {
		return ""
	}
	// Search in command line first
	if matches := re.FindStringSubmatch(proc.CmdLine); len(matches) >= 2 {
		return matches[1]
	}
	if matches := re.FindStringSubmatch(proc.Executable); len(matches) >= 2 {
		return matches[1]
	}
	return ""
}
