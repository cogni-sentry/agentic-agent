package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/ide"
	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/rule"
	"github.com/ai-asset-discovery/internal/scanner"
	"github.com/ai-asset-discovery/internal/skill"
)

// errCollector is a thread-safe error collector.
type errCollector struct {
	mu   sync.Mutex
	errs []string
}

type issueCollector struct {
	mu     sync.Mutex
	issues []model.ScanIssue
}

func (collector *issueCollector) add(issue model.ScanIssue) {
	collector.mu.Lock()
	collector.issues = append(collector.issues, issue)
	collector.mu.Unlock()
}

func (collector *issueCollector) snapshot() []model.ScanIssue {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	return append([]model.ScanIssue(nil), collector.issues...)
}

func (ec *errCollector) add(s string) {
	ec.mu.Lock()
	ec.errs = append(ec.errs, s)
	ec.mu.Unlock()
}

// agentCollector is a thread-safe agent result collector.
type agentCollector struct {
	mu     sync.Mutex
	agents []model.DiscoveredAgent
}

func (ac *agentCollector) append(agents ...model.DiscoveredAgent) {
	if len(agents) == 0 {
		return
	}
	ac.mu.Lock()
	ac.agents = append(ac.agents, agents...)
	ac.mu.Unlock()
}

// Engine orchestrates AI asset discovery.
type Engine struct {
	processScanner     *scanner.ProcessScanner
	fileScanner        *scanner.FileScanner
	ideScanner         *ide.Scanner
	pkgScanner         *scanner.PackageScanner
	applicationScanner *scanner.ApplicationScanner
	binaryScanner      *scanner.BinaryScanner
	probeScanner       *scanner.ProbeScanner
	mcpScanner         *scanner.MCPScanner
	mcpRuntime         *scanner.MCPRuntimeScanner
	browserScanner     *scanner.BrowserScanner
	a2aScanner         *scanner.A2AScanner
	a2aRemoteScanner   *scanner.A2ARemoteScanner
	artifactScanner    *scanner.ArtifactScanner
	evidenceScanner    *scanner.EvidenceAssetScanner
	skillDiscover      *skill.Discoverer
	ruleLoader         *rule.Loader
	rules              *model.RulesFile
	offline            bool
	lowImpact          bool
	dedicatedCPUBudget bool
	cpuBudgetPercent   float64
	disableCPUPacing   bool
}

func (e *Engine) SetLowImpact(enabled bool) {
	if e != nil {
		e.lowImpact = enabled
		e.processScanner.SetLowImpact(enabled)
		e.probeScanner.SetLowImpact(enabled)
		e.pkgScanner.SetLowImpact(enabled)
		e.mcpRuntime.SetLowImpact(enabled)
		e.a2aRemoteScanner.SetLowImpact(enabled)
	}
}

// SetDedicatedCPUBudget keeps the pacer baseline for the whole scan. It is used
// by standalone scan processes whose CPU time belongs only to discovery.
func (e *Engine) SetDedicatedCPUBudget(enabled bool) {
	if e != nil {
		e.dedicatedCPUBudget = enabled
	}
}

// SetCPUBudgetPercent selects the cooperative CPU pacing target for low-impact
// scans. Background discovery keeps the conservative built-in default while a
// bounded user-session inventory can use the product's configured asset budget.
func (e *Engine) SetCPUBudgetPercent(percent float64) {
	if e != nil {
		e.cpuBudgetPercent = percent
	}
}

// SetCPUPacingDisabled disables cooperative CPU pacing without disabling
// low-impact scanner behavior. One-shot user scans use this when no optional
// CPU budget was requested.
func (e *Engine) SetCPUPacingDisabled(disabled bool) {
	if e != nil {
		e.disableCPUPacing = disabled
	}
}

func (e *Engine) cpuPacer() *cpuPacer {
	if e == nil {
		return nil
	}
	return newCPUPacer(
		e.lowImpact && !e.disableCPUPacing,
		e.dedicatedCPUBudget,
		e.cpuBudgetPercent,
	)
}

// SetExecutionPolicy configures search directories, target home metadata scope,
// and privileged execution boundaries for command-backed and path-based scanners.
func (e *Engine) SetExecutionPolicy(policy scanner.ExecutionPolicy, homeDir string) {
	if e == nil {
		return
	}
	e.binaryScanner.SetExecutionPolicy(policy)
	e.probeScanner.SetExecutionPolicy(policy)
	e.pkgScanner.SetExecutionPolicy(policy)
	e.pkgScanner.SetHomeOnly(policy.HomeOnly)
	e.pkgScanner.SetHomeDir(homeDir)
	e.applicationScanner.SetHomeDir(homeDir)
	e.applicationScanner.SetHomeOnly(policy.HomeOnly)
	e.mcpScanner.SetSearchPaths(policy.SearchPaths)
}

func (e *Engine) concurrency() int {
	if e.lowImpact {
		return 1
	}
	return max(1, runtime.NumCPU())
}

func runDiscoveryTask(ctx context.Context, parallel chan struct{}, wait *sync.WaitGroup, pacer *cpuPacer, task func()) {
	go func() {
		select {
		case parallel <- struct{}{}:
		case <-ctx.Done():
			wait.Done()
			return
		}
		defer func() {
			<-parallel
			wait.Done()
		}()
		started := time.Now()
		task()
		pacer.pace(ctx, time.Since(started))
	}()
}

// Result holds the full discovery output.
type Result struct {
	ProcessTable *scanner.ProcessTable   `json:"-"`
	Version      string                  `json:"version"`
	Summary      Summary                 `json:"summary"`
	Agents       []model.DiscoveredAgent `json:"agents"`
	Review       []model.ReviewItem      `json:"review_queue,omitempty"`
	Coverage     model.ScanCoverage      `json:"coverage"`
}

// Summary of the discovery run.
type Summary struct {
	TotalAgents     int            `json:"total_agents"`
	ConfirmedAgents int            `json:"confirmed_agents"`
	PossibleAgents  int            `json:"possible_agents"`
	GhostAgents     int            `json:"ghost_agents"`
	TotalSkills     int            `json:"total_skills"`
	ByType          map[string]int `json:"by_type"`
	Errors          []string       `json:"errors,omitempty"`
}

// NewEngine creates a new discovery engine.
func NewEngine() *Engine {
	return &Engine{
		processScanner:     scanner.NewProcessScanner(),
		fileScanner:        scanner.NewFileScanner(),
		ideScanner:         ide.NewScanner(),
		pkgScanner:         scanner.NewPackageScanner(),
		applicationScanner: scanner.NewApplicationScanner(),
		binaryScanner:      scanner.NewBinaryScanner(),
		probeScanner:       scanner.NewProbeScanner(),
		mcpScanner:         scanner.NewMCPScanner(),
		browserScanner:     scanner.NewBrowserScanner(),
		a2aScanner:         scanner.NewA2AScanner(),
		a2aRemoteScanner:   scanner.NewA2ARemoteScanner(),
		artifactScanner:    scanner.NewArtifactScanner(),
		evidenceScanner:    scanner.NewEvidenceAssetScanner(),
		skillDiscover:      skill.NewDiscoverer(),
		ruleLoader:         rule.NewLoader(),
	}
}

// SetOffline restricts discovery to observations supplied by the caller:
// files under the scan home and, optionally, an injected process table. It
// never runs package managers, version probes or PATH lookups. Guard's live
// scan keeps offline false; benchmark and forensic replay use true.
func (e *Engine) SetOffline(offline bool) { e.offline = offline }

// SetProcessSnapshot supplies a process table for replay. It is ignored unless
// SetOffline(true) is also set.
func (e *Engine) SetProcessSnapshot(procs []model.ProcessInfo) {
	e.processScanner.SetSnapshot(procs)
}

// LoadRules loads rules from a file or directory.
func (e *Engine) LoadRules(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("rules path %s: %w", path, err)
	}
	if info.IsDir() {
		e.rules, err = e.ruleLoader.LoadDir(path)
	} else {
		e.rules, err = e.ruleLoader.LoadFile(path)
	}
	if err != nil {
		return err
	}
	e.registerPackageManagers()
	e.configureDiscovery()
	return nil
}

// LoadRulesFromBytes loads rules directly from YAML bytes.
func (e *Engine) LoadRulesFromBytes(data []byte) error {
	var err error
	e.rules, err = e.ruleLoader.Parse(data)
	if err != nil {
		return err
	}
	e.registerPackageManagers()
	e.configureDiscovery()
	return nil
}

func (e *Engine) configureDiscovery() {
	if e == nil || e.rules == nil {
		return
	}
	e.processScanner.Configure(e.rules.Discovery)
	e.mcpScanner.Configure(e.rules.Discovery)
	e.a2aScanner.Configure(e.rules.Discovery)
	e.a2aRemoteScanner.Configure(e.rules.Discovery)
	e.artifactScanner.Configure(e.rules.Discovery)
	e.evidenceScanner.Configure(e.rules.Discovery)
}

// registerPackageManagers registers any custom package manager definitions
// from the rules file with the package scanner. Built-in defaults remain
// available; custom definitions add or override them.
func (e *Engine) registerPackageManagers() {
	if e.rules == nil || len(e.rules.PackageManagers) == 0 {
		return
	}
	for name, def := range e.rules.PackageManagers {
		e.pkgScanner.RegisterManager(name, scanner.PackageManager{
			Command:      def.Command,
			ListCmd:      def.ListArgs,
			OutputFormat: def.OutputFormat,
			Timeout:      def.Timeout,
		})
	}
}

// Run executes the full discovery process with parallel phases for maximum throughput.
func (e *Engine) Run() (*Result, error) {
	return e.RunContext(context.Background())
}

// RunContext executes a full discovery pass and stops starting new scan
// phases once the caller's timeout or cancellation takes effect.
func (e *Engine) RunContext(ctx context.Context) (*Result, error) {
	pacer := e.cpuPacer()
	e.fileScanner.SetCPUPacer(func(ctx context.Context) { pacer.pace(ctx, 0) })
	e.processScanner.SetCPUPacer(func(ctx context.Context) { pacer.pace(ctx, 0) })
	defer e.fileScanner.SetCPUPacer(nil)
	defer e.processScanner.SetCPUPacer(nil)
	if e.rules == nil {
		return nil, fmt.Errorf("no rules loaded")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	result := &Result{
		Version: "1.0",
		Summary: Summary{
			ByType: make(map[string]int),
		},
		Coverage: model.ScanCoverage{
			Complete:     true,
			ScannedRoots: append([]string(nil), e.rules.Discovery.ScannedSurfaces...),
			OutOfScope:   append([]string(nil), e.rules.Discovery.OutOfScope...),
		},
	}

	errs := &errCollector{}
	issues := &issueCollector{}
	collector := &agentCollector{}

	// Native installed-software metadata is small, authoritative and bounded.
	// Capture it before the long filesystem/process phases so a slow or
	// truncated low-impact scan still publishes installed applications instead
	// of losing them behind the shared scan semaphore.
	if !e.offline {
		applicationAgents, applicationIssues := e.applicationScanner.ScanContext(ctx, e.rules.Agents)
		collector.append(applicationAgents...)
		for _, issue := range applicationIssues {
			issues.add(issue)
		}
	}

	// ──────────────────────────────────────────────
	// Parallel batch 1: Process + File + IDE scanning
	// These phases are independent of each other.
	// ──────────────────────────────────────────────
	var wg sync.WaitGroup
	wg.Add(3)
	parallel := make(chan struct{}, e.concurrency())

	runDiscoveryTask(ctx, parallel, &wg, pacer, func() {
		if e.offline && !e.processScanner.HasSnapshot() {
			return
		}
		agents, table, err := e.processScanner.ScanWithTableContext(ctx, e.rules.Agents, true, nil)
		result.ProcessTable = table
		if err != nil {
			errs.add(fmt.Sprintf("process scan: %v", err))
			issues.add(model.ScanIssue{
				Surface: "processes", Status: "unavailable", Reason: err.Error(),
			})
		} else {
			collector.append(agents...)
		}
		for _, issue := range e.processScanner.Diagnostics() {
			issues.add(issue)
		}
	})

	runDiscoveryTask(ctx, parallel, &wg, pacer, func() {
		agents, fileIssues := e.fileScanner.ScanContextWithDiagnostics(ctx, e.rules.Agents)
		for _, issue := range fileIssues {
			issues.add(issue)
		}
		collector.append(agents...)
	})

	runDiscoveryTask(ctx, parallel, &wg, pacer, func() {
		agents, err := e.ideScanner.Scan(e.rules.Agents)
		if err != nil {
			errs.add(fmt.Sprintf("ide scan: %v", err))
			issues.add(model.ScanIssue{
				Surface: "ide_extensions", Status: "unavailable", Reason: err.Error(),
			})
		} else {
			collector.append(agents...)
		}
	})

	wg.Wait()
	result.Agents = collector.agents
	if err := ctx.Err(); err != nil {
		issues.add(model.ScanIssue{
			Surface: "inventory", Status: "truncated", Reason: err.Error(),
		})
		return e.finishPartialResult(result, collector.agents, issues.snapshot(), errs.errs), nil
	}

	// Phase 3.5: Extract version from IDE extensions
	for i := range result.Agents {
		agent := &result.Agents[i]
		if agent.Version == "" && agent.Extension != nil && agent.Extension.Version != "" {
			agent.Version = agent.Extension.Version
		}
	}

	// Phase 4: Config extraction — parallelized per agent
	e.extractConfigsParallel(ctx, result.Agents, pacer)

	// Phase 5: Skill discovery — global scan with per-agent attribution
	// instead of per-agent independent walks.
	e.runSkillDiscoveryParallel(ctx, result, errs, pacer)

	// ──────────────────────────────────────────────
	// Parallel batch 2: Package + Binary + Probe + MCP + Browser scanning
	// These are independent of each other.
	// ──────────────────────────────────────────────
	collector = &agentCollector{}
	var wg2 sync.WaitGroup
	wg2.Add(8)
	parallel2 := make(chan struct{}, e.concurrency())
	remoteA2A := len(e.rules.Discovery.A2A.RemoteTargets) > 0
	if remoteA2A {
		wg2.Add(1)
	}

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		if e.offline {
			return
		}
		agents, packageIssues := e.pkgScanner.ScanContextWithDiagnostics(ctx, e.rules.Agents)
		collector.append(agents...)
		for _, issue := range packageIssues {
			issues.add(issue)
		}
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		if e.offline {
			return
		}
		collector.append(e.binaryScanner.ScanContext(ctx, e.rules.Agents)...)
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		if e.offline {
			return
		}
		collector.append(e.probeScanner.ScanContext(ctx, e.rules.Agents)...)
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		agents, audits := e.mcpScanner.ScanDetailed(e.rules.Agents)
		if len(e.rules.Discovery.MCP.RuntimeTargets) > 0 {
			var runtimeIssues []model.ScanIssue
			agents, runtimeIssues = e.mcpRuntime.Handshake(ctx, agents, scanner.MCPRuntimeConfig{
				Targets:        e.rules.Discovery.MCP.RuntimeTargets,
				Hosts:          e.rules.Discovery.MCP.RuntimeHosts,
				AllowLocalhost: e.rules.Discovery.MCP.AllowRuntimeLocalhost,
			})
			for _, issue := range runtimeIssues {
				issues.add(issue)
			}
		}
		collector.append(agents...)
		for _, audit := range audits {
			if audit.Status == "scanned" || audit.Status == "missing" {
				continue
			}
			issues.add(model.ScanIssue{
				Surface: "mcp_config", Path: audit.Path, Status: audit.Status,
				Reason: audit.Reason,
			})
		}
		for _, audit := range audits {
			if audit.Declared > audit.Found && audit.Status == "scanned" {
				issues.add(model.ScanIssue{
					Surface: "mcp_config", Path: audit.Path, Status: "degraded",
					Reason: fmt.Sprintf("%d of %d declarations parsed: %s",
						audit.Found, audit.Declared, audit.Reason),
				})
			}
		}
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		agents, err := e.browserScanner.Scan(e.rules.Agents)
		if err != nil {
			errs.add(fmt.Sprintf("browser extension scan: %v", err))
			issues.add(model.ScanIssue{
				Surface: "browser_extensions", Status: "unavailable", Reason: err.Error(),
			})
		} else {
			collector.append(agents...)
		}
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		agents, err := e.a2aScanner.ScanContext(ctx, e.rules.Agents)
		if err != nil {
			errs.add(fmt.Sprintf("A2A agent card scan: %v", err))
			issues.add(model.ScanIssue{
				Surface: "a2a_agent_cards", Status: "unavailable", Reason: err.Error(),
			})
		} else {
			collector.append(agents...)
		}
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		agents, err := e.artifactScanner.Scan(e.rules.Agents)
		if err != nil {
			errs.add(fmt.Sprintf("artifact scan: %v", err))
			issues.add(model.ScanIssue{
				Surface: "ai_artifacts", Status: "unavailable", Reason: err.Error(),
			})
		} else {
			collector.append(agents...)
		}
	})

	runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
		evidenceAssets, evidenceIssues := e.evidenceScanner.Scan(e.rules.Agents)
		collector.append(evidenceAssets...)
		for _, issue := range evidenceIssues {
			issues.add(issue)
		}
	})

	if remoteA2A {
		runDiscoveryTask(ctx, parallel2, &wg2, pacer, func() {
			remoteAgents, audits := e.a2aRemoteScanner.ScanContext(ctx, scanner.RemoteA2AConfig{
				Targets:        e.rules.Discovery.A2A.RemoteTargets,
				Hosts:          e.rules.Discovery.A2A.RemoteHosts,
				AllowLocalhost: e.rules.Discovery.A2A.AllowRemoteLocalhost,
			})
			collector.append(remoteAgents...)
			for _, audit := range audits {
				if audit.Status != "verified" {
					issues.add(model.ScanIssue{Surface: "a2a_remote", Path: audit.Target, Status: audit.Status, Reason: audit.Reason})
				}
			}
		})
	}
	wg2.Wait()
	allAgents := append(append([]model.DiscoveredAgent(nil), result.Agents...), collector.agents...)
	seedAssetDeployments(allAgents)
	if err := ctx.Err(); err != nil {
		issues.add(model.ScanIssue{
			Surface: "inventory", Status: "truncated", Reason: err.Error(),
		})
		return e.finishPartialResult(result, allAgents, issues.snapshot(), errs.errs), nil
	}
	result.Coverage.Issues = append(result.Coverage.Issues, issues.snapshot()...)
	result.Agents = allAgents
	markInstalledApplicationsRunning(result.Agents, result.ProcessTable)

	// Deduplicate & merge
	result.Agents = deduplicateAgents(result.Agents)
	result.Agents = mergeCrossType(result.Agents)
	result.Agents = appendSkillAssets(result.Agents)
	correlateAssetDeployments(result.Agents)
	e.applyRuleCategories(result.Agents)
	attachEvidence(result.Agents)
	recordSkillCoverage(&result.Coverage, result.Agents)
	if !e.offline {
		result.Review = e.reviewCandidates(result.Agents)
	}
	applyDiscoveryLimits(result, e.rules.Discovery.Limits)
	result.Coverage.Complete = len(result.Coverage.Issues) == 0

	// Populate summary
	e.populateSummary(result, errs.errs)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pacer.pace(ctx, 0)

	return result, nil
}

func (e *Engine) finishPartialResult(result *Result, agents []model.DiscoveredAgent, issues []model.ScanIssue, errors []string) *Result {
	result.Coverage.Issues = append(result.Coverage.Issues, issues...)
	seedAssetDeployments(agents)
	result.Agents = deduplicateAgents(agents)
	result.Agents = mergeCrossType(result.Agents)
	result.Agents = appendSkillAssets(result.Agents)
	correlateAssetDeployments(result.Agents)
	e.applyRuleCategories(result.Agents)
	attachEvidence(result.Agents)
	recordSkillCoverage(&result.Coverage, result.Agents)
	applyDiscoveryLimits(result, e.rules.Discovery.Limits)
	result.Coverage.Complete = len(result.Coverage.Issues) == 0
	e.populateSummary(result, errors)
	return result
}

// RunProcessOnly refreshes runtime state against a previously completed full
// discovery result. Filesystem, IDE, package, binary, probe, and Skill
// metadata are preserved; only process presence and process details change.
func (e *Engine) RunProcessOnly(base *Result) (*Result, error) {
	return e.RunProcessOnlyContext(context.Background(), base)
}

// RunProcessOnlyContext is the cancellable process-only refresh used by Guard.
// Low-impact mode paces the whole refresh after the process table has been
// observed, which keeps the 15-second lifecycle refresh from creating a
// one-frame CPU spike while still completing well inside the scan timeout.
func (e *Engine) RunProcessOnlyContext(ctx context.Context, base *Result) (*Result, error) {
	if e.rules == nil {
		return nil, fmt.Errorf("no rules loaded")
	}
	if base == nil {
		return e.Run()
	}
	started := time.Now()
	pacer := e.cpuPacer()
	e.processScanner.SetCPUPacer(func(ctx context.Context) { pacer.pace(ctx, 0) })
	defer e.processScanner.SetCPUPacer(nil)

	agents := make([]model.DiscoveredAgent, len(base.Agents))
	copy(agents, base.Agents)

	errs := &errCollector{}
	var processIssues []model.ScanIssue
	processHints := make(map[int]model.ProcessInfo)
	for i := range base.Agents {
		if process := base.Agents[i].Process; process != nil && process.PID > 0 {
			processHints[process.PID] = *process
		}
	}
	processAgents, table, err := e.processScanner.ScanWithTableContext(ctx, e.rules.Agents, false, processHints)
	if err != nil {
		errs.add(fmt.Sprintf("process scan: %v", err))
		processIssues = append(processIssues, model.ScanIssue{
			Surface: "processes", Status: "unavailable", Reason: err.Error(),
		})
	} else {
		processIssues = append(processIssues, e.processScanner.Diagnostics()...)
		for i := range agents {
			previousRunning := agents[i].Liveness == "running"
			agents[i].Process = nil
			if previousRunning {
				agents[i].Liveness = "inactive"
			}
		}
		current := make(map[string]model.DiscoveredAgent, len(processAgents))
		for _, processAgent := range processAgents {
			existing, found := current[processAgent.Name]
			if !found || confidenceRank(processAgent.Confidence) > confidenceRank(existing.Confidence) {
				current[processAgent.Name] = processAgent
			}
		}
		known := make(map[string]struct{}, len(agents))
		for i := range agents {
			known[agents[i].Name] = struct{}{}
			processAgent, found := current[agents[i].Name]
			if !found {
				continue
			}
			agents[i].Process = processAgent.Process
			if agents[i].Version == "" {
				agents[i].Version = processAgent.Version
			}
			if confidenceRank(processAgent.Confidence) > confidenceRank(agents[i].Confidence) {
				agents[i].Confidence = processAgent.Confidence
			}
		}
		for name, processAgent := range current {
			if _, found := known[name]; !found {
				agents = append(agents, processAgent)
			}
		}
		// A lightweight scan observes only the current process table. Retain
		// assets whose sole evidence was runtime presence, but mark them
		// inactive so the catalog has a stable lifecycle instead of making an
		// exited process disappear on the next 15-second refresh.
	}
	markInstalledApplicationsRunning(agents, table)

	result := &Result{
		Version:      base.Version,
		ProcessTable: table,
		Summary: Summary{
			ByType: make(map[string]int),
		},
		Review:   append([]model.ReviewItem(nil), base.Review...),
		Coverage: base.Coverage,
	}
	if len(result.Coverage.OutOfScope) == 0 {
		result.Coverage.OutOfScope = append([]string(nil), base.Coverage.OutOfScope...)
	}
	filteredIssues := result.Coverage.Issues[:0]
	for _, issue := range result.Coverage.Issues {
		if issue.Surface == "processes" || issue.Surface == "skill_hash" {
			continue
		}
		filteredIssues = append(filteredIssues, issue)
	}
	result.Coverage.Issues = append(filteredIssues, processIssues...)
	sort.Slice(agents, func(i, j int) bool {
		return agents[i].Name < agents[j].Name
	})
	result.Agents = agents
	e.applyRuleCategories(result.Agents)
	attachEvidence(result.Agents)
	recordSkillCoverage(&result.Coverage, result.Agents)
	if err == nil {
		if !e.offline {
			result.Review = e.reviewCandidates(result.Agents)
		}
	}
	applyDiscoveryLimits(result, e.rules.Discovery.Limits)
	e.populateSummary(result, errs.errs)
	result.Coverage.Complete = len(result.Coverage.Issues) == 0
	pacer.pace(ctx, time.Since(started))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// markInstalledApplicationsRunning joins installed application metadata with
// the process table by executable path. This is required for products whose
// process name is generic (for example an Electron binary) or whose rules
// intentionally identify the installed app by bundle/desktop ID rather than a
// process signature.
func markInstalledApplicationsRunning(agents []model.DiscoveredAgent, table *scanner.ProcessTable) {
	if table == nil || len(table.Paths) == 0 {
		return
	}
	paths := make([]struct {
		pid  int
		path string
	}, 0, len(table.Paths))
	for pid, path := range table.Paths {
		if pid > 0 && strings.TrimSpace(path) != "" {
			paths = append(paths, struct {
				pid  int
				path string
			}{pid: pid, path: path})
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].path != paths[j].path {
			return paths[i].path < paths[j].path
		}
		return paths[i].pid < paths[j].pid
	})
	for index := range agents {
		agent := &agents[index]
		if agent.Application == nil || agent.Process != nil && agent.Process.PID > 0 {
			continue
		}
		info := agent.Application
		wantPath := normalizeAgentIdentity(info.Executable)
		wantBase := portableExecutableBase(info.Executable)
		baseFallback := wantBase != "" && !commonApplicationProcessName(wantBase)
		for _, candidate := range paths {
			gotPath := normalizeAgentIdentity(candidate.path)
			if wantPath != "" && gotPath == wantPath ||
				baseFallback && portableExecutableBase(gotPath) == wantBase {
				agent.Process = &model.ProcessInfo{
					PID: candidate.pid, Name: filepath.Base(candidate.path),
					Executable: candidate.path,
				}
				agent.Liveness = "running"
				break
			}
		}
	}
}

func commonApplicationProcessName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "electron", "helper", "renderer", "gpu process", "node", "java", "python", "python3":
		return true
	default:
		return false
	}
}

// RunBootstrapProcessesContext performs a process-only discovery pass without
// requiring a previous full scan. Guard uses this on startup so runtime assets
// can be published immediately while the bounded full metadata scan runs later.
func (e *Engine) RunBootstrapProcessesContext(ctx context.Context) (*Result, error) {
	if e.rules == nil {
		return nil, fmt.Errorf("no rules loaded")
	}
	// Bootstrap performs a quick filesystem pass before the regular process
	// refresh. Put that pass under the same cumulative CPU pacer; otherwise
	// low-impact mode still produces a one-minute startup CPU spike before
	// RunProcessOnlyContext installs its own pacer.
	pacer := e.cpuPacer()
	e.fileScanner.SetCPUPacer(func(ctx context.Context) { pacer.pace(ctx, 0) })
	defer e.fileScanner.SetCPUPacer(nil)
	fileAgents, fileIssues := e.fileScanner.ScanQuickWithDiagnostics(ctx, e.rules.Agents)
	base := &Result{
		Version: "1.0",
		Summary: Summary{ByType: make(map[string]int)},
		Coverage: model.ScanCoverage{
			Complete:     false,
			ScannedRoots: append([]string(nil), e.rules.Discovery.ScannedSurfaces...),
			OutOfScope:   append([]string(nil), e.rules.Discovery.OutOfScope...),
			Issues: []model.ScanIssue{{
				Surface: "metadata_scan", Status: "pending",
				Reason: "process inventory published while the full metadata scan is pending",
			}},
		},
		Agents: fileAgents,
	}
	base.Coverage.Issues = append(base.Coverage.Issues, fileIssues...)
	if !e.offline {
		applicationAgents, applicationIssues := e.applicationScanner.ScanContext(ctx, e.rules.Agents)
		base.Agents = append(base.Agents, applicationAgents...)
		base.Coverage.Issues = append(base.Coverage.Issues, applicationIssues...)
	}
	mcpAgents, mcpAudits := e.mcpScanner.ScanDetailed(e.rules.Agents)
	base.Agents = append(base.Agents, mcpAgents...)
	for _, audit := range mcpAudits {
		if audit.Status == "scanned" || audit.Status == "missing" {
			continue
		}
		base.Coverage.Issues = append(base.Coverage.Issues, model.ScanIssue{
			Surface: "mcp_config", Path: audit.Path, Status: audit.Status, Reason: audit.Reason,
		})
	}
	return e.RunProcessOnlyContext(ctx, base)
}

func applyDiscoveryLimits(result *Result, limits model.DiscoveryLimits) {
	if result == nil {
		return
	}
	if limits.MaxAssets > 0 && len(result.Agents) > limits.MaxAssets {
		trueCount := len(result.Agents)
		result.Agents = result.Agents[:limits.MaxAssets]
		result.Coverage.Issues = append(result.Coverage.Issues, model.ScanIssue{
			Surface: "inventory", Status: "truncated",
			Reason: fmt.Sprintf("kept %d of %d assets", limits.MaxAssets, trueCount),
		})
	}
	if limits.MaxReviewItems > 0 && len(result.Review) > limits.MaxReviewItems {
		trueCount := len(result.Review)
		result.Review = result.Review[:limits.MaxReviewItems]
		result.Coverage.Issues = append(result.Coverage.Issues, model.ScanIssue{
			Surface: "review_queue", Status: "truncated",
			Reason: fmt.Sprintf("kept %d of %d review items", limits.MaxReviewItems, trueCount),
		})
	}
	if limits.MaxCoverageIssues > 0 && len(result.Coverage.Issues) > limits.MaxCoverageIssues {
		trueCount := len(result.Coverage.Issues)
		keep := limits.MaxCoverageIssues - 1
		if keep < 0 {
			keep = 0
		}
		result.Coverage.Issues = append(
			append([]model.ScanIssue(nil), result.Coverage.Issues[:keep]...),
			model.ScanIssue{
				Surface: "coverage", Status: "truncated",
				Reason: fmt.Sprintf("kept %d of %d coverage issues", keep, trueCount),
			},
		)
	}
	result.Coverage.Complete = len(result.Coverage.Issues) == 0
}

func hasPersistentInventoryEvidence(agent model.DiscoveredAgent) bool {
	if len(agent.Files) > 0 || agent.Binary != nil || agent.Package != nil ||
		agent.Extension != nil || agent.Probe != nil {
		return true
	}
	switch agent.AssetType {
	case model.AssetTypeArtifact, model.AssetTypeConfig:
		return true
	}
	return false
}

func recordSkillCoverage(coverage *model.ScanCoverage, agents []model.DiscoveredAgent) {
	for _, agent := range agents {
		for _, skill := range agent.Skills {
			if skill.ContentStatus == "" || skill.ContentStatus == "complete" {
				continue
			}
			coverage.Issues = append(coverage.Issues, model.ScanIssue{
				Surface: "skill_hash", Path: skill.FilePath, Status: "degraded",
				Reason: skill.ContentStatus,
			})
		}
	}
}

func attachEvidence(agents []model.DiscoveredAgent) {
	for index := range agents {
		agent := &agents[index]
		// Runtime evidence is derived from the current process table. Preserve
		// it only when this refresh observed the process; otherwise an exited
		// process would remain "running" forever after the first full scan.
		filtered := agent.Evidence[:0]
		for _, item := range agent.Evidence {
			if item.Channel != model.EvidenceRuntime {
				filtered = append(filtered, item)
			}
		}
		agent.Evidence = filtered
		for _, file := range agent.Files {
			channel := model.EvidenceFilesystem
			proof := "filesystem match"
			if file.MatchType == "mcp_config" {
				channel = model.EvidenceConfig
				proof = "MCP server declaration"
			}
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: channel, Source: file.RuleSource, Path: file.Path,
				Proof: proof, Confidence: agent.Confidence,
			})
		}
		if agent.Process != nil && agent.Process.PID > 0 {
			path := firstNonEmpty(agent.Process.Executable, agent.Process.Name)
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidenceRuntime, Source: "process", Path: path,
				Proof: "running process matched the registry", Confidence: agent.Confidence,
			})
			agent.Liveness = "running"
			if agent.InstallPath == "" {
				agent.InstallPath = agent.Process.Executable
			}
		}
		if agent.Binary != nil {
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidenceFilesystem, Source: "binary", Path: agent.Binary.Path,
				Proof: "executable is present on PATH", Confidence: agent.Confidence,
			})
			if agent.InstallPath == "" {
				agent.InstallPath = agent.Binary.Path
			}
		}
		if agent.Application != nil {
			proof := firstNonEmpty(agent.Application.ID, "native application") +
				"@" + firstNonEmpty(agent.Application.Version, "unknown")
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidenceApplication, Source: agent.Application.Source,
				Path:  firstNonEmpty(agent.Application.InstallPath, agent.Application.Executable),
				Proof: proof, Confidence: agent.Confidence,
			})
			if agent.InstallPath == "" {
				agent.InstallPath = agent.Application.InstallPath
			}
		}
		if agent.Package != nil {
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidencePackage, Source: agent.Package.Manager,
				Path:       agent.Package.Path,
				Proof:      agent.Package.Name + "@" + agent.Package.Version,
				Confidence: agent.Confidence,
			})
		}
		if agent.Extension != nil {
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidenceExtension, Source: "extension",
				Path: agent.Extension.ExtPath, Proof: "extension manifest declares AI capability",
				Confidence: agent.Confidence,
			})
			if agent.InstallPath == "" {
				agent.InstallPath = agent.Extension.ExtPath
			}
		}
		if agent.Probe != nil {
			agent.Evidence = append(agent.Evidence, model.Evidence{
				Channel: model.EvidenceProbe, Source: "probe",
				Proof: "command probe matched", Confidence: agent.Confidence,
			})
		}
		if agent.Identity == "" {
			agent.Identity = firstNonEmpty(agent.InstallPath, agent.Name)
		}
		if agent.Liveness != "declared_only" && agent.Liveness != "disabled" {
			switch {
			case agent.Process != nil && agent.Process.PID > 0:
				agent.Liveness = "running"
			case agent.Binary != nil || agent.Package != nil || agent.Application != nil ||
				agent.Extension != nil || agent.Probe != nil:
				if agent.Liveness != "inactive" {
					agent.Liveness = "installed"
				}
			default:
				if agent.Liveness != "inactive" {
					agent.Liveness = "declared_only"
				}
			}
		}
		agent.Evidence = deduplicateEvidence(agent.Evidence)
		normalizeConfidence(agent)
		// Evidence rows describe strength relative to the final asset
		// decision. Keeping their pre-normalization seed can make a possible
		// extension look confirmed in the asset detail view.
		for index := range agent.Evidence {
			if agent.Evidence[index].Confidence != "" {
				agent.Evidence[index].Confidence = agent.Confidence
			}
		}
	}
}

// normalizeConfidence turns scanner-specific confidence seeds into one
// reviewable decision. Counts of repeated observations never add confidence;
// only independent evidence channels do. This is the main defence against a
// broad string rule turning a directory or a similarly named binary into a
// "confirmed" agent.
func normalizeConfidence(agent *model.DiscoveredAgent) {
	if agent == nil {
		return
	}
	seed := agent.Confidence
	channels := make(map[model.EvidenceChannel]bool)
	for _, evidence := range agent.Evidence {
		if evidence.Channel != "" {
			channels[evidence.Channel] = true
		}
	}
	strong := false
	reason := "weak or indirect evidence"
	score := 0
	switch {
	case agent.Process != nil && agent.Process.PID > 0:
		strong, reason, score = true, "running process observed", 90
		if agent.Process.EvidenceQuality == model.ProcessEvidenceNameOnly {
			strong, reason, score = false, "name-only process evidence", 55
		}
	case agent.Extension != nil && agent.Extension.IsAI && agent.Extension.HasAgent:
		strong, reason, score = true, "extension manifest declares agent capability", 88
	case agent.Liveness != "disabled" && channels[model.EvidenceConfig] &&
		(agent.Risk != nil || len(agent.Capabilities) > 0):
		strong, reason, score = true, "parsed configuration declares an agent surface", 84
	case channels[model.EvidenceProbe]:
		strong, reason, score = true, "version probe matched", 80
	case channels[model.EvidencePackage] && len(channels) >= 2:
		strong, reason, score = true, "installed package plus another evidence channel", 76
	case agent.AssetType == model.AssetTypeAgentCard && channels[model.EvidenceConfig]:
		strong, reason, score = true, "agent card parsed", 82
	}
	if !strong && agent.Extension != nil && agent.Extension.IsAI {
		reason = "extension manifest declares AI capability"
	}
	if agent.Category == "ai_artifact" ||
		agent.Category == "ai_instruction" ||
		agent.Category == "ai_secret_exposure" ||
		agent.AssetType == model.AssetTypeSkill {
		if channels[model.EvidenceFilesystem] || channels[model.EvidenceConfig] {
			strong, reason, score = true, "declarative AI surface exists", 72
		}
	}
	if strong {
		agent.Confidence = model.ConfidenceConfirmed
	} else if len(channels) >= 2 || agent.Extension != nil || agent.Process != nil ||
		agent.Binary != nil || agent.Application != nil {
		agent.Confidence = model.ConfidencePossible
		if score == 0 {
			score = 58 + min(12, (len(channels)-1)*4)
		}
	} else {
		agent.Confidence = model.ConfidenceGhost
		if score == 0 {
			score = 24
		}
	}
	// A rule's "possible" floor describes a deliberately low-confidence
	// declaration; never weaken that below the rule author's intent. A
	// "confirmed" seed, however, must earn its status from evidence.
	if confidenceRank(seed) <= confidenceRank(model.ConfidencePossible) &&
		confidenceRank(agent.Confidence) < confidenceRank(seed) {
		agent.Confidence = seed
		score = max(score, 35)
	}
	if agent.Confidence == model.ConfidenceConfirmed {
		score = max(score, 70)
	} else if agent.Confidence == model.ConfidencePossible {
		score = min(69, max(score, 40))
	} else {
		score = min(39, max(score, 10))
	}
	agent.ConfidenceScore = score
	agent.ConfidenceReason = reason
}

func deduplicateEvidence(evidence []model.Evidence) []model.Evidence {
	seen := make(map[string]bool, len(evidence))
	result := make([]model.Evidence, 0, len(evidence))
	for _, item := range evidence {
		key := string(item.Channel) + "\x00" + item.Source + "\x00" + item.Path + "\x00" + item.Proof
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, item)
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (e *Engine) reviewCandidates(agents []model.DiscoveredAgent) []model.ReviewItem {
	candidates, _ := e.processScanner.ReviewCandidates()
	knownPaths := make(map[string]bool)
	for _, agent := range agents {
		if agent.Process != nil {
			knownPaths[strings.ToLower(filepath.Clean(agent.Process.Executable))] = true
		}
		if agent.Binary != nil {
			knownPaths[strings.ToLower(filepath.Clean(agent.Binary.Path))] = true
		}
	}
	result := make([]model.ReviewItem, 0, len(candidates)+len(agents))
	for _, candidate := range candidates {
		if candidate.Path != "" && knownPaths[strings.ToLower(filepath.Clean(candidate.Path))] {
			continue
		}
		result = append(result, candidate)
	}
	seen := make(map[string]bool, len(result))
	for _, item := range result {
		seen[item.Name+"\x00"+item.Path] = true
	}
	for _, candidate := range workspaceReviewCandidates(agents) {
		key := candidate.Name + "\x00" + candidate.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, candidate)
	}
	return result
}

func workspaceReviewCandidates(agents []model.DiscoveredAgent) []model.ReviewItem {
	result := make([]model.ReviewItem, 0)
	for _, agent := range agents {
		if agent.Category != "ai_workspace" ||
			agent.Confidence != model.ConfidencePossible ||
			agent.Liveness != "declared_only" {
			continue
		}
		name := firstNonEmpty(agent.DisplayName, agent.Name, "AI workspace")
		path := ""
		if len(agent.Skills) > 0 {
			path = agent.Skills[0].FilePath
		}
		if path == "" {
			for _, evidence := range agent.Evidence {
				if strings.TrimSpace(evidence.Path) != "" {
					path = evidence.Path
					break
				}
			}
		}
		result = append(result, model.ReviewItem{
			Name: name, Path: path, Score: 40,
			Signals: []string{
				"workspace-only skill binding",
				"host application not observed",
			},
		})
	}
	return result
}

func (e *Engine) applyRuleCategories(agents []model.DiscoveredAgent) {
	categories := make(map[string]string, len(e.rules.Agents))
	for _, rule := range e.rules.Agents {
		categories[rule.Name] = rule.Category
	}
	for i := range agents {
		if agents[i].Category == "" {
			agents[i].Category = categories[agents[i].Name]
		}
	}
}

// extractConfigsParallel extracts configs for all agents in parallel using a
// bounded goroutine pool.
func (e *Engine) extractConfigsParallel(ctx context.Context, agents []model.DiscoveredAgent, pacer *cpuPacer) {
	if len(agents) == 0 {
		return
	}

	// Pre-build a rule name→rule lookup to avoid O(n*m) search in each goroutine.
	ruleByName := make(map[string]*model.AgentRule, len(e.rules.Agents))
	for i := range e.rules.Agents {
		ruleByName[e.rules.Agents[i].Name] = &e.rules.Agents[i]
	}

	concurrency := e.concurrency()
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i := range agents {
		agent := &agents[i]
		r, ok := ruleByName[agent.Name]
		if !ok || r.Config == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(a *model.DiscoveredAgent, rule *model.AgentRule) {
			defer wg.Done()
			defer func() { <-sem }()
			started := time.Now()
			e.extractSingleAgentConfig(a, rule)
			pacer.pace(ctx, time.Since(started))
		}(agent, r)
	}
	wg.Wait()
}

func (e *Engine) extractSingleAgentConfig(agent *model.DiscoveredAgent, rule *model.AgentRule) {
	cfgRule := rule.Config
	if cfgRule == nil {
		return
	}
	configData := make(map[string]any)

	for _, cfgPath := range cfgRule.Paths {
		expandedPath, err := config.ExpandPath(cfgPath)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(expandedPath)
		if err != nil {
			continue
		}
		parsed := parseConfigFormat(data, cfgRule.Format)
		for targetKey, sourcePath := range cfgRule.FieldMap {
			if val := getNestedValue(parsed, sourcePath); val != nil {
				configData[targetKey] = val
			}
		}
	}
	if len(configData) > 0 {
		if agent.Config == nil {
			agent.Config = make(map[string]any)
		}
		for k, v := range configData {
			agent.Config[k] = v
		}
		if agent.Version == "" {
			if ver, ok := configData["version"]; ok {
				agent.Version = fmt.Sprintf("%v", ver)
			}
		}
	}
}

// skillRuleEntry pairs a skill-enabled rule with the file-evidence directories
// collected from already-discovered instances of that agent.
type skillRuleEntry struct {
	rule     model.AgentRule
	fileDirs []string
}

// runSkillDiscoveryParallel performs a global skill scan: all unique skill
// directories are walked once each, then results are attributed to agents.
// Per-rule SkillRule parameters (max_depth, max_size_kb) are respected by
// computing the most permissive limits across all rules that share a path,
// ensuring no rule's custom limits are silently ignored.
func (e *Engine) runSkillDiscoveryParallel(ctx context.Context, result *Result, errs *errCollector, pacer *cpuPacer) {
	// Build the skill-enabled rule index
	var entries []skillRuleEntry
	for _, r := range e.rules.Agents {
		if r.Skills == nil || !r.Skills.Enabled {
			continue
		}
		var fileDirs []string
		for i := range result.Agents {
			if result.Agents[i].Name == r.Name {
				a := &result.Agents[i]
				for _, f := range a.Files {
					fileDirs = append(fileDirs, f.Path)
				}
				if a.Process != nil && a.Process.CWD != "" {
					fileDirs = append(fileDirs, a.Process.CWD)
				}
			}
		}
		entries = append(entries, skillRuleEntry{rule: r, fileDirs: fileDirs})
	}
	if len(entries) == 0 {
		return
	}

	// Collect all unique scan paths + auto-probe dirs across all rules.
	// Track the most permissive max_depth / max_size_kb across all rules
	// that share a path, so per-rule custom limits are respected.
	uniqPaths := make(map[string]bool)
	dirToEntryIdx := make(map[string][]int) // path → which entry indices care about it
	for ei, entry := range entries {
		paths, err := config.ResolveSkillPaths(entry.rule.Skills.ScanPaths)
		if err != nil {
			errs.add(fmt.Sprintf("skill discovery for %s: %v", entry.rule.Name, err))
			continue
		}
		for _, p := range paths {
			uniqPaths[p] = true
			dirToEntryIdx[p] = append(dirToEntryIdx[p], ei)
		}
		// Auto-probe
		sr := entry.rule.Skills
		if (sr.AutoDiscover == nil || *sr.AutoDiscover) && len(entry.fileDirs) > 0 {
			probed := skill.ProbeSkillDirs(entry.fileDirs)
			for _, probePath := range probed {
				// Skip already-scanned explicit paths
				if uniqPaths[probePath] {
					continue
				}
				uniqPaths[probePath] = true
				dirToEntryIdx[probePath] = append(dirToEntryIdx[probePath], ei)
			}
		}
	}

	// Walk each unique path once, in parallel.
	// Cache: path → skills, so multiple agents sharing the same path reuse results.
	type scanResult struct {
		skills []model.Skill
		dir    string
	}
	var pathCacheMu sync.Mutex
	pathCache := make(map[string]scanResult)

	concurrency := e.concurrency()
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

scanPaths:
	for path := range uniqPaths {
		wg.Add(1)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Done()
			break scanPaths
		}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			// Check if we already scanned this exact path
			pathCacheMu.Lock()
			if _, ok := pathCache[p]; ok {
				pathCacheMu.Unlock()
				return
			}
			pathCacheMu.Unlock()

			// Compute the most permissive SkillRule limits across all
			// rules that reference this path, so per-rule max_depth /
			// max_size_kb settings are honoured (not silently replaced
			// by GlobalSkillRule defaults).
			sr := computeScanLimitsForPath(p, dirToEntryIdx, entries)
			started := time.Now()
			skills := e.skillDiscover.ScanPathContext(ctx, p, sr)
			if len(skills) > 0 {
				pathCacheMu.Lock()
				pathCache[p] = scanResult{skills: skills, dir: p}
				pathCacheMu.Unlock()
			}
			pacer.pace(ctx, time.Since(started))
		}(path)
	}
	wg.Wait()

	// Attribute scan results to each agent entry.
	for ei, entry := range entries {
		var allSkills []model.Skill
		var firstDir string

		// Collect skills from paths attributed to this entry.
		pathCacheMu.Lock()
		for path, entryIndices := range dirToEntryIdx {
			for _, idx := range entryIndices {
				if idx == ei {
					if res, ok := pathCache[path]; ok {
						if firstDir == "" {
							firstDir = res.dir
						}
						// Clone skills for this agent to avoid shared slice issues
						allSkills = append(allSkills, res.skills...)
					}
					break
				}
			}
		}
		pathCacheMu.Unlock()

		if len(allSkills) == 0 && firstDir == "" {
			continue
		}

		// Attach skills to already-discovered instances
		found := false
		for i := range result.Agents {
			if result.Agents[i].Name == entry.rule.Name {
				found = true
				result.Agents[i].Skills = append(result.Agents[i].Skills, allSkills...)
				if firstDir != "" && result.Agents[i].SkillDir == "" {
					result.Agents[i].SkillDir = firstDir
				}
			}
		}
		if !found && len(allSkills) > 0 {
			agent := model.DiscoveredAgent{
				Name:        entry.rule.Name,
				DisplayName: entry.rule.DisplayName,
				Confidence:  model.Confidence(entry.rule.MinConfidence),
				AssetType:   model.AssetTypeFile,
				Category:    entry.rule.Category,
				Skills:      allSkills,
				SkillDir:    firstDir,
			}
			result.Agents = append(result.Agents, agent)
		}
	}
}

// computeScanLimitsForPath builds a SkillRule with the most permissive
// max_depth and max_size_kb across all rules that reference the given path.
// This ensures that per-rule custom limits are honoured when multiple rules
// share the same scan path in the global walk.
func computeScanLimitsForPath(path string, dirToEntryIdx map[string][]int, entries []skillRuleEntry) *model.SkillRule {
	maxDepth := 0
	maxSizeKB := 0
	minSizeKB := 0

	for _, idx := range dirToEntryIdx[path] {
		if idx < 0 || idx >= len(entries) {
			continue
		}
		sr := entries[idx].rule.Skills
		if sr == nil {
			continue
		}
		if sr.MaxDepth > maxDepth {
			maxDepth = sr.MaxDepth
		}
		if sr.MaxSizeKB > maxSizeKB {
			maxSizeKB = sr.MaxSizeKB
		}
		// Use the smallest min across rules to be conservative — if any
		// rule allows small files they should be discovered.
		if minSizeKB == 0 || (sr.MinSizeKB > 0 && sr.MinSizeKB < minSizeKB) {
			minSizeKB = sr.MinSizeKB
		}
	}

	// Fall back to defaults (matching GlobalSkillRule) when no rule
	// specified a custom limit.
	if maxDepth == 0 {
		maxDepth = 3
	}
	if maxSizeKB == 0 {
		maxSizeKB = 100
	}
	return &model.SkillRule{
		MaxDepth:  maxDepth,
		MaxSizeKB: maxSizeKB,
		MinSizeKB: minSizeKB,
	}
}

func parseConfigFormat(data []byte, format string) map[string]any {
	var parsed map[string]any
	switch format {
	case "json":
		json.Unmarshal(data, &parsed)
	case "yaml", "yml":
		yaml.Unmarshal(data, &parsed)
	case "toml":
		parsed = parseSimpleTOML(string(data))
	case "env":
		parsed = parseEnvContent(string(data))
	}
	return parsed
}

func (e *Engine) populateSummary(result *Result, errors []string) {
	summary := &result.Summary
	summary.Errors = errors
	skillKeys := make(map[string]bool)

	for _, agent := range result.Agents {
		summary.TotalAgents++
		switch agent.Confidence {
		case "confirmed":
			summary.ConfirmedAgents++
		case "possible":
			summary.PossibleAgents++
		case "ghost":
			summary.GhostAgents++
		}
		summary.ByType[string(agent.AssetType)]++
		for _, skill := range agent.Skills {
			key := strings.ToLower(filepath.Clean(strings.TrimSpace(skill.FilePath)))
			if key == "" || key == "." {
				key = strings.ToLower(strings.TrimSpace(skill.Identity))
			}
			if key == "" || key == "." {
				key = strings.ToLower(agent.Name + "\x00" + skill.Name)
			}
			if !skillKeys[key] {
				skillKeys[key] = true
				summary.TotalSkills++
			}
		}
	}
}

// deduplicateAgents removes duplicate observations of the same logical asset.
// It also deduplicates skills by file_path to prevent duplicates when skills
// are collected from multiple scan phases.
func deduplicateAgents(agents []model.DiscoveredAgent) []model.DiscoveredAgent {
	seen := make(map[string]*model.DiscoveredAgent)
	for i := range agents {
		a := &agents[i]
		key := agentMergeKey(*a, false)
		if existing, ok := seen[key]; ok {
			if confidenceRank(a.Confidence) > confidenceRank(existing.Confidence) {
				a.Skills = append(existing.Skills, a.Skills...)
				a.Files = append(existing.Files, a.Files...)
				// Upgrade version if the better-confidence entry has one
				if existing.Version != "" && a.Version == "" {
					a.Version = existing.Version
				}
				// Merge probe info
				if a.Probe == nil && existing.Probe != nil {
					a.Probe = existing.Probe
				}
				// Merge binary info
				if a.Binary == nil && existing.Binary != nil {
					a.Binary = existing.Binary
				}
				// Merge package info
				if a.Package == nil && existing.Package != nil {
					a.Package = existing.Package
				}
				if a.Application == nil && existing.Application != nil {
					a.Application = existing.Application
				}
				mergeAgentMetadata(a, *existing)
				seen[key] = a
			} else {
				existing.Skills = append(existing.Skills, a.Skills...)
				existing.Files = append(existing.Files, a.Files...)
				// Merge probe info from lower confidence entry
				if existing.Probe == nil && a.Probe != nil {
					existing.Probe = a.Probe
				}
				if existing.Binary == nil && a.Binary != nil {
					existing.Binary = a.Binary
				}
				if existing.Package == nil && a.Package != nil {
					existing.Package = a.Package
				}
				if existing.Application == nil && a.Application != nil {
					existing.Application = a.Application
				}
				mergeAgentMetadata(existing, *a)
			}
		} else {
			seen[key] = a
		}
	}
	var result []model.DiscoveredAgent
	for _, v := range seen {
		v.Skills = deduplicateSkills(v.Skills)
		result = append(result, *v)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		if confidenceRank(result[i].Confidence) != confidenceRank(result[j].Confidence) {
			return confidenceRank(result[i].Confidence) > confidenceRank(result[j].Confidence)
		}
		return assetTypeMergeRank(result[i].AssetType) > assetTypeMergeRank(result[j].AssetType)
	})
	return result
}

// deduplicateSkills removes skills with the same FilePath, keeping the first.
// Skills with empty FilePath are never deduplicated against each other.
func deduplicateSkills(skills []model.Skill) []model.Skill {
	if len(skills) <= 1 {
		return skills
	}
	seen := make(map[string]bool)
	var deduped []model.Skill
	for _, s := range skills {
		// Only deduplicate by FilePath when it's non-empty
		if s.FilePath != "" {
			if seen[s.FilePath] {
				continue
			}
			seen[s.FilePath] = true
		}
		deduped = append(deduped, s)
	}
	return deduped
}

func confidenceRank(c model.Confidence) int {
	switch c {
	case "confirmed":
		return 3
	case "possible":
		return 2
	case "ghost":
		return 1
	default:
		return 0
	}
}

// mergeCrossType consolidates multiple DiscoveredAgent entries that describe
// the same product from different scanners (process, file, binary, probe,
// package). A strong install/extension/package identity is preferred; the
// product name is only a compatibility fallback for scanners that do not yet
// emit stable identity. The entry with the highest confidence wins,
// and evidence from remaining entries is merged as supporting signals.
//
// AssetType preference when all confidences are equal: process > probe >
// binary > package > file > ide_extension.
func mergeCrossType(agents []model.DiscoveredAgent) []model.DiscoveredAgent {
	seen := make(map[string]*model.DiscoveredAgent)
	seenName := make(map[string]string)
	for i := range agents {
		a := &agents[i]
		key := agentMergeKey(*a, true)
		name := strings.ToLower(strings.TrimSpace(a.Name))
		if existing, ok := seen[key]; ok {
			mergeAgentEvidence(existing, a)
			continue
		}
		if name != "" {
			if indexedKey, ok := seenName[name]; ok {
				indexed := seen[indexedKey]
				keyIsNameOnly := strings.HasPrefix(key, "name\x00")
				indexedIsNameOnly := strings.HasPrefix(indexedKey, "name\x00")
				// Join a weak name-only observation to one concrete installation.
				// Two strong installations with the same product name remain
				// separate.
				if keyIsNameOnly && !indexedIsNameOnly && canJoinWeakName(indexed, a) {
					mergeAgentEvidence(indexed, a)
					continue
				}
				if !keyIsNameOnly && indexedIsNameOnly && canJoinWeakName(a, indexed) {
					mergeAgentEvidence(indexed, a)
					delete(seen, indexedKey)
					seen[key] = indexed
					seenName[name] = key
					continue
				}
				if !keyIsNameOnly && !indexedIsNameOnly && canJoinProductEvidence(indexed, a) {
					mergeAgentEvidence(indexed, a)
					delete(seen, indexedKey)
					seen[key] = indexed
					seenName[name] = key
					continue
				}
			}
		}
		seen[key] = a
		if name != "" {
			if _, exists := seenName[name]; !exists {
				seenName[name] = key
			}
		}
	}
	var result []model.DiscoveredAgent
	for _, v := range seen {
		v.Skills = deduplicateSkills(v.Skills)
		result = append(result, *v)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result
}

func canJoinWeakName(strong, weak *model.DiscoveredAgent) bool {
	if strong == nil || weak == nil {
		return false
	}
	if conflictingProductVersions(strong.Version, weak.Version) {
		return false
	}
	if strong.Extension != nil && weak.Extension != nil {
		return true
	}
	if strong.Application != nil {
		// A native installed application is the authoritative installation
		// identity for its rule. Configuration traces with the same product
		// name belong to that installation even when the running executable has
		// a generic runtime name such as Electron.
		return true
	}
	if strong.Process != nil && strong.Process.PID > 0 {
		base := portableExecutableBase(strong.Process.Executable)
		if base == "" {
			base = portableExecutableBase(strong.Process.Name)
		}
		for _, token := range productNameTokens(strong.Name) {
			if len(token) >= 4 && strings.Contains(base, token) {
				return true
			}
		}
		return false
	}
	if strong.Binary != nil && strong.Binary.Path != "" {
		base := portableExecutableBase(strong.Binary.Path)
		for _, token := range productNameTokens(strong.Name) {
			if len(token) >= 4 && strings.Contains(base, token) {
				return true
			}
		}
		return false
	}
	return true
}

// canJoinProductEvidence joins complementary installation evidence for the
// same product even when each scanner contributes its own durable key. A
// package-scoped install and a user configuration directory are not rival
// installations: the configuration describes how the package is used and may
// carry the only Skill inventory. Two path-backed process binaries must remain
// separate.
func canJoinProductEvidence(first, second *model.DiscoveredAgent) bool {
	if first == nil || second == nil {
		return false
	}
	if first.Extension != nil || second.Extension != nil {
		return false
	}
	if conflictingProductVersions(first.Version, second.Version) {
		return false
	}
	if applicationCanJoinInstalledEvidence(first, second) ||
		applicationCanJoinInstalledEvidence(second, first) {
		return true
	}
	if probeCanJoinBinary(first, second) || probeCanJoinBinary(second, first) {
		return true
	}
	return isInstallationContext(first) && isPackageEvidence(second) ||
		isPackageEvidence(first) && isInstallationContext(second)
}

func conflictingProductVersions(left, right string) bool {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	return left != "" && right != "" && left != right
}

func probeCanJoinBinary(probeAgent, binaryAgent *model.DiscoveredAgent) bool {
	if probeAgent == nil || binaryAgent == nil || probeAgent.Probe == nil ||
		binaryAgent.Binary == nil ||
		!strings.EqualFold(strings.TrimSpace(probeAgent.Name), strings.TrimSpace(binaryAgent.Name)) {
		return false
	}
	command := strings.Fields(strings.TrimSpace(probeAgent.Probe.Command))
	if len(command) == 0 {
		return false
	}
	probeBase := portableExecutableBase(command[0])
	binaryBase := portableExecutableBase(binaryAgent.Binary.Path)
	return probeBase != "" && probeBase == binaryBase
}

func applicationCanJoinInstalledEvidence(application, installed *model.DiscoveredAgent) bool {
	if application == nil || installed == nil || application.Application == nil ||
		strings.TrimSpace(application.Name) == "" ||
		!strings.EqualFold(strings.TrimSpace(application.Name), strings.TrimSpace(installed.Name)) {
		return false
	}
	info := application.Application
	switch {
	case installed.Process != nil && installed.Process.PID > 0:
		executable := normalizeAgentIdentity(installed.Process.Executable)
		applicationPath := normalizeAgentIdentity(info.InstallPath)
		if executable != "" && applicationPath != "" &&
			(executable == applicationPath || strings.HasPrefix(executable, applicationPath+"/")) {
			return true
		}
		// macOS may execute a signed code-sign clone outside /Applications.
		// The installed bundle remains authoritative, and matching the rule
		// plus executable basename joins that runtime clone without merging a
		// different agent installation.
		return executable != "" && normalizeAgentIdentity(info.Executable) != "" &&
			portableExecutableBase(executable) == portableExecutableBase(info.Executable)
	case installed.Binary != nil:
		binary := normalizeAgentIdentity(installed.Binary.Path)
		executable := normalizeAgentIdentity(info.Executable)
		return binary != "" && executable != "" && binary == executable
	case isPackageEvidence(installed):
		if installed.Package == nil {
			return false
		}
		packageName := normalizeInstalledProductName(installed.Package.Name)
		if packageName == "" {
			return false
		}
		for _, candidate := range append([]string{
			info.ID,
			info.Name,
			info.DisplayName,
		}, info.Aliases...) {
			if packageName == normalizeInstalledProductName(candidate) {
				return true
			}
		}
	}
	return false
}

func normalizeInstalledProductName(value string) string {
	var normalized strings.Builder
	for _, character := range strings.ToLower(strings.TrimSpace(value)) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' ||
			character > 127 {
			normalized.WriteRune(character)
		}
	}
	return normalized.String()
}

func isPackageEvidence(agent *model.DiscoveredAgent) bool {
	return agent != nil && agent.Package != nil && agent.AssetType == model.AssetTypePackage
}

func isInstallationContext(agent *model.DiscoveredAgent) bool {
	if agent == nil || agent.Process != nil || agent.Binary != nil {
		return false
	}
	return agent.AssetType == model.AssetTypeFile || agent.AssetType == model.AssetTypeConfig ||
		len(agent.Files) > 0 || len(agent.Config) > 0
}

func portableExecutableBase(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	path = strings.ReplaceAll(path, "\\", "/")
	if index := strings.LastIndex(path, "/"); index >= 0 {
		path = path[index+1:]
	}
	return strings.TrimSuffix(path, ".exe")
}

func productNameTokens(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(character rune) bool {
		return !(character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9')
	})
}

// agentMergeKey produces a conservative identity for deduplication and
// cross-scanner merging. Path-like identities are case-folded and slash
// normalized so the same installation on Windows and Unix is stable. When no
// durable identity exists, the product name remains the compatibility key.
//
// crossType=true allows a name-only observation (for example a process with
// only an executable basename) to join the strong identity of another scanner
// observation of the same product. This keeps a process, binary, package and
// config row together without merging two installations that merely share a
// generic executable name.
func agentMergeKey(agent model.DiscoveredAgent, crossType bool) string {
	name := strings.ToLower(strings.TrimSpace(agent.Name))
	if identity := normalizeAgentIdentity(agent.Identity); identity != "" && !looksLikeWeakIdentity(identity) {
		return "identity\x00" + identity + "\x00" + name
	}
	if agent.Application != nil {
		if identity := applicationIdentity(agent.Application); identity != "" {
			return "identity\x00" + identity + "\x00" + name
		}
	}
	if agent.Extension != nil {
		if extension := normalizeAgentIdentity(extensionIdentity(agent.Extension)); extension != "" {
			// Two rules can intentionally describe different capabilities of
			// the same extension (for example an installed extension and its
			// agent mode). Keep those observations distinct while still
			// coalescing repeated observations of the same rule.
			return "extension\x00" + extension + "\x00" + name
		}
	}
	if agent.Package != nil {
		if identity := normalizeAgentIdentity(packageIdentity(agent.Package)); identity != "" {
			return "identity\x00" + identity + "\x00" + name
		}
	}
	if agent.Binary != nil {
		if identity := normalizeAgentIdentity(agent.Binary.Path); identity != "" {
			return "identity\x00" + identity + "\x00" + name
		}
	}
	if identity := normalizeAgentIdentity(agent.InstallPath); identity != "" {
		return "identity\x00" + identity + "\x00" + name
	}
	if (agent.AssetType == model.AssetTypeSkill || agent.Category == "skill") &&
		agent.SkillDir != "" {
		if identity := normalizeAgentIdentity(agent.SkillDir); identity != "" {
			return "identity\x00skill:" + identity + "\x00" + name
		}
	}
	if crossType {
		return "name\x00" + name
	}
	return "name\x00" + name + "\x00" + string(agent.AssetType)
}

func applicationIdentity(application *model.ApplicationInfo) string {
	if application == nil {
		return ""
	}
	if value := strings.TrimSpace(application.ID); value != "" {
		return "application|" + strings.ToLower(strings.TrimSpace(application.Source)) + "|" +
			strings.ToLower(value)
	}
	return normalizeAgentIdentity(application.InstallPath)
}

func extensionIdentity(extension *model.IDEExtension) string {
	if extension == nil {
		return ""
	}
	if value := strings.TrimSpace(extension.ID); value != "" {
		return "extension:" + strings.ToLower(value)
	}
	return extension.ExtPath
}

func packageIdentity(pkg *model.PackageInfo) string {
	if pkg == nil {
		return ""
	}
	return "package|" + strings.ToLower(strings.TrimSpace(pkg.Manager)) + "|" +
		strings.ToLower(strings.TrimSpace(pkg.Name)) + "|" + strings.TrimSpace(pkg.Scope)
}

func normalizeAgentIdentity(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		return strings.ToLower(value)
	}
	return strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(value)), "/"))
}

// looksLikeWeakIdentity rejects fallback values written by older scanners that
// used the product name as Identity. Those values carry no more information
// than the name key and must not prevent a strong path identity from merging.
func looksLikeWeakIdentity(identity string) bool {
	identity = strings.TrimSpace(identity)
	return identity == "" || strings.HasPrefix(identity, "name\x00") ||
		(!strings.ContainsAny(identity, "/\\:") && !strings.Contains(identity, "|"))
}

func mergeAgentMetadata(dst *model.DiscoveredAgent, src model.DiscoveredAgent) {
	if dst.Identity == "" {
		dst.Identity = src.Identity
	}
	if dst.InstallPath == "" {
		dst.InstallPath = src.InstallPath
	}
	if dst.Version == "" && src.Version != "" {
		dst.Version = src.Version
	}
	if dst.Description == "" {
		dst.Description = src.Description
	}
	if dst.Application == nil && src.Application != nil {
		dst.Application = src.Application
	}
	if dst.SkillDir == "" {
		dst.SkillDir = src.SkillDir
	}
	if dst.Category == "" {
		dst.Category = src.Category
	}
	if len(dst.Capabilities) == 0 && len(src.Capabilities) > 0 {
		dst.Capabilities = append([]string(nil), src.Capabilities...)
	}
	if dst.Risk == nil && src.Risk != nil {
		risk := *src.Risk
		risk.Factors = append([]string(nil), src.Risk.Factors...)
		risk.EnvNames = append([]string(nil), src.Risk.EnvNames...)
		risk.HeaderNames = append([]string(nil), src.Risk.HeaderNames...)
		risk.AuditSignals = append([]string(nil), src.Risk.AuditSignals...)
		dst.Risk = &risk
	}
	mergeDeploymentMetadata(dst, &src)
}

// mergeAgentEvidence merges supporting evidence from src into dst.
// dst is the primary entry; src provides additional signals.
func mergeAgentEvidence(dst, src *model.DiscoveredAgent) {
	mergeDeploymentMetadata(dst, src)
	// Promote confidence if src has higher rank
	if confidenceRank(src.Confidence) > confidenceRank(dst.Confidence) {
		// Swap roles: src becomes primary
		src.Skills = append(src.Skills, dst.Skills...)
		src.Files = append(src.Files, dst.Files...)
		if src.Version == "" && dst.Version != "" {
			src.Version = dst.Version
		}
		if src.Process == nil && dst.Process != nil {
			src.Process = dst.Process
		}
		if src.Probe == nil && dst.Probe != nil {
			src.Probe = dst.Probe
		}
		if src.Binary == nil && dst.Binary != nil {
			src.Binary = dst.Binary
		}
		if src.Package == nil && dst.Package != nil {
			src.Package = dst.Package
		}
		if src.Version == "" && src.Package != nil && src.Package.Version != "" {
			src.Version = src.Package.Version
		}
		if src.Application == nil && dst.Application != nil {
			src.Application = dst.Application
			if dst.InstallPath != "" {
				src.InstallPath = dst.InstallPath
			}
			if src.Version == "" {
				src.Version = dst.Version
			}
			if src.Description == "" {
				src.Description = dst.Description
			}
		}
		if src.Extension == nil && dst.Extension != nil {
			src.Extension = dst.Extension
		}
		if len(src.Config) == 0 && len(dst.Config) > 0 {
			src.Config = dst.Config
		}
		if src.SkillDir == "" && dst.SkillDir != "" {
			src.SkillDir = dst.SkillDir
		}
		*dst = *src
		return
	}

	// dst has higher (or equal) confidence — merge src evidence into dst
	dst.Skills = append(dst.Skills, src.Skills...)
	dst.Files = append(dst.Files, src.Files...)
	if dst.Version == "" && src.Version != "" {
		dst.Version = src.Version
	}
	if dst.Process == nil && src.Process != nil {
		dst.Process = src.Process
	}
	if dst.Probe == nil && src.Probe != nil {
		dst.Probe = src.Probe
	}
	if dst.Binary == nil && src.Binary != nil {
		dst.Binary = src.Binary
	}
	if dst.Package == nil && src.Package != nil {
		dst.Package = src.Package
	}
	if dst.Version == "" && dst.Package != nil && dst.Package.Version != "" {
		dst.Version = dst.Package.Version
	}
	if dst.Application == nil && src.Application != nil {
		dst.Application = src.Application
		if src.InstallPath != "" {
			dst.InstallPath = src.InstallPath
		}
		if dst.Version == "" {
			dst.Version = src.Version
		}
		if dst.Description == "" {
			dst.Description = src.Description
		}
	}
	if dst.Extension == nil && src.Extension != nil {
		dst.Extension = src.Extension
	}
	if len(dst.Config) == 0 && len(src.Config) > 0 {
		dst.Config = src.Config
	}
	if dst.SkillDir == "" && src.SkillDir != "" {
		dst.SkillDir = src.SkillDir
	}

	// When confidence is equal, prefer an asset type with more evidence
	if dst.Confidence == src.Confidence {
		dst.AssetType = preferAssetType(dst.AssetType, src.AssetType)
	}
}

// preferAssetType returns the preferred asset type when confidence is equal.
func preferAssetType(a, b model.AssetType) model.AssetType {
	if assetTypeMergeRank(a) >= assetTypeMergeRank(b) {
		return a
	}
	return b
}

func assetTypeMergeRank(assetType model.AssetType) int {
	rank := map[model.AssetType]int{
		model.AssetTypeProcess:      6,
		model.AssetTypeProbe:        5,
		model.AssetTypeBinary:       4,
		model.AssetTypeApplication:  4,
		model.AssetTypePackage:      3,
		model.AssetTypeFile:         2,
		model.AssetTypeIDEExtension: 1,
		model.AssetTypeConfig:       0,
	}
	return rank[assetType]
}

func getNestedValue(data map[string]any, path string) any {
	if data == nil {
		return nil
	}
	keys := strings.Split(path, ".")
	var current any = data
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = m[key]
	}
	return current
}

func parseSimpleTOML(content string) map[string]any {
	result := make(map[string]any)
	currentSection := result
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sectionName := line[1 : len(line)-1]
			section := make(map[string]any)
			result[sectionName] = section
			currentSection = section
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), "\"'")
		currentSection[key] = val
	}
	return result
}

func parseEnvContent(content string) map[string]any {
	result := make(map[string]any)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		result[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return result
}
