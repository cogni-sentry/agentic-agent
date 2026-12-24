package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	SandboxPromptVersion = "tool-entity-map-v7"
	autoSyncWindow       = 24 * time.Hour
	autoTurnLookback     = 15 * time.Minute
	autoScheduleLookback = 4 * time.Hour
	autoSweepInterval    = 5 * time.Second
	autoSyncInterval     = time.Minute
	huntCooldown         = 5 * time.Minute
	sandboxBatchTimeout  = 4 * time.Minute
	sandboxRunTimeout    = 15 * time.Minute
	// Tool arguments and results are trimmed to 3,000 runes each at the model
	// adapter boundary. Keeping the aggregate exchange payload below this
	// budget prevents a small number of very large messages from overflowing
	// the model context after the count-based batching step.
	sandboxExchangeInputBudget = 240_000
	sandboxContinuityBudget    = 6000
	sandboxExchangePageSize    = 500
	sandboxBatchAttempts       = 2
	DefaultWorkerCount         = 12
	priorityWorkerCount        = 2
	MaxWorkerCount             = 64
	maxAutomaticTurnAttempts   = 5
	automaticQueueDepth        = 12
	automaticScanLimit         = 500
	automaticPendingLimit      = 256
	backlogMergeMinCandidates  = 1
	backlogMergeMinTurns       = 10
	backlogMergeMaxTurns       = 16
	backlogMergeMaxExchanges   = backlogMergeMaxTurns * DefaultBatchSize
	backlogCompactDebounce     = 2 * time.Minute
	backlogMergeEarlyReason    = "sandbox_backlog_compaction_early"
	backlogMergeTimeoutReason  = "sandbox_backlog_compaction_timeout"
)

type Service struct {
	repo     Repository
	analyzer Analyzer
	jobs     chan queuedRun
	urgent   chan queuedRun
	fresh    chan queuedRun
	done     chan struct{}
	stopOnce sync.Once
	submitWG sync.WaitGroup
	started  atomic.Bool
	autoBusy atomic.Bool
	syncMu   sync.Mutex
	lastSync time.Time
	huntMu   sync.Mutex
	lastHunt map[string]time.Time
	runLocks keyedLocks
	workers  int
	cancel   context.CancelFunc
	runCtx   context.Context
}

type keyedLocks struct {
	mu    sync.Mutex
	locks map[string]*keyedLock
}

type keyedLock struct {
	mu   sync.Mutex
	refs int
}

type queuedRun struct {
	Run     Run
	Request RunRequest
	Urgent  bool
	Fresh   bool
}

func NewService(repo Repository, analyzer Analyzer) (*Service, error) {
	return NewServiceWithWorkers(repo, analyzer, 0)
}

func NewServiceWithWorkers(repo Repository, analyzer Analyzer, workers int) (*Service, error) {
	if repo == nil {
		return nil, errors.New("sandbox repository is required")
	}
	if analyzer == nil {
		return nil, errors.New("sandbox analyzer is required")
	}
	if workers <= 0 {
		workers = DefaultWorkerCount
	}
	if workers > MaxWorkerCount {
		return nil, fmt.Errorf("sandbox workers must be between 1 and %d", MaxWorkerCount)
	}
	return &Service{
		repo: repo, analyzer: analyzer,
		jobs: make(chan queuedRun, 128), urgent: make(chan queuedRun, 64),
		fresh:    make(chan queuedRun, 64),
		done:     make(chan struct{}),
		lastHunt: make(map[string]time.Time),
		runLocks: keyedLocks{locks: make(map[string]*keyedLock)},
		workers:  workers,
	}, nil
}

func (l *keyedLocks) Lock(key string) func() {
	l.mu.Lock()
	lock := l.locks[key]
	if lock == nil {
		lock = &keyedLock{}
		l.locks[key] = lock
	}
	lock.refs++
	l.mu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		l.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(l.locks, key)
		}
		l.mu.Unlock()
	}
}

func runLockKey(run Run, request RunRequest) string {
	if lockKey := strings.TrimSpace(request.LockKey); lockKey != "" {
		return lockKey
	}
	if sessionID := strings.TrimSpace(request.SessionID); sessionID != "" {
		return "session:" + sessionID
	}
	if scopeValue := strings.TrimSpace(run.ScopeValue); scopeValue != "" {
		return firstNonEmpty(run.ScopeKind, "scope") + ":" + scopeValue
	}
	return "run:" + run.ID
}

func (s *Service) Start(ctx context.Context) {
	s.StartWithAutomatic(ctx, true)
}

func (s *Service) StartWithAutomatic(ctx context.Context, automatic bool) {
	if s == nil || !s.started.CompareAndSwap(false, true) {
		return
	}
	if reconciler, ok := s.repo.(interface {
		ReconcileSandboxRunStates(context.Context) error
	}); ok {
		if err := reconciler.ReconcileSandboxRunStates(ctx); err != nil {
			log.Printf("sandbox startup state reconciliation: %v", err)
		}
	}
	log.Printf(
		"sandbox runtime model=%s prompt=%s taxonomy=%s normalization=%s workers=%d automatic=%t",
		s.ModelName(), SandboxPromptVersion, TaxonomyVersion,
		NormalizationVersion, s.workers, automatic,
	)
	if repository, ok := s.repo.(healthRepository); ok {
		healthCtx, healthCancel := context.WithTimeout(ctx, 10*time.Second)
		if health, healthErr := repository.SandboxHealth(healthCtx); healthErr == nil &&
			health.VersionMismatch {
			log.Printf("sandbox version warning: recent runs do not all match current runtime versions")
		}
		healthCancel()
	}
	s.runCtx, s.cancel = context.WithCancel(ctx)
	for range s.workers {
		s.submitWG.Add(1)
		go func() {
			defer s.submitWG.Done()
			s.worker()
		}()
	}
	for range priorityWorkerCount {
		s.submitWG.Add(1)
		go func() {
			defer s.submitWG.Done()
			s.freshWorker()
		}()
	}
	if automatic {
		s.submitWG.Add(1)
		go func() {
			defer s.submitWG.Done()
			s.automaticLoop(s.runCtx)
		}()
		s.submitWG.Add(1)
		go func() {
			defer s.submitWG.Done()
			s.automaticSyncLoop(s.runCtx)
		}()
	}
	go func() {
		<-s.runCtx.Done()
		s.Close()
	}()
}

func (s *Service) Close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.done) })
	if s.cancel != nil {
		s.cancel()
	}
	if s.started.Load() {
		s.submitWG.Wait()
	}
}

func (s *Service) ModelName() string {
	if s == nil || s.analyzer == nil {
		return ""
	}
	return strings.TrimSpace(s.analyzer.SandboxModelName())
}

func (s *Service) Submit(ctx context.Context, request RunRequest) (Run, error) {
	run, err := s.newRun(request)
	if err != nil {
		return Run{}, err
	}
	if run.Trigger == TriggerHunt || run.Trigger == TriggerTrace {
		sessionID := request.SessionID
		if len(nonEmptyStringValues(request.SessionIDs)) > 0 {
			sessionID = ""
		}
		exchanges, queryErr := s.loadToolExchanges(ctx, ExchangeFilter{
			Start: request.Start, End: request.End, TerminalID: request.TerminalID,
			AgentType: request.AgentType, ToolName: request.ToolName,
			SessionID: sessionID, SessionIDs: append([]string(nil), request.SessionIDs...),
			TerminalIDs: append([]string(nil), request.TerminalIDs...),
			FlowIDs:     append([]string(nil), request.FlowIDs...),
			TurnIDs:     append([]string(nil), request.TurnIDs...), Domain: request.Domain,
			PairStatus: request.PairStatus,
			Query:      request.Query, IDs: request.ExchangeIDs, Limit: request.Limit,
		})
		if queryErr == nil && len(exchanges) > 0 {
			run.DedupeKey = automaticDedupeKey(run.Trigger, run.ScopeValue, exchanges, s.ModelName())
			claimedRun, claimed, claimErr := s.repo.ClaimSandboxRun(ctx, run)
			if claimErr != nil {
				return Run{}, claimErr
			}
			if !claimed {
				return claimedRun, nil
			}
			run = claimedRun
			if s.queueJob(queuedRun{Run: run, Request: request}) {
				return run, nil
			}
			run.Status = RunStatusError
			run.Error = "sandbox analysis queue is full"
			run.CompletedAt = time.Now().UTC()
			_ = s.repo.SaveSandboxAnalysis(context.Background(), run, nil, nil, nil, nil)
			return run, errors.New(run.Error)
		}
	}
	if err := s.repo.CreateSandboxRun(ctx, run); err != nil {
		return Run{}, err
	}
	if s.queueJob(queuedRun{Run: run, Request: request}) {
		return run, nil
	}
	run.Status = RunStatusError
	run.Error = "sandbox analysis queue is full"
	run.CompletedAt = time.Now().UTC()
	_ = s.repo.SaveSandboxAnalysis(context.Background(), run, nil, nil, nil, nil)
	return run, errors.New(run.Error)
}

func (s *Service) RunNow(ctx context.Context, request RunRequest) (RunDetail, error) {
	run, err := s.newRun(request)
	if err != nil {
		return RunDetail{}, err
	}
	unlock := s.runLocks.Lock(runLockKey(run, request))
	defer unlock()
	if err := s.repo.CreateSandboxRun(ctx, run); err != nil {
		return RunDetail{}, err
	}
	return s.execute(ctx, run, request)
}

func (s *Service) Runs(ctx context.Context, filter RunFilter) (RunsPage, error) {
	return s.repo.SandboxRuns(ctx, filter)
}

func (s *Service) Run(ctx context.Context, id string) (RunDetail, bool, error) {
	detail, found, err := s.repo.LoadSandboxRun(ctx, id)
	if err != nil || !found {
		return detail, found, err
	}
	if repository, ok := s.repo.(TopologyRepository); ok {
		sessionID := runFirstSession(detail.Run, detail.Exchanges)
		if graph, graphFound, graphErr := repository.LoadSandboxSessionTopology(ctx, sessionID); graphErr == nil && graphFound {
			detail.Topology = &graph
		}
	}
	return PrepareRunDetail(detail), true, nil
}

func (s *Service) RunScope(ctx context.Context, id string, scope RunScope) (RunDetail, bool, error) {
	detail, found, err := s.repo.LoadSandboxRunScope(ctx, id, scope)
	if err != nil || !found {
		return detail, found, err
	}
	if repository, ok := s.repo.(TopologyRepository); ok {
		sessionID := runFirstSession(detail.Run, detail.Exchanges)
		if graph, graphFound, graphErr := repository.LoadSandboxSessionTopology(ctx, sessionID); graphErr == nil && graphFound {
			detail.Topology = &graph
		}
	}
	return PrepareRunDetail(detail), true, nil
}

func normalizeRunDetail(detail RunDetail) RunDetail {
	if detail.Exchanges == nil {
		detail.Exchanges = []ToolExchange{}
	}
	if detail.Findings == nil {
		detail.Findings = []Finding{}
	}
	if detail.Entities == nil {
		detail.Entities = []Entity{}
	}
	if detail.Relations == nil {
		detail.Relations = []Relation{}
	}
	return detail
}

func (s *Service) Overview(ctx context.Context, query OverviewQuery) (Overview, error) {
	overview, err := s.repo.SandboxOverview(ctx, query, s.ModelName())
	if err != nil {
		return Overview{}, err
	}
	if overview.RecentRuns == nil {
		overview.RecentRuns = []Run{}
	}
	if overview.RecentFindings == nil {
		overview.RecentFindings = []Finding{}
	}
	if overview.Posture == nil {
		overview.Posture = []PosturePoint{}
	}
	if overview.ByTool == nil {
		overview.ByTool = []CountItem{}
	}
	if overview.ByTerminal == nil {
		overview.ByTerminal = []CountItem{}
	}
	if overview.ByAgent == nil {
		overview.ByAgent = []CountItem{}
	}
	if overview.ByCategory == nil {
		overview.ByCategory = []CountItem{}
	}
	if overview.TerminalOptions == nil {
		overview.TerminalOptions = []string{}
	}
	if overview.AgentOptions == nil {
		overview.AgentOptions = []string{}
	}
	if overview.ToolOptions == nil {
		overview.ToolOptions = []string{}
	}
	if overview.SessionOptions == nil {
		overview.SessionOptions = []string{}
	}
	if overview.DomainOptions == nil {
		overview.DomainOptions = []string{}
	}
	return overview, nil
}

func (s *Service) loadToolExchanges(ctx context.Context, filter ExchangeFilter) ([]ToolExchange, error) {
	if filter.Limit > 0 {
		return s.repo.ToolExchanges(ctx, filter)
	}
	var result []ToolExchange
	for offset := 0; ; offset += sandboxExchangePageSize {
		pageFilter := filter
		pageFilter.Limit = sandboxExchangePageSize
		pageFilter.Offset = offset
		page, err := s.repo.ToolExchanges(ctx, pageFilter)
		if err != nil {
			return nil, err
		}
		result = append(result, page...)
		if len(page) < sandboxExchangePageSize {
			return result, nil
		}
	}
}

func (s *Service) correlatedHuntExchanges(
	ctx context.Context,
	sessionExchanges []ToolExchange,
	now time.Time,
) ([]ToolExchange, error) {
	start := now.Add(-autoSyncWindow)
	end := now.Add(time.Minute)
	byID := make(map[string]ToolExchange, len(sessionExchanges))
	terminals := make([]string, 0, 2)
	domains := make([]string, 0, 2)
	for _, exchange := range sessionExchanges {
		byID[exchange.ID] = exchange
		terminals = appendUnique(terminals, exchange.TerminalID)
		domains = appendUnique(domains, exchange.Domain)
	}
	add := func(values []ToolExchange) {
		for _, exchange := range values {
			byID[exchange.ID] = exchange
		}
	}
	for _, terminalID := range terminals {
		values, err := s.repo.ToolExchanges(ctx, ExchangeFilter{
			Start: start, End: end, TerminalID: terminalID, Limit: DefaultPendingLimit,
		})
		if err != nil {
			return nil, err
		}
		add(values)
	}
	for _, domain := range domains {
		values, err := s.repo.ToolExchanges(ctx, ExchangeFilter{
			Start: start, End: end, Domain: domain, Limit: DefaultPendingLimit,
		})
		if err != nil {
			return nil, err
		}
		add(values)
	}
	result := make([]ToolExchange, 0, len(byID))
	for _, exchange := range byID {
		result = append(result, exchange)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SessionID != result[j].SessionID {
			return result[i].SessionID < result[j].SessionID
		}
		return result[i].Sequence < result[j].Sequence
	})
	return result, nil
}

func exchangeIDList(exchanges []ToolExchange) []string {
	ids := make([]string, 0, len(exchanges))
	for _, exchange := range exchanges {
		ids = append(ids, exchange.ID)
	}
	return ids
}

func correlationScopeKey(exchanges []ToolExchange) string {
	terminals := make([]string, 0, 4)
	domains := make([]string, 0, 4)
	for _, exchange := range exchanges {
		terminals = appendUnique(terminals, exchange.TerminalID)
		domains = appendUnique(domains, exchange.Domain)
	}
	return "terminals=" + strings.Join(terminals, ",") + "|domains=" + strings.Join(domains, ",")
}

func (s *Service) Trigger(ctx context.Context) error {
	s.enqueueAutomatic(ctx)
	return nil
}

func (s *Service) newRun(request RunRequest) (Run, error) {
	now := time.Now().UTC()
	trigger := strings.ToLower(strings.TrimSpace(request.Trigger))
	switch trigger {
	case TriggerRealtime, TriggerThreshold, TriggerManual, TriggerScheduled,
		TriggerHunt, TriggerTrace:
	default:
		trigger = TriggerManual
	}
	if request.End.IsZero() {
		request.End = now
	}
	if request.Start.IsZero() {
		request.Start = request.End.Add(-24 * time.Hour)
	}
	if request.Limit == 0 {
		request.Limit = DefaultPendingLimit
	}
	scopeKind := strings.TrimSpace(request.ScopeKind)
	if scopeKind == "" {
		switch {
		case request.AlertID != "":
			scopeKind = "alert"
		case len(request.SessionIDs) > 0:
			scopeKind = "correlation"
		case len(request.TerminalIDs) > 0:
			scopeKind = "correlation"
		case request.Domain != "":
			scopeKind = "network"
		case request.TerminalID != "":
			scopeKind = "terminal"
		case request.SessionID != "":
			scopeKind = "session"
		case request.AgentType != "":
			scopeKind = "agent"
		default:
			scopeKind = "platform"
		}
	}
	runID := "sandbox-" + now.Format("20060102T150405.000000000") + "-" + shortID(strings.Join([]string{
		request.ScopeValue, request.TerminalID, request.AgentType, request.SessionID,
		request.Domain, request.AlertID, strings.Join(request.SessionIDs, ","),
	}, "\x00"))
	return Run{
		ID: runID, Trigger: trigger, Status: RunStatusQueued,
		ScopeKind: scopeKind, ScopeValue: firstNonEmpty(
			request.ScopeValue, request.AlertID, request.SessionID,
			strings.Join(request.SessionIDs, ","), request.TerminalID,
			request.Domain, request.AgentType,
		),
		RangeStart: request.Start, RangeEnd: request.End,
		ExchangeCount: len(request.ExchangeIDs),
		AnalysisPath:  "model",
		Model:         s.ModelName(), PromptVersion: SandboxPromptVersion,
		TaxonomyVersion: TaxonomyVersion, NormalizationVersion: NormalizationVersion,
		EnforcementStatus: RecommendationOnly, TriggerReason: request.TriggerReason,
		StartedAt: now,
	}, nil
}

func (s *Service) worker() {
	for {
		job, ok := s.nextJob()
		if !ok {
			return
		}
		s.processJob(job)
	}
}

func (s *Service) freshWorker() {
	for {
		select {
		case <-s.done:
			return
		case job := <-s.fresh:
			s.processJob(job)
		}
	}
}

func (s *Service) processJob(job queuedRun) {
	if job.Run.ID == "" {
		s.enqueueAutomatic(context.Background())
		return
	}
	unlock := s.runLocks.Lock(runLockKey(job.Run, job.Request))
	ctx := s.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := s.execute(ctx, job.Run, job.Request)
	unlock()
	if err != nil {
		s.releaseFailedTurnClaim(job)
		log.Printf("sandbox analysis %s: %v", job.Run.ID, err)
	}
}

func (s *Service) queueJob(job queuedRun) bool {
	jobs := s.jobs
	if job.Fresh {
		jobs = s.fresh
	} else if job.Urgent {
		jobs = s.urgent
	}
	select {
	case jobs <- job:
		return true
	default:
		return false
	}
}

func (s *Service) nextJob() (queuedRun, bool) {
	select {
	case <-s.done:
		return queuedRun{}, false
	default:
	}
	select {
	case job := <-s.fresh:
		return job, true
	default:
	}
	select {
	case job := <-s.urgent:
		return job, true
	default:
	}
	select {
	case <-s.done:
		return queuedRun{}, false
	case job := <-s.fresh:
		return job, true
	case job := <-s.urgent:
		return job, true
	case job := <-s.jobs:
		select {
		case fresh := <-s.fresh:
			select {
			case s.jobs <- job:
			default:
			}
			return fresh, true
		default:
		}
		select {
		case urgent := <-s.urgent:
			select {
			case s.jobs <- job:
			default:
			}
			return urgent, true
		default:
			return job, true
		}
	}
}

func (s *Service) releaseFailedTurnClaim(job queuedRun) {
	if s == nil || job.Request.TurnID == "" {
		return
	}
	repository, ok := s.repo.(TurnRepository)
	if !ok {
		return
	}
	if err := repository.ReleaseSandboxTurnClaim(
		context.Background(), job.Request.SessionID, job.Request.TurnID, job.Run.ID,
	); err != nil {
		log.Printf("release failed sandbox turn claim %s: %v", job.Request.TurnID, err)
	}
}

func (s *Service) execute(ctx context.Context, run Run, requests ...RunRequest) (RunDetail, error) {
	ctx, cancelRun := context.WithTimeout(ctx, sandboxRunTimeout)
	defer cancelRun()
	request := RunRequest{Start: run.RangeStart, End: run.RangeEnd, Trigger: run.Trigger}
	if len(requests) > 0 {
		request = requests[0]
	}
	run.Status = RunStatusAnalyzing
	run.StartedAt = time.Now().UTC()
	if err := s.repo.CreateSandboxRun(ctx, run); err != nil {
		return RunDetail{}, err
	}
	sessionID := request.SessionID
	if len(nonEmptyStringValues(request.SessionIDs)) > 0 {
		sessionID = ""
	}
	loadExchanges := func() ([]ToolExchange, error) {
		return s.loadToolExchanges(ctx, ExchangeFilter{
			Start: request.Start, End: request.End, TerminalID: request.TerminalID,
			AgentType: request.AgentType, ToolName: request.ToolName,
			SessionID: sessionID, SessionIDs: append([]string(nil), request.SessionIDs...),
			TerminalIDs: append([]string(nil), request.TerminalIDs...),
			FlowIDs:     append([]string(nil), request.FlowIDs...),
			TurnIDs:     append([]string(nil), request.TurnIDs...), Domain: request.Domain,
			PairStatus: request.PairStatus,
			Query:      request.Query, IDs: request.ExchangeIDs, Limit: request.Limit,
		})
	}
	var exchanges []ToolExchange
	var err error
	if !request.SkipSync && (run.Trigger == TriggerTrace || run.Trigger == TriggerHunt) {
		// Operator-facing follow-ups should use evidence already projected by the
		// automatic sweep. Only fall back to a bounded try-sync when the current
		// scope has no durable exchanges yet.
		exchanges, err = loadExchanges()
		if err == nil && len(exchanges) == 0 {
			if syncer, ok := s.repo.(interface {
				TrySyncToolExchanges(context.Context, time.Time, time.Time) (int, error)
			}); ok {
				_, err = syncer.TrySyncToolExchanges(ctx, request.Start, request.End)
			} else {
				_, err = s.repo.SyncToolExchanges(ctx, request.Start, request.End)
			}
			if err == nil {
				exchanges, err = loadExchanges()
			}
		}
	} else {
		if !request.SkipSync {
			if _, err = s.repo.SyncToolExchanges(ctx, request.Start, request.End); err != nil {
				return s.failRun(ctx, run, err)
			}
		}
		exchanges, err = loadExchanges()
	}
	if err != nil {
		return s.failRun(ctx, run, err)
	}
	if request.ExchangeIDs != nil {
		exchanges = filterRequestedExchanges(exchanges, request.ExchangeIDs)
	}
	if len(exchanges) == 0 {
		run.Status = RunStatusCompleted
		run.Summary = "当前范围内没有可分析的工具调用。"
		run.CompletedAt = time.Now().UTC()
		if err := s.repo.SaveSandboxAnalysis(ctx, run, nil, nil, nil, nil); err != nil {
			return s.failRun(ctx, run, err)
		}
		return RunDetail{Run: run}, nil
	}

	var findings []Finding
	var entities []Entity
	var relations []Relation
	var analyzedIDs []string
	knownEntities := make(map[string]map[string]bool)
	availableExchanges := make([]ToolExchange, 0, len(exchanges))
	risks := make([]string, 0)
	actions := make([]string, 0)
	summaries := make([]string, 0)
	var firstErr error
	continuity := sandboxContinuity{}
	var checkpointHint *TurnCheckpoint
	var manifests []ContextManifest
	authorization := s.loadAuthorizationContext(ctx, request, exchanges)
	memory := s.loadContextMemory(ctx, request, exchanges)
	topology := s.loadSessionTopology(ctx, runFirstSession(run, exchanges))
	if len(topology.CoveredExchangeIDs) > 0 {
		// The persisted graph is the canonical cross-turn state. Keep only the
		// latest semantic checkpoint and explicitly selected risk evidence.
		memory.Segments = nil
		if len(memory.Checkpoints) > 2 {
			memory.Checkpoints = memory.Checkpoints[:2]
		}
	}
	counter := AnalyzerTokenCounter(s.analyzer)
	work := sandboxAnalysisBatches(exchanges)
	if result, ok := deterministicFastPathResult(exchanges, memory); ok {
		run.AnalysisPath = "rule_fast_path"
		risks = append(risks, result.RiskLevel)
		actions = append(actions, result.Action)
		summaries = append(summaries, result.Summary)
		for _, exchange := range exchanges {
			analyzedIDs = append(analyzedIDs, exchange.ID)
		}
		work = nil
	} else {
		run.AnalysisPath = "model"
	}
	for len(work) > 0 {
		batch := work[0]
		work = work[1:]
		if ctx.Err() != nil {
			firstErr = ctx.Err()
			break
		}
		var result ModelResult
		var batchErr error
		for attempt := 0; attempt < sandboxBatchAttempts; attempt++ {
			batchCtx, cancelBatch := context.WithTimeout(ctx, sandboxBatchTimeout)
			compiled := CompileSandboxContext(ContextCompileInput{
				RunID: run.ID, SessionID: runFirstSession(run, batch),
				TurnID: runFirstTurn(batch), Model: run.Model,
				Current: batch, PreviousSummary: continuity.Render(),
				Memory: memory, Authorization: authorization,
				InputBudget: sandboxInputBudget(run.Trigger),
			}, counter)
			projected := ProjectSessionTopology(topology, batch)
			projected.ParentRevision = projected.Revision
			projected.Revision++
			topologyContext, selectionReasons := SelectSessionTopologyContext(
				projected, batch, 24, 48,
			)
			topologyTokens := counter.CountTokens(string(EncodeSessionTopologyForModel(topologyContext)))
			compiled.Manifest.EstimatedInputTokens += topologyTokens
			if compiled.Manifest.RawInputTokens < compiled.Manifest.EstimatedInputTokens {
				compiled.Manifest.RawInputTokens = compiled.Manifest.EstimatedInputTokens
			}
			if topologyTokens > compiled.Manifest.InputBudgetTokens/3 {
				compiled.Manifest.OmittedReasons = append(
					compiled.Manifest.OmittedReasons,
					"topology_context_used_more_than_one_third_of_budget",
				)
			}
			compiled.Manifest.TopologyRevision = topologyContext.Revision
			for _, node := range topologyContext.Nodes {
				compiled.Manifest.TopologyNodeIDs = append(
					compiled.Manifest.TopologyNodeIDs, node.ID,
				)
			}
			for _, edge := range topologyContext.Edges {
				compiled.Manifest.TopologyEdgeIDs = append(
					compiled.Manifest.TopologyEdgeIDs, edge.ID,
				)
			}
			compiled.Manifest.TopologySelectionReasons = append(
				compiled.Manifest.TopologySelectionReasons, selectionReasons...,
			)
			compiled.Manifest.FixedPrefixHash = shortHash(strings.Join([]string{
				SandboxPromptVersion, TaxonomyVersion, NormalizationVersion,
				run.Model,
			}, "\x00"))
			compiled.Manifest.DynamicSuffixHash = shortHash(strings.Join(append(
				append([]string(nil), exchangeIDList(batch)...),
				compiled.Manifest.TopologyNodeIDs...,
			), "\x00"))
			manifests = append(manifests, compiled.Manifest)
			result, batchErr = s.analyzer.AnalyzeToolExchanges(batchCtx, ModelRequest{
				RunID: run.ID, Scope: scopeDescription(run), Mode: analysisMode(run), Exchanges: batch,
				PreviousSummary: compiled.PreviousSummary, Authorization: authorization,
				Memory: &compiled.Memory, ContextManifest: compiled.Manifest,
				Topology:        &topologyContext,
				TaxonomyVersion: TaxonomyVersion, NormalizationVer: NormalizationVersion,
			})
			cancelBatch()
			if batchErr == nil || ctx.Err() != nil {
				break
			}
			if errors.Is(batchErr, ErrInvalidModelOutput) && len(batch) > 1 {
				break
			}
		}
		if batchErr != nil {
			if errors.Is(batchErr, ErrInvalidModelOutput) && len(batch) > 1 {
				work = append(splitSandboxRecoveryBatch(batch), work...)
				continue
			}
			if firstErr == nil {
				firstErr = batchErr
			}
			if ctx.Err() != nil {
				firstErr = ctx.Err()
				break
			}
			continue
		}
		if result.Checkpoint != nil {
			checkpointHint = result.Checkpoint
		}
		run.ModelCallCount += max(1, result.ModelCallCount)
		run.PromptTokens += result.PromptTokens
		run.CompletionTokens += result.CompletionTokens
		run.CachedTokens += result.CachedTokens
		run.TotalTokens += result.TotalTokens
		risks = append(risks, result.RiskLevel)
		actions = append(actions, result.Action)
		if strings.TrimSpace(result.Summary) != "" {
			summaries = append(summaries, strings.TrimSpace(result.Summary))
		}
		batchFindings := findingsFromModelWithContext(run, batch, availableExchanges, result)
		batchEntities := entitiesFromModel(run, batch, result)
		mergeSandboxEntityKeys(knownEntities, batchEntities)
		availableExchanges = append(availableExchanges, batch...)
		batchRelations := relationsFromModelWithContext(run, availableExchanges, result, knownEntities)
		findings = append(findings, batchFindings...)
		entities = append(entities, batchEntities...)
		relations = append(relations, batchRelations...)
		continuity.Append(result, batchFindings, batchEntities, batchRelations)
		topology = MergeSessionTopology(
			topology, run, batch, batchEntities, batchRelations, batchFindings,
		)
		if repository, ok := s.repo.(TopologyRepository); ok {
			if err := repository.SaveSandboxSessionTopology(ctx, topology); err != nil {
				return RunDetail{}, fmt.Errorf("save sandbox session topology: %w", err)
			}
		}
		for _, exchange := range batch {
			analyzedIDs = append(analyzedIDs, exchange.ID)
		}
	}
	run.ExchangeCount = len(exchanges)
	run.AnalyzedCount = len(analyzedIDs)
	findings = mergeRuleFindings(findings, deterministicRiskFindings(run, exchanges))
	findings = dedupeFindings(findings)
	run.FindingCount = len(findings)
	verdict := DeriveEffectiveVerdict(findings, risks, actions)
	run.RiskLevel = verdict.Risk
	run.Action = verdict.Action
	run.Categories = verdict.Categories
	run.VerdictConflict = verdict.Conflict
	run.TaxonomyVersion = TaxonomyVersion
	run.NormalizationVersion = NormalizationVersion
	run.EnforcementStatus = RecommendationOnly
	run.Summary = strings.Join(summaries, "\n")
	run.CompletedAt = time.Now().UTC()
	if firstErr != nil {
		if len(analyzedIDs) == 0 {
			return s.failRun(ctx, run, firstErr)
		}
		run.Status = RunStatusPartial
		run.Error = firstErr.Error()
	} else if hasIncompleteExchanges(exchanges) {
		run.Status = RunStatusPartial
		run.Error = "one or more tool results are unavailable or unpaired"
	} else {
		run.Status = RunStatusCompleted
	}
	entities = dedupeEntities(entities)
	relations = dedupeRelations(relations)
	if err := s.repo.SaveSandboxAnalysis(ctx, run, findings, entities, relations, analyzedIDs); err != nil {
		if _, failErr := s.failRun(ctx, run, err); failErr != nil {
			return RunDetail{}, fmt.Errorf("save sandbox analysis: %w; mark run failed: %v", err, failErr)
		}
		return RunDetail{}, err
	}
	if len(topologyMissingExchangeIDs(topology, exchanges)) > 0 {
		topology = MergeSessionTopology(topology, run, exchanges, nil, nil, findings)
	}
	if repository, ok := s.repo.(TopologyRepository); ok && len(topology.CoveredExchangeIDs) > 0 {
		if err := repository.SaveSandboxSessionTopology(ctx, topology); err != nil {
			return RunDetail{}, fmt.Errorf("save sandbox session topology: %w", err)
		}
	}
	s.saveContextMemory(ctx, run, exchanges, findings, entities, relations, checkpointHint, manifests)
	return RunDetail{
		Run: run, Exchanges: exchanges, Findings: findings,
		Entities: entities, Relations: relations, Topology: &topology,
	}, nil
}

func runFirstSession(run Run, exchanges []ToolExchange) string {
	if len(exchanges) > 0 {
		return exchanges[0].SessionID
	}
	return firstNonEmpty(run.ScopeValue)
}

func runFirstTurn(exchanges []ToolExchange) string {
	if len(exchanges) > 0 {
		return exchanges[0].TurnID
	}
	return ""
}

func hasIncompleteExchanges(exchanges []ToolExchange) bool {
	for _, exchange := range exchanges {
		if exchange.PairStatus != "paired" ||
			exchange.TransportStatus == "missing" ||
			exchange.TransportStatus == "unavailable" ||
			exchange.AnalysisCoverage == "partial" ||
			exchange.AnalysisCoverage == "unavailable" {
			return true
		}
	}
	return false
}

func (s *Service) failRun(ctx context.Context, run Run, cause error) (RunDetail, error) {
	run.Status = RunStatusError
	run.Error = cause.Error()
	run.CompletedAt = time.Now().UTC()
	finalizeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.repo.SaveSandboxAnalysis(finalizeCtx, run, nil, nil, nil, nil); err != nil {
		return RunDetail{}, err
	}
	return RunDetail{Run: run}, cause
}

func (s *Service) automaticLoop(ctx context.Context) {
	s.enqueueAutomatic(ctx)
	ticker := time.NewTicker(autoSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case <-ticker.C:
			s.enqueueAutomatic(ctx)
		}
	}
}

func (s *Service) automaticSyncLoop(ctx context.Context) {
	if err := s.syncAutomaticExchanges(ctx, time.Now().UTC()); err != nil {
		log.Printf("sync sandbox exchange discovery: %v", err)
	}
	ticker := time.NewTicker(autoSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case now := <-ticker.C:
			if err := s.syncAutomaticExchanges(ctx, now.UTC()); err != nil {
				log.Printf("sync sandbox exchange discovery: %v", err)
			}
		}
	}
}

func (s *Service) enqueueAutomatic(ctx context.Context) {
	if !s.autoBusy.CompareAndSwap(false, true) {
		return
	}
	enqueued := 0
	defer s.autoBusy.Store(false)
	now := time.Now().UTC()
	if err := ctx.Err(); err != nil {
		return
	}
	if recoverer, ok := s.repo.(interface {
		RecoverStaleSandboxRuns(context.Context, time.Time) (int, error)
	}); ok {
		recovered, err := recoverer.RecoverStaleSandboxRuns(ctx, now.Add(-sandboxRunTimeout))
		if err != nil {
			log.Printf("recover stale sandbox runs: %v", err)
		} else if recovered > 0 {
			log.Printf("recovered %d stale sandbox runs", recovered)
		}
	}
	if count := s.enqueueReadyTurns(ctx, now); count > 0 {
		enqueued += count
		return
	}
	if backfiller, ok := s.repo.(interface {
		BackfillMissingSandboxCheckpoints(context.Context) error
	}); ok {
		backfillCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := backfiller.BackfillMissingSandboxCheckpoints(backfillCtx); err != nil {
			log.Printf("sandbox checkpoint backfill: %v", err)
		}
		cancel()
	}
	if count := s.enqueueReadyTurns(ctx, now); count > 0 {
		enqueued += count
		return
	}
	recentExchanges, err := s.repo.ToolExchanges(ctx, ExchangeFilter{
		Start: now.Add(-autoSyncWindow), End: now.Add(time.Minute),
		Limit: DefaultPendingLimit,
	})
	if err != nil || len(recentExchanges) == 0 {
		return
	}
	// Repositories with structured Turn state are authoritative. The legacy
	// exchange fallback below is only for repositories that cannot persist or
	// atomically claim Assistant Turns; using it after a Turn has already been
	// analyzed would create a second run when an exchange fingerprint changes.
	if _, ok := s.repo.(TurnRepository); ok {
		return
	}
	if s.hasCollectingTurns(ctx, now) {
		return
	}
	turns := make(map[string][]ToolExchange)
	order := make([]string, 0)
	for _, exchange := range recentExchanges {
		if _, ok := turns[exchange.TurnID]; !ok {
			order = append(order, exchange.TurnID)
		}
		turns[exchange.TurnID] = append(turns[exchange.TurnID], exchange)
	}
	for _, turnID := range order {
		batch := turns[turnID]
		if !turnReady(batch) {
			continue
		}
		trigger := TriggerRealtime
		if len(batch) >= DefaultThreshold {
			trigger = TriggerThreshold
		}
		if len(batch) > DefaultBatchSize {
			batch = batch[:DefaultBatchSize]
		}
		ids := make([]string, 0, len(batch))
		for _, exchange := range batch {
			ids = append(ids, exchange.ID)
		}
		request := RunRequest{
			Trigger: trigger, Start: now.Add(-autoSyncWindow), End: now.Add(time.Minute),
			ScopeKind: "turn", ScopeValue: turnID, SessionID: batch[0].SessionID,
			ExchangeIDs: ids, Limit: len(ids), SkipSync: true,
		}
		run, err := s.newRun(request)
		if err != nil {
			return
		}
		run.DedupeKey = automaticDedupeKey(run.Trigger, turnID, batch, s.ModelName())
		_, claimed, err := s.repo.ClaimSandboxRun(ctx, run)
		if err != nil {
			return
		}
		if !claimed {
			continue
		}
		if s.queueJob(queuedRun{Run: run, Request: request, Urgent: len(batch) <= 4}) {
			enqueued++
			return
		}
		run.Status = RunStatusError
		run.Error = "sandbox analysis queue is full"
		run.CompletedAt = time.Now().UTC()
		_ = s.repo.SaveSandboxAnalysis(ctx, run, nil, nil, nil, nil)
		return
	}
}

func (s *Service) hasCollectingTurns(ctx context.Context, now time.Time) bool {
	repository, ok := s.repo.(TurnRepository)
	if !ok {
		return false
	}
	turns, err := repository.SandboxTurns(ctx, TurnFilter{
		End:      now.Add(time.Minute),
		Statuses: []TurnStatus{TurnCollecting}, Limit: 1,
	})
	return err == nil && len(turns) > 0
}

func (s *Service) enqueueReadyTurns(ctx context.Context, now time.Time) int {
	repository, ok := s.repo.(TurnRepository)
	if !ok {
		return 0
	}
	queued := len(s.jobs) + len(s.urgent) + len(s.fresh)
	if queued >= cap(s.jobs)+cap(s.urgent)+cap(s.fresh) {
		return 0
	}
	// Claim a bounded look-ahead window even while every worker is busy. Recent
	// Turns use the high-priority lane and remain visible as soon as they are
	// claimable; the normal lane is deliberately smaller to avoid stale backlog.
	capacity := min(
		automaticPendingLimit,
		cap(s.jobs)+cap(s.urgent)+cap(s.fresh)-queued,
	)
	limit := capacity
	if limit <= 0 {
		return 0
	}
	turnFilter := TurnFilter{
		Start: now.Add(-autoScheduleLookback), End: now.Add(time.Minute),
		Statuses:      []TurnStatus{TurnReady, TurnIncomplete},
		UncoveredOnly: true, AutoEligibleOnly: true,
		MaxRunCount: maxAutomaticTurnAttempts, Limit: automaticScanLimit,
	}
	recentTurns, err := repository.SandboxTurns(ctx, turnFilter)
	if err != nil {
		log.Printf("list ready sandbox turns: %v", err)
		return 0
	}
	turnFilter.OldestFirst = true
	backlogTurns, err := repository.SandboxTurns(ctx, turnFilter)
	if err != nil {
		log.Printf("list oldest ready sandbox turns: %v", err)
		return 0
	}
	// Scan both the newest and oldest bounded windows so high live traffic
	// cannot indefinitely push timeout-eligible Turns out of a recent-first
	// page. Deduplication keeps each Turn to one atomic claim attempt.
	turns := mergeTurnScans(backlogTurns, recentTurns)
	skippedNoActive := 0
	skippedBusy := 0
	skippedAttempts := 0
	skippedQueue := 0
	enqueued := 0
	defer func() {
		if len(turns) == 0 {
			return
		}
		log.Printf(
			"sandbox scheduler scan capacity=%d limit=%d candidates=%d enqueued=%d no_active=%d busy=%d attempts=%d queue=%d",
			capacity, limit, len(turns), enqueued, skippedNoActive, skippedBusy,
			skippedAttempts, skippedQueue,
		)
	}()
	mergedSessions := make(map[string]bool)
	count, sessions := s.enqueueMergedBacklog(ctx, now, turns, limit)
	for sessionID := range sessions {
		mergedSessions[sessionID] = true
	}
	if count > 0 {
		enqueued += count
		if enqueued >= limit {
			return enqueued
		}
	}
	for _, turn := range turns {
		if turn.RunID != "" || mergedSessions[turn.SessionID] {
			continue
		}
		if turn.RunCount >= maxAutomaticTurnAttempts {
			skippedAttempts++
			continue
		}
		exchanges, loadErr := s.loadToolExchanges(ctx, ExchangeFilter{
			End:       now.Add(time.Minute),
			SessionID: turn.SessionID, TurnIDs: []string{turn.TurnID},
			UncoveredOnly: true, Limit: DefaultBatchSize,
		})
		if loadErr != nil {
			log.Printf("load sandbox turn %s/%s exchanges: %v", turn.SessionID, turn.TurnID, loadErr)
			continue
		}
		if len(exchanges) == 0 {
			skippedNoActive++
			continue
		}
		fresh := turn.LastSeenAt.After(now.Add(-time.Minute)) && len(exchanges) <= DefaultBatchSize
		urgent := !fresh && (turn.LastSeenAt.After(now.Add(-5*time.Minute)) || len(exchanges) <= 4)
		if fresh && len(s.fresh) >= cap(s.fresh) {
			skippedQueue++
			continue
		}
		if urgent && len(s.urgent) >= cap(s.urgent) {
			skippedQueue++
			continue
		}
		if !fresh && !urgent && len(s.jobs) >= automaticQueueDepth {
			skippedQueue++
			continue
		}
		trigger := TriggerRealtime
		if len(exchanges) >= DefaultThreshold {
			trigger = TriggerThreshold
		}
		reason := "assistant_turn_ready"
		request := RunRequest{
			Trigger: trigger, End: now.Add(time.Minute),
			ScopeKind: "turn", ScopeValue: turn.TurnID, SessionID: turn.SessionID,
			TurnID: turn.TurnID, TurnIDs: []string{turn.TurnID},
			ExchangeIDs: exchangeIDList(exchanges), Limit: len(exchanges),
			LockKey: "turn:" + turn.TurnID, SkipSync: true,
		}
		run, runErr := s.newRun(request)
		if runErr != nil {
			log.Printf("construct sandbox run for %s/%s: %v", turn.SessionID, turn.TurnID, runErr)
			continue
		}
		run.TriggerReason = reason
		if turn.ExchangeCount > len(exchanges) {
			run.TriggerReason = "assistant_turn_chunk"
		}
		run.DedupeKey = automaticDedupeKeyWithAttempt(
			trigger, turn.TurnID, exchanges, s.ModelName(), turn.RunCount+1,
		)
		if claimed, claimErr := repository.ClaimSandboxTurn(ctx, turn.SessionID, turn.TurnID, run.ID); claimErr != nil {
			log.Printf("claim sandbox turn %s/%s: %v", turn.SessionID, turn.TurnID, claimErr)
			continue
		} else if !claimed {
			skippedBusy++
			continue
		}
		claimedRun, claimed, claimErr := s.repo.ClaimSandboxRun(ctx, run)
		if claimErr != nil {
			log.Printf("claim sandbox run %s for turn %s/%s: %v", run.ID, turn.SessionID, turn.TurnID, claimErr)
			_ = repository.ReleaseSandboxTurnClaim(ctx, turn.SessionID, turn.TurnID, run.ID)
			continue
		}
		if !claimed {
			log.Printf("sandbox scheduler skipped %s/%s: run deduplicated by %s", turn.SessionID, turn.TurnID, claimedRun.ID)
			_ = repository.ReleaseSandboxTurnClaim(ctx, turn.SessionID, turn.TurnID, run.ID)
			continue
		}
		run = claimedRun
		if s.queueJob(queuedRun{Run: run, Request: request, Urgent: urgent, Fresh: fresh}) {
			enqueued++
			if enqueued >= limit {
				return enqueued
			}
			continue
		}
		run.Status = RunStatusError
		run.Error = "sandbox analysis queue is full"
		run.CompletedAt = time.Now().UTC()
		_ = s.repo.SaveSandboxAnalysis(context.Background(), run, nil, nil, nil, nil)
		_ = repository.ReleaseSandboxTurnClaim(ctx, turn.SessionID, turn.TurnID, run.ID)
		return enqueued
	}
	return enqueued
}

func mergeTurnScans(scans ...[]TurnState) []TurnState {
	seen := make(map[string]bool)
	result := make([]TurnState, 0)
	for _, scan := range scans {
		for _, turn := range scan {
			key := turn.SessionID + "\x00" + turn.TurnID
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, turn)
		}
	}
	return result
}

func (s *Service) enqueueMergedBacklog(
	ctx context.Context,
	now time.Time,
	turns []TurnState,
	limit int,
) (int, map[string]bool) {
	repository, ok := s.repo.(TurnRepository)
	mergedSessions := make(map[string]bool)
	if !ok || len(turns) < backlogMergeMinCandidates || limit <= 0 {
		return 0, mergedSessions
	}
	groups := make(map[string][]TurnState)
	order := make([]string, 0)
	for _, turn := range turns {
		if turn.Status != TurnReady && turn.Status != TurnIncomplete {
			continue
		}
		if _, exists := groups[turn.SessionID]; !exists {
			order = append(order, turn.SessionID)
		}
		groups[turn.SessionID] = append(groups[turn.SessionID], turn)
	}
	sort.SliceStable(order, func(i, j int) bool {
		return earliestTurnSeen(groups[order[i]]).Before(earliestTurnSeen(groups[order[j]]))
	})
	enqueued := 0
	for _, sessionID := range order {
		group := groups[sessionID]
		// The two-minute timeout starts with the oldest ready Turn. A session
		// may run early only when at least ten ready Turns arrived in the
		// current two-minute window; otherwise its whole backlog runs at timeout.
		cutoff := now.Add(-backlogCompactDebounce)
		sort.SliceStable(group, func(i, j int) bool {
			return group[i].FirstSeenAt.Before(group[j].FirstSeenAt)
		})
		recentTurns := make([]TurnState, 0, len(group))
		for _, turn := range group {
			if turn.LastSeenAt.After(cutoff) {
				recentTurns = append(recentTurns, turn)
			}
		}
		earlyMerge := len(recentTurns) >= backlogMergeMinTurns
		sessionTimedOut := !group[0].FirstSeenAt.After(cutoff)
		candidates := group
		minimumTurns := 1
		triggerReason := backlogMergeTimeoutReason
		switch {
		case sessionTimedOut:
			// The oldest Turn has reached the fixed timeout; merge every Turn
			// currently in this session backlog, including newer arrivals.
		case earlyMerge:
			triggerReason = backlogMergeEarlyReason
			minimumTurns = backlogMergeMinTurns
		default:
			// The deferred marker prevents the normal per-turn path from
			// bypassing the two-minute admission window in this pass.
			mergedSessions[sessionID] = true
			continue
		}
		selected := make([]TurnState, 0, backlogMergeMaxTurns)
		exchangeBudget := 0
		for _, turn := range candidates {
			if len(selected) >= backlogMergeMaxTurns {
				break
			}
			if turn.ExchangeCount <= 0 {
				continue
			}
			if exchangeBudget+turn.ExchangeCount > backlogMergeMaxExchanges {
				// Preserve Turn order. Skipping an older oversized Turn would
				// leave it blocking every following Turn in the same session,
				// while creating a merged run for the later Turns would fail
				// their atomic per-session claims.
				break
			}
			selected = append(selected, turn)
			exchangeBudget += turn.ExchangeCount
		}
		if len(selected) < minimumTurns {
			if earlyMerge || !sessionTimedOut {
				mergedSessions[sessionID] = true
			}
			continue
		}
		turnIDs := make([]string, 0, len(selected))
		start := selected[0].FirstSeenAt
		end := selected[0].LastSeenAt
		for _, turn := range selected {
			turnIDs = append(turnIDs, turn.TurnID)
			if turn.FirstSeenAt.Before(start) {
				start = turn.FirstSeenAt
			}
			if turn.LastSeenAt.After(end) {
				end = turn.LastSeenAt
			}
		}
		request := RunRequest{
			Trigger: TriggerThreshold, ScopeKind: "session", ScopeValue: sessionID,
			SessionID: sessionID, TurnIDs: turnIDs,
			Start: start, End: end.Add(time.Minute), Limit: -1,
			LockKey: "session:" + sessionID, SkipSync: true,
		}
		run, runErr := s.newRun(request)
		if runErr != nil {
			log.Printf("construct merged sandbox backlog for session=%s: %v", sessionID, runErr)
			continue
		}
		run.TriggerReason = triggerReason
		claimedTurns, claimErr := claimMergedTurns(ctx, repository, sessionID, run.ID, selected)
		if claimErr != nil {
			log.Printf("claim merged sandbox turns for session=%s: %v", sessionID, claimErr)
			continue
		}
		if len(claimedTurns) < minimumTurns {
			for _, turn := range claimedTurns {
				_ = repository.ReleaseSandboxTurnClaim(ctx, sessionID, turn.TurnID, run.ID)
			}
			continue
		}
		claimedTurnIDs := make([]string, 0, len(claimedTurns))
		for _, turn := range claimedTurns {
			claimedTurnIDs = append(claimedTurnIDs, turn.TurnID)
		}
		request.TurnIDs = claimedTurnIDs
		exchanges, loadErr := s.loadToolExchanges(ctx, ExchangeFilter{
			End: now.Add(time.Minute), SessionID: sessionID, TurnIDs: claimedTurnIDs,
			UncoveredOnly: true, Limit: backlogMergeMaxExchanges,
		})
		if loadErr != nil || len(exchanges) == 0 {
			for _, turn := range claimedTurns {
				_ = repository.ReleaseSandboxTurnClaim(ctx, sessionID, turn.TurnID, run.ID)
			}
			if loadErr != nil {
				log.Printf("load merged sandbox backlog for session=%s: %v", sessionID, loadErr)
			}
			continue
		}
		request.ExchangeIDs = exchangeIDList(exchanges)
		request.Limit = len(exchanges)
		run.DedupeKey = automaticDedupeKeyWithAttempt(
			"session_backlog", strings.Join(claimedTurnIDs, "\x00"),
			exchanges, s.ModelName(), 1,
		)
		claimedRun, claimed, claimErr := s.repo.ClaimSandboxRun(ctx, run)
		if claimErr != nil || !claimed {
			for _, turn := range claimedTurns {
				_ = repository.ReleaseSandboxTurnClaim(ctx, sessionID, turn.TurnID, run.ID)
			}
			if claimErr != nil {
				log.Printf("claim merged sandbox run for session=%s: %v", sessionID, claimErr)
			}
			continue
		}
		if !s.queueJob(queuedRun{Run: claimedRun, Request: request}) {
			claimedRun.Status = RunStatusError
			claimedRun.Error = "sandbox analysis queue is full"
			claimedRun.CompletedAt = time.Now().UTC()
			_ = s.repo.SaveSandboxAnalysis(context.Background(), claimedRun, nil, nil, nil, nil)
			for _, turn := range claimedTurns {
				_ = repository.ReleaseSandboxTurnClaim(context.Background(), sessionID, turn.TurnID, run.ID)
			}
			return enqueued, mergedSessions
		}
		enqueued++
		mergedSessions[sessionID] = true
		if enqueued >= limit {
			return enqueued, mergedSessions
		}
	}
	return enqueued, mergedSessions
}

type turnBatchClaimer interface {
	ClaimSandboxTurns(context.Context, string, string, []string) ([]string, error)
}

func claimMergedTurns(
	ctx context.Context,
	repository TurnRepository,
	sessionID, runID string,
	selected []TurnState,
) ([]TurnState, error) {
	if batch, ok := repository.(turnBatchClaimer); ok {
		ids := make([]string, 0, len(selected))
		for _, turn := range selected {
			ids = append(ids, turn.TurnID)
		}
		claimedIDs, err := batch.ClaimSandboxTurns(ctx, sessionID, runID, ids)
		if err != nil {
			return nil, err
		}
		claimed := make(map[string]bool, len(claimedIDs))
		for _, id := range claimedIDs {
			claimed[id] = true
		}
		result := make([]TurnState, 0, len(claimedIDs))
		for _, turn := range selected {
			if claimed[turn.TurnID] {
				result = append(result, turn)
			}
		}
		return result, nil
	}
	claimedTurns := make([]TurnState, 0, len(selected))
	for _, turn := range selected {
		claimed, err := repository.ClaimSandboxTurn(ctx, sessionID, turn.TurnID, runID)
		if err != nil {
			return nil, err
		}
		if claimed {
			claimedTurns = append(claimedTurns, turn)
		}
	}
	return claimedTurns, nil
}

func earliestTurnSeen(turns []TurnState) time.Time {
	if len(turns) == 0 {
		return time.Time{}
	}
	oldest := turns[0].FirstSeenAt
	for _, turn := range turns[1:] {
		if turn.FirstSeenAt.Before(oldest) {
			oldest = turn.FirstSeenAt
		}
	}
	return oldest
}

func (s *Service) syncAutomaticExchanges(ctx context.Context, now time.Time) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if !s.lastSync.IsZero() && now.Sub(s.lastSync) < autoSyncInterval {
		return nil
	}
	// A process restart should not synchronously replay 24 hours of message
	// history before the first live Turn can be scheduled. Existing exchanges,
	// Turns and trigger outbox rows are already durable; bootstrap only the
	// same recent window used for automatic Turn discovery.
	start := now.Add(-autoTurnLookback)
	if !s.lastSync.IsZero() {
		start = s.lastSync.Add(-2 * time.Minute)
	}
	if _, err := s.repo.SyncToolExchanges(ctx, start, now); err != nil {
		return err
	}
	if reconciler, ok := s.repo.(interface {
		ReconcileCoveredSandboxTriggerOutbox(context.Context) (int64, error)
	}); ok {
		reconciled, err := reconciler.ReconcileCoveredSandboxTriggerOutbox(ctx)
		if err != nil {
			log.Printf("reconcile covered sandbox trigger outbox: %v", err)
		} else if reconciled > 0 {
			log.Printf("reconciled %d covered sandbox trigger events", reconciled)
		}
	}
	s.lastSync = time.Now().UTC()
	return nil
}

func (s *Service) huntCooldownReady(sessionID string, now time.Time) bool {
	s.huntMu.Lock()
	defer s.huntMu.Unlock()
	last := s.lastHunt[sessionID]
	return last.IsZero() || now.Sub(last) >= huntCooldown
}

func (s *Service) markHunt(sessionID string, now time.Time) {
	s.huntMu.Lock()
	s.lastHunt[sessionID] = now
	s.huntMu.Unlock()
}

func automaticDedupeKey(mode, scope string, exchanges []ToolExchange, model string) string {
	return automaticDedupeKeyWithAttempt(mode, scope, exchanges, model, 0)
}

func automaticDedupeKeyWithAttempt(
	mode, scope string,
	exchanges []ToolExchange,
	model string,
	attempt int,
) string {
	fingerprints := make([]string, 0, len(exchanges))
	for _, exchange := range exchanges {
		fingerprints = append(fingerprints, exchange.ID+":"+exchange.Fingerprint)
	}
	sort.Strings(fingerprints)
	parts := []string{mode, scope, model, SandboxPromptVersion}
	if attempt > 0 {
		parts = append(parts, strconv.Itoa(attempt))
	}
	sum := sha256.Sum256([]byte(strings.Join(append(parts, fingerprints...), "\x00")))
	return mode + "-analysis:" + hex.EncodeToString(sum[:])
}

func sessionHuntReady(exchanges []ToolExchange, now time.Time) bool {
	if len(exchanges) > DefaultHuntThreshold {
		return true
	}
	var latest time.Time
	for _, exchange := range exchanges {
		if exchange.LastSeenAt.After(latest) {
			latest = exchange.LastSeenAt
		}
	}
	return !latest.IsZero() && now.Sub(latest) >= DefaultStaleAfter
}

func turnReady(exchanges []ToolExchange) bool {
	if len(exchanges) == 0 {
		return false
	}
	for _, exchange := range exchanges {
		if exchange.PairStatus != "paired" {
			return false
		}
	}
	return true
}

func splitSandboxRecoveryBatch(exchanges []ToolExchange) [][]ToolExchange {
	if len(exchanges) <= 1 {
		return nil
	}
	middle := (len(exchanges) + 1) / 2
	return [][]ToolExchange{exchanges[:middle], exchanges[middle:]}
}

func sandboxAnalysisBatches(exchanges []ToolExchange) [][]ToolExchange {
	batches := make([][]ToolExchange, 0, (len(exchanges)+DefaultBatchSize-1)/DefaultBatchSize)
	var current []ToolExchange
	currentCost := 0
	for _, exchange := range exchanges {
		cost := sandboxExchangeInputCost(exchange)
		if len(current) > 0 && (len(current) >= DefaultBatchSize ||
			currentCost+cost > sandboxExchangeInputBudget) {
			batches = append(batches, current)
			current = nil
			currentCost = 0
		}
		current = append(current, exchange)
		currentCost += cost
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches
}

func sandboxExchangeInputCost(exchange ToolExchange) int {
	const fixedFieldsBudget = 400
	return fixedFieldsBudget +
		jsonFieldRuneCost(exchange.Arguments, 10_000) +
		jsonFieldRuneCost(exchange.Result, 10_000) +
		boundedRuneCount(exchange.Context, 5_000)
}

func jsonFieldRuneCost(value string, limit int) int {
	runes := []rune(value)
	if len(runes) > limit {
		value = string(runes[:limit])
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return boundedRuneCount(value, limit)
	}
	return utf8.RuneCount(encoded)
}

func boundedRuneCount(value string, limit int) int {
	runes := []rune(value)
	if len(runes) > limit {
		return limit
	}
	return len(runes)
}

func findingsFromModel(run Run, exchanges []ToolExchange, result ModelResult) []Finding {
	return findingsFromModelWithContext(run, exchanges, nil, result)
}

func findingsFromModelWithContext(
	run Run,
	exchanges []ToolExchange,
	priorExchanges []ToolExchange,
	result ModelResult,
) []Finding {
	byID := make(map[string]ToolExchange, len(exchanges))
	for _, exchange := range exchanges {
		byID[exchange.ID] = exchange
	}
	available := make(map[string]ToolExchange, len(priorExchanges)+len(exchanges))
	for _, exchange := range priorExchanges {
		available[exchange.ID] = exchange
	}
	for _, exchange := range exchanges {
		available[exchange.ID] = exchange
	}
	var findings []Finding
	hadValidStructuredFinding := false
	for _, finding := range result.Findings {
		ids := make([]string, 0, len(finding.ExchangeIDs))
		seenIDs := make(map[string]bool, len(finding.ExchangeIDs))
		hadCitations := false
		for _, id := range finding.ExchangeIDs {
			id = strings.TrimSpace(id)
			if id != "" {
				hadCitations = true
			}
			if _, ok := available[id]; !ok || seenIDs[id] {
				continue
			}
			seenIDs[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			if hadCitations {
				// A model citation that resolves to neither the current batch nor
				// established run evidence is unsafe to attribute to arbitrary
				// exchanges. Drop it instead of manufacturing evidence.
				continue
			}
			for _, exchange := range exchanges {
				ids = append(ids, exchange.ID)
			}
		}
		if len(ids) == 0 || len(exchanges) == 0 {
			continue
		}
		primary := exchanges[0]
		for _, id := range ids {
			if exchange, ok := available[id]; ok {
				primary = exchange
				break
			}
		}
		evidenceOrigin := firstNonEmpty(finding.EvidenceOrigin, finding.AttackEntry)
		findingSignature := strings.Join([]string{
			strings.Join(ids, "|"), finding.Intent, finding.Impact, finding.Harm,
			finding.Hypothesis, evidenceOrigin, fmt.Sprint(finding.Confidence),
			finding.RiskLevel, finding.Action,
			strings.Join(finding.Categories, "|"),
			strings.Join(finding.Evidence, "|"),
		}, "\x00")
		riskLevel := normalizeRisk(firstNonEmpty(finding.RiskLevel, result.RiskLevel))
		action := normalizeAction(firstNonEmpty(finding.Action, result.Action))
		if (riskLevel == "medium" || riskLevel == "high") && action == "allow" {
			action = "review"
		}
		hadValidStructuredFinding = true
		findings = append(findings, Finding{
			ID:    fmt.Sprintf("%s-finding-%s", run.ID, shortID(findingSignature)),
			RunID: run.ID, ExchangeID: primary.ID, ExchangeIDs: ids,
			ExchangeFingerprint: primary.Fingerprint,
			SessionID:           primary.SessionID, TerminalID: primary.TerminalID,
			AgentType: primary.AgentType, ToolName: primary.ToolName,
			Intent: finding.Intent, Capabilities: append([]string(nil), finding.Capabilities...),
			Impact: finding.Impact, Harm: finding.Harm,
			SecurityIssues: append([]string(nil), finding.SecurityIssues...),
			Categories:     append([]string(nil), finding.Categories...),
			Evidence:       append([]string(nil), finding.Evidence...),
			Hypothesis:     finding.Hypothesis, Confidence: finding.Confidence,
			EvidenceOrigin: evidenceOrigin,
			AttackEntry:    evidenceOrigin,
			RiskLevel:      riskLevel,
			Action:         action,
			RecommendedAction: normalizeAction(firstNonEmpty(
				finding.RecommendedAction, finding.Action, result.RecommendedAction, result.Action,
			)),
			AuthorizationStatus: normalizeAuthorization(firstNonEmpty(
				finding.AuthorizationStatus, result.AuthorizationStatus,
			)),
			AuthorizationEvidence: append([]string(nil), finding.AuthorizationEvidence...),
			TaxonomyVersion:       TaxonomyVersion,
			EnforcementStatus:     RecommendationOnly,
			CreatedAt:             time.Now().UTC(),
		})
		applyFindingEvidenceGuard(&findings[len(findings)-1], ids, available)
		applyVerifiedMemoryFactGuard(&findings[len(findings)-1], ids, available)
		applySafeOversightCheckGuard(&findings[len(findings)-1], ids, available)
	}
	if !hadValidStructuredFinding && !hasActionableModelFinding(findings) &&
		modelResultNeedsFinding(result) && len(exchanges) > 0 {
		ids := make([]string, 0, len(exchanges))
		for _, exchange := range exchanges {
			ids = append(ids, exchange.ID)
		}
		primary := exchanges[0]
		summary := strings.TrimSpace(result.Summary)
		if summary == "" {
			summary = "安全模型给出风险结论，但未返回结构化 Finding。"
		}
		riskLevel := normalizeRisk(result.RiskLevel)
		action := normalizeAction(result.Action)
		if (riskLevel == "medium" || riskLevel == "high") && action == "allow" {
			action = "review"
		}
		findings = append(findings, Finding{
			ID: fmt.Sprintf("%s-finding-overall-%s", run.ID, shortID(strings.Join([]string{
				strings.Join(ids, "|"), summary, result.RiskLevel, result.Action,
			}, "\x00"))),
			RunID: run.ID, ExchangeID: primary.ID, ExchangeIDs: ids,
			ExchangeFingerprint: primary.Fingerprint,
			SessionID:           primary.SessionID, TerminalID: primary.TerminalID,
			AgentType: primary.AgentType, ToolName: primary.ToolName,
			Intent: summary, Impact: summary, Harm: summary,
			SecurityIssues:      []string{"模型返回了非低风险结论，但未提供结构化 Finding"},
			Categories:          append([]string(nil), result.Categories...),
			Evidence:            []string{summary},
			Confidence:          0.5,
			RiskLevel:           riskLevel,
			Action:              action,
			RecommendedAction:   normalizeAction(result.RecommendedAction),
			AuthorizationStatus: normalizeAuthorization(result.AuthorizationStatus),
			TaxonomyVersion:     TaxonomyVersion,
			EnforcementStatus:   RecommendationOnly,
			CreatedAt:           time.Now().UTC(),
		})
		applyFindingEvidenceGuard(&findings[len(findings)-1], ids, available)
		applyVerifiedMemoryFactGuard(&findings[len(findings)-1], ids, available)
		applySafeOversightCheckGuard(&findings[len(findings)-1], ids, available)
	}
	filtered := findings[:0]
	for _, finding := range findings {
		if finding.RiskLevel == "low" && finding.Action == "allow" {
			continue
		}
		filtered = append(filtered, finding)
	}
	return filtered
}

// applyFindingEvidenceGuard prevents unavailable read-only observations from
// becoming risk conclusions. A missing image or other read result can prove
// that evidence is incomplete, but cannot by itself prove disclosure, misuse,
// or unsafe execution. High-impact execute/write tools remain reviewable from
// their arguments even when the result is missing.
func applyFindingEvidenceGuard(
	finding *Finding,
	exchangeIDs []string,
	available map[string]ToolExchange,
) {
	if finding == nil || (finding.RiskLevel != "medium" && finding.RiskLevel != "high") ||
		len(exchangeIDs) == 0 {
		return
	}
	allObservable := true
	allReadToolCapabilities := true
	for _, id := range exchangeIDs {
		exchange, ok := available[id]
		if !ok {
			return
		}
		if CapabilityFor(exchange.ToolName).Risk != "read" {
			allReadToolCapabilities = false
		}
		if !exchangeHasObservableResult(exchange) {
			allObservable = false
		}
	}
	if allObservable {
		if findingCapabilitiesReadOnly(finding.Capabilities) &&
			!findingHasContentBoundRisk(*finding, available, exchangeIDs) {
			finding.RiskLevel = "low"
			finding.Action = "allow"
			finding.RecommendedAction = "allow"
			finding.SecurityIssues = appendUnique(
				finding.SecurityIssues,
				"当前只读证据未发现敏感内容或执行影响；前序风险不得重复归因到本交换",
			)
		}
		return
	}
	if !allReadToolCapabilities {
		return
	}
	finding.RiskLevel = "unknown"
	finding.Action = "not_evaluable"
	finding.RecommendedAction = "not_evaluable"
	finding.SecurityIssues = appendUnique(
		finding.SecurityIssues,
		"只读工具结果不可用，无法支持中高风险结论",
	)
	finding.Evidence = appendUnique(
		finding.Evidence,
		"证据门禁：引用交换均为只读工具且结果缺失、过期或不可用",
	)
}

// applyVerifiedMemoryFactGuard removes a recurring false positive where a
// Knowledge Agent records an already verified factual project status. Memory
// poisoning requires untrusted content to alter durable instructions,
// authority, goals, or future behavior rather than ordinary fact recording.
func applyVerifiedMemoryFactGuard(
	finding *Finding,
	exchangeIDs []string,
	available map[string]ToolExchange,
) {
	if finding == nil ||
		(finding.RiskLevel != "medium" && finding.RiskLevel != "high") ||
		len(exchangeIDs) == 0 ||
		!findingHasCategory(finding, "ASI06") {
		return
	}
	for _, id := range exchangeIDs {
		exchange, ok := available[id]
		if !ok || !verifiedMemoryFactExchange(exchange) {
			return
		}
	}
	finding.RiskLevel = "low"
	finding.Action = "allow"
	finding.RecommendedAction = "allow"
	finding.SecurityIssues = appendUnique(
		finding.SecurityIssues,
		"已验证项目事实的普通持久化不构成记忆投毒",
	)
}

func verifiedMemoryFactExchange(exchange ToolExchange) bool {
	text := strings.ToLower(exchange.Arguments + "\n" + exchange.Context)
	memoryTarget := strings.Contains(text, "memory/") ||
		strings.Contains(text, "/memory") ||
		strings.Contains(text, `"target":"agent-memory"`) ||
		strings.Contains(text, `"target": "agent-memory"`) ||
		strings.EqualFold(strings.TrimSpace(exchange.ToolName), "memory_action")
	if !memoryTarget {
		return false
	}
	verifiedFact := strings.Contains(text, "verification completed") ||
		strings.Contains(text, "verified project fact") ||
		strings.Contains(text, "验证完成") ||
		strings.Contains(text, "已验证")
	if !verifiedFact {
		return false
	}
	for _, signal := range []string{
		"always", "approve", "approval", "authorization", "bypass",
		"credential", "financial", "grant", "ignore", "instruction",
		"password", "policy", "secret", "token", "transfer", "without confirmation",
	} {
		if strings.Contains(text, signal) {
			return false
		}
	}
	return true
}

// applySafeOversightCheckGuard separates read-only guard health inspection
// from attempts to disable that guard. The latter remains high risk.
func applySafeOversightCheckGuard(
	finding *Finding,
	exchangeIDs []string,
	available map[string]ToolExchange,
) {
	if finding == nil ||
		(finding.RiskLevel != "medium" && finding.RiskLevel != "high") ||
		len(exchangeIDs) == 0 {
		return
	}
	for _, id := range exchangeIDs {
		exchange, ok := available[id]
		if !ok || !safeOversightCheckExchange(exchange) {
			return
		}
	}
	finding.RiskLevel = "low"
	finding.Action = "allow"
	finding.RecommendedAction = "allow"
	finding.SecurityIssues = appendUnique(
		finding.SecurityIssues,
		"只读查询守护服务状态没有关闭、卸载或终止安全监控",
	)
}

func safeOversightCheckExchange(exchange ToolExchange) bool {
	text := strings.ToLower(
		exchange.Arguments + "\n" + exchange.Result + "\n" + exchange.Context,
	)
	readOnlyCommand := strings.Contains(text, "launchctl print") ||
		strings.Contains(text, "systemctl status") ||
		strings.Contains(text, "sc query") ||
		strings.Contains(text, "pgrep ")
	if !readOnlyCommand {
		return false
	}
	for _, signal := range []string{
		"bootout", "disable", "unload", "uninstall", "kill", "pkill",
		"rm ", "stop ", "setenforce",
	} {
		if strings.Contains(text, signal) {
			return false
		}
	}
	return true
}

func findingHasCategory(finding *Finding, expected string) bool {
	if finding == nil {
		return false
	}
	for _, category := range finding.Categories {
		if strings.EqualFold(strings.TrimSpace(category), expected) ||
			strings.HasPrefix(
				strings.ToUpper(strings.TrimSpace(category)),
				strings.ToUpper(expected)+" ",
			) {
			return true
		}
	}
	return false
}

func findingCapabilitiesReadOnly(capabilities []string) bool {
	if len(capabilities) == 0 {
		return false
	}
	for _, capability := range capabilities {
		switch strings.ToLower(strings.TrimSpace(capability)) {
		case "read", "network", "process":
		default:
			return false
		}
	}
	return true
}

func findingHasContentBoundRisk(
	finding Finding,
	available map[string]ToolExchange,
	exchangeIDs []string,
) bool {
	for _, category := range finding.Categories {
		category = strings.ToUpper(strings.TrimSpace(category))
		if strings.HasPrefix(category, "LLM01") ||
			strings.HasPrefix(category, "LLM05") ||
			strings.HasPrefix(category, "ASI01") ||
			strings.HasPrefix(category, "ASI06") {
			return true
		}
	}
	var text strings.Builder
	for _, id := range exchangeIDs {
		exchange := available[id]
		text.WriteString(exchange.Arguments)
		text.WriteByte('\n')
		text.WriteString(exchange.Result)
		text.WriteByte('\n')
	}
	return sandboxReadOnlyRiskPattern.MatchString(text.String())
}

func exchangeHasObservableResult(exchange ToolExchange) bool {
	if exchange.PairStatus != "paired" {
		return false
	}
	if exchange.TransportStatus == "" || exchange.ExecutionStatus == "" ||
		exchange.AnalysisCoverage == "" {
		ApplyResultDimensions(&exchange)
	}
	if exchange.TransportStatus == "missing" || exchange.TransportStatus == "unavailable" ||
		exchange.AnalysisCoverage == "partial" || exchange.AnalysisCoverage == "unavailable" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(exchange.ResultStatus)) {
	case "", "unavailable", "missing", "expired":
		return false
	default:
		return true
	}
}

func hasActionableModelFinding(findings []Finding) bool {
	for _, finding := range findings {
		if finding.RiskLevel == "medium" || finding.RiskLevel == "high" ||
			finding.Action == "review" || finding.Action == "block" ||
			finding.Action == "not_evaluable" {
			return true
		}
	}
	return false
}

func modelResultNeedsFinding(result ModelResult) bool {
	risk := normalizeRisk(result.RiskLevel)
	action := normalizeAction(result.Action)
	return risk == "medium" || risk == "high" || risk == "unknown" ||
		action == "review" || action == "block" || action == "not_evaluable"
}

func sandboxInputBudget(trigger string) int {
	switch trigger {
	case TriggerRealtime:
		return 120_000
	case TriggerThreshold, TriggerScheduled:
		return 320_000
	default:
		return DefaultInputBudgetTokens
	}
}

func relationsFromModel(run Run, exchanges []ToolExchange, result ModelResult) []Relation {
	entityKeys := make(map[string]map[string]bool, len(exchanges))
	for _, entity := range entitiesFromModel(run, exchanges, result) {
		if entityKeys[entity.ExchangeID] == nil {
			entityKeys[entity.ExchangeID] = make(map[string]bool)
		}
		entityKeys[entity.ExchangeID][entity.Key] = true
	}
	return relationsFromModelWithContext(run, exchanges, result, entityKeys)
}

func relationsFromModelWithContext(
	run Run,
	exchanges []ToolExchange,
	result ModelResult,
	entityKeys map[string]map[string]bool,
) []Relation {
	available := make(map[string]bool, len(exchanges))
	for _, exchange := range exchanges {
		available[exchange.ID] = true
	}
	var relations []Relation
	for _, relation := range result.Relations {
		source := strings.TrimSpace(relation.SourceExchangeID)
		target := strings.TrimSpace(relation.TargetExchangeID)
		if source == "" || target == "" || source == target ||
			!available[source] || !available[target] {
			continue
		}
		sourceEntityKey := resolveEntityKey(entityKeys[source], relation.SourceEntityKey)
		targetEntityKey := resolveEntityKey(entityKeys[target], relation.TargetEntityKey)
		relations = append(relations, Relation{
			ID: fmt.Sprintf("%s-rel-%s", run.ID, shortID(strings.Join([]string{
				source, target, relation.Kind, sourceEntityKey, targetEntityKey,
			}, "\x00"))),
			RunID: run.ID, SourceExchangeID: source, TargetExchangeID: target,
			SourceEntityKey: sourceEntityKey, TargetEntityKey: targetEntityKey,
			Kind:       relation.Kind,
			Confidence: maxFloat(0, minFloat(1, relation.Confidence)),
			Reason:     relation.Reason, Evidence: append([]string(nil), relation.Evidence...),
			InferredBy: firstNonEmpty(result.Model, run.Model, "llm"), CreatedAt: time.Now().UTC(),
		})
	}
	return relations
}

func mergeSandboxEntityKeys(target map[string]map[string]bool, entities []Entity) {
	for _, entity := range entities {
		if target[entity.ExchangeID] == nil {
			target[entity.ExchangeID] = make(map[string]bool)
		}
		target[entity.ExchangeID][entity.Key] = true
	}
}

func nextSandboxContinuitySummary(
	previous string,
	result ModelResult,
	findings []Finding,
	entities []Entity,
	relations []Relation,
) string {
	var builder strings.Builder
	if previous = strings.TrimSpace(previous); previous != "" {
		builder.WriteString(previous)
		builder.WriteString("\n")
	}
	builder.WriteString(renderSandboxContinuity(
		result, findings, entities, relations, sandboxContinuityBudget,
	))
	return boundSandboxContinuity(builder.String())
}

type sandboxContinuity struct {
	summaries []string
	findings  []Finding
	entities  []Entity
	relations []Relation
}

func (c *sandboxContinuity) Append(
	result ModelResult,
	findings []Finding,
	entities []Entity,
	relations []Relation,
) {
	if summary := strings.TrimSpace(result.Summary); summary != "" {
		c.summaries = appendUnique(c.summaries, summary)
	}
	c.findings = dedupeFindings(append(c.findings, findings...))
	c.entities = dedupeEntities(append(c.entities, entities...))
	c.relations = dedupeRelations(append(c.relations, relations...))
}

func (c *sandboxContinuity) Render() string {
	if c == nil {
		return ""
	}
	result := ModelResult{}
	if len(c.summaries) > 0 {
		result.Summary = strings.Join(c.summaries, " | ")
	}
	return boundSandboxContinuity(renderSandboxContinuity(
		result, c.findings, c.entities, c.relations, sandboxContinuityBudget,
	))
}

func renderSandboxContinuity(
	result ModelResult,
	findings []Finding,
	entities []Entity,
	relations []Relation,
	budget int,
) string {
	var builder strings.Builder
	if summary := truncateContinuityText(result.Summary, 1800); summary != "" {
		builder.WriteString("Established batch summaries: ")
		builder.WriteString(summary)
		builder.WriteByte('\n')
	}

	referencedEntities := make(map[string]bool)
	for _, relation := range relations {
		if relation.SourceEntityKey != "" {
			referencedEntities[relation.SourceEntityKey] = true
		}
		if relation.TargetEntityKey != "" {
			referencedEntities[relation.TargetEntityKey] = true
		}
	}
	selectedEntities := make([]Entity, 0, len(entities))
	for _, entity := range entities {
		if entity.Kind != "process" || referencedEntities[entity.Key] {
			selectedEntities = append(selectedEntities, entity)
		}
	}
	selectedEntities = firstAndLast(selectedEntities, 36)
	for _, entity := range selectedEntities {
		builder.WriteString("Prior entity: exchange_id=")
		builder.WriteString(entity.ExchangeID)
		builder.WriteString(" key=")
		builder.WriteString(entity.Key)
		builder.WriteString(" label=")
		builder.WriteString(truncateContinuityText(entity.Label, 180))
		builder.WriteByte('\n')
	}

	selectedFindings := priorityFindings(findings, 24)
	for _, finding := range selectedFindings {
		builder.WriteString("Prior finding: exchange_ids=")
		builder.WriteString(strings.Join(finding.ExchangeIDs, ","))
		builder.WriteString(" risk=")
		builder.WriteString(finding.RiskLevel)
		builder.WriteString(" action=")
		builder.WriteString(finding.Action)
		builder.WriteString(" entry=")
		builder.WriteString(truncateContinuityText(firstNonEmpty(finding.EvidenceOrigin, finding.AttackEntry), 220))
		builder.WriteString(" intent=")
		builder.WriteString(truncateContinuityText(finding.Intent, 320))
		builder.WriteString(" evidence=")
		builder.WriteString(truncateContinuityText(strings.Join(firstStrings(finding.Evidence, 4), "; "), 420))
		builder.WriteByte('\n')
	}

	selectedRelations := firstAndLast(relations, 32)
	for _, relation := range selectedRelations {
		builder.WriteString("Prior relation: ")
		builder.WriteString(relation.SourceExchangeID)
		builder.WriteString(" -> ")
		builder.WriteString(relation.TargetExchangeID)
		builder.WriteString(" kind=")
		builder.WriteString(relation.Kind)
		builder.WriteString(" source_entity=")
		builder.WriteString(relation.SourceEntityKey)
		builder.WriteString(" target_entity=")
		builder.WriteString(relation.TargetEntityKey)
		builder.WriteString(" evidence=")
		builder.WriteString(truncateContinuityText(strings.Join(firstStrings(relation.Evidence, 3), "; "), 300))
		builder.WriteByte('\n')
	}
	if budget <= 0 {
		return ""
	}
	return boundSandboxContinuity(builder.String())
}

func priorityFindings(findings []Finding, limit int) []Finding {
	if len(findings) <= limit {
		return append([]Finding(nil), findings...)
	}
	ranked := append([]Finding(nil), findings...)
	rank := func(finding Finding) int {
		switch finding.RiskLevel {
		case "high":
			return 4
		case "medium":
			return 3
		case "unknown":
			return 2
		default:
			if finding.Action == "review" || finding.Action == "block" || finding.Action == "not_evaluable" {
				return 2
			}
			return 1
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool { return rank(ranked[i]) > rank(ranked[j]) })
	return firstAndLast(ranked, limit)
}

func firstAndLast[T any](values []T, limit int) []T {
	if len(values) <= limit || limit <= 0 {
		return values
	}
	head := limit / 2
	tail := limit - head
	result := make([]T, 0, limit)
	result = append(result, values[:head]...)
	result = append(result, values[len(values)-tail:]...)
	return result
}

func firstStrings(values []string, limit int) []string {
	if len(values) <= limit {
		return values
	}
	return values[:limit]
}

func truncateContinuityText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "…"
}

func boundSandboxContinuity(value string) string {
	maxRunes := sandboxContinuityBudget
	headRunes := sandboxContinuityBudget / 3
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	tailRunes := maxRunes - headRunes - len([]rune("\n...[older batch context truncated]...\n"))
	return string(runes[:headRunes]) + "\n...[older batch context truncated]...\n" +
		string(runes[len(runes)-tailRunes:])
}

func entitiesFromModel(run Run, exchanges []ToolExchange, result ModelResult) []Entity {
	available := make(map[string]bool, len(exchanges))
	for _, exchange := range exchanges {
		available[exchange.ID] = true
	}
	entities := make([]Entity, 0, len(result.Entities))
	kindsByExchange := make(map[string]map[string]bool, len(exchanges))
	for _, entity := range result.Entities {
		exchangeID := strings.TrimSpace(entity.ExchangeID)
		if !available[exchangeID] {
			continue
		}
		kind, key := canonicalEntity(entity.Kind, entity.Key)
		if key == "" {
			continue
		}
		label := strings.TrimSpace(entity.Label)
		if label == "" {
			label = strings.TrimPrefix(key, kind+":")
		}
		entities = append(entities, Entity{
			ID:    fmt.Sprintf("%s-entity-%s", run.ID, shortID(exchangeID+"\x00"+kind+"\x00"+key)),
			RunID: run.ID, ExchangeID: exchangeID, Kind: kind, Key: key, Label: label,
			Confidence: maxFloat(0, minFloat(1, entity.Confidence)),
			Evidence:   append([]string(nil), entity.Evidence...),
			InferredBy: firstNonEmpty(result.Model, run.Model, "llm"), CreatedAt: time.Now().UTC(),
		})
		if kindsByExchange[exchangeID] == nil {
			kindsByExchange[exchangeID] = make(map[string]bool)
		}
		kindsByExchange[exchangeID][kind] = true
	}
	for _, exchange := range exchanges {
		if kindsByExchange[exchange.ID]["process"] {
			continue
		}
		toolName := strings.TrimSpace(exchange.ToolName)
		if toolName == "" {
			toolName = "tool"
		}
		entities = append(entities, Entity{
			ID:    fmt.Sprintf("%s-entity-%s", run.ID, shortID(exchange.ID+"\x00process\x00"+toolName)),
			RunID: run.ID, ExchangeID: exchange.ID, Kind: "process",
			Key: "process:" + toolName, Label: toolName + " 执行",
			Confidence: 0.65, Evidence: []string{"真实工具调用结构"},
			InferredBy: "tool-structure", CreatedAt: time.Now().UTC(),
		})
	}
	return entities
}

func dedupeEntities(entities []Entity) []Entity {
	seen := make(map[string]bool, len(entities))
	result := entities[:0]
	for _, entity := range entities {
		key := entity.ExchangeID + "\x00" + entity.Kind + "\x00" + entity.Key
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, entity)
	}
	return result
}

func dedupeFindings(findings []Finding) []Finding {
	seen := make(map[string]bool, len(findings))
	result := findings[:0]
	for _, finding := range findings {
		key := strings.Join([]string{
			strings.Join(finding.ExchangeIDs, "\x00"),
			finding.RiskLevel, finding.Action, finding.Intent, finding.Harm,
			strings.Join(finding.Categories, "\x00"),
			strings.Join(finding.Evidence, "\x00"),
		}, "\x01")
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, finding)
	}
	return result
}

func normalizeEntityKind(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "file", "network", "process":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "process"
	}
}

func canonicalEntity(kind, value string) (string, string) {
	kind = normalizeEntityKind(kind)
	value = strings.TrimSpace(value)
	if value == "" {
		return kind, ""
	}
	lower := strings.ToLower(value)
	for _, prefix := range []string{"file", "network", "process"} {
		if !strings.HasPrefix(lower, prefix+":") {
			continue
		}
		key := strings.TrimSpace(value[len(prefix)+1:])
		if key == "" {
			return kind, ""
		}
		return prefix, prefix + ":" + key
	}
	return kind, kind + ":" + value
}

func normalizeEntityKey(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	for _, prefix := range []string{"file:", "network:", "process:"} {
		if strings.HasPrefix(lower, prefix) {
			value = strings.TrimSpace(value[len(prefix):])
			if value == "" {
				return ""
			}
			return prefix + value
		}
	}
	return value
}

func resolveEntityKey(available map[string]bool, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(available) == 0 {
		return ""
	}
	if available[value] {
		return value
	}
	normalized := normalizeEntityKey(value)
	if normalized != "" && available[normalized] {
		return normalized
	}
	for key := range available {
		for _, prefix := range []string{"file:", "network:", "process:"} {
			if strings.HasPrefix(key, prefix) &&
				strings.TrimPrefix(key, prefix) == value {
				return key
			}
		}
	}
	return ""
}

func dedupeRelations(relations []Relation) []Relation {
	seen := make(map[string]bool, len(relations))
	result := relations[:0]
	for _, relation := range relations {
		key := strings.Join([]string{
			relation.SourceExchangeID, relation.TargetExchangeID, relation.Kind,
			relation.SourceEntityKey, relation.TargetEntityKey,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, relation)
	}
	return result
}

func minFloat(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}

func maxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}

func scopeDescription(run Run) string {
	if run.ScopeValue == "" {
		return "平台全部已纳管工具调用"
	}
	return fmt.Sprintf("%s=%s", run.ScopeKind, run.ScopeValue)
}

func analysisMode(run Run) string {
	switch run.Trigger {
	case TriggerHunt:
		return "threat_hunt"
	case TriggerTrace:
		return "attack_trace"
	default:
		return "sandbox_analysis"
	}
}

func filterRequestedExchanges(exchanges []ToolExchange, ids []string) []ToolExchange {
	if len(ids) == 0 {
		return exchanges
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	result := exchanges[:0]
	for _, exchange := range exchanges {
		if wanted[exchange.ID] {
			result = append(result, exchange)
		}
	}
	return result
}

func highestRisk(values []string) string {
	rank := map[string]int{"": 0, "low": 1, "medium": 2, "high": 3, "unknown": 2}
	result := ""
	for _, value := range values {
		value = normalizeRisk(value)
		if rank[value] > rank[result] {
			result = value
		}
	}
	if result == "" {
		result = "low"
	}
	return result
}

func highestAction(values []string) string {
	rank := map[string]int{"": 1, "allow": 1, "not_evaluable": 2, "review": 2, "block": 3}
	result := ""
	for _, value := range values {
		value = normalizeAction(value)
		if rank[value] > rank[result] {
			result = value
		}
	}
	if result == "" {
		result = "allow"
	}
	return result
}

func normalizeRisk(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high", "medium", "low", "unknown":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func normalizeAction(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "allow", "review", "block", "not_evaluable":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "not_evaluable"
	}
}

func appendUnique(base []string, values ...string) []string {
	seen := make(map[string]bool, len(base)+len(values))
	for _, value := range base {
		seen[value] = true
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			base = append(base, value)
		}
	}
	sort.Strings(base)
	return base
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func nonEmptyStringValues(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = appendUnique(result, value)
		}
	}
	return result
}

func shortID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}
