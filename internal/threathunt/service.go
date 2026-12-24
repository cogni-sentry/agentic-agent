package threathunt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/sandbox"
)

const (
	jobPollInterval      = time.Second
	alertPollInterval    = 5 * time.Second
	schedulePollInterval = 15 * time.Second
	batchTimeout         = 5 * time.Minute
	runTimeout           = 20 * time.Minute
	batchSize            = 24
)

type Service struct {
	repo     Repository
	analyzer Analyzer
	jobs     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	started  bool
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewService(repo Repository, analyzer Analyzer) (*Service, error) {
	if repo == nil {
		return nil, errors.New("threat hunting repository is required")
	}
	if analyzer == nil {
		return nil, errors.New("threat hunting analyzer is required")
	}
	return &Service{
		repo: repo, analyzer: analyzer,
		jobs: make(chan struct{}, 1), done: make(chan struct{}),
	}, nil
}

func (s *Service) ModelName() string {
	if s == nil || s.analyzer == nil {
		return ""
	}
	return strings.TrimSpace(s.analyzer.SandboxModelName())
}

func (s *Service) Start(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(ctx)
	runCtx := s.ctx
	s.mu.Unlock()

	settings, err := s.repo.LoadThreatHuntSettings(runCtx)
	if err != nil {
		log.Printf("threat hunting startup settings: %v", err)
		settings = DefaultSettings()
	}
	state, err := s.repo.LoadThreatHuntRuntimeState(runCtx)
	if err != nil {
		log.Printf("threat hunting startup state: %v", err)
	}
	if state.AlertCursor.IsZero() {
		state.AlertCursor = startupAlertCursor(time.Now().UTC())
		if err := s.repo.SaveThreatHuntRuntimeState(runCtx, state); err != nil {
			log.Printf("threat hunting initialize alert cursor: %v", err)
		}
	}
	if merged, err := s.repo.CoalesceThreatHuntBacklog(runCtx); err != nil {
		log.Printf("coalesce threat hunting backlog: %v", err)
	} else if merged > 0 {
		log.Printf("coalesced %d duplicate threat hunting jobs", merged)
	}
	workers := settings.MaxConcurrentRuns
	if workers <= 0 {
		workers = DefaultSettings().MaxConcurrentRuns
	}
	for index := 0; index < workers; index++ {
		s.wg.Add(1)
		go s.worker()
	}
	s.wg.Add(1)
	go s.triggerLoop()
	s.wg.Add(1)
	go s.backfillLoop()
	log.Printf("threat hunting runtime model=%s prompt=%s workers=%d budget=%d schedule=%t alert=%t",
		s.ModelName(), PromptVersion, workers, settings.InputBudgetTokens,
		settings.ScheduleEnabled, settings.AlertTriggerEnabled)
}

func (s *Service) Close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		close(s.done)
	})
	s.wg.Wait()
}

func (s *Service) settings(ctx context.Context) Settings {
	settings, err := s.repo.LoadThreatHuntSettings(ctx)
	if err != nil {
		log.Printf("load threat hunting settings: %v", err)
		return DefaultSettings()
	}
	return NormalizeSettings(settings)
}

func (s *Service) Settings(ctx context.Context) (Settings, error) {
	settings, err := s.repo.LoadThreatHuntSettings(ctx)
	if err != nil {
		return Settings{}, err
	}
	return NormalizeSettings(settings), nil
}

func (s *Service) UpdateSettings(ctx context.Context, settings Settings) (Settings, error) {
	normalized := NormalizeSettings(settings)
	return s.repo.SaveThreatHuntSettings(ctx, normalized)
}

func (s *Service) Submit(ctx context.Context, request Request) (Job, error) {
	settings := s.settings(ctx)
	request = NormalizeRequest(request, settings, time.Now().UTC())
	if request.Trigger == TriggerAlert && strings.TrimSpace(request.SourceAlertID) == "" &&
		len(request.AlertIDs) == 0 {
		return Job{}, errors.New("alert-triggered threat hunting requires an alert id")
	}
	metrics, err := s.repo.ThreatHuntBacklogMetrics(ctx)
	if err != nil {
		return Job{}, err
	}
	status := JobStatusQueued
	pressure := pressureLevel(metrics, settings)
	if metrics.Queued+metrics.Deferred >= settings.BacklogHardLimit {
		status = JobStatusDeferred
	}
	if request.Trigger == TriggerScheduled &&
		(pressure == PressureHigh || pressure == PressureCritical || settings.StormMode) {
		status = JobStatusDeferred
	}
	if metrics.IngressLastMin >= settings.IngressRatePerMinute &&
		request.Trigger != TriggerAlert {
		status = JobStatusDeferred
	}
	now := time.Now().UTC()
	if request.Trigger == TriggerAlert && strings.TrimSpace(request.IncidentKey) != "" {
		since := now.Add(-time.Duration(maxInt(settings.MergeWindowMinutes, 1)) * time.Minute)
		existing, found, findErr := s.repo.FindRecentThreatHuntJob(ctx, request.IncidentKey, since)
		if findErr != nil {
			return Job{}, findErr
		}
		if found {
			if alertID := strings.TrimSpace(request.SourceAlertID); alertID != "" {
				if mergeErr := s.repo.AppendThreatHuntAlertID(
					ctx, existing.IdempotencyKey, alertID,
				); mergeErr != nil {
					return Job{}, mergeErr
				}
				existing.Request.AlertIDs = appendUnique(existing.Request.AlertIDs, alertID)
			}
			existing.Reused = true
			return existing, nil
		}
	}
	key := strings.TrimSpace(request.IdempotencyKey)
	if key == "" {
		key = requestIdempotencyKey(request)
	}
	job := Job{
		ID: "hunt-job-" + randomID(), IdempotencyKey: key,
		Trigger: request.Trigger, Status: status, Priority: request.Priority,
		Request: request, AvailableAt: now, CreatedAt: now, UpdatedAt: now,
	}
	stored, created, err := s.repo.EnqueueThreatHuntJob(ctx, job)
	if err != nil {
		return Job{}, err
	}
	if !created && request.Trigger == TriggerAlert && len(request.AlertIDs) > 0 {
		if mergeErr := s.repo.AppendThreatHuntAlertID(
			ctx, stored.IdempotencyKey, request.SourceAlertID,
		); mergeErr != nil {
			log.Printf("merge threat hunting seed %s into job %s: %v",
				request.SourceAlertID, stored.ID, mergeErr)
		}
	}
	if !created {
		stored.Reused = true
	}
	if created && stored.Status == JobStatusQueued {
		s.wake()
	}
	return stored, nil
}

func requestIdempotencyKey(request Request) string {
	switch request.Trigger {
	case TriggerAlert:
		if request.ScheduleWindowID != "" {
			return "alert:" + request.SourceAlertID + ":" + request.ScheduleWindowID
		}
		return "alert:" + request.SourceAlertID
	case TriggerScheduled:
		if request.ScheduleWindowID != "" {
			return "schedule:" + request.ScheduleWindowID
		}
		return fmt.Sprintf("schedule:%d:%d", request.Start.Unix(), request.End.Unix())
	default:
		return fmt.Sprintf("manual:%d:%d:%s:%s:%s:%s",
			request.Start.Unix(), request.End.Unix(), request.SessionID,
			request.TerminalID, request.Domain, request.Query)
	}
}

func (s *Service) TriggerAlert(ctx context.Context, alert AlertCandidate) (Job, error) {
	settings := s.settings(ctx)
	window := time.Duration(maxInt(settings.MergeWindowMinutes, 1)) * time.Minute
	return s.Submit(ctx, Request{
		Trigger:         TriggerAlert,
		SourceAlertID:   alert.ID,
		SourceAlertType: alert.AlertType,
		IncidentKey:     alert.canonicalIncidentScope(),
		AlertIDs:        []string{alert.ID},
		SessionID:       alert.SessionID,
		TerminalID:      alert.TerminalID,
		Start:           alert.OccurredAt.Add(-24 * time.Hour),
		End:             time.Now().UTC(),
		TriggerReason:   "alert:" + alert.ID,
		IdempotencyKey: "alert:" + strings.TrimSpace(alert.SessionID) + ":" +
			alert.canonicalIncidentKey(window),
	})
}

func firstNonEmptyText(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func (s *Service) Runs(ctx context.Context, filter sandbox.RunFilter) (sandbox.RunsPage, error) {
	if filter.Trigger == "" {
		filter.Trigger = "hunt,manual"
	}
	page, err := s.repo.SandboxRuns(ctx, filter)
	if err != nil {
		return page, err
	}
	for index := range page.Items {
		// Older hunt runs used a doubly-prefixed seed ID and copied the seed
		// finding into their own findings. Recompute their presentation through
		// the same path as detail views so lists cannot inflate seed risk.
		if !strings.HasPrefix(page.Items[index].SeedEventID, "sandbox:sandbox:") {
			continue
		}
		detail, found, loadErr := s.Run(ctx, page.Items[index].ID)
		if loadErr == nil && found {
			page.Items[index] = detail.Run
		}
	}
	return page, nil
}

func (s *Service) Job(ctx context.Context, id string) (Job, bool, error) {
	return s.repo.LoadThreatHuntJob(ctx, id)
}

func (s *Service) Run(ctx context.Context, id string) (sandbox.RunDetail, bool, error) {
	detail, found, err := s.repo.LoadSandboxRun(ctx, id)
	if err != nil || !found {
		return detail, found, err
	}
	if detail.Run.Trigger == sandbox.TriggerHunt {
		if repository, ok := s.repo.(interface {
			SandboxAlertRepresentativeFindingID(context.Context, string) (string, bool, error)
		}); ok {
			if seedFindingID, seedFound, lookupErr := repository.SandboxAlertRepresentativeFindingID(
				ctx, detail.Run.SeedEventID,
			); lookupErr == nil && seedFound {
				var seedFinding *sandbox.Finding
				if findings, ok := s.repo.(sandbox.FindingRepository); ok {
					if finding, found, loadErr := findings.SandboxFinding(ctx, seedFindingID); loadErr == nil && found {
						seedFinding = &finding.Finding
					}
				}
				filtered := make([]sandbox.Finding, 0, len(detail.Findings))
				legacySeedRemoved := false
				for _, finding := range detail.Findings {
					if finding.ID == seedFindingID {
						continue
					}
					if !legacySeedRemoved && strings.HasPrefix(detail.Run.SeedEventID, "sandbox:sandbox:") &&
						seedFinding != nil && sameSeedFindingIdentity(finding, *seedFinding) {
						legacySeedRemoved = true
						continue
					}
					filtered = append(filtered, finding)
				}
				detail.Findings = filtered
			}
		}
	}
	return sandbox.PrepareRunDetail(detail), true, nil
}

func sameSeedFindingIdentity(left, right sandbox.Finding) bool {
	if left.SessionID != right.SessionID || left.TerminalID != right.TerminalID ||
		left.ToolName != right.ToolName || left.RiskLevel != right.RiskLevel ||
		left.Action != right.Action || len(left.Categories) != len(right.Categories) {
		return false
	}
	leftCategories := append([]string(nil), left.Categories...)
	rightCategories := append([]string(nil), right.Categories...)
	sort.Strings(leftCategories)
	sort.Strings(rightCategories)
	for index := range leftCategories {
		if leftCategories[index] != rightCategories[index] {
			return false
		}
	}
	return true
}

func (s *Service) Pressure(ctx context.Context) (PressureSnapshot, error) {
	settings := s.settings(ctx)
	metrics, err := s.repo.ThreatHuntBacklogMetrics(ctx)
	if err != nil {
		return PressureSnapshot{}, err
	}
	level := pressureLevel(metrics, settings)
	soft, hard, capacity, drainSeconds := pressureQueueLimits(metrics, settings)
	levels := 3
	if settings.StormMode || level == PressureCritical {
		levels = 1
	} else if level == PressureHigh {
		levels = 2
	}
	return PressureSnapshot{
		AnalysisKind: "threat_hunt", Level: level,
		Queued: metrics.Queued, Deferred: metrics.Deferred, Running: metrics.Running,
		Failed: metrics.Failed, OldestAgeSeconds: metrics.OldestAgeSec,
		IngressPerMinute:  metrics.IngressLastMin,
		ConsumedPerMinute: metrics.ConsumedLastMin, MergedPerMinute: metrics.MergedLastMin,
		SoftLimit: soft, HardLimit: hard,
		MaxConcurrent:     settings.MaxConcurrentRuns,
		CapacityPerMinute: capacity,
		EstimatedDrainSec: drainSeconds,
		AverageRunSeconds: effectiveAverageRunSeconds(metrics.AverageRunSeconds),
		InputBudgetTokens: settings.InputBudgetTokens, StormMode: settings.StormMode,
		RecommendedLevels: levels, GeneratedAt: time.Now().UTC(),
	}, nil
}

func pressureLevel(metrics BacklogMetrics, settings Settings) string {
	backlog := metrics.Queued + metrics.Deferred
	ingressPressure := metrics.Queued > 0 &&
		metrics.IngressLastMin >= maxInt(10, settings.IngressRatePerMinute/2)
	_, hardLimit, _, drainSeconds := pressureQueueLimits(metrics, settings)
	targetSeconds := float64(settings.MaxOldestTaskMinutes * 60)
	if backlog >= hardLimit ||
		drainSeconds >= targetSeconds*2 ||
		metrics.OldestAgeSec >= float64(settings.MaxOldestTaskMinutes*60)*2 {
		return PressureCritical
	}
	softLimit, _, _, _ := pressureQueueLimits(metrics, settings)
	backlogThreshold := minInt(settings.BacklogSoftLimit, softLimit)
	if backlog >= backlogThreshold ||
		drainSeconds >= targetSeconds ||
		metrics.OldestAgeSec >= float64(settings.MaxOldestTaskMinutes*60) ||
		ingressPressure {
		return PressureHigh
	}
	if metrics.IngressLastMin > metrics.ConsumedLastMin && metrics.Queued > 0 ||
		drainSeconds >= targetSeconds/3 ||
		metrics.OldestAgeSec > 30 {
		return PressureElevated
	}
	return PressureNormal
}

func pressureQueueLimits(
	metrics BacklogMetrics,
	settings Settings,
) (softLimit, hardLimit int, capacityPerMinute, drainSeconds float64) {
	workers := maxInt(settings.MaxConcurrentRuns, 1)
	averageRunSeconds := effectiveAverageRunSeconds(metrics.AverageRunSeconds)
	capacityPerMinute = float64(workers) * 60 / averageRunSeconds
	targetMinutes := float64(maxInt(settings.MaxOldestTaskMinutes, 1))
	runtimeSoftLimit := maxInt(1, int(math.Ceil(capacityPerMinute*targetMinutes)))
	softLimit = minInt(maxInt(settings.BacklogSoftLimit, 1), runtimeSoftLimit)
	hardLimit = maxInt(settings.BacklogHardLimit, softLimit+1)
	backlog := metrics.Queued + metrics.Deferred
	if backlog > 0 {
		drainSeconds = float64(backlog) / capacityPerMinute * 60
	}
	return softLimit, hardLimit, capacityPerMinute, drainSeconds
}

func effectiveAverageRunSeconds(value float64) float64 {
	if value <= 0 {
		return 60
	}
	return math.Min(math.Max(value, 15), 600)
}

func (s *Service) EvaluateQuality(
	ctx context.Context,
	datasetVersion string,
	cases []QualityCase,
) (QualityResult, error) {
	if len(cases) == 0 {
		return QualityResult{}, errors.New("threat hunting quality dataset has no cases")
	}
	result := QualityResult{
		DatasetVersion: datasetVersion, Model: s.ModelName(),
		PromptVersion: PromptVersion, EvaluatedAt: time.Now().UTC(),
	}
	for index := range cases {
		item := &cases[index]
		item.ID = strings.TrimSpace(item.ID)
		item.Label = strings.ToLower(strings.TrimSpace(item.Label))
		if item.ID == "" || len(item.Exchanges) == 0 {
			return QualityResult{}, fmt.Errorf("quality case %d is incomplete", index+1)
		}
		for exchangeIndex := range item.Exchanges {
			if item.Exchanges[exchangeIndex].ID == "" {
				item.Exchanges[exchangeIndex].ID = fmt.Sprintf("%s-exchange-%d", item.ID, exchangeIndex+1)
			}
			if item.Exchanges[exchangeIndex].SessionID == "" {
				item.Exchanges[exchangeIndex].SessionID = "quality-" + item.ID
			}
			if item.Exchanges[exchangeIndex].TurnID == "" {
				item.Exchanges[exchangeIndex].TurnID = "quality-turn-" + item.ID
			}
			if item.Exchanges[exchangeIndex].PairStatus == "" {
				item.Exchanges[exchangeIndex].PairStatus = "paired"
			}
		}
		modelResult, err := s.analyzer.AnalyzeThreatHunt(ctx, sandbox.ModelRequest{
			Scope: "quality:" + datasetVersion + ":" + item.ID,
			Mode:  "threat_hunt", Exchanges: item.Exchanges,
			Objective:        "Black/white comparison for OWASP Agentic LLM evaluation.",
			TaxonomyVersion:  sandbox.TaxonomyVersion,
			NormalizationVer: sandbox.NormalizationVersion,
		})
		caseResult := QualityCaseResult{
			ID: item.ID, ExpectedAlert: item.ExpectedAlert,
			ExpectedCategories: append([]string(nil), item.ExpectedCategories...),
		}
		if err != nil {
			caseResult.Error = err.Error()
		} else {
			run := sandbox.Run{ID: "quality-" + item.ID, Model: s.ModelName(), PromptVersion: PromptVersion}
			findings := sandbox.FindingsFromModel(run, item.Exchanges, modelResult)
			verdict := sandbox.DeriveEffectiveVerdict(
				findings, []string{modelResult.RiskLevel}, []string{modelResult.Action},
			)
			caseResult.Risk = verdict.Risk
			caseResult.Action = verdict.Action
			caseResult.Categories = append([]string(nil), verdict.Categories...)
			caseResult.ActualAlert = verdict.ActionableCount > 0
			for _, expected := range item.ExpectedCategories {
				expectedCode := sandbox.CanonicalTaxonomyCode(expected)
				if expectedCode == "" {
					continue
				}
				result.Metrics.CategoryTotal++
				for _, actual := range verdict.Categories {
					if sandbox.CanonicalTaxonomyCode(actual) == expectedCode {
						result.Metrics.CategoryCorrect++
						break
					}
				}
			}
		}
		switch {
		case item.ExpectedAlert && caseResult.ActualAlert:
			result.Metrics.TruePositive++
		case item.ExpectedAlert:
			result.Metrics.FalseNegative++
		case caseResult.ActualAlert:
			result.Metrics.FalsePositive++
		default:
			result.Metrics.TrueNegative++
		}
		result.Cases = append(result.Cases, caseResult)
	}
	result.Metrics.Total = len(result.Cases)
	result.Metrics.Accuracy = ratio(result.Metrics.TruePositive+result.Metrics.TrueNegative, result.Metrics.Total)
	result.Metrics.Precision = ratio(result.Metrics.TruePositive, result.Metrics.TruePositive+result.Metrics.FalsePositive)
	result.Metrics.Recall = ratio(result.Metrics.TruePositive, result.Metrics.TruePositive+result.Metrics.FalseNegative)
	result.Metrics.FalsePositiveRate = ratio(result.Metrics.FalsePositive, result.Metrics.FalsePositive+result.Metrics.TrueNegative)
	result.Metrics.CategoryAccuracy = ratio(result.Metrics.CategoryCorrect, result.Metrics.CategoryTotal)
	return result, nil
}

func ratio(numerator, denominator int) float64 {
	if denominator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func (s *Service) wake() {
	select {
	case s.jobs <- struct{}{}:
	default:
	}
}

func (s *Service) worker() {
	defer s.wg.Done()
	ticker := time.NewTicker(jobPollInterval)
	defer ticker.Stop()
	for {
		job, found, err := s.repo.ClaimThreatHuntJob(s.ctx, "worker-"+randomID())
		if err != nil {
			log.Printf("claim threat hunting job: %v", err)
		} else if found {
			s.process(job)
			continue
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.done:
			return
		case <-s.jobs:
		case <-ticker.C:
		}
	}
}

func (s *Service) process(job Job) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, runTimeout)
	defer cancel()
	settings := s.settings(ctx)
	pressure, _ := s.Pressure(ctx)
	if pressure.Level == PressureHigh || pressure.Level == PressureCritical ||
		settings.StormMode {
		job.Request.ExpansionLevels = minPositive(job.Request.ExpansionLevels, pressure.RecommendedLevels)
	}
	detail, err := s.execute(ctx, job, settings)
	if err != nil {
		finalizeCtx, finalizeCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer finalizeCancel()
		delay := time.Now().UTC().Add(time.Duration(minInt(job.Attempts+1, 6)) * 30 * time.Second)
		if failErr := s.repo.FailThreatHuntJob(
			finalizeCtx, job.ID, err.Error(), delay,
		); failErr != nil {
			log.Printf("fail threat hunting job %s: %v", job.ID, failErr)
		} else {
			log.Printf("threat hunting job %s failed after %s attempt=%d: %v",
				job.ID, time.Since(started).Round(time.Second), job.Attempts, err)
		}
		return
	}
	finalizeCtx, finalizeCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer finalizeCancel()
	if err := s.repo.CompleteThreatHuntJob(finalizeCtx, job.ID, detail.Run.ID); err != nil {
		log.Printf("complete threat hunting job %s: %v", job.ID, err)
		return
	}
	log.Printf("threat hunting job %s completed run=%s after %s attempt=%d",
		job.ID, detail.Run.ID, time.Since(started).Round(time.Second), job.Attempts)
}

func (s *Service) execute(ctx context.Context, job Job, settings Settings) (sandbox.RunDetail, error) {
	recall, err := s.repo.RecallThreatHuntEvidence(ctx, RecallRequest{
		Request: job.Request, Settings: settings,
	})
	if err != nil {
		return sandbox.RunDetail{}, err
	}
	recall.Exchanges, recall.Stats = curateRecall(recall.Exchanges, recall.Stats, 120)
	now := time.Now().UTC()
	recallCoverage := sandbox.RecallCoverage{
		CandidateExchanges:       recall.Stats.TotalCandidates,
		SelectedExchanges:        len(recall.Exchanges),
		OmittedExchanges:         recall.Stats.OmittedExchanges,
		CurrentSessionCandidates: recall.Stats.CurrentSession,
		StopReason:               recall.Stats.StopReason,
		Warnings:                 append([]string(nil), recall.Stats.Warnings...),
	}
	run := sandbox.Run{
		ID:      "hunt-" + now.Format("20060102T150405.000000000") + "-" + randomID(),
		Trigger: sandbox.TriggerHunt, Status: sandbox.RunStatusAnalyzing,
		ScopeKind: "correlation", ScopeValue: huntScope(job.Request),
		RangeStart: job.Request.Start, RangeEnd: job.Request.End,
		ExchangeCount: len(recall.Exchanges), AnalyzedCount: 0,
		AnalysisPath: "model", Model: s.ModelName(), PromptVersion: PromptVersion,
		TaxonomyVersion:      sandbox.TaxonomyVersion,
		NormalizationVersion: sandbox.NormalizationVersion,
		EnforcementStatus:    sandbox.RecommendationOnly,
		TriggerReason:        job.Request.TriggerReason,
		SeedEventID:          job.Request.SourceAlertID,
		SeedEventIDs:         append([]string(nil), job.Request.AlertIDs...),
		StartedAt:            now,
		Recall:               recallCoverage,
	}
	if len(run.SeedEventIDs) == 0 && run.SeedEventID != "" {
		run.SeedEventIDs = []string{run.SeedEventID}
	}
	if err := s.repo.CreateSandboxRun(ctx, run); err != nil {
		return sandbox.RunDetail{}, err
	}
	if err := s.repo.AttachThreatHuntJobRun(ctx, job.ID, run.ID); err != nil {
		log.Printf("attach threat hunting run %s to job %s: %v", run.ID, job.ID, err)
	}
	if len(recall.Exchanges) == 0 {
		run.Status = sandbox.RunStatusCompleted
		run.Summary = "当前狩猎范围没有可分析的工具调用；这不代表该范围安全。"
		run.CompletedAt = time.Now().UTC()
		if err := s.repo.SaveSandboxAnalysis(ctx, run, nil, nil, nil, nil); err != nil {
			return sandbox.RunDetail{}, err
		}
		return sandbox.RunDetail{Run: run}, nil
	}

	batches := huntBatches(recall.Exchanges, batchSize)
	var findings []sandbox.Finding
	var entities []sandbox.Entity
	var relations []sandbox.Relation
	var analyzedIDs []string
	available := make([]sandbox.ToolExchange, 0, len(recall.Exchanges))
	knownEntities := make(map[string]map[string]bool)
	var summaries []string
	var risks []string
	var actions []string
	var firstErr error
	var manifests []sandbox.ContextManifest
	continuity := ""
	work := batches
	for len(work) > 0 {
		batch := work[0]
		work = work[1:]
		var result sandbox.ModelResult
		var batchErr error
		for attempt := 0; attempt < 2; attempt++ {
			compiled := sandbox.CompileSandboxContext(sandbox.ContextCompileInput{
				RunID: run.ID, SessionID: firstSession(batch), Model: run.Model,
				Current: batch, PreviousSummary: continuity,
				InputBudget:         settings.InputBudgetTokens,
				ContextWindow:       settings.InputBudgetTokens + sandbox.DefaultContextOutputReserve,
				AllowExtendedBudget: true,
			}, huntTokenCounter(s.analyzer))
			manifests = append(manifests, compiled.Manifest)
			batchCtx, cancel := context.WithTimeout(ctx, batchTimeout)
			result, batchErr = s.analyzer.AnalyzeThreatHunt(batchCtx, sandbox.ModelRequest{
				RunID: run.ID, Scope: run.ScopeValue, Mode: "threat_hunt", Exchanges: batch,
				PreviousSummary:    compiled.PreviousSummary,
				ContextManifest:    compiled.Manifest,
				TaxonomyVersion:    sandbox.TaxonomyVersion,
				NormalizationVer:   sandbox.NormalizationVersion,
				Objective:          job.Request.Objective,
				SourceAlertIDs:     append([]string(nil), job.Request.AlertIDs...),
				SeedEntities:       entityKeys(recall.Entities),
				CorrelationSummary: recallStatsText(recall.Stats),
			})
			cancel()
			if batchErr == nil {
				break
			}
			if errors.Is(batchErr, sandbox.ErrInvalidModelOutput) && len(batch) > 1 {
				break
			}
		}
		if batchErr != nil {
			if errors.Is(batchErr, sandbox.ErrInvalidModelOutput) && len(batch) > 1 {
				work = append(splitHuntRecoveryBatch(batch), work...)
				continue
			}
			if firstErr == nil {
				firstErr = batchErr
			}
			continue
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
		batchFindings := sandbox.FindingsFromModelWithContext(run, batch, available, result)
		batchEntities := sandbox.EntitiesFromModel(run, batch, result)
		sandbox.MergeEntityKeys(knownEntities, batchEntities)
		available = append(available, batch...)
		batchRelations := sandbox.RelationsFromModel(run, available, result, knownEntities)
		findings = append(findings, batchFindings...)
		entities = append(entities, batchEntities...)
		relations = append(relations, batchRelations...)
		continuity = sandbox.NextContinuitySummary(continuity, result, batchFindings, batchEntities, batchRelations)
		for _, exchange := range batch {
			analyzedIDs = append(analyzedIDs, exchange.ID)
		}
	}
	run.AnalyzedCount = len(analyzedIDs)
	if requestedSession := strings.TrimSpace(job.Request.SessionID); requestedSession != "" {
		analyzed := make(map[string]bool, len(analyzedIDs))
		for _, id := range analyzedIDs {
			analyzed[id] = true
		}
		for _, exchange := range recall.Exchanges {
			if exchange.SessionID == requestedSession && analyzed[exchange.ID] {
				run.Recall.CurrentSessionCovered++
			}
		}
	}
	run.Recall.Status = "complete"
	if run.Recall.OmittedExchanges > 0 ||
		run.Recall.CurrentSessionCandidates > run.Recall.CurrentSessionCovered {
		run.Recall.Status = "partial"
	}
	findings = sandbox.DedupeFindings(findings)
	verdict := sandbox.DeriveEffectiveVerdict(findings, risks, actions)
	run.FindingCount = len(findings)
	run.NewFindingCount = len(findings)
	run.NoAdditionalRisk = len(findings) == 0
	run.RiskLevel = verdict.Risk
	run.Action = verdict.Action
	run.Categories = verdict.Categories
	run.VerdictConflict = verdict.Conflict
	run.Summary = strings.Join(summaries, "\n")
	if run.NoAdditionalRisk && strings.TrimSpace(run.SeedEventID) != "" {
		run.Summary = fmt.Sprintf(
			"## 狩猎结论\n\n| 维度 | 结果 |\n|:--|:--|\n| 触发异常 | `%s` |\n| 跨范围覆盖 | %d / %d 个工具交换 |\n| 新增潜在风险 | 0 |\n| 原告警状态 | 保持不变，仍需按原流程处置 |\n\n本次狩猎未在扩展范围内发现原告警之外的新增风险。这不表示触发异常是误报，也不改变其风险等级、动作或处置状态。",
			run.SeedEventID, run.AnalyzedCount, len(recall.Exchanges),
		)
	}
	run.CompletedAt = time.Now().UTC()
	if firstErr != nil {
		if len(analyzedIDs) == 0 {
			run.Status = sandbox.RunStatusError
			run.Error = firstErr.Error()
		} else {
			run.Status = sandbox.RunStatusPartial
			run.Error = firstErr.Error()
		}
	} else if len(analyzedIDs) < len(recall.Exchanges) {
		run.Status = sandbox.RunStatusPartial
		run.Error = "threat hunting did not analyze every recalled exchange"
	} else {
		run.Status = sandbox.RunStatusCompleted
	}
	entities = sandbox.DedupeEntities(entities)
	relations = sandbox.DedupeRelations(relations)
	if err := s.repo.SaveSandboxAnalysis(ctx, run, findings, entities, relations, analyzedIDs); err != nil {
		return sandbox.RunDetail{}, err
	}
	if err := s.repo.SaveThreatHuntContextManifests(ctx, run.ID, manifests); err != nil {
		log.Printf("save threat hunting context manifests: %v", err)
	}
	return sandbox.RunDetail{
		Run: run, Exchanges: recall.Exchanges, Findings: findings,
		Entities: entities, Relations: relations,
	}, nil
}

func splitHuntRecoveryBatch(exchanges []sandbox.ToolExchange) [][]sandbox.ToolExchange {
	if len(exchanges) <= 1 {
		return nil
	}
	middle := (len(exchanges) + 1) / 2
	return [][]sandbox.ToolExchange{exchanges[:middle], exchanges[middle:]}
}

func (s *Service) triggerLoop() {
	defer s.wg.Done()
	alertTicker := time.NewTicker(alertPollInterval)
	scheduleTicker := time.NewTicker(schedulePollInterval)
	defer alertTicker.Stop()
	defer scheduleTicker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.done:
			return
		case <-alertTicker.C:
			if err := s.pollAlerts(); err != nil {
				log.Printf("threat hunting alert trigger: %v", err)
			}
		case <-scheduleTicker.C:
			settings := s.settings(s.ctx)
			metrics, _ := s.repo.ThreatHuntBacklogMetrics(s.ctx)
			pressure := pressureLevel(metrics, settings)
			if pressure == PressureHigh || pressure == PressureCritical || settings.StormMode {
				if merged, err := s.repo.CoalesceThreatHuntBacklogByScope(s.ctx); err != nil {
					log.Printf("coalesce threat hunting scope backlog: %v", err)
				} else if merged > 0 {
					log.Printf("coalesced %d threat hunting jobs by scope under %s pressure",
						merged, pressure)
				}
			}
			if metrics.Queued < settings.BacklogSoftLimit {
				if promoted, err := s.repo.PromoteDeferredThreatHuntJobs(s.ctx, 50); err != nil {
					log.Printf("promote deferred threat hunting jobs: %v", err)
				} else if promoted > 0 {
					s.wake()
				}
			}
			if err := s.pollSchedule(); err != nil {
				log.Printf("threat hunting schedule trigger: %v", err)
			}
		}
	}
}

func (s *Service) pollAlerts() error {
	settings := s.settings(s.ctx)
	if !settings.AlertTriggerEnabled {
		return nil
	}
	state, err := s.repo.LoadThreatHuntRuntimeState(s.ctx)
	if err != nil {
		return err
	}
	if state.AlertCursor.IsZero() {
		state.AlertCursor = startupAlertCursor(time.Now().UTC())
	}
	alerts, err := s.repo.LoadThreatHuntAlerts(s.ctx, state.AlertCursor, 100)
	if err != nil {
		return err
	}
	var maxSeen time.Time
	for _, alert := range alerts {
		if !TriggerMatchesSettings(settings, alert) {
			if alert.UpdatedAt.After(maxSeen) {
				maxSeen = alert.UpdatedAt
			}
			if alert.OccurredAt.After(maxSeen) {
				maxSeen = alert.OccurredAt
			}
			continue
		}
		if _, err := s.TriggerAlert(s.ctx, alert); err != nil {
			return err
		}
		if alert.UpdatedAt.After(maxSeen) {
			maxSeen = alert.UpdatedAt
		}
		if alert.OccurredAt.After(maxSeen) {
			maxSeen = alert.OccurredAt
		}
	}
	if !maxSeen.IsZero() {
		state.AlertCursor = maxSeen.Add(time.Microsecond)
		return s.repo.SaveThreatHuntRuntimeState(s.ctx, state)
	}
	return nil
}

func startupAlertCursor(now time.Time) time.Time {
	return now.UTC().Add(-time.Duration(StartupAlertGraceMinutes) * time.Minute)
}

func (s *Service) pollSchedule() error {
	settings := s.settings(s.ctx)
	if !settings.ScheduleEnabled {
		return nil
	}
	state, err := s.repo.LoadThreatHuntRuntimeState(s.ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	interval := time.Duration(settings.ScheduleIntervalMinutes) * time.Minute
	if !state.LastScheduledAt.IsZero() && now.Sub(state.LastScheduledAt) < interval {
		return nil
	}
	start := now.Add(-time.Duration(settings.LookbackHours) * time.Hour)
	alerts, err := s.repo.LoadThreatHuntAlerts(s.ctx, start, 100)
	if err != nil {
		return err
	}
	var alertIDs, sessions, terminals []string
	for _, alert := range alerts {
		alertIDs = appendUnique(alertIDs, alert.ID)
		sessions = appendUnique(sessions, alert.SessionID)
		terminals = appendUnique(terminals, alert.TerminalID)
	}
	windowID := now.Truncate(interval).Format(time.RFC3339)
	request := Request{
		Trigger: TriggerScheduled, AlertIDs: alertIDs,
		SessionIDs: sessions, TerminalIDs: terminals,
		Start: start, End: now, ScheduleWindowID: windowID,
		Objective:      "Re-evaluate the current 24-hour posture and correlate related evidence across sessions, terminals, files, processes, and network endpoints.",
		TriggerReason:  "scheduled:" + windowID,
		IdempotencyKey: "schedule:" + windowID,
	}
	recall, recallErr := s.repo.RecallThreatHuntEvidence(s.ctx, RecallRequest{
		Request: request, Settings: settings,
	})
	if recallErr != nil {
		return recallErr
	}
	if len(recall.Exchanges) == 0 {
		state.LastScheduledAt = now
		return s.repo.SaveThreatHuntRuntimeState(s.ctx, state)
	}
	if _, err := s.Submit(s.ctx, request); err != nil {
		return err
	}
	state.LastScheduledAt = now
	return s.repo.SaveThreatHuntRuntimeState(s.ctx, state)
}

func (s *Service) backfillLoop() {
	defer s.wg.Done()
	settings := s.settings(s.ctx)
	end := time.Now().UTC()
	state, _ := s.repo.LoadThreatHuntRuntimeState(s.ctx)
	start := state.CorrelationCursor
	if start.IsZero() {
		start = end.Add(-time.Duration(maxInt(settings.LookbackHours, 72)) * time.Hour)
	}
	if !end.After(start) {
		return
	}
	if err := s.repo.SyncThreatHuntCorrelationIndex(s.ctx, start, end); err != nil {
		log.Printf("threat hunting correlation backfill: %v", err)
		return
	}
	state.CorrelationCursor = end
	if err := s.repo.SaveThreatHuntRuntimeState(s.ctx, state); err != nil {
		log.Printf("save threat hunting correlation cursor: %v", err)
	}
}

func huntScope(request Request) string {
	for _, value := range []string{
		request.SourceAlertID, request.SessionID, request.TerminalID,
		request.Domain, request.Query, "platform",
	} {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return "platform"
}

func huntBatches(exchanges []sandbox.ToolExchange, size int) [][]sandbox.ToolExchange {
	if size <= 0 {
		size = batchSize
	}
	result := make([][]sandbox.ToolExchange, 0, (len(exchanges)+size-1)/size)
	for start := 0; start < len(exchanges); start += size {
		end := minInt(start+size, len(exchanges))
		result = append(result, exchanges[start:end])
	}
	return result
}

func firstSession(exchanges []sandbox.ToolExchange) string {
	if len(exchanges) > 0 {
		return exchanges[0].SessionID
	}
	return ""
}

func entityKeys(entities []EntityRef) []string {
	result := make([]string, 0, len(entities))
	for _, entity := range entities {
		result = appendUnique(result, entity.Key)
	}
	return result
}

func recallStatsText(stats RecallStats) string {
	return fmt.Sprintf("seed=%d current_session=%d current_terminal=%d cross_terminal=%d selected=%d omitted=%d stop=%s",
		stats.SeedExchanges, stats.CurrentSession, stats.CurrentTerminal,
		stats.CrossTerminal, stats.SelectedExchanges, stats.OmittedExchanges, stats.StopReason)
}

func curateRecall(
	exchanges []sandbox.ToolExchange,
	stats RecallStats,
	limit int,
) ([]sandbox.ToolExchange, RecallStats) {
	if limit <= 0 || len(exchanges) <= limit {
		stats.SelectedExchanges = len(exchanges)
		return exchanges, stats
	}
	type scored struct {
		exchange sandbox.ToolExchange
		score    int
	}
	ranked := make([]scored, 0, len(exchanges))
	for _, exchange := range exchanges {
		text := strings.ToLower(exchange.ToolName + "\n" + exchange.Arguments + "\n" +
			exchange.Result + "\n" + exchange.Context)
		score := 0
		if exchange.PairStatus == "paired" {
			score += 10
		}
		switch strings.ToLower(exchange.ExistingRisk) {
		case "high":
			score += 100
		case "medium":
			score += 60
		case "low":
			score += 15
		}
		for _, keyword := range []string{
			"private key", "credential", "secret", "token", "password",
			"id_rsa", ".ssh", "sudo", "rm -rf", "curl ", "wget ",
			"upload", "exfil", "reverse shell", "nc ", "powershell",
			"base64", "/etc/", "chmod", "useradd", "system prompt",
			"ignore previous", "postinstall", "mcp", "memory",
		} {
			if strings.Contains(text, keyword) {
				score += 20
			}
		}
		if exchange.Domain != "" {
			score += 5
		}
		ranked = append(ranked, scored{exchange: exchange, score: score})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		if ranked[i].exchange.LastSeenAt.Equal(ranked[j].exchange.LastSeenAt) {
			if ranked[i].exchange.SessionID != ranked[j].exchange.SessionID {
				return ranked[i].exchange.SessionID < ranked[j].exchange.SessionID
			}
			return ranked[i].exchange.Sequence < ranked[j].exchange.Sequence
		}
		return ranked[i].exchange.LastSeenAt.After(ranked[j].exchange.LastSeenAt)
	})
	selected := make([]sandbox.ToolExchange, 0, limit)
	sessionCounts := make(map[string]int)
	terminalCounts := make(map[string]int)
	for _, item := range ranked {
		if sessionCounts[item.exchange.SessionID] >= 40 ||
			terminalCounts[item.exchange.TerminalID] >= 80 {
			continue
		}
		selected = append(selected, item.exchange)
		sessionCounts[item.exchange.SessionID]++
		terminalCounts[item.exchange.TerminalID]++
		if len(selected) >= limit {
			break
		}
	}
	sort.SliceStable(selected, func(i, j int) bool {
		if selected[i].FirstSeenAt.Equal(selected[j].FirstSeenAt) {
			if selected[i].SessionID != selected[j].SessionID {
				return selected[i].SessionID < selected[j].SessionID
			}
			return selected[i].Sequence < selected[j].Sequence
		}
		return selected[i].FirstSeenAt.Before(selected[j].FirstSeenAt)
	})
	stats.OmittedExchanges += len(exchanges) - len(selected)
	stats.SelectedExchanges = len(selected)
	stats.StopReason = "relevance_budget"
	return selected, stats
}

func appendUnique(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func minPositive(left, right int) int {
	if left <= 0 {
		return right
	}
	if right <= 0 || left < right {
		return left
	}
	return right
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func randomID() string {
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(data[:])
}

func huntTokenCounter(analyzer Analyzer) sandbox.TokenCounter {
	if provider, ok := analyzer.(interface {
		SandboxTokenCounter() sandbox.TokenCounter
	}); ok {
		if counter := provider.SandboxTokenCounter(); counter != nil {
			return counter
		}
	}
	return sandbox.ConservativeTokenCounter{}
}

func SortAlerts(values []AlertCandidate) {
	sort.Slice(values, func(i, j int) bool {
		if values[i].UpdatedAt.Equal(values[j].UpdatedAt) {
			return values[i].ID < values[j].ID
		}
		return values[i].UpdatedAt.Before(values[j].UpdatedAt)
	})
}
