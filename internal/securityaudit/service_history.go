package securityaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const historySummaryPromptVersion = "history-summary-v2"

func (s *Service) startHistorySummaryDispatcher() {
	if s == nil || s.historyRepo == nil || s.done == nil {
		return
	}
	summaryConcurrency := s.RuntimeConfig().SummaryConcurrency
	s.historyDispatchWG.Add(1)
	go func() {
		defer s.historyDispatchWG.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		sem := make(chan struct{}, max(1, summaryConcurrency))
		for {
			select {
			case <-s.done:
				return
			case <-s.historyWake:
			case <-ticker.C:
			}
			s.drainHistorySummaryTasks(sem)
		}
	}()
}

func (s *Service) drainHistorySummaryTasks(sem chan struct{}) {
	for {
		select {
		case <-s.done:
			return
		default:
		}
		capacity := cap(sem) - len(sem)
		if capacity <= 0 {
			return
		}
		tasks, err := s.historyRepo.LoadPendingSecurityHistorySummaryTasks(capacity)
		if err != nil {
			s.historyFailures.Add(1)
			return
		}
		if len(tasks) == 0 {
			return
		}
		groups := make(map[string][]HistorySummaryTask)
		order := make([]string, 0)
		for _, task := range tasks {
			if _, exists := groups[task.SessionID]; !exists {
				order = append(order, task.SessionID)
			}
			groups[task.SessionID] = append(groups[task.SessionID], task)
		}
		for _, sessionID := range order {
			sessionTasks := groups[sessionID]
			sem <- struct{}{}
			s.historyWG.Add(1)
			go func(tasks []HistorySummaryTask) {
				defer s.historyWG.Done()
				defer func() { <-sem }()
				lock := s.sessionLock(tasks[0].SessionID)
				lock.Lock()
				defer lock.Unlock()
				for _, task := range tasks {
					s.processHistorySummaryTask(task)
				}
			}(append([]HistorySummaryTask(nil), sessionTasks...))
		}
		if len(tasks) < capacity {
			return
		}
	}
}

func (s *Service) processHistorySummaryTask(task HistorySummaryTask) {
	if latest, found, err := s.latestPersistedHistorySummary(task.SessionID); err == nil && found {
		if latest.SummaryID != previousHistorySummaryID(task.PreviousSummary) {
			task.PreviousSummary = latest.SummaryJSON
		}
	}
	s.engineUse.RLock()
	engine := s.engine
	summarizer, ok := engine.(EngineHistorySummarizer)
	s.engineUse.RUnlock()
	if !ok || summarizer == nil {
		_ = s.historyRepo.FailSecurityHistorySummaryTask(
			task.ID, "engine does not support independent history summaries",
			task.Attempts+1,
		)
		s.historyFailures.Add(1)
		return
	}
	timeout := s.RuntimeConfig().Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	result, err := summarizer.SummarizeHistory(ctx, HistorySummaryRequest{
		SessionID: task.SessionID, PreviousSummary: task.PreviousSummary,
		Messages: task.Messages, SourceGroupIDs: task.SourceGroupIDs,
		PromptVersion: task.PromptVersion,
	})
	if err != nil {
		_ = s.historyRepo.FailSecurityHistorySummaryTask(
			task.ID, err.Error(), task.Attempts+1,
		)
		s.historyFailures.Add(1)
		return
	}
	if result.ModelCallCount > 1 || result.BillableModelCallCount > 1 {
		_ = s.historyRepo.FailSecurityHistorySummaryTask(
			task.ID, "history summary model budget exceeded", 3,
		)
		s.historyFailures.Add(1)
		return
	}
	sourceIDs := result.SourceGroupIDs
	if len(sourceIDs) == 0 {
		sourceIDs = task.SourceGroupIDs
	}
	summary := result.Summary
	summary.ID = uniqueHistorySummaryID(task.ID, summary)
	summary.PreviousSummaryID = previousHistorySummaryID(task.PreviousSummary)
	summary.SummaryKind = HistorySummaryKindDelta
	summary.PromptVersion = result.PromptVersion
	summary.CreatedAt = time.Now().UTC()
	summary.SourceTurns = len(sourceIDs)
	if !result.CoverageComplete {
		for _, reason := range result.CoverageReasons {
			if value := strings.TrimSpace(reason); value != "" {
				summary.Uncertainties = appendUniqueStrings(
					summary.Uncertainties,
					"history_summary_coverage:"+value,
				)
			}
		}
		if len(result.CoverageReasons) == 0 {
			summary.Uncertainties = appendUniqueStrings(
				summary.Uncertainties,
				"history_summary_coverage_incomplete",
			)
		}
	}
	summary.DeltaSourceGroupIDs = appendUniqueStrings(nil, sourceIDs...)
	summary.CoveredSourceGroupIDs = appendUniqueStrings(nil, sourceIDs...)
	summary.SourceGroupIDs = appendUniqueStrings(nil, sourceIDs...)
	summary.DeltaSourceMessageCount = len(task.Messages)
	summary.CoveredSourceMessageCount = len(task.Messages)
	payload, err := json.Marshal(summary)
	if err != nil {
		_ = s.historyRepo.FailSecurityHistorySummaryTask(task.ID, err.Error(), 3)
		s.historyFailures.Add(1)
		return
	}
	persisted := PersistedHistorySummary{
		SessionID: task.SessionID, SummaryID: summary.ID,
		ParentSummaryID: summary.PreviousSummaryID,
		SummaryKind:     HistorySummaryKindDelta,
		Version:         1, Active: true, SummaryJSON: string(payload),
		SourceGroupIDs:            append([]string(nil), sourceIDs...),
		DeltaSourceGroupIDs:       append([]string(nil), sourceIDs...),
		CoveredSourceGroupIDs:     append([]string(nil), sourceIDs...),
		DeltaSourceMessageCount:   len(task.Messages),
		CoveredSourceMessageCount: len(task.Messages),
		SourceMessageCount:        len(task.Messages),
		SourceTokens:              summary.SourceTokens,
		SourceTurns:               summary.SourceTurns,
		Model:                     result.Model,
		PromptVersion:             result.PromptVersion,
		SourceHash:                task.SourceHash,
		CreatedAt:                 summary.CreatedAt,
	}
	sum := sha256.Sum256(payload)
	persisted.SummaryHash = hex.EncodeToString(sum[:])
	active := []PersistedHistorySummary{persisted}
	if repository, ok := s.historyRepo.(HistorySummarySetRepository); ok {
		existing, loadErr := repository.LoadSecurityHistorySummaries(task.SessionID)
		if loadErr == nil {
			active = append(existing, persisted)
			active = compactHistorySummarySet(
				active,
				s.RuntimeConfig().SummaryHistoryLimit,
				s.RuntimeConfig().SummaryHistorySetTokenBudget,
			)
		}
		if completer, ok := s.historyRepo.(interface {
			CompleteSecurityHistorySummarySetTask(string, []PersistedHistorySummary) error
		}); ok {
			err = completer.CompleteSecurityHistorySummarySetTask(task.ID, active)
		} else {
			err = repository.SaveSecurityHistorySummarySet(task.SessionID, active)
		}
	} else {
		err = s.historyRepo.CompleteSecurityHistorySummaryTask(task.ID, persisted)
	}
	if err != nil {
		_ = s.historyRepo.FailSecurityHistorySummaryTask(task.ID, err.Error(), task.Attempts+1)
		s.historyFailures.Add(1)
		return
	}
	s.historyCalls.Add(uint64(result.BillableModelCallCount))
}

func (s *Service) maybeScheduleHistorySummary(
	job Job,
	record AuditResult,
	auditMessages []Message,
	config Config,
) {
	if s == nil || s.historyRepo == nil || strings.TrimSpace(job.ChatSessionID) == "" {
		return
	}
	s.engineUse.RLock()
	_, supported := s.engine.(EngineHistorySummarizer)
	s.engineUse.RUnlock()
	if !supported || strings.TrimSpace(job.ID) == "" {
		return
	}
	messages := mergeAdjacentMessages(auditMessages)
	if len(messages) == 0 {
		return
	}
	s.historyMu.Lock()
	if s.historyPendingMessages == nil {
		s.historyPendingMessages = make(map[string][]Message)
	}
	if s.historyPendingGroups == nil {
		s.historyPendingGroups = make(map[string][]string)
	}
	key := job.ChatSessionID + "\x00" + job.ID
	if s.historySeen[key] {
		s.historyMu.Unlock()
		return
	}
	s.historySeen[key] = true
	s.historyPendingMessages[job.ChatSessionID] = append(
		s.historyPendingMessages[job.ChatSessionID],
		messages...,
	)
	s.historyPendingGroups[job.ChatSessionID] = appendUniqueStrings(
		s.historyPendingGroups[job.ChatSessionID],
		job.ID,
	)
	s.historyTurns[job.ChatSessionID]++
	s.historyTokens[job.ChatSessionID] += estimateAuditMessagesTokens(messages)
	threshold := config.SummaryTurnThreshold
	if threshold <= 0 {
		threshold = DefaultSummaryTurnThreshold
	}
	tokenThreshold := config.SummaryTokenThreshold
	if tokenThreshold <= 0 {
		tokenThreshold = DefaultSummaryTokenThreshold
	}
	shouldSchedule := s.historyTurns[job.ChatSessionID] >= threshold ||
		s.historyTokens[job.ChatSessionID] >= tokenThreshold
	lastSummaryAt := s.historyLastSummary[job.ChatSessionID]
	if shouldSchedule && lastSummaryAt.IsZero() {
		if previous, found, err := s.latestPersistedHistorySummary(job.ChatSessionID); err == nil && found {
			lastSummaryAt = previous.CreatedAt
		}
	}
	if last := lastSummaryAt; !last.IsZero() &&
		time.Since(last) < time.Duration(config.SummaryMinIntervalSeconds)*time.Second {
		shouldSchedule = false
	}
	pendingMessages := append([]Message(nil), s.historyPendingMessages[job.ChatSessionID]...)
	pendingGroups := append([]string(nil), s.historyPendingGroups[job.ChatSessionID]...)
	s.historyMu.Unlock()
	if !shouldSchedule {
		return
	}
	previous, _, _ := s.latestPersistedHistorySummary(job.ChatSessionID)
	sourceHash := historySummarySourceHash(pendingMessages)
	if previous.SourceHash != "" && previous.SourceHash == sourceHash {
		s.resetPendingHistorySummary(job.ChatSessionID, sourceHash)
		return
	}
	sum := sha256.New()
	_, _ = sum.Write([]byte(job.ChatSessionID))
	_, _ = sum.Write([]byte{0})
	_, _ = sum.Write([]byte(strings.Join(pendingGroups, "\x00")))
	_, _ = sum.Write([]byte{0})
	_, _ = sum.Write([]byte(previous.SummaryJSON))
	_, _ = sum.Write([]byte{0})
	_, _ = sum.Write([]byte(sourceHash))
	taskID := "history-" + hex.EncodeToString(sum.Sum(nil)[:16])
	task := HistorySummaryTask{
		ID: taskID, SessionID: job.ChatSessionID,
		PreviousSummary: previous.SummaryJSON, Messages: pendingMessages,
		SourceGroupIDs: pendingGroups, SourceHash: sourceHash,
		PromptVersion: historySummaryPromptVersion,
		Status:        "pending", CreatedAt: time.Now().UTC(),
	}
	if err := s.historyRepo.SaveSecurityHistorySummaryTask(task); err != nil {
		s.historyFailures.Add(1)
		return
	}
	s.resetPendingHistorySummary(job.ChatSessionID, sourceHash)
	select {
	case s.historyWake <- struct{}{}:
	default:
	}
}

func (s *Service) resetPendingHistorySummary(sessionID, sourceHash string) {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	if sourceHash != "" && historySummarySourceHash(s.historyPendingMessages[sessionID]) != sourceHash {
		return
	}
	delete(s.historyPendingMessages, sessionID)
	delete(s.historyPendingGroups, sessionID)
	s.historyTurns[sessionID] = 0
	s.historyTokens[sessionID] = 0
	s.historyLastSummary[sessionID] = time.Now().UTC()
}

func historySummarySourceHash(messages []Message) string {
	sum := sha256.New()
	for _, message := range messages {
		for _, value := range []string{
			message.Role, message.Content, message.ContentHash, message.Event,
			message.ToolName, message.ToolUseID, message.PairID, message.PairStatus,
			message.ExchangeID, strconv.Itoa(message.Sequence),
		} {
			_, _ = sum.Write([]byte(value))
			_, _ = sum.Write([]byte{0})
		}
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func (s *Service) latestPersistedHistorySummary(
	sessionID string,
) (PersistedHistorySummary, bool, error) {
	if s == nil || s.historyRepo == nil {
		return PersistedHistorySummary{}, false, nil
	}
	if repository, ok := s.historyRepo.(HistorySummarySetRepository); ok {
		summaries, err := repository.LoadSecurityHistorySummaries(sessionID)
		if err != nil {
			return PersistedHistorySummary{}, false, err
		}
		if len(summaries) > 0 {
			return summaries[len(summaries)-1], true, nil
		}
	}
	return s.historyRepo.LoadSecurityHistorySummary(sessionID)
}

func estimateAuditMessagesTokens(messages []Message) int {
	total := 0
	for _, message := range messages {
		total += len([]rune(message.Content))/4 + 8
	}
	return total
}

func (s *Service) loadAuditHistorySummaries(sessionID string) ([]HistorySummary, error) {
	if s == nil || s.historyRepo == nil || strings.TrimSpace(sessionID) == "" {
		return nil, nil
	}
	if repository, ok := s.historyRepo.(HistorySummarySetRepository); ok {
		stored, err := repository.LoadSecurityHistorySummaries(strings.TrimSpace(sessionID))
		if err != nil {
			return nil, err
		}
		result := make([]HistorySummary, 0, len(stored))
		for _, item := range stored {
			var summary HistorySummary
			if json.Unmarshal([]byte(item.SummaryJSON), &summary) != nil {
				continue
			}
			if summary.ID == "" {
				summary.ID = item.SummaryID
			}
			if len(summary.CoveredSourceGroupIDs) == 0 {
				summary.CoveredSourceGroupIDs = append([]string(nil), item.CoveredSourceGroupIDs...)
			}
			if len(summary.DeltaSourceGroupIDs) == 0 {
				summary.DeltaSourceGroupIDs = append([]string(nil), item.DeltaSourceGroupIDs...)
			}
			if summary.Version == 0 {
				summary.Version = item.Version
			}
			if summary.CreatedAt.IsZero() {
				summary.CreatedAt = item.CreatedAt
			}
			result = append(result, summary)
		}
		if len(result) > 0 {
			return result, nil
		}
	}
	summary, found, err := s.historyRepo.LoadSecurityHistorySummary(sessionID)
	if err != nil || !found {
		return nil, err
	}
	var parsed HistorySummary
	if err := json.Unmarshal([]byte(summary.SummaryJSON), &parsed); err != nil {
		return nil, err
	}
	if parsed.ID == "" {
		parsed.ID = summary.SummaryID
	}
	return []HistorySummary{parsed}, nil
}

func uniqueHistorySummaryID(taskID string, summary HistorySummary) string {
	sum := sha256.Sum256([]byte(taskID + "\x00" + summary.ID + "\x00" + summary.RiskLevel))
	return "summary-" + hex.EncodeToString(sum[:12])
}

func previousHistorySummaryID(payload string) string {
	var previous HistorySummary
	if json.Unmarshal([]byte(strings.TrimSpace(payload)), &previous) == nil {
		return previous.ID
	}
	return ""
}

func compactHistorySummarySet(
	summaries []PersistedHistorySummary,
	limit, tokenBudget int,
) []PersistedHistorySummary {
	if len(summaries) == 0 {
		return summaries
	}
	if limit <= 20 {
		limit = DefaultSummaryHistoryLimit
	}
	if tokenBudget <= 0 {
		tokenBudget = DefaultHistorySummarySetTokenBudget
	}
	result := append([]PersistedHistorySummary(nil), summaries...)
	for len(result) >= limit || estimatedPersistedSummaryTokens(result) > tokenBudget {
		if len(result) < 2 {
			break
		}
		batchSize := len(result)
		if len(result) >= limit {
			batchSize = min(20, len(result)-10)
		}
		if batchSize <= 0 {
			break
		}
		batch := append([]PersistedHistorySummary(nil), result[:batchSize]...)
		result = append(
			[]PersistedHistorySummary{aggregatePersistedSummaries(batch)},
			result[batchSize:]...,
		)
	}
	for index := range result {
		result[index].Active = true
		result[index].Version = index + 1
	}
	if estimatedPersistedSummaryTokens(result) > tokenBudget && len(result) == 1 {
		var summary HistorySummary
		if json.Unmarshal([]byte(result[0].SummaryJSON), &summary) == nil {
			summary.Uncertainties = appendUniqueStrings(
				summary.Uncertainties,
				"history_summary_compaction_required",
			)
			payload, _ := json.Marshal(summary)
			result[0].SummaryJSON = string(payload)
			hash := sha256.Sum256(payload)
			result[0].SummaryHash = hex.EncodeToString(hash[:])
		}
	}
	return result
}

func aggregatePersistedSummaries(batch []PersistedHistorySummary) PersistedHistorySummary {
	result := PersistedHistorySummary{
		SessionID:     batch[0].SessionID,
		SummaryKind:   HistorySummaryKindAggregate,
		Active:        true,
		Model:         batch[len(batch)-1].Model,
		PromptVersion: batch[len(batch)-1].PromptVersion,
		CreatedAt:     batch[len(batch)-1].CreatedAt,
	}
	var merged HistorySummary
	for _, item := range batch {
		result.AggregatedFromSummaryIDs = append(result.AggregatedFromSummaryIDs, item.SummaryID)
		result.SourceTokens += item.SourceTokens
		result.SourceTurns += item.SourceTurns
		result.DeltaSourceMessageCount += item.DeltaSourceMessageCount
		result.CoveredSourceMessageCount += item.CoveredSourceMessageCount
		var current HistorySummary
		if json.Unmarshal([]byte(item.SummaryJSON), &current) != nil {
			continue
		}
		if current.ID == "" {
			current.ID = item.SummaryID
		}
		merged = mergeHistorySummaryForSet(merged, current)
	}
	merged.SummaryKind = HistorySummaryKindAggregate
	merged.PromptVersion = result.PromptVersion
	merged.CreatedAt = result.CreatedAt
	merged.AggregatedFromSummaryIDs = append([]string(nil), result.AggregatedFromSummaryIDs...)
	merged.SourceTokens = result.SourceTokens
	merged.SourceTurns = result.SourceTurns
	merged.DeltaSourceMessageCount = result.DeltaSourceMessageCount
	merged.CoveredSourceMessageCount = result.CoveredSourceMessageCount
	sum := sha256.Sum256([]byte(strings.Join(result.AggregatedFromSummaryIDs, "\x00")))
	merged.ID = "summary-aggregate-" + hex.EncodeToString(sum[:12])
	merged.PreviousSummaryID = batch[len(batch)-1].SummaryID
	result.SummaryID = merged.ID
	result.ParentSummaryID = merged.PreviousSummaryID
	payload, _ := json.Marshal(merged)
	result.SummaryJSON = string(payload)
	result.SourceGroupIDs = append([]string(nil), merged.CoveredSourceGroupIDs...)
	result.DeltaSourceGroupIDs = append([]string(nil), merged.DeltaSourceGroupIDs...)
	result.CoveredSourceGroupIDs = append([]string(nil), merged.CoveredSourceGroupIDs...)
	result.SourceMessageCount = result.CoveredSourceMessageCount
	hash := sha256.Sum256(payload)
	result.SummaryHash = hex.EncodeToString(hash[:])
	return result
}

func mergeHistorySummaryForSet(left, right HistorySummary) HistorySummary {
	if left.RiskLevel == "" {
		left.RiskLevel = "low"
	}
	if riskRankValue(right.RiskLevel) > riskRankValue(left.RiskLevel) {
		left.RiskLevel = right.RiskLevel
	}
	if riskRankValue(right.RuleRisk) > riskRankValue(left.RuleRisk) {
		left.RuleRisk = right.RuleRisk
	}
	if right.CreatedAt.After(left.CreatedAt) {
		left.CreatedAt = right.CreatedAt
	}
	left.Version = max(left.Version, right.Version)
	left.SecurityRelevant = left.SecurityRelevant || right.SecurityRelevant
	left.Facts = appendUniqueStrings(left.Facts, right.Facts...)
	left.Instructions = appendUniqueStrings(left.Instructions, right.Instructions...)
	left.Signals = appendUniqueStrings(left.Signals, right.Signals...)
	left.Uncertainties = appendUniqueStrings(left.Uncertainties, right.Uncertainties...)
	left.DeltaSourceGroupIDs = appendUniqueStrings(left.DeltaSourceGroupIDs, right.DeltaSourceGroupIDs...)
	left.CoveredSourceGroupIDs = appendUniqueStrings(left.CoveredSourceGroupIDs, right.CoveredSourceGroupIDs...)
	left.SourceGroupIDs = appendUniqueStrings(left.SourceGroupIDs, right.SourceGroupIDs...)
	return left
}

func estimatedPersistedSummaryTokens(summaries []PersistedHistorySummary) int {
	total := 0
	for _, summary := range summaries {
		total += len([]rune(summary.SummaryJSON))/4 + 24
	}
	return total
}

// RebuildHistorySummarySet replays all retained summary tasks for one session
// into non-overlapping active deltas and threshold aggregates. It never
// overwrites the legacy latest-summary row.
func (s *Service) RebuildHistorySummarySet(
	ctx context.Context,
	sessionID string,
) ([]PersistedHistorySummary, error) {
	sessionID = strings.TrimSpace(sessionID)
	if s == nil || s.historyRepo == nil || sessionID == "" {
		return nil, errors.New("history summary rebuild requires a session and repository")
	}
	reader, ok := s.historyRepo.(interface {
		LoadSecurityHistorySummaryTasks(string) ([]HistorySummaryTask, error)
	})
	if !ok {
		return nil, errors.New("history summary task replay is unavailable")
	}
	s.engineUse.RLock()
	summarizer, ok := s.engine.(EngineHistorySummarizer)
	s.engineUse.RUnlock()
	if !ok {
		return nil, errors.New("history summarizer is unavailable")
	}
	tasks, err := reader.LoadSecurityHistorySummaryTasks(sessionID)
	if err != nil {
		return nil, err
	}
	active := make([]PersistedHistorySummary, 0, len(tasks))
	for _, task := range tasks {
		if len(task.Messages) == 0 {
			continue
		}
		if len(active) > 0 {
			task.PreviousSummary = active[len(active)-1].SummaryJSON
		}
		result, summarizeErr := summarizer.SummarizeHistory(ctx, HistorySummaryRequest{
			SessionID: sessionID, PreviousSummary: task.PreviousSummary,
			Messages: task.Messages, SourceGroupIDs: task.SourceGroupIDs,
			PromptVersion: task.PromptVersion,
		})
		if summarizeErr != nil {
			return nil, fmt.Errorf("replay history task %s: %w", task.ID, summarizeErr)
		}
		if !result.CoverageComplete {
			return nil, fmt.Errorf("replay history task %s has incomplete coverage", task.ID)
		}
		summary := result.Summary
		summary.ID = uniqueHistorySummaryID("rebuild-"+task.ID, summary)
		summary.SummaryKind = HistorySummaryKindDelta
		summary.PreviousSummaryID = previousHistorySummaryID(task.PreviousSummary)
		summary.PromptVersion = result.PromptVersion
		summary.CreatedAt = task.CreatedAt
		summary.SourceTurns = len(task.SourceGroupIDs)
		summary.DeltaSourceGroupIDs = appendUniqueStrings(nil, task.SourceGroupIDs...)
		summary.CoveredSourceGroupIDs = appendUniqueStrings(nil, task.SourceGroupIDs...)
		summary.SourceGroupIDs = appendUniqueStrings(nil, task.SourceGroupIDs...)
		summary.DeltaSourceMessageCount = len(task.Messages)
		summary.CoveredSourceMessageCount = len(task.Messages)
		payload, marshalErr := json.Marshal(summary)
		if marshalErr != nil {
			return nil, marshalErr
		}
		persisted := PersistedHistorySummary{
			SessionID: sessionID, SummaryID: summary.ID,
			ParentSummaryID: summary.PreviousSummaryID,
			SummaryKind:     HistorySummaryKindDelta,
			Active:          true, SummaryJSON: string(payload),
			SourceGroupIDs:            append([]string(nil), task.SourceGroupIDs...),
			DeltaSourceGroupIDs:       append([]string(nil), task.SourceGroupIDs...),
			CoveredSourceGroupIDs:     append([]string(nil), task.SourceGroupIDs...),
			DeltaSourceMessageCount:   len(task.Messages),
			CoveredSourceMessageCount: len(task.Messages),
			SourceMessageCount:        len(task.Messages),
			SourceTokens:              summary.SourceTokens,
			SourceTurns:               summary.SourceTurns,
			Model:                     result.Model,
			PromptVersion:             result.PromptVersion,
			CreatedAt:                 task.CreatedAt,
		}
		hash := sha256.Sum256(payload)
		persisted.SummaryHash = hex.EncodeToString(hash[:])
		active = append(active, persisted)
		active = compactHistorySummarySet(
			active,
			s.RuntimeConfig().SummaryHistoryLimit,
			s.RuntimeConfig().SummaryHistorySetTokenBudget,
		)
	}
	if saver, ok := s.historyRepo.(HistorySummarySetRepository); ok {
		if err := saver.SaveSecurityHistorySummarySet(sessionID, active); err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("versioned history summary storage is unavailable")
	}
	return active, nil
}
