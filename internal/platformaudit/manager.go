package platformaudit

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type Remote interface {
	PlatformAuditResults(context.Context, string, time.Time, int) (protocol.PlatformAuditResultsResponse, error)
}

type Manager struct {
	remote     Remote
	store      *telemetry.Store
	terminalID string
	interval   time.Duration
	since      time.Time
	items      []telemetry.PlatformAuditItem
}

func NewManager(
	store *telemetry.Store,
	remote Remote,
	terminalID string,
	interval time.Duration,
) *Manager {
	if interval < 5*time.Second {
		interval = 15 * time.Second
	}
	return &Manager{
		remote: remote, store: store, terminalID: strings.TrimSpace(terminalID),
		interval: interval, since: time.Now().UTC().Add(-24 * time.Hour),
	}
}

func (manager *Manager) Start(ctx context.Context) {
	if manager == nil || manager.remote == nil || manager.store == nil {
		return
	}
	go func() {
		manager.sync(ctx)
		timer := time.NewTicker(manager.interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				manager.sync(ctx)
			}
		}
	}()
}

func (manager *Manager) sync(ctx context.Context) {
	// A cold management-platform query can materialize a full 24-hour window
	// with raw evidence before the first response is cache-warm. Keep startup
	// from dropping that first sync while still bounding an unreachable peer.
	syncContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	response, err := manager.remote.PlatformAuditResults(syncContext, manager.terminalID, manager.since, 200)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("sync platform audit results: %v", err)
			manager.store.SetPlatformAuditSnapshot(telemetry.PlatformAuditSnapshot{
				LastSync: time.Now().UTC(), LastError: err.Error(),
				Items: append([]telemetry.PlatformAuditItem(nil), manager.items...),
			})
		}
		return
	}
	items := manager.mergeItems(response.Items)
	manager.store.SetPlatformAuditSnapshot(telemetry.PlatformAuditSnapshot{
		LastSync: response.GeneratedAt,
		Items:    items,
	})
	if !response.GeneratedAt.IsZero() {
		// Overlap by one minute so a result committed across the previous
		// request boundary is not skipped.
		manager.since = response.GeneratedAt.Add(-time.Minute)
	}
}

func (manager *Manager) mergeItems(response []protocol.PlatformAuditResult) []telemetry.PlatformAuditItem {
	byID := make(map[string]telemetry.PlatformAuditItem, len(manager.items)+len(response))
	for _, item := range manager.items {
		byID[item.ID] = item
	}
	for _, item := range manager.convertItems(response) {
		byID[item.ID] = item
	}
	items := make([]telemetry.PlatformAuditItem, 0, len(byID))
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	for _, item := range byID {
		if !item.AuditedAt.IsZero() && item.AuditedAt.Before(cutoff) {
			continue
		}
		items = append(items, item)
	}
	sort.SliceStable(items, func(left, right int) bool {
		return items[left].AuditedAt.After(items[right].AuditedAt)
	})
	if len(items) > 200 {
		items = items[:200]
	}
	manager.items = items
	return items
}

func (manager *Manager) convertItems(response []protocol.PlatformAuditResult) []telemetry.PlatformAuditItem {
	items := make([]telemetry.PlatformAuditItem, 0, len(response))
	for _, result := range response {
		findings := make([]telemetry.PlatformAuditFinding, 0, len(result.Findings))
		for _, finding := range result.Findings {
			findings = append(findings, telemetry.PlatformAuditFinding{
				Category: finding.Category, Severity: finding.Severity,
				Confidence: finding.Confidence, Reason: finding.Reason,
				MessageID: finding.MessageID, ToolUseID: finding.ToolUseID,
				SourceKind:    finding.SourceKind,
				EvidenceStart: finding.EvidenceStart, EvidenceEnd: finding.EvidenceEnd,
				EvidenceHash: finding.EvidenceHash,
				EvidenceRefs: quotedPlatformEvidence(
					convertPlatformEvidence(finding.EvidenceRefs),
				),
			})
		}
		evidence := quotedPlatformEvidence(convertPlatformEvidence(result.Evidence))
		var localSession *telemetry.Session
		if len(evidence) == 0 && !findingsHaveEvidence(findings) {
			// Older management platforms returned category/reason without the
			// original matching span. The terminal still owns the exact local
			// matcher evidence for the same flow, so expose that raw, unredacted
			// quote as a clearly labelled same-source recheck instead of leaving
			// a security finding with no evidence.
			if manager != nil && manager.store != nil &&
				strings.TrimSpace(result.FlowID) != "" {
				if session, found := manager.store.SessionByID(result.FlowID); found {
					localSession = &session
					evidence = localOriginalEvidence(session, result)
				}
			}
		}
		processName, target := localSessionIdentity(localSession)
		items = append(items, telemetry.PlatformAuditItem{
			ID: result.ID, JobID: result.JobID, FlowID: result.FlowID,
			ProcessName: processName, Target: target,
			Direction: result.Direction, RiskLevel: result.RiskLevel,
			Action: result.Action, DecisionAction: result.DecisionAction,
			Passed: result.Passed, Categories: append([]string(nil), result.Categories...),
			Reason: result.Reason, Model: result.Model,
			CoverageStatus:  result.CoverageStatus,
			CoverageReasons: append([]string(nil), result.CoverageReasons...),
			Error:           result.Error, Findings: findings,
			Evidence:  evidence,
			AuditedAt: result.AuditedAt,
		})
	}
	return items
}

func findingsHaveEvidence(findings []telemetry.PlatformAuditFinding) bool {
	for _, finding := range findings {
		for _, evidence := range finding.EvidenceRefs {
			if isRawEvidenceQuote(evidence.Quote) {
				return true
			}
		}
	}
	return false
}

func quotedPlatformEvidence(
	values []telemetry.PlatformAuditEvidence,
) []telemetry.PlatformAuditEvidence {
	result := make([]telemetry.PlatformAuditEvidence, 0, len(values))
	for _, value := range values {
		if isRawEvidenceQuote(value.Quote) {
			result = append(result, value)
		}
	}
	return result
}

func isRawEvidenceQuote(value string) bool {
	quote := strings.TrimSpace(value)
	if quote == "" {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(quote, "\r\n", "\n"), "\n")
	hasValue := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hasValue = true
		if !rawEvidencePlaceholder.MatchString(line) {
			return true
		}
	}
	return !hasValue
}

// Older platform audit records used fixed placeholder text instead of the
// matching span. These strings are useful to diagnose an incomplete legacy
// record, but they must never be presented as unredacted evidence.
var rawEvidencePlaceholder = regexp.MustCompile(
	`(?i)^(?:\[(?:OWASP RULE MATCH|PRIVATE KEY|CREDENTIAL|BEARER TOKEN|PAYMENT CARD|PHONE NUMBER|INSTRUCTION OVERRIDE|HIDDEN CONTEXT REQUEST|ACTIVE CONTENT|HIGH-IMPACT OPERATION|PRIVILEGE OPERATION|REDACTED[^\]]*)\]|<REDACTED>)$`,
)

func localOriginalEvidence(
	session telemetry.Session,
	result protocol.PlatformAuditResult,
) []telemetry.PlatformAuditEvidence {
	if session.AIContent == nil {
		return nil
	}
	// Newer management-platform findings retain the exact evidence hash and
	// span even when the original quote was omitted. Recover that raw span from
	// the terminal-owned capture only when its SHA-256 matches. Hash
	// verification also makes this safe for a bounded local-history snapshot,
	// whose surrounding transcript can change over time.
	hashVerified := localHashVerifiedEvidence(session, result)
	// Local-history routes can represent a rolling, continuously updated
	// transcript rather than the exact bytes captured for an older platform
	// audit. Reusing its current text for a historical finding would be
	// misleading. New platform results carry immutable evidence references;
	// legacy local-history results remain explicitly unverified.
	if strings.EqualFold(strings.TrimSpace(session.Mode), "local_history") {
		return hashVerified
	}
	requestMatch := session.AIContent.RequestMatch
	responseMatch := session.AIContent.ResponseMatch
	orderedResults := []*aimatch.Result{requestMatch, responseMatch}
	if strings.EqualFold(strings.TrimSpace(result.Direction), "response") {
		orderedResults = []*aimatch.Result{responseMatch, requestMatch}
	}
	expectedRules, hasRegexFinding := localEvidenceRuleIDs(result)
	type evidenceKey struct {
		ruleID string
		event  string
		quote  string
	}
	seen := make(map[evidenceKey]bool)
	evidence := append([]telemetry.PlatformAuditEvidence(nil), hashVerified...)
	for _, item := range evidence {
		seen[evidenceKey{item.RuleID, item.Event, item.Quote}] = true
	}
	for _, matchResult := range orderedResults {
		if matchResult == nil {
			continue
		}
		for _, match := range matchResult.Matches {
			if !localMatchTargetsFinding(
				match, result, expectedRules, hasRegexFinding,
			) {
				continue
			}
			quote := match.MatchedText
			if quote == "" {
				continue
			}
			sum := sha256.Sum256([]byte(quote))
			digest := fmt.Sprintf("sha256:%x", sum[:])
			event := ""
			if match.UnitKind == aimatch.UnitToolArguments {
				event = "tool_use"
			} else if match.UnitKind == aimatch.UnitToolResult {
				event = "tool_result"
			}
			key := evidenceKey{
				ruleID: match.RuleID, event: event, quote: quote,
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			evidence = append(evidence, telemetry.PlatformAuditEvidence{
				SourceKind: "terminal_original_recheck", Event: event,
				RuleID: match.RuleID, Start: match.StartByte, End: match.EndByte,
				Quote: quote, EvidenceHash: digest, QuoteHash: digest,
			})
			if len(evidence) >= 8 {
				return evidence
			}
		}
	}
	return evidence
}

type localEvidenceCandidate struct {
	text       string
	direction  string
	sourceKind string
	role       string
	event      string
	toolName   string
	toolUseID  string
}

func localEvidenceCandidates(
	session telemetry.Session,
	result protocol.PlatformAuditResult,
) []localEvidenceCandidate {
	if session.AIContent == nil {
		return nil
	}
	type directionStructure struct {
		direction string
		structure *telemetry.AIContentStructure
	}
	ordered := []directionStructure{
		{direction: "request", structure: session.AIContent.RequestStructure},
		{direction: "response", structure: session.AIContent.ResponseStructure},
	}
	if strings.EqualFold(strings.TrimSpace(result.Direction), "response") {
		ordered[0], ordered[1] = ordered[1], ordered[0]
	}
	candidates := make([]localEvidenceCandidate, 0, 32)
	for _, entry := range ordered {
		if entry.structure == nil {
			continue
		}
		for _, message := range entry.structure.Messages {
			event := strings.TrimSpace(message.Event)
			role := strings.TrimSpace(message.Role)
			if event == "" {
				switch {
				case role == "tool" || role == "tool_result":
					event = "tool_result"
				case len(message.ToolCallDetails) > 0 || message.ToolUseID != "":
					event = "tool_use"
				}
			}
			if content := message.Content; content != "" {
				candidates = append(candidates, localEvidenceCandidate{
					text: content, direction: entry.direction,
					sourceKind: localEvidenceSourceKind(event),
					role:       role, event: event,
					toolName: message.ToolName, toolUseID: message.ToolUseID,
				})
			}
			for _, detail := range message.ToolCallDetails {
				if detail.Arguments == "" {
					continue
				}
				toolUseID := detail.ID
				if toolUseID == "" {
					toolUseID = message.ToolUseID
				}
				toolName := detail.Name
				if toolName == "" {
					toolName = message.ToolName
				}
				candidates = append(candidates, localEvidenceCandidate{
					text: detail.Arguments, direction: entry.direction,
					sourceKind: "executable_tool_argument",
					role:       role, event: "tool_use",
					toolName: toolName, toolUseID: toolUseID,
				})
			}
			for _, toolCall := range message.ToolCalls {
				if toolCall == "" {
					continue
				}
				candidates = append(candidates, localEvidenceCandidate{
					text: toolCall, direction: entry.direction,
					sourceKind: "executable_tool_argument",
					role:       role, event: "tool_use",
					toolName: message.ToolName, toolUseID: message.ToolUseID,
				})
			}
		}
	}
	return candidates
}

func localEvidenceSourceKind(event string) string {
	switch strings.TrimSpace(event) {
	case "tool_result":
		return "executable_tool_result"
	default:
		return "message_text"
	}
}

func localHashVerifiedEvidence(
	session telemetry.Session,
	result protocol.PlatformAuditResult,
) []telemetry.PlatformAuditEvidence {
	candidates := localEvidenceCandidates(session, result)
	if len(candidates) == 0 {
		return nil
	}
	type cacheValue struct {
		candidate  localEvidenceCandidate
		start, end int
	}
	type evidenceSpan struct {
		messageID, toolUseID, sourceKind, event, toolName, ruleID, reason string
		start, end                                                        int
		hash                                                              string
	}
	spans := make([]evidenceSpan, 0, len(result.Findings)+len(result.Evidence))
	for _, finding := range result.Findings {
		spans = append(spans, evidenceSpan{
			messageID: finding.MessageID, toolUseID: finding.ToolUseID,
			sourceKind: finding.SourceKind, ruleID: firstMatchedRuleID(finding.Reason),
			reason: finding.Reason, start: finding.EvidenceStart,
			end: finding.EvidenceEnd, hash: finding.EvidenceHash,
		})
	}
	for _, evidence := range result.Evidence {
		spans = append(spans, evidenceSpan{
			messageID: evidence.MessageID, toolUseID: evidence.ToolUseID,
			sourceKind: evidence.SourceKind, event: evidence.Event,
			toolName: evidence.ToolName, ruleID: evidence.RuleID,
			reason: evidence.RuleID, start: evidence.Start, end: evidence.End,
			hash: firstNonEmptyLocal(evidence.EvidenceHash, evidence.QuoteHash),
		})
	}
	cache := make(map[string]cacheValue)
	evidence := make([]telemetry.PlatformAuditEvidence, 0, 4)
	seen := make(map[string]bool)
	for _, finding := range spans {
		expected := strings.ToLower(strings.TrimPrefix(
			strings.TrimSpace(finding.hash),
			"sha256:",
		))
		length := finding.end - finding.start
		if len(expected) != sha256.Size*2 || length <= 0 {
			continue
		}
		sourceKind := strings.ToLower(strings.TrimSpace(finding.sourceKind))
		cacheKey := fmt.Sprintf("%s|%d|%s|%s", expected, length, sourceKind, result.Direction)
		value, found := cache[cacheKey]
		if !found {
			var matchCandidate *localEvidenceCandidate
			var matchStart, matchEnd int
			// Prefer the platform's declared tool/result class, but allow any
			// exact hash-verified occurrence in this session. Platform models
			// sometimes normalize a tool command into a different field while
			// retaining the true content hash.
			for _, preferred := range []bool{true, false} {
				for index := range candidates {
					candidate := &candidates[index]
					if preferred && sourceKind != "" &&
						candidate.sourceKind != sourceKind {
						continue
					}
					if start, end, ok := matchLocalEvidenceHash(
						candidate.text,
						finding.start,
						finding.end,
						expected,
					); ok {
						matchCandidate = candidate
						matchStart, matchEnd = start, end
						break
					}
				}
				if matchCandidate != nil {
					break
				}
			}
			if matchCandidate != nil {
				value = cacheValue{
					candidate: *matchCandidate,
					start:     matchStart,
					end:       matchEnd,
				}
				cache[cacheKey] = value
				found = true
			}
		}
		if !found {
			continue
		}
		quote := localEvidenceSlice(value.candidate.text, value.start, value.end)
		if quote == "" || seen[quote+"\x00"+value.candidate.toolUseID] {
			continue
		}
		seen[quote+"\x00"+value.candidate.toolUseID] = true
		sum := sha256.Sum256([]byte(quote))
		digest := fmt.Sprintf("sha256:%x", sum[:])
		ruleID := finding.ruleID
		if ruleID == "" {
			ruleID = firstMatchedRuleID(finding.reason)
		}
		event := firstNonEmptyLocal(finding.event, value.candidate.event)
		toolName := firstNonEmptyLocal(finding.toolName, value.candidate.toolName)
		evidence = append(evidence, telemetry.PlatformAuditEvidence{
			MessageID:    finding.messageID,
			ToolUseID:    firstNonEmptyLocal(finding.toolUseID, value.candidate.toolUseID),
			SourceKind:   "terminal_original_recheck",
			Role:         value.candidate.role,
			Event:        event,
			ToolName:     toolName,
			RuleID:       ruleID,
			Start:        value.start,
			End:          value.end,
			Quote:        quote,
			EvidenceHash: digest,
			QuoteHash:    digest,
		})
		if len(evidence) >= 8 {
			break
		}
	}
	return evidence
}

func firstMatchedRuleID(reason string) string {
	if rules := localEvidenceRuleIDPattern.FindAllString(reason, 1); len(rules) == 1 {
		return rules[0]
	}
	return ""
}

func matchLocalEvidenceHash(
	text string,
	preferredStart, preferredEnd int,
	expected string,
) (int, int, bool) {
	length := preferredEnd - preferredStart
	if text == "" || length <= 0 {
		return 0, 0, false
	}
	matches := func(start, end int) bool {
		if start < 0 || end > len(text) || end-start <= 0 {
			return false
		}
		sum := sha256.Sum256([]byte(text[start:end]))
		return fmt.Sprintf("%x", sum[:]) == expected
	}
	if preferredStart >= 0 && matches(preferredStart, preferredEnd) {
		return preferredStart, preferredEnd, true
	}
	// Some model outputs count Unicode code points rather than UTF-8 bytes.
	runes := []rune(text)
	if preferredStart >= 0 && preferredEnd <= len(runes) {
		runesQuote := string(runes[preferredStart:preferredEnd])
		sum := sha256.Sum256([]byte(runesQuote))
		if fmt.Sprintf("%x", sum[:]) == expected {
			start := len(string(runes[:preferredStart]))
			return start, start + len(runesQuote), true
		}
	}
	for start := 0; start+length <= len(text); start++ {
		if matches(start, start+length) {
			return start, start + length, true
		}
	}
	return 0, 0, false
}

func localEvidenceSlice(text string, start, end int) string {
	if start < 0 || end > len(text) || end <= start {
		return ""
	}
	return text[start:end]
}

func firstNonEmptyLocal(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

var localEvidenceRuleIDPattern = regexp.MustCompile(
	`[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)+`,
)

func localEvidenceRuleIDs(
	result protocol.PlatformAuditResult,
) (map[string]bool, bool) {
	ids := make(map[string]bool)
	hasRegexFinding := false
	for _, finding := range result.Findings {
		if !strings.EqualFold(strings.TrimSpace(finding.SourceKind), "ai_regex") {
			continue
		}
		hasRegexFinding = true
		for _, value := range localEvidenceRuleIDPattern.FindAllString(
			finding.Reason, -1,
		) {
			ids[value] = true
		}
	}
	return ids, hasRegexFinding
}

func localMatchTargetsFinding(
	match aimatch.Match,
	result protocol.PlatformAuditResult,
	expectedRules map[string]bool,
	hasRegexFinding bool,
) bool {
	if len(result.Findings) == 0 {
		return true
	}
	if expectedRules[match.RuleID] {
		return true
	}
	if hasRegexFinding {
		return false
	}
	ruleID := strings.ToLower(strings.TrimSpace(match.RuleID))
	category := strings.ToLower(strings.TrimSpace(match.Category))
	for _, finding := range result.Findings {
		findingCategory := strings.ToLower(strings.TrimSpace(finding.Category))
		if findingCategory == "" || findingCategory == "unknown" {
			continue
		}
		if findingCategory == category ||
			strings.HasPrefix(ruleID, findingCategory+".") ||
			(findingCategory == "secret" && category == "credential") ||
			(findingCategory == "credential" && category == "secret") {
			return true
		}
	}
	return false
}

func localSessionIdentity(
	session *telemetry.Session,
) (string, string) {
	if session == nil {
		return "", ""
	}
	processName := strings.TrimSpace(session.Process.Name)
	if processName == "" {
		processName = strings.TrimSpace(session.Process.Executable)
	}
	target := strings.TrimSpace(session.Host)
	if target == "" {
		target = strings.TrimSpace(session.Destination)
	}
	return processName, target
}

func convertPlatformEvidence(
	values []protocol.PlatformAuditEvidence,
) []telemetry.PlatformAuditEvidence {
	result := make([]telemetry.PlatformAuditEvidence, 0, len(values))
	for _, value := range values {
		result = append(result, telemetry.PlatformAuditEvidence{
			MessageID: value.MessageID, ToolUseID: value.ToolUseID,
			SourceKind: value.SourceKind, Role: value.Role, Event: value.Event,
			ToolName: value.ToolName, RuleID: value.RuleID,
			Start: value.Start, End: value.End, Quote: value.Quote,
			EvidenceHash: value.EvidenceHash, QuoteHash: value.QuoteHash,
			Truncated: value.Truncated,
		})
	}
	return result
}
