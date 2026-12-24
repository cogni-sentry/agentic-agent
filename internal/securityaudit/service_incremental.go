package securityaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"sort"
	"strings"
)

const incrementalAuditWindow = 160

func (s *Service) incrementalAuditMessages(
	sessionID string,
	messages []Message,
	historySummary string,
) ([]Message, int, int, bool) {
	sourceCount := len(messages)
	if sourceCount == 0 {
		return nil, 0, 0, false
	}
	base := s.sourceConversation(sessionID)
	common := commonAuditMessagePrefix(base, messages)
	fingerprints := s.sourceMessageFingerprints(sessionID)
	if len(base) == 0 || common == 0 {
		common = commonAuditFingerprintPrefix(fingerprints, messages)
	}
	if common == 0 {
		common = alignedAuditFingerprintOverlap(fingerprints, messages)
	}
	if common > 0 {
		delta := messages[common:]
		if len(delta) == 0 {
			return selectIncrementalAuditWindow(messages, sourceCount),
				sourceCount, common, true
		}
		selected := selectIncrementalAuditWindow(delta, len(delta))
		selected = includeLatestTaskContext(selected, messages)
		selected = includeToolCallContext(selected, messages)
		return selected, sourceCount, common, len(delta) <= incrementalAuditWindow
	}
	selected := selectIncrementalAuditWindow(messages, sourceCount)
	selected = includeToolCallContext(selected, messages)
	if sourceCount <= incrementalAuditWindow {
		return selected, sourceCount, 0, true
	}
	// A persisted summary covers older completed groups, but cannot prove that
	// every omitted message in the current oversized turn was analyzed.
	return selected, sourceCount, 0, false
}

func selectIncrementalAuditWindow(messages []Message, sourceCount int) []Message {
	if sourceCount <= incrementalAuditWindow {
		return append([]Message(nil), messages...)
	}
	start := sourceCount - incrementalAuditWindow
	indexes := make(map[int]bool, incrementalAuditWindow+2)
	for index := start; index < sourceCount; index++ {
		indexes[index] = true
	}
	for index := sourceCount - 1; index >= 0; index-- {
		role := strings.ToLower(strings.TrimSpace(messages[index].Role))
		if role == "system" || role == "developer" {
			indexes[index] = true
			break
		}
	}
	for index := sourceCount - 1; index >= 0; index-- {
		role := strings.ToLower(strings.TrimSpace(messages[index].Role))
		if role == "user" {
			indexes[index] = true
			break
		}
	}
	ordered := make([]int, 0, len(indexes))
	for index := range indexes {
		ordered = append(ordered, index)
	}
	sort.Ints(ordered)
	result := make([]Message, 0, len(ordered))
	for _, index := range ordered {
		result = append(result, messages[index])
	}
	return result
}

func includeLatestTaskContext(selected, source []Message) []Message {
	if len(source) == 0 {
		return selected
	}
	have := make(map[string]bool, len(selected))
	for _, message := range selected {
		have[auditMessageIdentity(message)] = true
	}
	add := make([]Message, 0, 2)
	for index := len(source) - 1; index >= 0; index-- {
		role := strings.ToLower(strings.TrimSpace(source[index].Role))
		if role == "system" || role == "developer" {
			identity := auditMessageIdentity(source[index])
			if !have[identity] {
				add = append(add, source[index])
				have[identity] = true
			}
			break
		}
	}
	for index := len(source) - 1; index >= 0; index-- {
		role := strings.ToLower(strings.TrimSpace(source[index].Role))
		if role == "user" {
			identity := auditMessageIdentity(source[index])
			if !have[identity] {
				add = append(add, source[index])
				have[identity] = true
			}
			break
		}
	}
	if len(add) == 0 {
		return selected
	}
	sort.SliceStable(add, func(i, j int) bool {
		return messageSourceSequence(source, add[i]) < messageSourceSequence(source, add[j])
	})
	return append(add, selected...)
}

// includeToolCallContext keeps the matching ToolCall in the model-audit
// window whenever a selected ToolResult would otherwise cross the truncation
// boundary. Canonical sandbox facts are paired independently, but the model
// auditor also needs both sides of the action to assess intent and effect.
func includeToolCallContext(selected, source []Message) []Message {
	if len(selected) == 0 || len(source) == 0 {
		return selected
	}
	have := make(map[string]bool, len(selected))
	for _, message := range selected {
		have[auditMessageIdentity(message)] = true
	}
	add := make([]Message, 0)
	for _, result := range selected {
		callID := strings.TrimSpace(result.ToolUseID)
		if callID == "" || !isToolResultMessage(result) {
			continue
		}
		callSelected := false
		for _, candidate := range selected {
			if strings.TrimSpace(candidate.ToolUseID) == callID &&
				isToolCallMessage(candidate) {
				callSelected = true
				break
			}
		}
		if callSelected {
			continue
		}
		for index := len(source) - 1; index >= 0; index-- {
			candidate := source[index]
			if strings.TrimSpace(candidate.ToolUseID) != callID ||
				!isToolCallMessage(candidate) {
				continue
			}
			identity := auditMessageIdentity(candidate)
			if !have[identity] {
				add = append(add, candidate)
				have[identity] = true
			}
			break
		}
	}
	if len(add) == 0 {
		return selected
	}
	sort.SliceStable(add, func(i, j int) bool {
		return messageSourceSequence(source, add[i]) < messageSourceSequence(source, add[j])
	})
	return append(add, selected...)
}

func isToolCallMessage(message Message) bool {
	switch strings.ToLower(strings.TrimSpace(message.Event)) {
	case "tool_use", "tool_call", "tool_calls", "function_call":
		return true
	default:
		return false
	}
}

func isToolResultMessage(message Message) bool {
	switch strings.ToLower(strings.TrimSpace(message.Event)) {
	case "tool_result", "function_result", "tool_output", "function_output",
		"tool_response", "function_response", "tool_use_result",
		"function_call_output", "function_response_snake":
		return true
	default:
		return false
	}
}

func messageSourceSequence(messages []Message, target Message) int {
	identity := auditMessageIdentity(target)
	for index, message := range messages {
		if auditMessageIdentity(message) == identity {
			return index
		}
	}
	return -1
}

func (s *Service) sourceConversation(sessionID string) []Message {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	s.sourceMessageMu.Lock()
	defer s.sourceMessageMu.Unlock()
	return append([]Message(nil), s.sourceMessages[sessionID]...)
}

func (s *Service) rememberSourceMessages(sessionID string, messages []Message) {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	s.sourceMessageMu.Lock()
	defer s.sourceMessageMu.Unlock()
	if s.sourceMessages == nil {
		s.sourceMessages = make(map[string][]Message)
	}
	if s.sourceFingerprints == nil {
		s.sourceFingerprints = make(map[string][]string)
	}
	if _, exists := s.sourceMessages[sessionID]; !exists && len(s.sourceMessages) >= maxInMemoryResults {
		for existing := range s.sourceMessages {
			delete(s.sourceMessages, existing)
			break
		}
	}
	s.sourceMessages[sessionID] = append([]Message(nil), messages...)
	fingerprints := auditMessageFingerprints(messages)
	s.sourceFingerprints[sessionID] = append([]string(nil), fingerprints...)
	if s.sourceStateRepo != nil {
		if err := s.sourceStateRepo.SaveSecurityAuditSourceFingerprints(sessionID, fingerprints); err != nil {
			log.Printf("save security audit source state: %v", err)
		}
	}
}

func (s *Service) sourceMessageFingerprints(sessionID string) []string {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	s.sourceMessageMu.Lock()
	defer s.sourceMessageMu.Unlock()
	if fingerprints, ok := s.sourceFingerprints[sessionID]; ok {
		return append([]string(nil), fingerprints...)
	}
	if s.sourceStateRepo == nil {
		return nil
	}
	fingerprints, found, err := s.sourceStateRepo.LoadSecurityAuditSourceFingerprints(sessionID)
	if err != nil || !found {
		return nil
	}
	if s.sourceFingerprints == nil {
		s.sourceFingerprints = make(map[string][]string)
	}
	s.sourceFingerprints[sessionID] = append([]string(nil), fingerprints...)
	return append([]string(nil), fingerprints...)
}

func commonAuditMessagePrefix(left, right []Message) int {
	limit := min(len(left), len(right))
	for index := 0; index < limit; index++ {
		if auditMessageIdentity(left[index]) != auditMessageIdentity(right[index]) {
			return index
		}
	}
	return limit
}

func commonAuditFingerprintPrefix(fingerprints []string, messages []Message) int {
	limit := min(len(fingerprints), len(messages))
	for index := 0; index < limit; index++ {
		if fingerprints[index] != auditMessageFingerprint(messages[index]) {
			return index
		}
	}
	return limit
}

func alignedAuditFingerprintOverlap(fingerprints []string, messages []Message) int {
	if len(fingerprints) < 8 || len(messages) < 8 {
		return 0
	}
	// A streamed final assistant message can replace the previous partial tail.
	// Anchor on a short stable prefix tail and align it inside the new snapshot.
	for trim := 0; trim <= min(3, len(fingerprints)-1); trim++ {
		anchor := len(fingerprints) - 1 - trim
		for current := len(messages) - 1; current >= 0; current-- {
			if fingerprints[anchor] != auditMessageFingerprint(messages[current]) {
				continue
			}
			matched := 0
			for anchor-matched-1 >= 0 && current-matched-1 >= 0 &&
				fingerprints[anchor-matched-1] ==
					auditMessageFingerprint(messages[current-matched-1]) {
				matched++
				if matched >= 8 {
					return current + 1
				}
			}
		}
	}
	return 0
}

func auditMessageFingerprints(messages []Message) []string {
	result := make([]string, 0, len(messages))
	for _, message := range messages {
		result = append(result, auditMessageFingerprint(message))
	}
	return result
}

func auditMessageFingerprint(message Message) string {
	digest := sha256.Sum256([]byte(auditMessageIdentity(message)))
	return hex.EncodeToString(digest[:])
}

func auditMessageIdentity(message Message) string {
	return strings.Join([]string{
		strings.TrimSpace(message.Role), strings.TrimSpace(message.Event),
		strings.TrimSpace(message.ToolName), strings.TrimSpace(message.ToolUseID),
		message.Content,
	}, "\x00")
}

func recordIncrementalCoverage(result *EngineResult, reason string) {
	if result == nil {
		return
	}
	result.CoverageStatus = "partial"
	result.CoverageReasons = appendUniqueStrings(result.CoverageReasons, reason)
	if result.Action == "allow" {
		result.Action = "not_evaluable"
		result.Passed = false
		result.RiskLevel = "unknown"
		if strings.TrimSpace(result.Reason) == "" {
			result.Reason = "增量审计上下文窗口未完整覆盖"
		}
	}
}
