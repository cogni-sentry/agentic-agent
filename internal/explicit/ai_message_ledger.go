package explicit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aimatchbridge"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/streamparse"
	"agentic-agent/internal/telemetry"
)

// planAIRequestMessageLedger compares complete request messages with the
// terminal's durable message ledger. Local analysis and platform reporting
// have independent completion state: a locally analyzed message may still
// require reporting, while a rule change may require local analysis without
// re-uploading messages the platform already owns.
func (p *Proxy) planAIRequestMessageLedger(
	inspection *aiRequestIncrementInspection,
	classification aitraffic.Result,
) (aiRequestIncrementPlan, bool) {
	if p == nil || p.config.Telemetry == nil ||
		!p.config.Telemetry.AIConversationStorageAvailable() ||
		inspection == nil || inspection.stateKey == "" ||
		inspection.messageCount == 0 {
		return aiRequestIncrementPlan{}, false
	}
	existingRows, loadErr := p.config.Telemetry.LoadAIConversationMessages(
		inspection.stateKey,
		telemetry.AIConversationDirectionRequest,
	)
	if loadErr != nil {
		log.Printf(
			"load persistent AI request messages state=%q: %v; forcing full local analysis and report",
			inspection.stateKey, loadErr,
		)
		return fullAIRequestLedgerPlan(inspection, classification), true
	}
	existing := make(map[string]telemetry.AIConversationMessage, len(existingRows))
	for _, row := range existingRows {
		existing[row.ID()] = row
	}
	now := time.Now().UTC()
	stored := make([]telemetry.AIConversationMessage, 0, inspection.messageCount)
	for index, raw := range inspection.messages {
		role, event, toolName, toolUseID := storedAIMessageMetadata(raw)
		message := telemetry.AIConversationMessage{
			StateKey:    inspection.stateKey,
			Direction:   telemetry.AIConversationDirectionRequest,
			ContentHash: inspection.messageIDs[index][:strings.LastIndex(inspection.messageIDs[index], ":")],
			Occurrence:  storedAIMessageOccurrence(inspection.messageIDs[index]),
			Role:        role, Event: event, ToolName: toolName, ToolUseID: toolUseID,
			Content: bytes.TrimSpace(raw), FirstSeenAt: now, LastSeenAt: now,
		}
		stored = append(stored, telemetry.NormalizeAIConversationMessage(message))
	}
	saveErr := p.config.Telemetry.SaveAIConversationMessages(stored)
	if saveErr != nil {
		log.Printf(
			"persist complete AI request messages state=%q: %v; forcing full local analysis and report",
			inspection.stateKey, saveErr,
		)
		return fullAIRequestLedgerPlan(inspection, classification), true
	}

	rulesetVersion := aimatch.CurrentRulesetVersion()
	analysisIndexes := make([]int, 0)
	reportIndexes := make([]int, 0)
	analysisIDs := make([]string, 0)
	reportIDs := make([]string, 0)
	for index, message := range stored {
		previous, found := existing[message.ID()]
		analysisComplete := found &&
			previous.AnalysisComplete &&
			strings.TrimSpace(previous.AnalysisRuleset) ==
				strings.TrimSpace(rulesetVersion) &&
			bytes.Equal(previous.Content, message.Content)
		if !analysisComplete {
			analysisIndexes = append(analysisIndexes, index)
			analysisIDs = append(analysisIDs, message.ID())
		}
		if !found || !previous.ReportAcknowledged {
			reportIndexes = append(reportIndexes, index)
			reportIDs = append(reportIDs, message.ID())
		}
	}
	analysisBody, err := aiInspectionSubsetBody(inspection, analysisIndexes)
	if err != nil {
		return fullAIRequestLedgerPlan(inspection, classification), true
	}
	reportBody, err := aiInspectionSubsetBody(inspection, reportIndexes)
	if err != nil {
		return fullAIRequestLedgerPlan(inspection, classification), true
	}
	incremental := len(reportIndexes) > 0 &&
		len(reportIndexes) < inspection.messageCount
	return aiRequestIncrementPlan{
		body:           reportBody,
		analysisBody:   analysisBody,
		incremental:    incremental,
		hasReport:      len(reportIndexes) > 0,
		messageCount:   inspection.messageCount,
		stateKey:       inspection.stateKey,
		classification: classification,
		analysisIDs:    analysisIDs,
		reportIDs:      reportIDs,
	}, true
}

func fullAIRequestLedgerPlan(
	inspection *aiRequestIncrementInspection,
	classification aitraffic.Result,
) aiRequestIncrementPlan {
	ids := append([]string(nil), inspection.messageIDs...)
	return aiRequestIncrementPlan{
		body:           append([]byte(nil), inspection.body...),
		analysisBody:   append([]byte(nil), inspection.body...),
		incremental:    false,
		hasReport:      true,
		messageCount:   inspection.messageCount,
		stateKey:       inspection.stateKey,
		classification: classification,
		analysisIDs:    ids,
		reportIDs:      append([]string(nil), ids...),
	}
}

func aiInspectionSubsetBody(
	inspection *aiRequestIncrementInspection,
	indexes []int,
) ([]byte, error) {
	if len(indexes) == 0 {
		return nil, nil
	}
	if len(indexes) == len(inspection.messages) {
		return append([]byte(nil), inspection.body...), nil
	}
	messages := make([]json.RawMessage, 0, len(indexes))
	for _, index := range indexes {
		if index < 0 || index >= len(inspection.messages) {
			return nil, errors.New("AI message selection index out of range")
		}
		messages = append(messages, inspection.messages[index])
	}
	return buildIncrementalAIAuditBody(
		inspection.envelope, inspection.messageKey, messages,
	)
}

func storedAIMessageOccurrence(id string) int {
	index := strings.LastIndex(id, ":")
	if index < 0 {
		return 1
	}
	occurrence := 0
	for _, character := range id[index+1:] {
		if character < '0' || character > '9' {
			return 1
		}
		occurrence = occurrence*10 + int(character-'0')
	}
	if occurrence <= 0 {
		return 1
	}
	return occurrence
}

func storedAIMessageMetadata(raw []byte) (role, event, toolName, toolUseID string) {
	var envelope struct {
		Role      string `json:"role"`
		Type      string `json:"type"`
		Event     string `json:"event"`
		Name      string `json:"name"`
		ToolName  string `json:"tool_name"`
		ToolUseID string `json:"tool_use_id"`
		CallID    string `json:"call_id"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return "", "", "", ""
	}
	role = strings.ToLower(strings.TrimSpace(envelope.Role))
	event = strings.ToLower(strings.TrimSpace(envelope.Event))
	if event == "" {
		event = strings.ToLower(strings.TrimSpace(envelope.Type))
	}
	toolName = strings.TrimSpace(envelope.ToolName)
	if toolName == "" {
		toolName = strings.TrimSpace(envelope.Name)
	}
	toolUseID = strings.TrimSpace(envelope.ToolUseID)
	if toolUseID == "" {
		toolUseID = strings.TrimSpace(envelope.CallID)
	}
	return role, event, toolName, toolUseID
}

func (p *Proxy) markAIRequestMessagesAnalyzed(plan aiRequestIncrementPlan) {
	if p == nil || p.config.Telemetry == nil ||
		plan.stateKey == "" || len(plan.analysisIDs) == 0 {
		return
	}
	if err := p.config.Telemetry.MarkAIConversationMessagesAnalyzed(
		plan.stateKey,
		telemetry.AIConversationDirectionRequest,
		aimatch.CurrentRulesetVersion(),
		plan.analysisIDs,
		time.Now().UTC(),
	); err != nil {
		log.Printf("mark local AI request messages analyzed state=%q: %v", plan.stateKey, err)
	}
}

func (p *Proxy) storeAIResponseLedgerMessages(
	stateKey string,
	sourcePrefix string,
	content []byte,
	contentType string,
	statusCode int,
) []telemetry.AIConversationMessage {
	if p == nil || p.config.Telemetry == nil ||
		!p.config.Telemetry.AIConversationStorageAvailable() ||
		strings.TrimSpace(stateKey) == "" || len(content) == 0 {
		return nil
	}
	sourcePrefix = strings.TrimSpace(sourcePrefix)
	existing, err := p.config.Telemetry.LoadAIConversationMessages(
		stateKey, telemetry.AIConversationDirectionResponse,
	)
	if err != nil {
		log.Printf("load AI response message ledger state=%q: %v", stateKey, err)
		return nil
	}
	existingBySource := make(
		map[string]telemetry.AIConversationMessage,
		len(existing),
	)
	highestOccurrence := make(map[string]int, len(existing))
	for _, message := range existing {
		if message.SourceID != "" {
			existingBySource[message.SourceID] = message
		}
		if message.Occurrence > highestOccurrence[message.ContentHash] {
			highestOccurrence[message.ContentHash] = message.Occurrence
		}
	}

	type responseMessage struct {
		sourceSuffix string
		role         string
		event        string
		toolName     string
		toolUseID    string
		content      []byte
	}
	parsed := streamparse.Analyze(
		nil,
		content,
		nil,
		map[string][]string{"Content-Type": {contentType}},
		statusCode,
	)
	items := make([]responseMessage, 0, len(parsed.Messages))
	for index, message := range aimatchbridge.CanonicalStreamMessages(
		parsed.Messages, "response",
	) {
		encoded, encodeErr := json.Marshal(message)
		if encodeErr != nil || len(encoded) == 0 {
			continue
		}
		items = append(items, responseMessage{
			sourceSuffix: strconv.Itoa(index),
			role:         message.Role,
			event:        message.Event,
			toolName:     message.ToolName,
			toolUseID:    message.ToolUseID,
			content:      encoded,
		})
	}
	if len(items) == 0 {
		items = append(items, responseMessage{
			sourceSuffix: "response-body",
			role:         "assistant",
			event:        "response",
			content:      append([]byte(nil), content...),
		})
	}

	now := time.Now().UTC()
	result := make([]telemetry.AIConversationMessage, 0, len(items))
	toSave := make([]telemetry.AIConversationMessage, 0, len(items))
	for _, item := range items {
		sourceID := sourcePrefix + ":" + item.sourceSuffix
		if existingMessage, found := existingBySource[sourceID]; found {
			result = append(result, existingMessage)
			continue
		}
		hash := sha256.Sum256(item.content)
		contentHash := hex.EncodeToString(hash[:])
		highestOccurrence[contentHash]++
		message := telemetry.NormalizeAIConversationMessage(
			telemetry.AIConversationMessage{
				StateKey:    stateKey,
				Direction:   telemetry.AIConversationDirectionResponse,
				SourceID:    sourceID,
				ContentHash: contentHash,
				Occurrence:  highestOccurrence[contentHash],
				Role:        item.role,
				Event:       item.event,
				ToolName:    item.toolName,
				ToolUseID:   item.toolUseID,
				Content:     item.content,
				FirstSeenAt: now,
				LastSeenAt:  now,
			},
		)
		result = append(result, message)
		toSave = append(toSave, message)
	}
	if len(toSave) == 0 {
		return result
	}
	if err := p.config.Telemetry.SaveAIConversationMessages(toSave); err != nil {
		log.Printf("persist complete AI response message state=%q: %v", stateKey, err)
		return nil
	}
	return result
}

func (p *Proxy) markAIResponseMessagesAnalyzed(
	messages []telemetry.AIConversationMessage,
) {
	if p == nil || p.config.Telemetry == nil || len(messages) == 0 {
		return
	}
	ids := make([]string, 0, len(messages))
	stateKey := ""
	for _, message := range messages {
		if message.ID() == "" {
			continue
		}
		stateKey = message.StateKey
		ids = append(ids, message.ID())
	}
	if stateKey == "" || len(ids) == 0 {
		return
	}
	if err := p.config.Telemetry.MarkAIConversationMessagesAnalyzed(
		stateKey,
		telemetry.AIConversationDirectionResponse,
		aimatch.CurrentRulesetVersion(),
		ids,
		time.Now().UTC(),
	); err != nil {
		log.Printf(
			"mark local AI response message analyzed state=%q: %v",
			stateKey, err,
		)
	}
}

func (p *Proxy) acquireAIRequestLedgerPlan(
	inspection *aiRequestIncrementInspection,
	classification aitraffic.Result,
) (aiRequestIncrementPlan, bool) {
	plan, ok := p.planAIRequestMessageLedger(inspection, classification)
	if !ok {
		return aiRequestIncrementPlan{}, false
	}
	stateKey, messageCount := p.reserveFullAIAuditBaseline(
		inspection, classification,
	)
	if stateKey != "" {
		plan.stateKey = stateKey
	}
	if messageCount > 0 {
		plan.messageCount = messageCount
	}
	return plan, true
}
