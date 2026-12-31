package explicit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/assets"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	localConversationMode          = "local_history"
	localConversationRoute         = "local_history"
	localConversationProtocol      = "local-history"
	localConversationAuditRevision = "integrity-v3"
	localConversationSeenLimit     = 1024
)

type localConversationSeenState struct {
	digest         [sha256.Size]byte
	rulesetVersion string
}

type localConversationSyntheticMessage struct {
	Role       string                      `json:"role"`
	Event      string                      `json:"event,omitempty"`
	Content    string                      `json:"content"`
	ToolCalls  []localConversationToolCall `json:"tool_calls,omitempty"`
	ToolCallID string                      `json:"tool_call_id,omitempty"`
	ToolName   string                      `json:"tool_name,omitempty"`
	IsError    bool                        `json:"is_error,omitempty"`
	Truncated  bool                        `json:"truncated,omitempty"`
}

type localConversationToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type localConversationRequestBody struct {
	Model    string                              `json:"model,omitempty"`
	Messages []localConversationSyntheticMessage `json:"messages"`
}

// ConsumeLocalConversations implements assets.LocalConversationConsumer.
// Asset discovery supplies validated, bounded, unredacted messages. Guard
// converts each snapshot into ordinary chat request/response bodies, evaluates
// the same deterministic rules as local MITM, mirrors the result into terminal
// session data, and asynchronously reports it when a management platform is
// configured.
func (p *Proxy) ConsumeLocalConversations(
	ctx context.Context,
	snapshots []assets.LocalConversationSnapshot,
) {
	if p == nil || len(snapshots) == 0 {
		return
	}
	ordered := append([]assets.LocalConversationSnapshot(nil), snapshots...)
	sort.Slice(ordered, func(left, right int) bool {
		leftKey := localConversationSnapshotKey(ordered[left])
		rightKey := localConversationSnapshotKey(ordered[right])
		return leftKey < rightKey
	})
	for _, snapshot := range ordered {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		p.consumeLocalConversation(ctx, snapshot)
	}
}

func (p *Proxy) consumeLocalConversation(
	ctx context.Context,
	snapshot assets.LocalConversationSnapshot,
) {
	messages, retainedTruncated := normalizedLocalConversationMessages(snapshot)
	if len(messages) == 0 || strings.TrimSpace(snapshot.SessionID) == "" {
		return
	}
	if p.config.Telemetry != nil &&
		p.config.Telemetry.HasPreferredMITMCapture(snapshot.AppID, snapshot.SessionID) {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	stateKey := "local-conversation-v1\x00" +
		strings.TrimSpace(snapshot.Source) + "\x00" +
		strings.TrimSpace(snapshot.Home) + "\x00" +
		strings.TrimSpace(snapshot.AppID) + "\x00" +
		strings.TrimSpace(snapshot.SessionID)
	digest := localConversationContentDigest(snapshot, messages)
	analysisVersion := currentLocalConversationAnalysisVersion()
	processedVersion := analysisVersion
	flowID, chatSessionID, requestID := localConversationAuditIdentity(
		snapshot, digest, analysisVersion,
	)
	backfillMetadata := func() {
		if p.config.Telemetry != nil {
			p.config.Telemetry.BackfillLocalConversationMetadata(
				flowID, snapshot.SessionID, snapshot.Title, snapshot.Workspace,
			)
		}
	}
	if p.gatewayForwardTransport == nil {
		// Standalone mode has no report sink. Mark the local-only pass
		// differently so a later authenticated Guard configuration uploads the
		// same transcript instead of mistaking it for an acknowledged report.
		processedVersion = "local-only:" + processedVersion
	}

	p.localConversationMu.Lock()
	defer p.localConversationMu.Unlock()
	if p.localConversationSeen == nil {
		p.localConversationSeen = make(map[string]localConversationSeenState)
	}
	seen := localConversationSeenState{digest: digest, rulesetVersion: processedVersion}
	if previous, found := p.localConversationSeen[stateKey]; found &&
		previous.digest == digest && previous.rulesetVersion == processedVersion {
		backfillMetadata()
		return
	}
	if p.config.Telemetry != nil {
		persisted, found, err := p.config.Telemetry.LoadLocalConversationState(stateKey)
		if err != nil {
			logLocalConversationStateError("load", snapshot, err)
		} else if found && persisted.Digest == digest &&
			strings.TrimSpace(persisted.RulesetVersion) == processedVersion {
			p.localConversationSeen[stateKey] = seen
			backfillMetadata()
			return
		}
	}
	requestMessages, responseMessages := splitLocalConversationMessages(messages)
	requestTruncated := localConversationMessagesTruncated(requestMessages)
	responseTruncated := localConversationMessagesTruncated(responseMessages)
	requestBody, err := marshalLocalConversationBody(
		snapshot.Model, requestMessages,
	)
	if err != nil {
		return
	}
	responseBody := []byte(nil)
	if len(responseMessages) > 0 {
		responseBody, err = marshalLocalConversationBody(
			snapshot.Model, responseMessages,
		)
		if err != nil {
			return
		}
	}
	// snapshot.Truncated describes the history window: an adapter may have
	// omitted older turns before this exchange was selected. Those turns are
	// not part of the current request or response, so they must not invalidate
	// every retained message. Only a clipped message that will actually be
	// evaluated makes its own side incomplete.
	requestComplete := !requestTruncated
	responseComplete := !responseTruncated
	requestReason := ""
	if !requestComplete {
		requestReason = "local_conversation_truncated"
	}
	responseReason := ""
	if !responseComplete {
		responseReason = "local_conversation_truncated"
	}
	requestStructure := localConversationStructure(requestMessages, "messages")
	var responseStructure *telemetry.AIContentStructure
	if len(responseMessages) > 0 {
		responseStructure = localConversationStructure(responseMessages, "response")
	}
	protocolName := strings.TrimSpace(snapshot.Protocol)
	if protocolName == "" {
		protocolName = localConversationProtocol
	}
	headers := map[string][]string{"Content-Type": {"application/json"}}
	requestSHA := ""
	if requestComplete {
		requestSHA = localContentSHA256(requestBody)
	}
	requestResult := localAIReportRegexResult(
		requestID+":request", aimatch.DirectionRequest, protocolName,
		requestBody, nil, headers, nil, 0,
		requestComplete, requestReason, requestSHA,
	)
	var responseResult *aimatch.Result
	if len(responseBody) > 0 {
		responseSHA := ""
		if responseComplete {
			responseSHA = localContentSHA256(responseBody)
		}
		result := localAIReportRegexResult(
			requestID+":response", aimatch.DirectionResponse, protocolName,
			requestBody, responseBody, headers, headers, http.StatusOK,
			responseComplete, responseReason, responseSHA,
		)
		responseResult = &result
	}
	if !p.recordLocalConversationSession(
		snapshot, requestStructure, responseStructure,
		flowID, chatSessionID, requestID,
		requestBody, responseBody, requestResult, responseResult,
		snapshot.Truncated || retainedTruncated,
	) {
		return
	}
	metadata := p.localConversationMetadata(snapshot, chatSessionID)
	p.queueLocalConversationReport(
		ctx, snapshot, metadata, flowID, chatSessionID, requestID,
		protocol.AIAuditPhaseRequest, requestBody, nil,
		requestComplete, false, requestResult,
	)
	if len(responseBody) > 0 && responseResult != nil {
		p.queueLocalConversationReport(
			ctx, snapshot, metadata, flowID, chatSessionID, requestID,
			protocol.AIAuditPhaseResponse, requestBody, responseBody,
			requestComplete, responseComplete, *responseResult,
		)
	}
	if p.config.Telemetry != nil {
		if err := p.config.Telemetry.SaveLocalConversationState(
			stateKey, telemetry.LocalConversationIngestionState{
				Digest: digest, RulesetVersion: processedVersion,
				UpdatedAt: time.Now().UTC(),
			},
		); err != nil {
			logLocalConversationStateError("save", snapshot, err)
		}
	}
	p.localConversationSeen[stateKey] = seen
	if len(p.localConversationSeen) > localConversationSeenLimit {
		// The persisted table remains authoritative for unchanged sessions;
		// clearing only bounds resident memory when many conversations churn.
		p.localConversationSeen = map[string]localConversationSeenState{
			stateKey: seen,
		}
	}
}

func currentLocalConversationAnalysisVersion() string {
	return strings.Join([]string{
		localConversationAuditRevision,
		aimatch.EngineVersion,
		aimatch.NormalizerVersion,
		aimatch.CurrentRulesetVersion(),
		aimatch.CurrentRuleFingerprint(),
	}, ":")
}

func localConversationStructure(
	messages []telemetry.AIMessagePreview,
	format string,
) *telemetry.AIContentStructure {
	if len(messages) == 0 {
		return &telemetry.AIContentStructure{Format: format}
	}
	copied := make([]telemetry.AIMessagePreview, len(messages))
	for index, message := range messages {
		copied[index] = message
		copied[index].ToolCalls = append([]string(nil), message.ToolCalls...)
		copied[index].ToolCallDetails = append(
			[]telemetry.AIToolCallDetail(nil),
			message.ToolCallDetails...,
		)
	}
	return &telemetry.AIContentStructure{
		Format:   format,
		Messages: copied,
	}
}

func normalizedLocalConversationMessages(
	snapshot assets.LocalConversationSnapshot,
) ([]telemetry.AIMessagePreview, bool) {
	result := make([]telemetry.AIMessagePreview, 0, len(snapshot.Messages))
	retainedTruncated := false
	for _, message := range snapshot.Messages {
		if message.Truncated {
			retainedTruncated = true
		}
		role := strings.ToLower(strings.TrimSpace(message.Role))
		switch role {
		case "user", "assistant", "system", "developer", "tool":
		case "model":
			role = "assistant"
		case "function":
			role = "tool"
		default:
			continue
		}
		if !message.Truncated && strings.TrimSpace(message.Content) == "" &&
			len(message.ToolCalls) == 0 &&
			len(message.ToolCallDetails) == 0 {
			continue
		}
		copied := message
		copied.Role = role
		copied.ToolCalls = append([]string(nil), message.ToolCalls...)
		copied.ToolCallDetails = append(
			[]telemetry.AIToolCallDetail(nil), message.ToolCallDetails...,
		)
		if len(copied.ToolCallDetails) == 0 && len(copied.ToolCalls) > 0 {
			for index, arguments := range copied.ToolCalls {
				name := "tool_call"
				var shaped map[string]any
				if json.Unmarshal([]byte(arguments), &shaped) == nil {
					for _, key := range []string{"tool", "tool_name", "name"} {
						if value, ok := shaped[key].(string); ok && strings.TrimSpace(value) != "" {
							name = strings.TrimSpace(value)
							break
						}
					}
				}
				copied.ToolCallDetails = append(copied.ToolCallDetails, telemetry.AIToolCallDetail{
					ID:   fmt.Sprintf("local-call-%d-%d", len(result), index),
					Name: name, Arguments: arguments,
				})
			}
		}
		result = append(result, copied)
	}
	return result, retainedTruncated
}

func localConversationMessagesTruncated(messages []telemetry.AIMessagePreview) bool {
	for _, message := range messages {
		if message.Truncated {
			return true
		}
	}
	return false
}

func localConversationContentDigest(
	snapshot assets.LocalConversationSnapshot,
	messages []telemetry.AIMessagePreview,
) [sha256.Size]byte {
	hash := sha256.New()
	write := func(value string) {
		_, _ = fmt.Fprintf(hash, "%d:", len(value))
		_, _ = hash.Write([]byte(value))
	}
	write(snapshot.Model)
	write(strconvBool(snapshot.Truncated))
	for _, message := range messages {
		write(message.Role)
		write(message.Event)
		write(message.Content)
		write(strconvBool(message.Truncated))
		write(message.ToolName)
		write(message.ToolUseID)
		write(strconvBool(message.IsError))
		for _, call := range message.ToolCalls {
			write(call)
		}
		for _, call := range message.ToolCallDetails {
			write(call.ID)
			write(call.Name)
			write(call.Arguments)
		}
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func strconvBool(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func splitLocalConversationMessages(
	messages []telemetry.AIMessagePreview,
) ([]telemetry.AIMessagePreview, []telemetry.AIMessagePreview) {
	split := len(messages)
	for index := len(messages) - 1; index >= 0; index-- {
		if messages[index].Role == "user" {
			split = index + 1
			break
		}
	}
	if split == len(messages) {
		for index, message := range messages {
			if message.Role == "assistant" || message.Role == "tool" {
				split = index
				break
			}
		}
	}
	return messages[:split], messages[split:]
}

func marshalLocalConversationBody(
	model string,
	messages []telemetry.AIMessagePreview,
) ([]byte, error) {
	body := localConversationRequestBody{
		Model:    strings.TrimSpace(model),
		Messages: make([]localConversationSyntheticMessage, 0, len(messages)),
	}
	for index, message := range messages {
		converted := localConversationSyntheticMessage{
			Role: message.Role, Event: message.Event, Content: message.Content,
			ToolCallID: message.ToolUseID, ToolName: message.ToolName,
			IsError: message.IsError, Truncated: message.Truncated,
		}
		if len(message.ToolCallDetails) > 0 {
			for callIndex, detail := range message.ToolCallDetails {
				call := localConversationToolCall{
					ID:   detail.ID,
					Type: "function",
				}
				if call.ID == "" {
					call.ID = fmt.Sprintf("local-call-%d-%d", index, callIndex)
				}
				call.Function.Name = firstNonEmptyLocalValue(detail.Name, "tool_call")
				call.Function.Arguments = detail.Arguments
				converted.ToolCalls = append(converted.ToolCalls, call)
			}
		} else {
			for callIndex, arguments := range message.ToolCalls {
				call := localConversationToolCall{
					ID:   fmt.Sprintf("local-call-%d-%d", index, callIndex),
					Type: "function",
				}
				call.Function.Name = "local_tool"
				call.Function.Arguments = arguments
				converted.ToolCalls = append(converted.ToolCalls, call)
			}
		}
		body.Messages = append(body.Messages, converted)
	}
	return json.Marshal(body)
}

func firstNonEmptyLocalValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func localConversationSnapshotKey(snapshot assets.LocalConversationSnapshot) string {
	return strings.Join([]string{
		snapshot.Home, snapshot.Source, snapshot.AppID, snapshot.SessionID,
	}, "\x00")
}

func localConversationAuditIdentity(
	snapshot assets.LocalConversationSnapshot,
	digest [sha256.Size]byte,
	analysisVersion string,
) (flowID, chatSessionID, requestID string) {
	scope := sha256.Sum256([]byte(localConversationSnapshotKey(snapshot)))
	flowID = hex.EncodeToString(scope[:16])
	chatSessionID = "local-history:" + strings.TrimSpace(snapshot.Source) +
		":" + hex.EncodeToString(scope[:12])
	policy := sha256.Sum256([]byte(strings.TrimSpace(analysisVersion)))
	requestID = flowID + ":" + hex.EncodeToString(digest[:8]) +
		":" + hex.EncodeToString(policy[:4])
	return flowID, chatSessionID, requestID
}

func (p *Proxy) localConversationRouting(
	snapshot assets.LocalConversationSnapshot,
) (provider, host, protocolName string) {
	provider = strings.TrimSpace(snapshot.Provider)
	if provider == "" {
		provider = strings.TrimSpace(snapshot.AppName)
	}
	if provider == "" {
		provider = "local"
	}
	host = strings.TrimSpace(snapshot.TargetHost)
	if host == "" {
		host = strings.ToLower(provider) + ".local"
	}
	protocolName = strings.TrimSpace(snapshot.Protocol)
	if protocolName == "" {
		protocolName = localConversationProtocol
	}
	return provider, host, protocolName
}

func (p *Proxy) localConversationMetadata(
	snapshot assets.LocalConversationSnapshot,
	chatSessionID string,
) map[string][]string {
	headers := make(http.Header)
	setIfNotEmpty(headers, protocol.HeaderTerminalID, p.config.TerminalID)
	setIfNotEmpty(headers, protocol.HeaderAppID, snapshot.AppID)
	setIfNotEmpty(headers, protocol.HeaderEnvironment, p.config.Environment)
	headers.Set(protocol.HeaderCaptureMode, localConversationMode)
	setIfNotEmpty(headers, protocol.HeaderChatSessionID, chatSessionID)
	headers.Set("Content-Type", "application/json")
	return aiAuditMetadataMap(headers)
}

func (p *Proxy) recordLocalConversationSession(
	snapshot assets.LocalConversationSnapshot,
	requestStructure, responseStructure *telemetry.AIContentStructure,
	flowID, chatSessionID, requestID string,
	requestBody, responseBody []byte,
	requestResult aimatch.Result,
	responseResult *aimatch.Result,
	truncated bool,
) bool {
	store := p.config.Telemetry
	if store == nil {
		return false
	}
	_, host, _ := p.localConversationRouting(snapshot)
	store.BeginWithOptions(flowID, telemetry.BeginOptions{
		Mode:        localConversationMode,
		Route:       localConversationRoute,
		Protocol:    localConversationProtocol,
		Source:      snapshot.Source,
		Destination: "local-app-data",
		Process: telemetry.ProcessInfo{
			AppID: snapshot.AppID, Name: snapshot.AppName,
		},
		Method: "LOCAL",
		Host:   host,
		Path:   "/local-history/" + snapshot.Source,
	})
	if !store.SetCaptureProvenance(flowID, telemetry.CaptureSourceLocalHistory, snapshot.SessionID) {
		return false
	}
	store.SetConversationMetadata(flowID, snapshot.Title, snapshot.Workspace)
	store.SetClassification(
		flowID, "ai", "confirmed",
		"validated local application transcript normalized as AI model input/output",
		[]string{
			"source=" + snapshot.Source,
			"capture_source=" + snapshot.CaptureSource,
			"request_id=" + requestID,
		},
		localConversationRoute,
	)
	store.SetChatSessionID(flowID, chatSessionID)
	analysis := telemetry.AnalyzeRequestContent(requestBody)
	store.SetAIContent(flowID, telemetry.AIContent{
		Model:          snapshot.Model,
		RequestPreview: analysis.Preview,
		// The synthetic request body is only a transport for regex/report
		// matching. Persist the adapter's role-aware structure directly so
		// reasoning and tool-event semantics survive unchanged.
		RequestStructure: requestStructure,
		Truncated:        truncated || analysis.Truncated,
	})
	store.SetAIRequestMatch(flowID, &requestResult)
	if len(responseBody) > 0 {
		preview, previewTruncated := telemetry.ResponseContentPreview(responseBody)
		store.RecordAIResponse(
			flowID, preview, responseStructure,
			truncated || previewTruncated, "",
		)
	}
	if responseResult != nil {
		store.SetAIResponseMatch(flowID, responseResult)
	}
	store.End(flowID, telemetry.EndOptions{
		State: "closed", Route: localConversationRoute,
		StatusCode:    http.StatusOK,
		RequestBytes:  int64(len(requestBody)),
		ResponseBytes: int64(len(responseBody)),
	})
	return true
}

func (p *Proxy) queueLocalConversationReport(
	ctx context.Context,
	snapshot assets.LocalConversationSnapshot,
	metadata map[string][]string,
	flowID, chatSessionID, requestID, phase string,
	requestBody, responseBody []byte,
	requestComplete, responseComplete bool,
	result aimatch.Result,
) {
	if phase != protocol.AIAuditPhaseRequest && phase != protocol.AIAuditPhaseResponse {
		return
	}
	provider, host, protocolName := p.localConversationRouting(snapshot)
	report := protocol.AIAuditReport{
		Version:             1,
		Phase:               phase,
		ReportID:            requestID + ":" + phase,
		RequestID:           requestID,
		FlowID:              flowID,
		ChatSessionID:       chatSessionID,
		ProviderSessionID:   snapshot.SessionID,
		CaptureSource:       telemetry.CaptureSourceLocalHistory,
		ObservedAt:          time.Now().UTC(),
		TargetScheme:        "local",
		TargetHost:          host,
		Destination:         "local-app-data",
		Method:              "LOCAL",
		URL:                 "local-history://" + snapshot.Source + "/" + snapshot.SessionID,
		AIProvider:          provider,
		AIProtocol:          protocolName,
		RequestHeaders:      map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:         append([]byte(nil), requestBody...),
		RequestBodyBytes:    int64(len(requestBody)),
		RequestTruncated:    !requestComplete,
		RequestMessageCount: len(snapshot.Messages),
		LocalMetadata:       cloneAIAuditMetadata(metadata),
	}
	if phase == protocol.AIAuditPhaseResponse {
		report.ResponseStatusCode = http.StatusOK
		report.ResponseHeaders = map[string][]string{"Content-Type": {"application/json"}}
		report.ResponseBody = append([]byte(nil), responseBody...)
		report.ResponseBodyBytes = int64(len(responseBody))
		report.ResponseTruncated = !responseComplete
	}
	if result.ContentSHA256 != "" {
		report.AIRegexResults = []aimatch.Result{result}
	}
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, "http://"+host+"/"+phase, nil,
	)
	if err != nil {
		return
	}
	p.queueLocalAIAudit(request, report)
}

func logLocalConversationStateError(
	operation string,
	snapshot assets.LocalConversationSnapshot,
	err error,
) {
	// Source and app identity are safe to log; path, title and message content
	// are deliberately excluded.
	log.Printf(
		"local conversation state %s failed source=%q app_id=%q session_id=%q: %v\n",
		operation, snapshot.Source, snapshot.AppID, snapshot.SessionID, err,
	)
}
