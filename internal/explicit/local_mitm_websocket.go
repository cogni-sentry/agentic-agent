package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aimatchbridge"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/streamparse"
	"agentic-agent/internal/telemetry"
)

const (
	localWebSocketRelayFrameBytes = 1 << 20
	localWebSocketContinueIdle    = 100 * time.Millisecond
)

type localMITMWebSocketFrameEvent struct {
	frame aitraffic.WebSocketFrame
	err   error
}

type localMITMCountingReader struct {
	reader io.Reader
	bytes  int64
}

func (reader *localMITMCountingReader) Read(buffer []byte) (int, error) {
	count, err := reader.reader.Read(buffer)
	reader.bytes += int64(count)
	return count, err
}

type localMITMCountingReadWriteCloser struct {
	io.ReadWriteCloser
	readBytes int64
}

func (connection *localMITMCountingReadWriteCloser) Read(buffer []byte) (int, error) {
	count, err := connection.ReadWriteCloser.Read(buffer)
	connection.readBytes += int64(count)
	return count, err
}

// relayLocalMITMUpgrade preserves the ordinary bidirectional relay for
// sessions already confirmed AI. For a WebSocket handshake without an AI
// message in its HTTP request it
// reconstructs complete client/server messages within the same bounded session
// budget. A confirmed AI message causes the still-unused connection to be
// replayed through the Gateway; otherwise buffered frames are released to the
// original direct connection unchanged.
func (p *Proxy) relayLocalMITMUpgrade(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	response *http.Response,
	meta localMITMConnection,
	forwarded *localMITMForwardContext,
) {
	upstream, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		log.Printf(
			"local MITM WebSocket upgrade body is not bidirectional flow=%q host=%q type=%T",
			forwardedFlowID(forwarded), localMITMUpgradeHost(response), response.Body,
		)
		_ = response.Body.Close()
		return
	}
	response.Body = nil
	if err := response.Write(client); err != nil {
		_ = upstream.Close()
		return
	}
	if forwarded == nil {
		relayBidirectional(client, clientReader, upstream)
		return
	}
	if forwarded.route == "local_ai_gateway" {
		p.relayAuditedLocalMITMWebSocket(
			ctx,
			client,
			upstream,
			readLocalMITMWebSocketFrames(clientReader),
			readLocalMITMWebSocketFrames(upstream),
			meta,
			forwarded,
		)
		return
	}
	if !forwarded.inspectWebSocket || forwarded.route != "local_direct" {
		started := time.Now()
		clientInput := &localMITMCountingReader{reader: clientReader}
		upstreamInput := &localMITMCountingReadWriteCloser{ReadWriteCloser: upstream}
		relayBidirectional(client, clientInput, upstreamInput)
		p.observeLocalMITMWebSocketOutcome(
			response,
			meta,
			forwarded,
			time.Since(started),
			clientInput.bytes+upstreamInput.readBytes,
		)
		return
	}
	started := time.Now()
	clientInput := &localMITMCountingReader{reader: clientReader}
	upstreamInput := &localMITMCountingReadWriteCloser{ReadWriteCloser: upstream}
	p.inspectUnknownLocalMITMWebSocket(
		ctx,
		client,
		clientInput,
		upstreamInput,
		meta,
		forwarded,
	)
	p.observeLocalMITMWebSocketOutcome(
		response,
		meta,
		forwarded,
		time.Since(started),
		clientInput.bytes+upstreamInput.readBytes,
	)
}

func (p *Proxy) observeLocalMITMWebSocketOutcome(
	response *http.Response,
	meta localMITMConnection,
	forwarded *localMITMForwardContext,
	elapsed time.Duration,
	bytes int64,
) {
	if p == nil || p.localMITMOriginRetries == nil ||
		response == nil || response.Request == nil || response.Request.URL == nil ||
		forwarded == nil ||
		forwarded.route != "local_direct" ||
		forwarded.classification.Class != aitraffic.ClassNonAI {
		return
	}
	host := normalizeLocalMITMHost(response.Request.URL.Host)
	key := localMITMOriginFallbackKey(
		meta.process,
		host,
		response.Request.URL.Scheme,
		response.Request.Method,
		response.Request.URL.Path,
	)
	if key == "" {
		return
	}
	withoutUsefulData := bytes < localMITMWebSocketFailureMaxBytes
	if !withoutUsefulData {
		p.localMITMOriginRetries.clearWebSocketFailures(key)
		return
	}
	if !p.localMITMOriginRetries.recordWebSocketFailure(key, time.Now()) {
		return
	}
	if p.config.OriginTransportIncompatibleHandler != nil {
		p.config.OriginTransportIncompatibleHandler(
			host,
			meta.process,
			string(aitraffic.ClassNonAI),
		)
	}
	log.Printf(
		"local MITM dynamic WebSocket transport fallback: non-AI upgrade closed without useful data; keeping this app and target on raw transport for this Guard process lifetime host=%q path=%q process=%q observed_for=%s bytes=%d",
		host,
		response.Request.URL.Path,
		meta.process.Executable,
		elapsed.Round(time.Millisecond),
		bytes,
	)
}

func forwardedFlowID(forwarded *localMITMForwardContext) string {
	if forwarded == nil {
		return ""
	}
	return forwarded.flowID
}

func localMITMUpgradeHost(response *http.Response) string {
	if response == nil || response.Request == nil || response.Request.URL == nil {
		return ""
	}
	return response.Request.URL.Host
}

func (p *Proxy) relayAuditedLocalMITMWebSocket(
	ctx context.Context,
	client net.Conn,
	upstream io.ReadWriteCloser,
	clientFrames <-chan localMITMWebSocketFrameEvent,
	upstreamFrames <-chan localMITMWebSocketFrameEvent,
	meta localMITMConnection,
	forwarded *localMITMForwardContext,
) {
	clientMessages := &aitraffic.WebSocketMessageReconstructor{}
	upstreamMessages := &aitraffic.WebSocketMessageReconstructor{}
	responseAssembler := aimatchbridge.NewWebSocketResponseAggregator()
	var clientBuffered [][]byte
	var upstreamBuffered [][]byte
	var requestStructure *telemetry.AIContentStructure
	var responseStructure *telemetry.AIContentStructure

	writeBuffered := func(
		destination io.Writer,
		frames [][]byte,
	) error {
		for _, raw := range frames {
			if _, err := destination.Write(raw); err != nil {
				return err
			}
		}
		return nil
	}
	auditMessage := func(
		phase string,
		payload []byte,
		truncated bool,
	) bool {
		if len(payload) == 0 {
			return true
		}
		request := forwarded.request
		if request == nil {
			return true
		}
		outcome := p.auditLocalMITMWebSocketMessage(
			ctx,
			request,
			forwarded,
			phase,
			payload,
			truncated,
		)
		if !outcome.blocked() {
			return true
		}
		if p.config.Telemetry != nil {
			p.config.Telemetry.End(
				forwarded.flowID,
				telemetry.EndOptions{
					State: "closed",
					Route: "local_ai_gateway",
					Error: outcome.Reason,
				},
			)
		}
		_ = client.Close()
		_ = upstream.Close()
		return false
	}

	for {
		select {
		case event := <-clientFrames:
			if event.err != nil {
				_ = writeBuffered(upstream, clientBuffered)
				_ = client.Close()
				_ = upstream.Close()
				return
			}
			if event.frame.Opcode >= 0x8 {
				if _, err := upstream.Write(event.frame.Raw); err != nil {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
				continue
			}
			clientBuffered = append(clientBuffered, event.frame.Raw)
			inspection := inspectLocalMITMWebSocketFrame(
				clientMessages,
				event.frame,
				forwarded.classifier,
				forwarded.host,
			)
			if !inspection.complete {
				continue
			}
			if inspection.classification.Class == aitraffic.ClassAI &&
				!auditMessage(protocol.AIAuditPhaseRequest, inspection.payload, inspection.truncated) {
				return
			}
			if p.config.Telemetry != nil {
				p.recordLocalMITMWebSocketContent(
					forwarded.flowID, inspection.payload, inspection.opcode,
					true, &requestStructure, &responseStructure,
				)
			}
			if err := writeBuffered(upstream, clientBuffered); err != nil {
				_ = client.Close()
				_ = upstream.Close()
				return
			}
			clientBuffered = nil
		case event := <-upstreamFrames:
			if event.err != nil {
				_ = writeBuffered(client, upstreamBuffered)
				_ = client.Close()
				_ = upstream.Close()
				return
			}
			if event.frame.Opcode >= 0x8 {
				if _, err := client.Write(event.frame.Raw); err != nil {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
				continue
			}
			upstreamBuffered = append(upstreamBuffered, event.frame.Raw)
			message := reconstructLocalMITMWebSocketMessage(
				upstreamMessages,
				event.frame,
			)
			if !message.complete {
				continue
			}
			if !message.stop && !message.truncated {
				for _, complete := range responseAssembler.Observe(message.payload) {
					outcome := p.auditLocalMITMCanonicalWebSocketResponse(
						ctx, forwarded.request, forwarded, complete,
					)
					if outcome.blocked() {
						_ = client.Close()
						_ = upstream.Close()
						return
					}
				}
			}
			if !message.stop && p.config.Telemetry != nil {
				p.recordLocalMITMWebSocketContent(
					forwarded.flowID, message.payload, message.opcode,
					false, &requestStructure, &responseStructure,
				)
			}
			// A truncated transport message cannot prove a complete logical
			// response. It is forwarded but never fed to the assembler or
			// reported as a partial model message.
			if err := writeBuffered(client, upstreamBuffered); err != nil {
				_ = client.Close()
				_ = upstream.Close()
				return
			}
			upstreamBuffered = nil
		}
	}
}

func (p *Proxy) auditLocalMITMWebSocketMessage(
	ctx context.Context,
	request *http.Request,
	forwarded *localMITMForwardContext,
	phase string,
	payload []byte,
	truncated bool,
) localAIAuditOutcome {
	classification := forwarded.classification
	provider := strings.TrimSpace(classification.Provider)
	if provider == "" {
		provider = forwarded.host
	}
	aiProtocol := strings.TrimSpace(classification.Protocol)
	if aiProtocol == "" {
		aiProtocol = "websocket"
	}
	report := protocol.AIAuditReport{
		Version:        1,
		Phase:          phase,
		ReportID:       forwarded.flowID + ":" + phase,
		RequestID:      forwarded.flowID,
		FlowID:         forwarded.flowID,
		ChatSessionID:  strings.TrimSpace(request.Header.Get(protocol.HeaderChatSessionID)),
		TargetScheme:   forwarded.scheme,
		TargetHost:     forwarded.host,
		Destination:    forwarded.target,
		Method:         request.Method,
		URL:            request.URL.RequestURI(),
		AIProvider:     provider,
		AIProtocol:     aiProtocol,
		RequestHeaders: localAIAuditHeaders(request.Header),
	}
	if phase == protocol.AIAuditPhaseRequest {
		report.RequestBody = append([]byte(nil), payload...)
		report.RequestBodyBytes = int64(len(payload))
		report.RequestTruncated = truncated
	} else {
		report.ResponseStatusCode = http.StatusSwitchingProtocols
		report.ResponseHeaders = map[string][]string{"Content-Type": {"application/json"}}
		report.ResponseBody = append([]byte(nil), payload...)
		report.ResponseBodyBytes = int64(len(payload))
		report.ResponseTruncated = truncated
	}
	if !p.localAIAuditWaitEnabled() {
		p.queueLocalAIAudit(request, report)
		return localAIAuditOutcome{Decision: protocol.AIAuditDecisionAllow}
	}
	return p.submitLocalAIAudit(ctx, request, report)
}

func (p *Proxy) auditLocalMITMCanonicalWebSocketResponse(
	ctx context.Context,
	request *http.Request,
	forwarded *localMITMForwardContext,
	complete aimatchbridge.CanonicalWebSocketResponse,
) localAIAuditOutcome {
	flowID := strings.TrimSpace(forwarded.flowID)
	sum := sha256.Sum256([]byte(complete.ResponseID))
	exchangeID := flowID + ":ws:" + hex.EncodeToString(sum[:8])
	captureID := exchangeID + ":response"
	headers := map[string][]string{"Content-Type": {"application/json"}}
	result := localAIReportRegexResult(
		captureID, aimatch.DirectionResponse,
		firstNonEmptyWebSocketValue(
			forwarded.classification.Protocol, "websocket",
		),
		nil, complete.Body, nil, headers, http.StatusOK, true, "",
		localContentSHA256(complete.Body),
	)
	if p.config.Telemetry != nil {
		p.config.Telemetry.SetAIResponseMatch(flowID, &result)
	}
	report := protocol.AIAuditReport{
		Version:            1,
		Phase:              protocol.AIAuditPhaseResponse,
		ReportID:           captureID,
		RequestID:          exchangeID,
		FlowID:             flowID,
		ChatSessionID:      strings.TrimSpace(request.Header.Get(protocol.HeaderChatSessionID)),
		TargetScheme:       forwarded.scheme,
		TargetHost:         forwarded.host,
		Destination:        forwarded.target,
		Method:             request.Method,
		URL:                request.URL.RequestURI(),
		AIProvider:         firstNonEmptyWebSocketValue(forwarded.classification.Provider, forwarded.host),
		AIProtocol:         firstNonEmptyWebSocketValue(forwarded.classification.Protocol, "websocket"),
		RequestHeaders:     localAIAuditHeaders(request.Header),
		ResponseStatusCode: http.StatusOK,
		ResponseHeaders:    headers,
		ResponseBodyBytes:  int64(len(complete.Body)),
		AIRegexResults:     []aimatch.Result{result},
	}
	if len(complete.Body) > localAIAuditAsyncBodyBytes {
		capture, err := p.writeLocalAICapture(
			captureID, bytes.NewReader(complete.Body),
		)
		if err != nil {
			log.Printf(
				"store complete WebSocket response flow=%q response=%q failed: %v; no partial response will be reported",
				flowID, complete.ResponseID, err,
			)
		} else {
			report.ResponseCaptureID = capture.ID
			report.ResponseCaptureFile = capture.Path
			report.ResponseCaptureSHA256 = capture.SHA256
			report.ResponseCaptureBytes = capture.Bytes
			report.ResponseBodyBytes = capture.Bytes
			if capture.Bytes > localAIReportInlineLimit {
				if capturedResult, matchErr := analyzeLocalAICaptureRegex(
					capture.Path,
					aimatch.Capture{
						ID: captureID, Direction: aimatch.DirectionResponse,
						Protocol: report.AIProtocol, ContentType: "application/json",
						Complete: true, ContentSHA256: capture.SHA256,
					},
					nil, headers, http.StatusOK,
				); matchErr == nil {
					result = capturedResult
					report.AIRegexResults = []aimatch.Result{result}
					if p.config.Telemetry != nil {
						p.config.Telemetry.SetAIResponseMatch(flowID, &result)
					}
				}
			}
		}
	} else {
		report.ResponseBody = append([]byte(nil), complete.Body...)
	}
	if !p.localAIAuditWaitEnabled() {
		p.queueLocalAIAudit(request, report)
		return localAIAuditOutcome{Decision: protocol.AIAuditDecisionAllow}
	}
	return p.submitLocalAIAudit(ctx, request, report)
}

func firstNonEmptyWebSocketValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (p *Proxy) inspectUnknownLocalMITMWebSocket(
	ctx context.Context,
	client net.Conn,
	clientReader io.Reader,
	upstream io.ReadWriteCloser,
	meta localMITMConnection,
	forwarded *localMITMForwardContext,
) {
	clientFrames := readLocalMITMWebSocketFrames(clientReader)
	upstreamFrames := readLocalMITMWebSocketFrames(upstream)
	var clientBuffered [][]byte
	var upstreamBuffered [][]byte
	clientMessages := &aitraffic.WebSocketMessageReconstructor{}
	upstreamMessages := &aitraffic.WebSocketMessageReconstructor{}
	var idle *time.Timer
	var idleC <-chan time.Time
	for {
		select {
		case event := <-clientFrames:
			if event.err != nil {
				releaseDirectWebSocket(
					client, upstream, clientBuffered, upstreamBuffered,
					clientFrames, upstreamFrames,
				)
				return
			}
			if event.frame.Opcode >= 0x8 {
				if _, err := upstream.Write(event.frame.Raw); err != nil {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
				continue
			}
			clientBuffered = append(clientBuffered, event.frame.Raw)
			inspection := inspectLocalMITMWebSocketFrame(
				clientMessages,
				event.frame,
				forwarded.classifier,
				forwarded.host,
			)
			inspection.fromClient = true
			if inspection.classification.Class == aitraffic.ClassAI {
				if p.migrateLocalMITMWebSocket(
					ctx,
					client,
					upstream,
					clientReader,
					clientFrames,
					upstreamFrames,
					clientBuffered,
					upstreamBuffered,
					meta,
					forwarded,
					inspection.classification,
					inspection,
				) {
					return
				}
				releaseDirectWebSocket(
					client, upstream, clientBuffered, upstreamBuffered,
					clientFrames, upstreamFrames,
				)
				return
			}
			if inspection.stop {
				releaseDirectWebSocket(
					client, upstream, clientBuffered, upstreamBuffered,
					clientFrames, upstreamFrames,
				)
				return
			}
			if inspection.complete {
				if idle != nil {
					if !idle.Stop() {
						select {
						case <-idle.C:
						default:
						}
					}
				}
				idle = time.NewTimer(localWebSocketContinueIdle)
				idleC = idle.C
			}
			if !inspection.complete && idle != nil {
				if !idle.Stop() {
					select {
					case <-idle.C:
					default:
					}
				}
				idleC = nil
				idle = nil
			}
		case event := <-upstreamFrames:
			if event.err != nil {
				releaseDirectWebSocket(
					client, upstream, clientBuffered, upstreamBuffered,
					clientFrames, upstreamFrames,
				)
				return
			}
			if event.frame.Opcode >= 0x8 {
				if _, err := client.Write(event.frame.Raw); err != nil {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
				continue
			}
			upstreamBuffered = append(upstreamBuffered, event.frame.Raw)
			message := reconstructLocalMITMWebSocketMessage(
				upstreamMessages,
				event.frame,
			)
			if message.stop || message.truncated {
				releaseDirectWebSocket(
					client, upstream, clientBuffered, upstreamBuffered,
					clientFrames, upstreamFrames,
				)
				return
			}
			if message.complete {
				if idle != nil {
					if !idle.Stop() {
						select {
						case <-idle.C:
						default:
						}
					}
				}
				idle = time.NewTimer(localWebSocketContinueIdle)
				idleC = idle.C
			}
			if !message.complete && idle != nil {
				if !idle.Stop() {
					select {
					case <-idle.C:
					default:
					}
				}
				idleC = nil
				idle = nil
			}
		case <-idleC:
			releaseDirectWebSocket(
				client, upstream, clientBuffered, upstreamBuffered,
				clientFrames, upstreamFrames,
			)
			return
		}
	}
}

type localMITMWebSocketInspection struct {
	classification aitraffic.Result
	complete       bool
	stop           bool
	payload        []byte
	truncated      bool
	fromClient     bool
	opcode         byte
}

type localMITMWebSocketMessage struct {
	payload   []byte
	complete  bool
	truncated bool
	stop      bool
	reason    string
	opcode    byte
}

func reconstructLocalMITMWebSocketMessage(
	reconstructor *aitraffic.WebSocketMessageReconstructor,
	frame aitraffic.WebSocketFrame,
) localMITMWebSocketMessage {
	if frame.Compressed {
		return localMITMWebSocketMessage{
			complete: true, stop: true,
			reason: "compressed WebSocket message could not be reconstructed; no known model message schema matched",
		}
	}
	message, complete, err := reconstructor.Add(frame, aitraffic.MaxSessionBytes)
	if err != nil {
		return localMITMWebSocketMessage{
			complete: true, stop: true,
			reason: "WebSocket message could not be reconstructed; no known model message schema matched",
		}
	}
	truncated := false
	if !complete && reconstructor.InspectionBudgetExhausted() {
		message = reconstructor.InspectionPrefix()
		complete = true
		truncated = true
	}
	opcode := reconstructor.LastMessageOpcode()
	if opcode == 0 {
		opcode = frame.Opcode
	}
	return localMITMWebSocketMessage{
		payload:   message,
		complete:  complete,
		truncated: truncated,
		opcode:    opcode,
	}
}

func inspectLocalMITMWebSocketFrame(
	reconstructor *aitraffic.WebSocketMessageReconstructor,
	frame aitraffic.WebSocketFrame,
	classifier *localMITMSessionClassifier,
	host string,
) localMITMWebSocketInspection {
	reconstructed := reconstructLocalMITMWebSocketMessage(reconstructor, frame)
	if reconstructed.stop {
		return localMITMWebSocketInspection{classification: aitraffic.Result{
			Class: aitraffic.ClassNonAI, Confidence: aitraffic.ConfidenceConfirmed,
			Reason: reconstructed.reason,
		}, complete: true, stop: true}
	}
	if !reconstructed.complete {
		return localMITMWebSocketInspection{}
	}
	contentType := "application/octet-stream"
	if frame.Opcode == 0x1 {
		contentType = "application/json"
	}
	result, inspected := classifier.inspectPayload(reconstructed.payload, contentType, host)
	if result.Class == aitraffic.ClassAI {
		return localMITMWebSocketInspection{
			classification: result, complete: true, stop: true,
			payload: append([]byte(nil), reconstructed.payload...), truncated: reconstructed.truncated,
			opcode: reconstructed.opcode,
		}
	}
	if reconstructed.truncated || !inspected || !classifier.streamInspectionPending() {
		return localMITMWebSocketInspection{classification: aitraffic.Result{
			Class: aitraffic.ClassNonAI, Confidence: aitraffic.ConfidenceConfirmed,
			Reason: "no known large-language-model message format matched the bounded WebSocket inspection budget",
		}, complete: true, stop: true}
	}
	return localMITMWebSocketInspection{
		classification: aitraffic.Result{
			Class: aitraffic.ClassNonAI, Confidence: aitraffic.ConfidenceConfirmed,
			Reason: localMITMNonAIMatchReason,
		},
		complete: true,
	}
}

func (p *Proxy) recordLocalMITMWebSocketContent(
	flowID string,
	payload []byte,
	opcode byte,
	fromClient bool,
	request **telemetry.AIContentStructure,
	response **telemetry.AIContentStructure,
) {
	if p == nil || p.config.Telemetry == nil || flowID == "" || len(payload) == 0 {
		return
	}
	incoming := localMITMWebSocketMessagePreviews(payload, opcode, fromClient)
	if len(incoming) == 0 {
		return
	}
	if fromClient {
		if *request == nil {
			*request = &telemetry.AIContentStructure{
				Format: "websocket", Stream: true,
			}
		}
		(*request).Messages = mergeLocalMITMWebSocketMessages(
			(*request).Messages, incoming,
		)
		p.config.Telemetry.SetAIContent(flowID, telemetry.AIContent{
			RequestStructure: *request,
		})
		return
	}
	if *response == nil {
		*response = &telemetry.AIContentStructure{
			Format: "websocket", Stream: true,
		}
	}
	(*response).Messages = mergeLocalMITMWebSocketMessages(
		(*response).Messages, incoming,
	)
	p.config.Telemetry.SetAIContent(flowID, telemetry.AIContent{
		ResponseStructure: *response,
	})
}

func localMITMWebSocketMessagePreviews(
	payload []byte,
	opcode byte,
	fromClient bool,
) []telemetry.AIMessagePreview {
	messages := streamparse.ParseWebSocketPayload(payload, opcode, func() string {
		if fromClient {
			return "request"
		}
		return "response"
	}())
	result := make([]telemetry.AIMessagePreview, 0, len(messages))
	for _, message := range messages {
		content := strings.TrimSpace(message.Dialog)
		if content == "" {
			content = strings.TrimSpace(message.Text)
		}
		if content == "" {
			continue
		}
		role := "assistant"
		if fromClient || message.Role == "user" {
			role = "user"
		}
		if !fromClient && role == "user" {
			continue
		}
		result = append(result, telemetry.AIMessagePreview{
			Role: role, Content: content,
		})
	}
	return result
}

func mergeLocalMITMWebSocketMessages(
	existing, incoming []telemetry.AIMessagePreview,
) []telemetry.AIMessagePreview {
	result := append([]telemetry.AIMessagePreview(nil), existing...)
	for _, message := range incoming {
		if message.Role == "assistant" && strings.TrimSpace(message.Content) != "" &&
			len(message.ToolCalls) == 0 && len(message.ToolCallDetails) == 0 &&
			len(result) > 0 && result[len(result)-1].Role == "assistant" &&
			len(result[len(result)-1].ToolCalls) == 0 &&
			len(result[len(result)-1].ToolCallDetails) == 0 {
			last := &result[len(result)-1]
			switch {
			case message.Content == last.Content ||
				strings.HasPrefix(last.Content, message.Content):
			case strings.HasPrefix(message.Content, last.Content):
				last.Content = message.Content
			default:
				last.Content += message.Content
			}
			last.Truncated = last.Truncated || message.Truncated
			continue
		}
		result = append(result, message)
	}
	return result
}

func (p *Proxy) migrateLocalMITMWebSocket(
	ctx context.Context,
	client net.Conn,
	direct io.ReadWriteCloser,
	_ io.Reader,
	clientFrames <-chan localMITMWebSocketFrameEvent,
	directFrames <-chan localMITMWebSocketFrameEvent,
	clientBuffered [][]byte,
	upstreamBuffered [][]byte,
	meta localMITMConnection,
	forwarded *localMITMForwardContext,
	classification aitraffic.Result,
	inspection localMITMWebSocketInspection,
) bool {
	if !p.localGatewayPathAvailable() ||
		forwarded == nil || !forwarded.inspectWebSocket {
		return false
	}
	if classification.Class != aitraffic.ClassAI {
		return false
	}
	forwarded.classification = classification
	forwarded.route = "local_ai_gateway"
	request := forwarded.request
	if request == nil {
		return false
	}
	phase := protocol.AIAuditPhaseRequest
	if !inspection.fromClient {
		phase = protocol.AIAuditPhaseResponse
	}
	outcome := p.auditLocalMITMWebSocketMessage(
		ctx,
		request,
		forwarded,
		phase,
		inspection.payload,
		inspection.truncated,
	)
	if outcome.blocked() {
		if p.config.Telemetry != nil {
			p.config.Telemetry.End(
				forwarded.flowID,
				telemetry.EndOptions{
					State: "closed",
					Route: "local_ai_gateway",
					Error: outcome.Reason,
				},
			)
		}
		_ = client.Close()
		_ = direct.Close()
		return true
	}
	if p.config.Telemetry != nil {
		p.config.Telemetry.RecordNetworkAIAsset(
			forwarded.host,
			classification.Provider,
			"websocket",
			meta.process,
			classification.Reason,
			classification.Evidence,
			time.Now().UTC(),
		)
		p.config.Telemetry.SetClassification(
			forwarded.flowID,
			string(classification.Class),
			string(classification.Confidence),
			classification.Reason,
			classification.Evidence,
			"local_ai_gateway",
		)
		p.config.Telemetry.UpdateRoute(forwarded.flowID, "local_ai_gateway")
		if inspection.fromClient {
			analysis := telemetry.AnalyzeRequestContent(inspection.payload)
			structure := analysis.Structure
			if structure == nil || len(structure.Messages) == 0 {
				if previews := localMITMWebSocketMessagePreviews(
					inspection.payload, inspection.opcode, true,
				); len(previews) > 0 {
					structure = &telemetry.AIContentStructure{
						Format: "websocket", Stream: true, Messages: previews,
					}
				}
			}
			p.config.Telemetry.SetAIContent(forwarded.flowID, telemetry.AIContent{
				Model:            analysis.Model,
				RequestPreview:   analysis.Preview,
				RequestStructure: structure,
				Truncated:        inspection.truncated || analysis.Truncated,
			})
		} else {
			preview, previewTruncated := telemetry.ResponseContentPreview(inspection.payload)
			structure := telemetry.ResponseStructure(inspection.payload, preview)
			if structure == nil || len(structure.Messages) == 0 {
				if previews := localMITMWebSocketMessagePreviews(
					inspection.payload, inspection.opcode, false,
				); len(previews) > 0 {
					structure = &telemetry.AIContentStructure{
						Format: "websocket", Stream: true, Messages: previews,
					}
				}
			}
			p.config.Telemetry.SetAIContent(forwarded.flowID, telemetry.AIContent{
				ResponsePreview:   preview,
				ResponseStructure: structure,
				Truncated:         inspection.truncated || previewTruncated,
			})
		}
	}
	for _, raw := range upstreamBuffered {
		if _, err := client.Write(raw); err != nil {
			_ = client.Close()
			_ = direct.Close()
			return true
		}
	}
	for _, raw := range clientBuffered {
		if _, err := direct.Write(raw); err != nil {
			_ = client.Close()
			_ = direct.Close()
			return true
		}
	}
	p.relayAuditedLocalMITMWebSocket(
		ctx,
		client,
		direct,
		clientFrames,
		directFrames,
		meta,
		forwarded,
	)
	return true
}

func readLocalMITMWebSocketFrames(
	reader io.Reader,
) <-chan localMITMWebSocketFrameEvent {
	events := make(chan localMITMWebSocketFrameEvent, 8)
	go func() {
		defer close(events)
		for {
			frame, err := aitraffic.ReadWebSocketFrame(
				reader,
				localWebSocketRelayFrameBytes,
			)
			events <- localMITMWebSocketFrameEvent{frame: frame, err: err}
			if err != nil {
				return
			}
		}
	}()
	return events
}

func relayBidirectional(
	client net.Conn,
	clientReader io.Reader,
	upstream io.ReadWriteCloser,
) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = client.Close()
	<-done
}

func releaseDirectWebSocket(
	client net.Conn,
	upstream io.ReadWriteCloser,
	clientBuffered [][]byte,
	upstreamBuffered [][]byte,
	clientFrames <-chan localMITMWebSocketFrameEvent,
	upstreamFrames <-chan localMITMWebSocketFrameEvent,
) {
	for _, raw := range clientBuffered {
		if _, err := upstream.Write(raw); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
	}
	for _, raw := range upstreamBuffered {
		if _, err := client.Write(raw); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
	}
	relayWebSocketFrameChannels(
		client,
		upstream,
		clientFrames,
		upstreamFrames,
	)
}

func relayWebSocketFrameChannels(
	client net.Conn,
	upstream io.ReadWriteCloser,
	clientFrames <-chan localMITMWebSocketFrameEvent,
	upstreamFrames <-chan localMITMWebSocketFrameEvent,
) {
	for clientFrames != nil || upstreamFrames != nil {
		select {
		case event, ok := <-clientFrames:
			if !ok {
				clientFrames = nil
				continue
			}
			if event.err != nil {
				_ = replayEventError(event.err, client, upstream)
				return
			}
			if _, err := upstream.Write(event.frame.Raw); err != nil {
				_ = client.Close()
				_ = upstream.Close()
				return
			}
		case event, ok := <-upstreamFrames:
			if !ok {
				upstreamFrames = nil
				continue
			}
			if event.err != nil {
				_ = replayEventError(event.err, client, upstream)
				return
			}
			if _, err := client.Write(event.frame.Raw); err != nil {
				_ = client.Close()
				_ = upstream.Close()
				return
			}
		}
	}
	_ = upstream.Close()
	_ = client.Close()
}

func replayEventError(err error, client net.Conn, upstream io.ReadWriteCloser) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	_ = client.Close()
	_ = upstream.Close()
	return err
}

func enableLocalMITMWebSocketInspection(request *http.Request) {
	if request != nil {
		request.Header.Del("Sec-WebSocket-Extensions")
	}
}

func isWebSocketHandshake(request *http.Request) bool {
	return request != nil &&
		strings.EqualFold(strings.TrimSpace(request.Header.Get("Upgrade")), "websocket")
}
