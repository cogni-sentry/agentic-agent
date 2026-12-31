package explicit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	localAIAuditDecisionTimeout    = 3 * time.Second
	localAIAuditAsyncReportTimeout = 30 * time.Second
	localAIAuditDecisionMaxBody    = 1 << 20
	localAIAuditSSEEventMaxBody    = 1 << 20
	localAIAuditAsyncBodyBytes     = localMITMRequestCaptureBytes
	// Large request bodies are transported through the verified capture
	// endpoint instead of being copied and Base64-expanded inside every
	// request/response audit JSON document.
	localAIAuditInlineBodyBytes = 512 << 10
)

type localAIAuditOutcome struct {
	Decision     string
	Reason       string
	Reported     bool
	TimedOut     bool
	TransportErr error
}

func firstPositive(values ...int64) int64 {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func (p *Proxy) localAIAuditWaitEnabled() bool {
	return p != nil && p.aiAuditWait.Load()
}

func (outcome localAIAuditOutcome) blocked() bool {
	return outcome.Reported &&
		strings.EqualFold(strings.TrimSpace(outcome.Decision), protocol.AIAuditDecisionBlock)
}

func (outcome localAIAuditOutcome) delivered() bool {
	return outcome.Reported && outcome.TransportErr == nil
}

// queueLocalAIAudit reports plaintext AI traffic without delaying business
// traffic. This is the default policy; waiting for the platform decision is
// enabled explicitly from the management Web console.
func (p *Proxy) queueLocalAIAudit(
	request *http.Request,
	report protocol.AIAuditReport,
	deltaStateKey ...string,
) {
	if p == nil || request == nil || p.gatewayForwardTransport == nil {
		if len(deltaStateKey) > 0 {
			p.finishIncrementalAIAudit(deltaStateKey[0], false)
		}
		return
	}
	stateKey := ""
	if len(deltaStateKey) > 0 {
		stateKey = deltaStateKey[0]
	}
	detached := request.Clone(context.WithoutCancel(request.Context()))
	detached.Body = nil
	report = cloneLocalAIAuditReport(report)
	run := func() {
		started := time.Now()
		outcome := p.submitLocalAIAudit(context.Background(), detached, report)
		p.finishIncrementalAIAudit(stateKey, outcome.delivered())
		p.acknowledgeAIAuditMessages(report, outcome.delivered())
		if outcome.TransportErr != nil && !outcome.TimedOut {
			log.Printf(
				"async AI audit report phase=%s flow=%q failed after %s: %v; traffic already passed locally",
				report.Phase,
				report.FlowID,
				time.Since(started).Round(time.Millisecond),
				outcome.TransportErr,
			)
		}
	}
	orderKey := strings.TrimSpace(report.ChatSessionID)
	if orderKey == "" {
		orderKey = "flow:" + strings.TrimSpace(report.FlowID)
	}
	launch := func(release func()) {
		if orderKey == "" {
			go func() {
				defer release()
				run()
			}()
			return
		}
		done := make(chan struct{})
		p.aiAuditOrderMu.Lock()
		if p.aiAuditOrderTail == nil {
			p.aiAuditOrderTail = make(map[string]chan struct{})
		}
		previous := p.aiAuditOrderTail[orderKey]
		p.aiAuditOrderTail[orderKey] = done
		p.aiAuditOrderMu.Unlock()
		go func() {
			defer func() {
				close(done)
				p.aiAuditOrderMu.Lock()
				if p.aiAuditOrderTail[orderKey] == done {
					delete(p.aiAuditOrderTail, orderKey)
				}
				p.aiAuditOrderMu.Unlock()
				release()
			}()
			if previous != nil {
				<-previous
			}
			run()
		}()
	}
	if p.aiAuditSlots == nil {
		launch(func() {})
		return
	}
	select {
	case p.aiAuditSlots <- struct{}{}:
		launch(func() { <-p.aiAuditSlots })
	default:
		// Queue pressure must never turn an asynchronous audit report into a
		// loss. Preserve the exact report and its local metadata in the durable
		// outbox; gateway recovery/heartbeat will deliver it later while the
		// business connection continues locally.
		if len(report.LocalMetadata) == 0 {
			report.LocalMetadata = aiAuditMetadataMap(p.metadataHeaders(detached))
		}
		if err := p.persistAIAuditOutbox(report); err != nil {
			log.Printf(
				"async AI audit queue full; persist phase=%s flow=%q failed: %v",
				report.Phase,
				report.FlowID,
				err,
			)
		} else {
			log.Printf(
				"async AI audit queue full; persisted phase=%s flow=%q for later delivery",
				report.Phase,
				report.FlowID,
			)
		}
		p.finishIncrementalAIAudit(stateKey, false)
	}
}

func cloneLocalAIAuditReport(report protocol.AIAuditReport) protocol.AIAuditReport {
	report.RequestBody = append([]byte(nil), report.RequestBody...)
	report.ResponseBody = append([]byte(nil), report.ResponseBody...)
	report.LocalMessageIDs = append([]string(nil), report.LocalMessageIDs...)
	if report.RequestHeaders != nil {
		headers := make(map[string][]string, len(report.RequestHeaders))
		for name, values := range report.RequestHeaders {
			headers[name] = append([]string(nil), values...)
		}
		report.RequestHeaders = headers
	}
	if report.ResponseHeaders != nil {
		headers := make(map[string][]string, len(report.ResponseHeaders))
		for name, values := range report.ResponseHeaders {
			headers[name] = append([]string(nil), values...)
		}
		report.ResponseHeaders = headers
	}
	return report
}

type localMITMReplayReadCloser struct {
	io.Reader
	closer io.Closer
}

func (reader *localMITMReplayReadCloser) Close() error {
	if reader == nil || reader.closer == nil {
		return nil
	}
	return reader.closer.Close()
}

// bufferLocalMITMBodyForAudit reads a bounded plaintext fragment while
// preserving every byte for the real upstream request or response. The audit
// decision never gates on whether the complete body fits in the fragment.
func bufferLocalMITMBodyForAudit(
	body io.ReadCloser,
	limit int64,
) ([]byte, io.ReadCloser, bool, error) {
	if body == nil || body == http.NoBody {
		return nil, body, false, nil
	}
	if limit <= 0 {
		limit = localMITMRequestCaptureBytes
	}
	raw := make([]byte, 0, minInt64(limit, 64<<10)+1)
	buffer := make([]byte, 32<<10)
	zeroProgressReads := 0
	for int64(len(raw)) <= limit {
		remaining := limit + 1 - int64(len(raw))
		want := len(buffer)
		if int64(want) > remaining {
			want = int(remaining)
		}
		count, readErr := body.Read(buffer[:want])
		if count > 0 {
			raw = append(raw, buffer[:count]...)
			zeroProgressReads = 0
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			replay := &localMITMReplayReadCloser{
				Reader: io.MultiReader(bytes.NewReader(raw), body),
				closer: body,
			}
			return raw, replay, int64(len(raw)) > limit, readErr
		}
		if count == 0 {
			zeroProgressReads++
			if zeroProgressReads >= localMITMSampleNoProgressReads {
				replay := &localMITMReplayReadCloser{
					Reader: io.MultiReader(bytes.NewReader(raw), body),
					closer: body,
				}
				return raw, replay, int64(len(raw)) > limit,
					io.ErrNoProgress
			}
		}
	}
	truncated := int64(len(raw)) > limit
	var remainder []byte
	if truncated {
		remainder = append([]byte(nil), raw[limit:]...)
		raw = raw[:limit]
	}
	rest := io.Reader(bytes.NewReader(raw))
	if truncated {
		rest = io.MultiReader(
			bytes.NewReader(raw),
			bytes.NewReader(remainder),
			body,
		)
	}
	return raw, &localMITMReplayReadCloser{
		Reader: rest,
		closer: body,
	}, truncated, nil
}

func minInt64(left, right int64) int64 {
	if left < right {
		return left
	}
	return right
}

func localAIAuditHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string)
	for _, name := range []string{
		"Accept",
		"Content-Encoding",
		"Content-Type",
		"Trailer",
		"Transfer-Encoding",
		"User-Agent",
	} {
		values := headers.Values(name)
		if len(values) > 0 {
			result[name] = append([]string(nil), values...)
		}
	}
	return result
}

func localAIAuditReport(
	request *http.Request,
	host string,
	scheme string,
	target string,
	flowID string,
	reportID string,
	phase string,
	provider string,
	aiProtocol string,
	requestBody []byte,
	requestBytes int64,
	requestTruncated bool,
) protocol.AIAuditReport {
	requestURL := ""
	method := ""
	chatSessionID := ""
	headers := map[string][]string(nil)
	if request != nil {
		if request.URL != nil {
			requestURL = request.URL.RequestURI()
		}
		method = request.Method
		chatSessionID = strings.TrimSpace(request.Header.Get(protocol.HeaderChatSessionID))
		headers = localAIAuditHeaders(request.Header)
	}
	return protocol.AIAuditReport{
		Version:           1,
		Phase:             phase,
		ReportID:          flowID + ":" + phase,
		RequestID:         reportID,
		FlowID:            flowID,
		ChatSessionID:     chatSessionID,
		ProviderSessionID: chatSessionID,
		CaptureSource:     "mitm",
		ObservedAt:        time.Now().UTC(),
		TargetScheme:      scheme,
		TargetHost:        host,
		Destination:       target,
		Method:            method,
		URL:               requestURL,
		AIProvider:        provider,
		AIProtocol:        aiProtocol,
		RequestHeaders:    headers,
		RequestBody:       append([]byte(nil), requestBody...),
		RequestBodyBytes:  requestBytes,
		RequestTruncated:  requestTruncated,
	}
}

func captureLocalMITMAIResponse(
	response *http.Response,
	contentEncoding string,
	limit int64,
) ([]byte, bool, bool, error) {
	if response == nil || response.Body == nil || response.Body == http.NoBody {
		return nil, false, false, nil
	}
	if limit <= 0 {
		limit = localMITMResponseSampleBytes
	}
	contentType := ""
	if response.Header != nil {
		contentType = response.Header.Get("Content-Type")
	}
	if !isLocalMITMSSEContentType(contentType) {
		raw, restored, truncated, err := bufferLocalMITMBodyForAudit(response.Body, limit)
		response.Body = restored
		decoded, decodeTruncated, ok := decodeCapturedAIResponse(raw, contentEncoding)
		if !ok {
			return append([]byte(nil), raw...), truncated, false, err
		}
		return decoded, truncated || decodeTruncated, true, err
	}

	if strings.TrimSpace(contentEncoding) == "" ||
		strings.EqualFold(strings.TrimSpace(contentEncoding), "identity") {
		raw, restored, truncated, err := bufferLocalMITMSSEForAudit(
			response.Body,
			minInt64(limit, localAIAuditSSEEventMaxBody),
		)
		response.Body = restored
		return raw, truncated, false, err
	}

	raw, restored, truncated, err := bufferLocalMITMEncodedSSEForAudit(
		response.Body,
		contentEncoding,
		minInt64(limit, localAIAuditSSEEventMaxBody),
	)
	response.Body = restored
	if err != nil {
		return nil, false, false, err
	}
	decoded, decodeTruncated, ok := decodeCapturedAIResponse(raw, contentEncoding)
	if !ok {
		return append([]byte(nil), raw...), truncated, false, nil
	}
	return decoded, truncated || decodeTruncated, true, nil
}

func bufferLocalMITMSSEForAudit(
	body io.ReadCloser,
	limit int64,
) ([]byte, io.ReadCloser, bool, error) {
	buffered := bufio.NewReader(body)
	raw := make([]byte, 0, minInt64(limit, 4096))
	for int64(len(raw)) < limit {
		line, readErr := buffered.ReadBytes('\n')
		raw = append(raw, line...)
		if len(bytes.TrimRight(line, "\r\n")) == 0 && len(raw) > 1 {
			break
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			replay := &localMITMReplayReadCloser{
				Reader: io.MultiReader(bytes.NewReader(raw), buffered),
				closer: body,
			}
			return raw, replay, int64(len(raw)) >= limit, readErr
		}
	}
	truncated := int64(len(raw)) >= limit
	var remainder []byte
	if truncated {
		if int64(len(raw)) > limit {
			remainder = append([]byte(nil), raw[limit:]...)
		}
		raw = raw[:limit]
	}
	remainderReader := io.Reader(bytes.NewReader(remainder))
	replay := &localMITMReplayReadCloser{
		Reader: io.MultiReader(bytes.NewReader(raw), remainderReader, buffered),
		closer: body,
	}
	return raw, replay, truncated, nil
}

func bufferLocalMITMEncodedSSEForAudit(
	body io.ReadCloser,
	contentEncoding string,
	limit int64,
) ([]byte, io.ReadCloser, bool, error) {
	raw := make([]byte, 0, minInt64(limit, 4096))
	buffer := make([]byte, 16<<10)
	truncated := false
	for int64(len(raw)) < limit {
		want := len(buffer)
		if remaining := limit - int64(len(raw)); int64(want) > remaining {
			want = int(remaining)
		}
		count, readErr := body.Read(buffer[:want])
		if count > 0 {
			raw = append(raw, buffer[:count]...)
			if decoded, _, ok := decodeCapturedAIResponse(raw, contentEncoding); ok &&
				bytes.Contains(decoded, []byte("\n\n")) {
				break
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			replay := &localMITMReplayReadCloser{
				Reader: io.MultiReader(bytes.NewReader(raw), body),
				closer: body,
			}
			return raw, replay, int64(len(raw)) >= limit, readErr
		}
		if count == 0 {
			continue
		}
	}
	truncated = int64(len(raw)) >= limit
	replay := &localMITMReplayReadCloser{
		Reader: io.MultiReader(bytes.NewReader(raw), body),
		closer: body,
	}
	return raw, replay, truncated, nil
}

func (p *Proxy) gatewayProtocolURL(path string) (string, error) {
	if p == nil || strings.TrimSpace(p.healthURL) == "" {
		return "", errors.New("management gateway address is unavailable")
	}
	parsed, err := url.Parse(p.healthURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("management gateway address is invalid")
	}
	parsed.Path = path
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func (p *Proxy) gatewayAIAuditURL() (string, error) {
	return p.gatewayProtocolURL(protocol.PathAIAudit)
}

func (p *Proxy) submitLocalAIAudit(
	ctx context.Context,
	originalRequest *http.Request,
	report protocol.AIAuditReport,
) localAIAuditOutcome {
	if len(report.LocalMetadata) == 0 && originalRequest != nil {
		report.LocalMetadata = aiAuditMetadataMap(p.metadataHeaders(originalRequest))
	}
	if !report.OutboxRecovery {
		if err := p.persistAIAuditOutbox(report); err != nil {
			log.Printf(
				"persist AI audit report=%q failed: %v; continuing with delivery",
				report.ReportID, err,
			)
		}
	}
	outcome := p.submitLocalAIAuditOnce(ctx, originalRequest, report)
	if outcome.delivered() {
		if err := p.removeAIAuditOutbox(report); err != nil {
			log.Printf("remove delivered AI audit report=%q failed: %v", report.ReportID, err)
		}
	} else if errors.Is(outcome.TransportErr, os.ErrNotExist) {
		// Capture retention is shorter than the audit outbox TTL. Once an
		// immutable capture file is gone, retrying the same report can never
		// succeed and would otherwise create an unbounded recovery loop.
		if err := p.removeAIAuditOutbox(report); err != nil {
			log.Printf("discard unrecoverable AI audit report=%q failed: %v", report.ReportID, err)
		} else {
			log.Printf("discard unrecoverable AI audit report=%q because its capture was pruned", report.ReportID)
		}
	}
	return outcome
}

func (p *Proxy) acknowledgeAIAuditMessages(
	report protocol.AIAuditReport,
	delivered bool,
) {
	if p == nil || p.config.Telemetry == nil || !delivered ||
		strings.TrimSpace(report.LocalStateKey) == "" ||
		len(report.LocalMessageIDs) == 0 {
		return
	}
	direction := telemetry.AIConversationDirectionRequest
	if strings.EqualFold(strings.TrimSpace(report.Phase), protocol.AIAuditPhaseResponse) {
		direction = telemetry.AIConversationDirectionResponse
	}
	if err := p.config.Telemetry.MarkAIConversationMessagesAcknowledged(
		report.LocalStateKey,
		direction,
		report.LocalMessageIDs,
	); err != nil {
		log.Printf("acknowledge persisted AI messages report=%q: %v", report.ReportID, err)
	}
}

func aiAuditMetadataMap(header http.Header) map[string][]string {
	if len(header) == 0 {
		return nil
	}
	result := make(map[string][]string, len(header))
	for name, values := range header {
		result[name] = append([]string(nil), values...)
	}
	return result
}

func (p *Proxy) aiAuditRequestMetadata(
	originalRequest *http.Request,
	report protocol.AIAuditReport,
) http.Header {
	if len(report.LocalMetadata) > 0 {
		return http.Header(cloneAIAuditMetadata(report.LocalMetadata))
	}
	if originalRequest != nil {
		return p.metadataHeaders(originalRequest)
	}
	return make(http.Header)
}

func (p *Proxy) submitLocalAIAuditOnce(
	ctx context.Context,
	originalRequest *http.Request,
	report protocol.AIAuditReport,
) localAIAuditOutcome {
	outcome := localAIAuditOutcome{Decision: protocol.AIAuditDecisionAllow}
	if p == nil || !p.Ready() || p.gatewayForwardTransport == nil {
		return outcome
	}
	metadata := p.aiAuditRequestMetadata(originalRequest, report)
	if report.RequestCaptureID != "" {
		if report.RequestHeaders == nil {
			report.RequestHeaders = map[string][]string{}
		}
		delete(report.RequestHeaders, "Content-Encoding")
		report.RequestHeaders["Content-Length"] = []string{strconv.FormatInt(report.RequestBodyBytes, 10)}
	}
	if report.ResponseCaptureID != "" {
		if report.ResponseHeaders == nil {
			report.ResponseHeaders = map[string][]string{}
		}
		delete(report.ResponseHeaders, "Content-Encoding")
		report.ResponseHeaders["Content-Length"] = []string{strconv.FormatInt(report.ResponseBodyBytes, 10)}
	}
	var decisionContext context.Context
	var cancel context.CancelFunc
	captureContext := ctx
	captureCancel := func() {}
	if p.localAIAuditWaitEnabled() {
		decisionContext, cancel = context.WithTimeout(ctx, localAIAuditDecisionTimeout)
		captureContext = decisionContext
	} else {
		captureContext, captureCancel = context.WithTimeout(ctx, 10*time.Minute)
	}
	defer captureCancel()
	for _, capture := range []struct {
		id, direction, path, sha string
		bytes                    int64
	}{
		{report.RequestCaptureID, protocol.AIAuditPhaseRequest,
			report.RequestCaptureFile, report.RequestCaptureSHA256,
			firstPositive(report.RequestCaptureBytes, report.RequestBodyBytes)},
		{report.ResponseCaptureID, protocol.AIAuditPhaseResponse,
			report.ResponseCaptureFile, report.ResponseCaptureSHA256,
			firstPositive(report.ResponseCaptureBytes, report.ResponseBodyBytes)},
	} {
		if capture.id == "" {
			continue
		}
		if err := p.uploadLocalAICaptureWithRetry(
			captureContext, metadata, capture.id, capture.direction,
			capture.path, capture.sha, capture.bytes,
		); err != nil {
			outcome.TransportErr = err
			outcome.TimedOut = errors.Is(captureContext.Err(), context.DeadlineExceeded)
			return outcome
		}
	}
	if !p.localAIAuditWaitEnabled() {
		// Asynchronous reporting is already off the business traffic path.
		// Platform auditing can legitimately queue behind model/sandbox work,
		// so a three-second deadline only creates duplicate jobs and an
		// unbounded recovery loop. Keep the three-second bound for traffic
		// that actively waits for a policy decision.
		decisionContext, cancel = context.WithTimeout(ctx, localAIAuditAsyncReportTimeout)
	}
	defer cancel()
	auditURL, err := p.gatewayAIAuditURL()
	if err != nil {
		outcome.TransportErr = err
		return outcome
	}
	report.Version = 1
	encoded, err := json.Marshal(report)
	if err != nil {
		outcome.TransportErr = err
		return outcome
	}
	auditRequest, err := http.NewRequestWithContext(
		decisionContext,
		http.MethodPost,
		auditURL,
		bytes.NewReader(encoded),
	)
	if err != nil {
		outcome.TransportErr = err
		return outcome
	}
	auditRequest.Header = metadata.Clone()
	auditRequest.Header.Set("Content-Type", "application/json")
	auditRequest.Header.Set("Accept", "application/json")
	auditRequest.Header.Set(protocol.HeaderTargetScheme, report.TargetScheme)
	auditRequest.Header.Set(protocol.HeaderTargetHost, report.TargetHost)
	auditRequest.Header.Set(protocol.HeaderDestination, report.Destination)
	auditRequest.Header.Set(protocol.HeaderFlowID, report.FlowID)
	auditRequest.Header.Set(protocol.HeaderChatSessionID, report.ChatSessionID)
	auditRequest.Header.Set(protocol.HeaderAIProvider, report.AIProvider)
	auditRequest.Header.Set(protocol.HeaderAIProtocol, report.AIProtocol)
	auditRequest.Header.Set(protocol.HeaderAIClassification, "ai")
	auditRequest.Header.Set(protocol.HeaderAILocalRoute, "local_ai_gateway")
	auditRequest.Header.Del(protocol.HeaderRelayRequired)

	started := time.Now()
	response, err := p.gatewayForwardTransport.RoundTrip(auditRequest)
	if err != nil {
		outcome.TransportErr = err
		outcome.TimedOut = errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(decisionContext.Err(), context.DeadlineExceeded)
		if !outcome.TimedOut {
			var networkError net.Error
			outcome.TimedOut = errors.As(err, &networkError) && networkError.Timeout()
		}
		log.Printf(
			"AI audit report phase=%s flow=%q transport failed after %s: %v; forwarding locally",
			report.Phase,
			report.FlowID,
			time.Since(started).Round(time.Millisecond),
			err,
		)
		return outcome
	}
	defer response.Body.Close()
	outcome.Reported = true
	decisionBody, readErr := io.ReadAll(io.LimitReader(response.Body, localAIAuditDecisionMaxBody+1))
	if readErr != nil {
		outcome.TransportErr = readErr
		return outcome
	}
	if len(decisionBody) > localAIAuditDecisionMaxBody {
		decisionBody = decisionBody[:localAIAuditDecisionMaxBody]
	}
	if response.StatusCode != http.StatusOK {
		outcome.TransportErr = errors.New("AI audit gateway returned " + response.Status)
		log.Printf(
			"AI audit report phase=%s flow=%q rejected HTTP status=%d; forwarding locally",
			report.Phase,
			report.FlowID,
			response.StatusCode,
		)
		return outcome
	}
	var decision protocol.AIAuditDecisionResponse
	if err := json.Unmarshal(decisionBody, &decision); err != nil {
		outcome.TransportErr = err
		log.Printf(
			"AI audit report phase=%s flow=%q decode failed: %v; forwarding locally",
			report.Phase,
			report.FlowID,
			err,
		)
		return outcome
	}
	switch strings.ToLower(strings.TrimSpace(decision.Decision)) {
	case protocol.AIAuditDecisionAllow:
		outcome.Decision = protocol.AIAuditDecisionAllow
	case protocol.AIAuditDecisionBlock:
		outcome.Decision = protocol.AIAuditDecisionBlock
	default:
		outcome.TransportErr = errors.New("AI audit gateway returned an invalid decision")
		outcome.Decision = protocol.AIAuditDecisionAllow
	}
	outcome.Reason = strings.TrimSpace(decision.Reason)
	return outcome
}

func (p *Proxy) uploadLocalAICaptureWithRetry(
	ctx context.Context,
	metadata http.Header,
	captureID, direction, filePath, digest string,
	total int64,
) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = p.uploadLocalAICapture(
			ctx, metadata, captureID, direction, filePath, digest, total,
		)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, os.ErrNotExist) {
			return lastErr
		}
		if attempt < 2 {
			delay := time.Duration(attempt+1) * 200 * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

func (p *Proxy) uploadLocalAICapture(
	ctx context.Context,
	metadata http.Header,
	captureID, direction, filePath, digest string,
	total int64,
) error {
	if p == nil || p.gatewayForwardTransport == nil {
		return errors.New("AI capture transport is unavailable")
	}
	if strings.TrimSpace(captureID) == "" || strings.TrimSpace(filePath) == "" ||
		strings.TrimSpace(digest) == "" || total < 0 {
		return errors.New("AI capture metadata is incomplete")
	}
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open AI capture: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat AI capture: %w", err)
	}
	// The immutable capture file is the transport source of truth. Some
	// reports carry the decoded body length from a different representation
	// (for example a compressed request reused by its response report), so a
	// heuristic metadata total must not reject an otherwise intact capture.
	// The SHA-256 receipt still verifies that the uploaded bytes are exactly
	// the captured bytes.
	actualTotal := info.Size()
	if actualTotal <= 0 {
		return errors.New("AI capture file is empty")
	}
	if total > 0 && total != actualTotal {
		log.Printf(
			"AI capture length metadata corrected capture_id=%q direction=%q declared=%d actual=%d",
			captureID, direction, total, actualTotal,
		)
	}
	total = actualTotal
	uploadURL, err := p.gatewayProtocolURL(protocol.PathAICapture)
	if err != nil {
		return err
	}
	const chunkSize int64 = 1 << 20
	offset := int64(0)
	for offset < total {
		chunkLength := chunkSize
		if remaining := total - offset; remaining < chunkLength {
			chunkLength = remaining
		}
		section := io.NewSectionReader(file, offset, chunkLength)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, section)
		if err != nil {
			return err
		}
		request.ContentLength = chunkLength
		request.Header = metadata.Clone()
		request.Header.Set("Content-Type", "application/octet-stream")
		request.Header.Set("Accept", "application/json")
		request.Header.Set(protocol.HeaderAICaptureID, captureID)
		request.Header.Set(protocol.HeaderAICaptureDirection, direction)
		request.Header.Set(protocol.HeaderAICaptureSHA256, digest)
		request.Header.Set(protocol.HeaderAICaptureTotal, strconv.FormatInt(total, 10))
		request.Header.Set(protocol.HeaderAICaptureOffset, strconv.FormatInt(offset, 10))
		request.Header.Del(protocol.HeaderRelayRequired)
		response, err := p.gatewayForwardTransport.RoundTrip(request)
		if err != nil {
			return fmt.Errorf("upload AI capture at offset %d: %w", offset, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, localAIAuditDecisionMaxBody+1))
		_ = response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read AI capture receipt: %w", readErr)
		}
		if response.StatusCode != http.StatusAccepted && response.StatusCode != http.StatusCreated {
			return fmt.Errorf("AI capture gateway returned %s: %s",
				response.Status, strings.TrimSpace(string(body)))
		}
		var receipt protocol.AICaptureReceipt
		if err := json.Unmarshal(body, &receipt); err != nil {
			return fmt.Errorf("decode AI capture receipt: %w", err)
		}
		if receipt.CaptureID != captureID || receipt.Direction != direction ||
			receipt.Total != total || receipt.SHA256 != "" && !strings.EqualFold(receipt.SHA256, digest) ||
			receipt.Offset < offset+chunkLength || receipt.Offset > total {
			return errors.New("AI capture receipt does not match uploaded content")
		}
		if response.StatusCode == http.StatusCreated {
			if !receipt.Complete || receipt.Offset != total {
				return errors.New("AI capture completion receipt is inconsistent")
			}
			return nil
		}
		if receipt.Complete {
			return errors.New("partial AI capture response was marked complete")
		}
		offset = receipt.Offset
	}
	return nil
}

func blockedLocalAIResponse(request *http.Request, reason string) *http.Response {
	if strings.TrimSpace(reason) == "" {
		reason = "AI traffic blocked by AgenticGuard security policy"
	}
	body := []byte(reason + "\n")
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Status:        "403 Forbidden",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}
}
