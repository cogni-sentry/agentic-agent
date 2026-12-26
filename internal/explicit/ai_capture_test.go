package explicit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/protocol"
)

func TestCompleteResponseCaptureSpoolsEveryByte(t *testing.T) {
	dir := t.TempDir()
	stage, err := os.CreateTemp(dir, ".stream-*.part")
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("response-data-"), 512)
	var (
		gotPreview bytes.Buffer
		gotTotal   int64
		gotPath    string
		complete   bool
	)
	reader := newLocalMITMCompleteResponseCapture(
		io.NopCloser(bytes.NewReader(body)), 64, stage,
		func(preview []byte, total int64, path string, ok bool) {
			gotPreview.Write(preview)
			gotTotal, gotPath, complete = total, path, ok
		},
	)
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal(err)
	}
	if !complete || gotTotal != int64(len(body)) || gotPreview.Len() != 64 {
		t.Fatalf("capture result complete=%v total=%d preview=%d",
			complete, gotTotal, gotPreview.Len())
	}
	spooled, err := os.ReadFile(gotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(spooled, body) {
		t.Fatal("staged response differs from full wire body")
	}
}

func TestInterruptedResponseCaptureNeverPublishesComplete(t *testing.T) {
	dir := t.TempDir()
	stage, err := os.CreateTemp(dir, ".stream-*.part")
	if err != nil {
		t.Fatal(err)
	}
	completeSeen := false
	reader := newLocalMITMCompleteResponseCapture(
		&failingReadCloser{data: []byte("partial"), err: errors.New("upstream reset")},
		1024, stage,
		func(_ []byte, _ int64, _ string, complete bool) {
			completeSeen = complete
		},
	)
	if _, err := io.ReadAll(reader); err == nil {
		t.Fatal("expected upstream error")
	}
	if completeSeen {
		t.Fatal("interrupted response was marked complete")
	}
	if entries, err := filepath.Glob(filepath.Join(dir, ".stream-*")); err != nil || len(entries) != 0 {
		t.Fatalf("interrupted stage was not removed: %v %v", entries, err)
	}
}

type failingReadCloser struct {
	data []byte
	sent bool
	err  error
}

func (reader *failingReadCloser) Read(buffer []byte) (int, error) {
	if !reader.sent {
		reader.sent = true
		return copy(buffer, reader.data), nil
	}
	return 0, reader.err
}

func (*failingReadCloser) Close() error { return nil }

func writeTestCaptureChunk(
	t *testing.T,
	writer http.ResponseWriter,
	request *http.Request,
	body []byte,
	mu *sync.Mutex,
	captured map[string][]byte,
) {
	t.Helper()
	offset, err := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureOffset), 10, 64)
	if err != nil {
		t.Errorf("decode capture offset: %v", err)
		http.Error(writer, "offset", http.StatusBadRequest)
		return
	}
	total, err := strconv.ParseInt(request.Header.Get(protocol.HeaderAICaptureTotal), 10, 64)
	if err != nil {
		t.Errorf("decode capture total: %v", err)
		http.Error(writer, "total", http.StatusBadRequest)
		return
	}
	captureID := request.Header.Get(protocol.HeaderAICaptureID)
	direction := request.Header.Get(protocol.HeaderAICaptureDirection)
	digest := request.Header.Get(protocol.HeaderAICaptureSHA256)
	mu.Lock()
	defer mu.Unlock()
	existing := captured[captureID]
	if offset < int64(len(existing)) {
		overlap := int64(len(body))
		if remaining := int64(len(existing)) - offset; overlap > remaining {
			overlap = remaining
		}
		if !bytes.Equal(existing[offset:offset+overlap], body[:overlap]) {
			t.Errorf("capture retry chunk differs")
			http.Error(writer, "conflict", http.StatusConflict)
			return
		}
		if int64(len(body)) > overlap {
			existing = append(existing, body[overlap:]...)
		}
	} else if offset == int64(len(existing)) {
		existing = append(existing, body...)
	} else {
		t.Errorf("capture gap offset=%d staged=%d", offset, len(existing))
		http.Error(writer, "gap", http.StatusConflict)
		return
	}
	captured[captureID] = existing
	complete := int64(len(existing)) == total
	if complete {
		sum := sha256.Sum256(existing)
		if hex.EncodeToString(sum[:]) != digest {
			t.Errorf("capture digest mismatch")
			http.Error(writer, "digest", http.StatusBadRequest)
			return
		}
	}
	status := http.StatusAccepted
	if complete {
		status = http.StatusCreated
	}
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(protocol.AICaptureReceipt{
		CaptureID: captureID, Direction: direction, Bytes: int64(len(existing)),
		Offset: int64(len(existing)), Total: total, Complete: complete, SHA256: digest,
	})
}

func TestUploadAICaptureUsesImmutableFileLength(t *testing.T) {
	body := []byte("complete-capture-content")
	sum := sha256.Sum256(body)
	path := filepath.Join(t.TempDir(), "capture.bin")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var uploadedTotal string
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != protocol.PathAICapture {
			http.NotFound(writer, request)
			return
		}
		data, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read capture: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		uploadedTotal = request.Header.Get(protocol.HeaderAICaptureTotal)
		captured := map[string][]byte{}
		writeTestCaptureChunk(t, writer, request, data, &sync.Mutex{}, captured)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxyUnready(t, gateway, gateway)
	if err := proxy.uploadLocalAICapture(
		context.Background(),
		http.Header{},
		"capture-id",
		protocol.AIAuditPhaseRequest,
		path,
		hex.EncodeToString(sum[:]),
		// The response report previously reused the compressed wire length
		// here while pointing at the decoded immutable request capture.
		int64(len(body)-7),
	); err != nil {
		t.Fatal(err)
	}
	if uploadedTotal != strconv.Itoa(len(body)) {
		t.Fatalf("uploaded capture total = %q, want immutable file length %d",
			uploadedTotal, len(body))
	}
}

func TestLargeInlineDecisionUploadsCompleteResponseBeforeAudit(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large capture throughput is validated without race instrumentation")
	}
	responseBody := `{"model":"large-model","choices":[{"message":{"role":"assistant","content":"` +
		strings.Repeat("complete-response-text ", 450_000) +
		`sk-TESTFIXTURE00000000000000"}}]}`
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, responseBody)
	}))
	defer origin.Close()

	var mu sync.Mutex
	captured := map[string][]byte{}
	reports := make([]protocol.AIAuditReport, 0, 2)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == protocol.PathAICapture {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Errorf("read capture: %v", err)
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			writeTestCaptureChunk(t, writer, request, body, &mu, captured)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	proxy.aiAuditWait.Store(false)
	response, closeConnection, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin,
			`{"model":"request-model","messages":[{"role":"user","content":"small request"}]}`),
		"https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	delivered, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || closeConnection || response.StatusCode != http.StatusOK ||
		string(delivered) != responseBody {
		t.Fatalf("large response was not delivered intact: status=%d close=%v len=%d err=%v",
			response.StatusCode, closeConnection, len(delivered), err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ready := len(reports) == 2
		mu.Unlock()
		if ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 {
		t.Fatalf("audit reports = %d, want 2", len(reports))
	}
	responseReport := reports[1]
	if responseReport.Phase != protocol.AIAuditPhaseResponse ||
		responseReport.ResponseCaptureID == "" || len(responseReport.ResponseBody) != 0 {
		t.Fatalf("large response used partial inline report: capture=%q inline=%d",
			responseReport.ResponseCaptureID, len(responseReport.ResponseBody))
	}
	if len(responseReport.AIRegexResults) != 1 ||
		responseReport.AIRegexResults[0].ContentSHA256 == "" {
		t.Fatalf("complete response regex result was not bound to capture: %#v",
			responseReport.AIRegexResults)
	}
	foundSecret := false
	for _, match := range responseReport.AIRegexResults[0].Matches {
		if match.RuleID == "secret.provider-token" {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Fatalf("terminal did not match full captured response: %#v",
			responseReport.AIRegexResults[0])
	}
	if got := captured[responseReport.ResponseCaptureID]; !bytes.Equal(got, []byte(responseBody)) {
		t.Fatalf("uploaded response capture len=%d want=%d", len(got), len(responseBody))
	}
}

func TestLargeRequestIsStoredBeforeForwardAndReportedByCapture(t *testing.T) {
	if raceInstrumentationEnabled {
		t.Skip("large capture throughput is validated without race instrumentation")
	}
	payload := `{"model":"large-model","messages":[{"role":"user","content":"` +
		strings.Repeat("complete-request-text ", 450_000) +
		`sk-TESTFIXTURE00000000000000"}]}`
	var deliveredToOrigin string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("origin read request: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		deliveredToOrigin = string(body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer origin.Close()

	var mu sync.Mutex
	captured := map[string][]byte{}
	reports := make([]protocol.AIAuditReport, 0, 2)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == protocol.PathAICapture {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Errorf("read capture: %v", err)
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			writeTestCaptureChunk(t, writer, request, body, &mu, captured)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, report)
		mu.Unlock()
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()
	proxy := newAIAuditTestProxy(t, origin, gateway)
	response, _, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin, payload), "https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if deliveredToOrigin != payload {
		t.Fatalf("origin received %d bytes, want %d", len(deliveredToOrigin), len(payload))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 || reports[0].RequestCaptureID == "" ||
		len(reports[0].RequestBody) != 0 {
		t.Fatalf("large request was not reported by complete capture: %#v", reports)
	}
	if len(reports[0].AIRegexResults) != 1 ||
		reports[0].AIRegexResults[0].ContentSHA256 == "" {
		t.Fatalf("large request result was not bound to capture: %#v",
			reports[0].AIRegexResults)
	}
	requestMatched := false
	for _, match := range reports[0].AIRegexResults[0].Matches {
		if match.RuleID == "secret.provider-token" {
			requestMatched = true
		}
	}
	if !requestMatched {
		t.Fatalf("large request was not matched locally: %#v",
			reports[0].AIRegexResults[0])
	}
	if got := captured[reports[0].RequestCaptureID]; string(got) != payload {
		t.Fatalf("uploaded request capture len=%d want=%d", len(got), len(payload))
	}
}

func TestLocalRequestRegexMatchesReportedTextBeforePreviewRedaction(t *testing.T) {
	const secret = "sk-TESTFIXTURE00000000000000"
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer origin.Close()

	reports := make(chan protocol.AIAuditReport, 2)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		reports <- report
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	proxy := newAIAuditTestProxy(t, origin, gateway)
	payload := `{"model":"request-model","messages":[{"role":"user","content":"reported request contains ` + secret + `"}]}`
	response, _, err := proxy.forwardLocalMITMRequest(
		newAIAuditTestRequest(t, origin, payload),
		"https",
		localMITMConnection{target: strings.TrimPrefix(origin.URL, "https://")},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	var requestReport protocol.AIAuditReport
	for len(reports) > 0 {
		report := <-reports
		if report.Phase == protocol.AIAuditPhaseRequest {
			requestReport = report
		}
	}
	if requestReport.Phase != protocol.AIAuditPhaseRequest {
		t.Fatal("gateway did not receive the request report")
	}
	if len(requestReport.AIRegexResults) != 1 {
		t.Fatalf("request regex results = %#v", requestReport.AIRegexResults)
	}
	found := false
	for _, match := range requestReport.AIRegexResults[0].Matches {
		if match.RuleID == "secret.provider-token" && match.MatchedText == secret {
			found = true
		}
	}
	if !found {
		t.Fatalf("terminal did not match unredacted reported request: %#v", requestReport.AIRegexResults[0])
	}
}
