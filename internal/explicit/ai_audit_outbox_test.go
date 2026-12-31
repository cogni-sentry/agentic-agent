package explicit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/aicapture"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

func TestDeliveredAIReportSurvivesFailureAndRecoversWithoutChangingIdentity(t *testing.T) {
	var reject atomic.Bool
	reject.Store(true)
	var deliveries atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if reject.Load() {
			http.Error(writer, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		var report protocol.AIAuditReport
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			t.Errorf("decode recovered report: %v", err)
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		deliveries.Add(1)
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	root := t.TempDir()
	db, err := telemetry.OpenSQLite(filepath.Join(root, "guard.db"), telemetry.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(db); err != nil {
		t.Fatal(err)
	}
	proxy := newAIAuditTestProxyUnready(t, gateway, gateway)
	proxy.config.Telemetry = store
	proxy.ready.Store(true)
	report := testAIAuditReportForOutbox("report-outbox", "exchange-outbox")
	original := newAIAuditTestRequest(t, gateway, `{}`)
	original.Header.Set(protocol.HeaderTerminalID, "terminal-test")

	first := proxy.submitLocalAIAudit(context.Background(), original, report)
	if first.delivered() {
		t.Fatal("temporarily rejected report was treated as delivered")
	}
	captureStore, err := proxy.localAICaptureStore()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := captureStore.ListPending(aiAuditOutboxKind)
	if err != nil || len(pending) != 1 {
		t.Fatalf("outbox pending=%d err=%v", len(pending), err)
	}

	reject.Store(false)
	proxy.recoverAIAuditOutbox()
	if deliveries.Load() != 1 {
		t.Fatalf("recovered deliveries = %d, want 1", deliveries.Load())
	}
	pending, err = captureStore.ListPending(aiAuditOutboxKind)
	if err != nil || len(pending) != 0 {
		t.Fatalf("delivered outbox was not removed: pending=%d err=%v", len(pending), err)
	}
}

func TestAIOutboxKeepsDistinctLogicalWebSocketExchangesFromOneConnection(t *testing.T) {
	root := t.TempDir()
	db, err := telemetry.OpenSQLite(
		filepath.Join(root, "guard.db"),
		telemetry.SQLiteOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(db); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{config: Config{Telemetry: store}}
	request, err := http.NewRequest(
		http.MethodGet,
		"https://ws.example.test/socket",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := &localMITMForwardContext{
		flowID: "flow-ws-outbox",
		host:   "ws.example.test",
		classification: aitraffic.Result{
			Class:    aitraffic.ClassAI,
			Provider: "synthetic-provider",
			Protocol: "websocket",
		},
	}
	payload := []byte(
		`{"messages":[{"role":"user","content":"repeat me"}]}`,
	)
	reports := []protocol.AIAuditReport{
		proxy.localMITMWebSocketAuditReport(
			request, forwarded, protocol.AIAuditPhaseRequest, payload, false,
		),
		proxy.localMITMWebSocketAuditReport(
			request, forwarded, protocol.AIAuditPhaseRequest, payload, false,
		),
		proxy.localMITMWebSocketAuditReport(
			request, forwarded, protocol.AIAuditPhaseResponse, payload, false,
		),
	}
	for _, report := range reports {
		if err := proxy.persistAIAuditOutbox(report); err != nil {
			t.Fatalf("persist %q: %v", report.ReportID, err)
		}
	}
	// Replaying the same event must refresh the same durable identity rather
	// than creating a duplicate entry.
	if err := proxy.persistAIAuditOutbox(reports[0]); err != nil {
		t.Fatalf("replay first report: %v", err)
	}
	captureStore, err := proxy.localAICaptureStore()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := captureStore.ListPending(aiAuditOutboxKind)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != len(reports) {
		t.Fatalf("pending outbox entries = %d, want %d", len(pending), len(reports))
	}
	seen := make(map[string]bool, len(pending))
	for _, document := range pending {
		var entry aiAuditOutboxEntry
		if err := json.Unmarshal(document.Data, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Report.ReportID == "" ||
			entry.Report.ReportID !=
				entry.Report.RequestID+":"+entry.Report.Phase ||
			seen[entry.Report.ReportID] {
			t.Fatalf("persisted report identity = %#v", entry.Report)
		}
		seen[entry.Report.ReportID] = true
	}
}

func TestAIOutboxDiscardsReportWhoseCaptureWasAlreadyPruned(t *testing.T) {
	var deliveries atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		deliveries.Add(1)
		writeAIAuditTestDecision(writer, protocol.AIAuditDecisionAllow)
	}))
	defer gateway.Close()

	root := t.TempDir()
	db, err := telemetry.OpenSQLite(filepath.Join(root, "guard.db"), telemetry.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
	if err := store.AttachSQLite(db); err != nil {
		t.Fatal(err)
	}
	proxy := newAIAuditTestProxyUnready(t, gateway, gateway)
	proxy.config.Telemetry = store
	proxy.ready.Store(true)

	report := testAIAuditReportForOutbox("report-pruned", "exchange-pruned")
	report.RequestCaptureID = "capture-pruned"
	report.RequestCaptureSHA256 = "sha256-pruned"
	report.RequestCaptureFile = filepath.Join(root, "ai-captures", "already-pruned.bin")
	report.RequestBodyBytes = 42
	encoded, err := json.Marshal(aiAuditOutboxEntry{
		CreatedAt: time.Now().UTC(), Report: report,
		RequestCaptureFile: report.RequestCaptureFile, RequestCaptureSHA256: report.RequestCaptureSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	captureStore, err := proxy.localAICaptureStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := captureStore.WritePending(aiAuditOutboxKind, aiAuditOutboxKey(report), encoded); err != nil {
		t.Fatal(err)
	}
	proxy.recoverAIAuditOutbox()
	pending, err := captureStore.ListPending(aiAuditOutboxKind)
	if err != nil || len(pending) != 0 {
		t.Fatalf("unrecoverable outbox remained: pending=%d err=%v", len(pending), err)
	}
	if deliveries.Load() != 0 {
		t.Fatalf("missing capture triggered %d gateway attempts", deliveries.Load())
	}
}

func TestScheduledAIOutboxRecoveryIsRateLimited(t *testing.T) {
	proxy := &Proxy{}
	recent := time.Now().Add(-time.Second).UnixNano()
	proxy.aiAuditOutboxTriggered.Store(recent)

	proxy.scheduleAIAuditOutboxRecovery(15 * time.Second)
	if got := proxy.aiAuditOutboxTriggered.Load(); got != recent {
		t.Fatalf("outbox recovery was scheduled again within cooldown: got %d want %d", got, recent)
	}

	proxy.aiAuditOutboxTriggered.Store(0)
	proxy.scheduleAIAuditOutboxRecovery(15 * time.Second)
	if got := proxy.aiAuditOutboxTriggered.Load(); got == 0 {
		t.Fatal("outbox recovery was not scheduled after the cooldown")
	}
}

func TestAIAuditOutboxPersistsCaptureLengthSeparatelyFromFullBodyLength(t *testing.T) {
	store, err := aicapture.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{aiCaptureStore: store}
	report := testAIAuditReportForOutbox("capture-report", "capture-exchange")
	report.RequestBody = nil
	report.RequestBodyBytes = 3 << 20
	report.RequestCaptureID = report.FlowID + ":request"
	report.RequestCaptureFile = "/capture/request.bin"
	report.RequestCaptureSHA256 = strings.Repeat("a", 64)
	report.RequestCaptureBytes = 4096
	if err := proxy.persistAIAuditOutbox(report); err != nil {
		t.Fatal(err)
	}
	documents, err := store.ListPending(aiAuditOutboxKind)
	if err != nil || len(documents) != 1 {
		t.Fatalf("pending documents=%d err=%v", len(documents), err)
	}
	var entry aiAuditOutboxEntry
	if err := json.Unmarshal(documents[0].Data, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.RequestCaptureBytes != 4096 ||
		entry.Report.RequestBodyBytes != 3<<20 {
		t.Fatalf("capture bytes=%d full bytes=%d",
			entry.RequestCaptureBytes, entry.Report.RequestBodyBytes)
	}
}

func TestAIAuditQueuePressurePersistsReportInsteadOfDropping(t *testing.T) {
	captureStore, err := aicapture.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	proxy := &Proxy{
		config:                  Config{TerminalID: "terminal-pressure-test"},
		gatewayForwardTransport: http.DefaultTransport,
		aiAuditSlots:            slots,
		aiCaptureStore:          captureStore,
	}
	request := httptest.NewRequest(http.MethodPost, "https://api.example.test/v1/responses", nil)
	report := testAIAuditReportForOutbox("pressure-report", "pressure-flow")

	proxy.queueLocalAIAudit(request, report)

	pending, err := captureStore.ListPending(aiAuditOutboxKind)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("durable outbox reports = %d, want 1", len(pending))
	}
	var entry aiAuditOutboxEntry
	if err := json.Unmarshal(pending[0].Data, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Report.ReportID != report.ReportID ||
		entry.Report.RequestID != report.RequestID {
		t.Fatalf("persisted report identity changed: %#v", entry.Report)
	}
	if got := entry.LocalMetadata[http.CanonicalHeaderKey(protocol.HeaderTerminalID)]; len(got) != 1 ||
		got[0] != "terminal-pressure-test" {
		t.Fatalf("persisted local metadata = %#v, want terminal ID", entry.LocalMetadata)
	}
}

func TestLegacyAIOutboxRecoversRetainedCaptureLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained-request.bin")
	if err := os.WriteFile(path, []byte("123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := testAIAuditReportForOutbox("legacy-capture", "legacy-flow")
	report.RequestBodyBytes = 50 << 20
	entry := aiAuditOutboxEntry{
		Report:               report,
		RequestCaptureFile:   path,
		RequestCaptureSHA256: strings.Repeat("a", 64),
	}
	if err := hydrateLegacyCaptureSizes(&entry); err != nil {
		t.Fatal(err)
	}
	if entry.RequestCaptureBytes != 9 || entry.Report.RequestBodyBytes != 50<<20 {
		t.Fatalf(
			"hydrated capture bytes=%d full body bytes=%d",
			entry.RequestCaptureBytes,
			entry.Report.RequestBodyBytes,
		)
	}
}

func testAIAuditReportForOutbox(reportID, requestID string) protocol.AIAuditReport {
	body := []byte(`{"model":"test","messages":[{"role":"user","content":"outbox marker"}]}`)
	return protocol.AIAuditReport{
		Version: 1, Phase: protocol.AIAuditPhaseRequest,
		ReportID: reportID, RequestID: requestID, FlowID: requestID,
		ChatSessionID: "outbox-session", TargetScheme: "https",
		TargetHost: "api.example.test", Method: http.MethodPost,
		URL: "/v1/chat/completions", AIProtocol: "openai",
		RequestHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:    body, RequestBodyBytes: int64(len(body)),
	}
}
