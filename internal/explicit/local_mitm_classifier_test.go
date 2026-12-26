package explicit

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/telemetry"
)

func TestEachRequestGetsIndependentRecognitionContext(t *testing.T) {
	classifier := &localMITMSessionClassifier{}
	ordinary := []byte(`{"operation":"refresh","resource":"invoice"}`)
	result, inspected := classifier.inspectPayload(
		ordinary,
		"application/json",
		"www.deepseek.com",
	)
	if !inspected || result.Class != aitraffic.ClassNonAI {
		t.Fatalf("first request result=%#v inspected=%v", result, inspected)
	}
	aiBody := []byte(`{"messages":[{"role":"user","content":"this must not be inspected"}]}`)
	result, inspected = classifier.inspectPayload(aiBody, "application/json", "www.deepseek.com")
	if !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("later AI request was not independently recognized: result=%#v inspected=%v", result, inspected)
	}
}

func TestLargeNonAIRequestDoesNotDisableLaterRecognition(t *testing.T) {
	classifier := &localMITMSessionClassifier{}
	large := append(
		[]byte(`{"operation":"upload","payload":"`),
		bytes.Repeat([]byte("x"), aitraffic.MaxSessionBytes)...,
	)
	result, inspected := classifier.inspectPayload(
		large,
		"application/json",
		"fe-static.deepseek.com",
	)
	if !inspected || result.Class == aitraffic.ClassAI {
		t.Fatalf("large request result=%#v inspected=%v", result, inspected)
	}
	aiAfterBudget := []byte(`{"messages":[{"role":"system","content":"too late"}]}`)
	result, inspected = classifier.inspectPayload(
		aiAfterBudget,
		"application/json",
		"fe-static.deepseek.com",
	)
	if !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("later AI request was skipped: result=%#v inspected=%v", result, inspected)
	}
}

func TestConfirmedAIRecognitionDoesNotBlindLaterRequestInspection(t *testing.T) {
	classifier := &localMITMSessionClassifier{}
	aiBody := []byte(`{"messages":[{"role":"user","content":"question"}]}`)
	result, inspected := classifier.inspectPayload(aiBody, "application/json", "ordinary.example")
	if !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("initial result=%#v inspected=%v", result, inspected)
	}
	result, inspected = classifier.inspectPayload(
		[]byte(`{"operation":"bookkeeping"}`),
		"application/json",
		"ordinary.example",
	)
	if !inspected || result.Class != aitraffic.ClassNonAI {
		t.Fatalf("later non-AI request was not independently classified: result=%#v inspected=%v", result, inspected)
	}
}

func TestConcurrentRequestsEachReceiveRecognitionContext(t *testing.T) {
	classifier := &localMITMSessionClassifier{}
	reservation, result, inspect := classifier.beginRequest()
	if !inspect || result.Class != "" {
		t.Fatalf("initial reservation result=%#v inspect=%v", result, inspect)
	}
	result, inspected := classifier.inspectPayload(
		[]byte(`{"messages":[{"role":"user","content":"must wait for shared budget"}]}`),
		"application/json",
		"www.deepseek.com",
	)
	if !inspected || result.Class != aitraffic.ClassAI ||
		result.Confidence != aitraffic.ConfidenceConfirmed {
		t.Fatalf("concurrent result=%#v inspected=%v", result, inspected)
	}
	reservation.finish(0, aitraffic.Result{
		Class:      aitraffic.ClassNonAI,
		Confidence: aitraffic.ConfidenceConfirmed,
	}, "www.deepseek.com")
	result, inspected = classifier.inspectPayload(
		[]byte(`{"messages":[{"role":"user","content":"later sequential request"}]}`),
		"application/json",
		"www.deepseek.com",
	)
	if !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("sequential request was skipped: result=%#v inspected=%v", result, inspected)
	}
}

func TestSessionClassifiersAreIsolatedByMethodHostAndPath(t *testing.T) {
	trackers := &localMITMSessionClassifiers{}
	api := trackers.forRequest(http.MethodPost, "www.deepseek.com", "/v1/chat/completions", false)
	if result, inspected := api.inspectPayload(
		[]byte(`{"messages":[{"role":"user","content":"hello"}]}`),
		"application/json",
		"www.deepseek.com",
	); !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("API classification = %#v inspected=%v", result, inspected)
	}
	static := trackers.forRequest(http.MethodGet, "www.deepseek.com", "/assets/app.js", false)
	result, inspected := static.inspectPayload(
		[]byte(`window.__app = true`),
		"application/javascript",
		"www.deepseek.com",
	)
	if !inspected || result.Class == aitraffic.ClassAI {
		t.Fatalf("same-connection static classification = %#v inspected=%v", result, inspected)
	}
}

func TestPlainHTTPConnectionRetainsItsFirstRequestClassifier(t *testing.T) {
	connection := newLocalPlainMITMConnection(
		"origin.example:80",
		"origin.example:80",
		"127.0.0.1:40000",
		telemetry.ProcessInfo{},
	)
	first := connection.classifiers.forRequest(
		http.MethodPost,
		"origin.example",
		"/same-path",
		false,
	)
	result, inspected := first.inspectPayload(
		[]byte(`{"operation":"subscribe"}`),
		"application/json",
		"origin.example",
	)
	if !inspected || result.Class != aitraffic.ClassNonAI {
		t.Fatalf("first plain HTTP request = %#v inspected=%v", result, inspected)
	}
	second := connection.classifiers.forRequest(
		http.MethodPost,
		"origin.example",
		"/same-path",
		false,
	)
	result, inspected = second.inspectPayload(
		[]byte(`{"messages":[{"role":"user","content":"later"}]}`),
		"application/json",
		"origin.example",
	)
	if second != first || !inspected || result.Class != aitraffic.ClassAI {
		t.Fatalf("second plain HTTP request reused=%v result=%#v inspected=%v", second == first, result, inspected)
	}
}

func TestSampleRequestReachesOneMiBAcrossManySmallReads(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), aitraffic.MaxSessionBytes)
	sample, replay, truncated, err := sampleLocalMITMRequest(
		&smallReadCloser{reader: bytes.NewReader(payload), size: 1024},
		int64(len(payload)),
		aitraffic.MaxSessionBytes,
		6,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if truncated || len(sample) != aitraffic.MaxSessionBytes {
		t.Fatalf("truncated=%v sample=%d", truncated, len(sample))
	}
	replayed, err := io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replayed, payload) {
		t.Fatalf("replay length=%d, want %d", len(replayed), len(payload))
	}
}

type smallReadCloser struct {
	reader *bytes.Reader
	size   int
}

func (reader *smallReadCloser) Read(buffer []byte) (int, error) {
	if len(buffer) > reader.size {
		buffer = buffer[:reader.size]
	}
	return reader.reader.Read(buffer)
}

func (*smallReadCloser) Close() error { return nil }
