package explicit

import (
	"strings"
	"sync"

	"agentic-agent/internal/aitraffic"
)

const localMITMNonAIMatchReason = "no known large-language-model message format matched"

type localMITMSessionDecision uint8

const (
	localMITMUndecided localMITMSessionDecision = iota
	localMITMAI
	localMITMDirect
)

// localMITMSessionClassifier makes the first inspected client request final
// for the connection/subject. A confirmed non-AI request is relayed without
// inspecting later requests; a confirmed AI request keeps the session audited.
type localMITMSessionClassifier struct {
	mu       sync.Mutex
	requests int
	bytes    int
	active   bool
	decision localMITMSessionDecision
	ai       aitraffic.Result
}

type localMITMSessionClassifiers struct {
	mu          sync.Mutex
	classifiers map[string]*localMITMSessionClassifier
}

func (trackers *localMITMSessionClassifiers) forRequest(
	method string,
	host string,
	path string,
	webSocket bool,
) *localMITMSessionClassifier {
	if trackers == nil {
		return &localMITMSessionClassifier{}
	}
	parts := []string{
		strings.ToUpper(strings.TrimSpace(method)),
		normalizeLocalMITMHost(host),
		strings.TrimSpace(path),
	}
	if webSocket {
		parts = append(parts, "websocket")
	}
	key := strings.Join(parts, "\x00")
	trackers.mu.Lock()
	defer trackers.mu.Unlock()
	if trackers.classifiers == nil {
		trackers.classifiers = make(map[string]*localMITMSessionClassifier)
	}
	classifier := trackers.classifiers[key]
	if classifier == nil {
		classifier = &localMITMSessionClassifier{}
		trackers.classifiers[key] = classifier
	}
	return classifier
}

type localMITMInspectionReservation struct {
	classifier *localMITMSessionClassifier
	reserved   int
	active     bool
}

func (classifier *localMITMSessionClassifier) beginRequest() (
	localMITMInspectionReservation,
	aitraffic.Result,
	bool,
) {
	if classifier == nil {
		classifier = &localMITMSessionClassifier{}
	}
	classifier.mu.Lock()
	defer classifier.mu.Unlock()
	switch classifier.decision {
	case localMITMAI:
		return localMITMInspectionReservation{}, classifier.ai, false
	case localMITMDirect:
		return localMITMInspectionReservation{},
			classifier.budgetExhaustedResult(), false
	}
	if classifier.active {
		// Another HTTP/2 stream owns the remaining shared byte allowance.
		// Keep this concurrent request on the direct path without deciding the
		// session from an uninspected payload; the active request will decide.
		return localMITMInspectionReservation{}, aitraffic.Result{
			Class:      aitraffic.ClassNonAI,
			Confidence: aitraffic.ConfidenceConfirmed,
			Reason:     "concurrent request remains outside the shared session inspection budget",
		}, false
	}
	if classifier.requests >= aitraffic.MaxSessionRequests ||
		classifier.bytes >= aitraffic.MaxSessionBytes {
		classifier.decision = localMITMDirect
		return localMITMInspectionReservation{},
			classifier.budgetExhaustedResult(), false
	}
	classifier.requests++
	classifier.active = true
	remaining := aitraffic.MaxSessionBytes - classifier.bytes
	// Reserve the whole remaining allowance. finish() refunds the unused part
	// once the body read completes. A concurrent HTTP/2 stream therefore sees
	// the conservative limit and can never inspect beyond 8 MiB in aggregate.
	classifier.bytes = aitraffic.MaxSessionBytes
	return localMITMInspectionReservation{
		classifier: classifier,
		reserved:   remaining,
		active:     true,
	}, aitraffic.Result{}, true
}

func (reservation *localMITMInspectionReservation) limit() int {
	if reservation == nil || !reservation.active {
		return 0
	}
	return reservation.reserved
}

func (reservation *localMITMInspectionReservation) finish(
	inspected int,
	result aitraffic.Result,
	host string,
) aitraffic.Result {
	return reservation.complete(inspected, result, host, true)
}

// finishDeferred records a non-AI WebSocket upgrade without deciding the
// session. The HTTP upgrade carries transport metadata only; the first
// application message sent by the client is the classification request.
func (reservation *localMITMInspectionReservation) finishDeferred(
	inspected int,
	result aitraffic.Result,
	host string,
) aitraffic.Result {
	return reservation.complete(inspected, result, host, false)
}

func (reservation *localMITMInspectionReservation) complete(
	inspected int,
	result aitraffic.Result,
	host string,
	finalizeNonAI bool,
) aitraffic.Result {
	if reservation == nil || !reservation.active || reservation.classifier == nil {
		return result
	}
	reservation.active = false
	if inspected < 0 {
		inspected = 0
	}
	if inspected > reservation.reserved {
		inspected = reservation.reserved
	}
	classifier := reservation.classifier
	classifier.mu.Lock()
	defer classifier.mu.Unlock()
	classifier.active = false
	if result.Class == aitraffic.ClassAI {
		if result.Provider == "" {
			result.Provider = host
		}
		classifier.decision = localMITMAI
		classifier.ai = result
		return result
	}
	classifier.bytes -= reservation.reserved - inspected
	if classifier.bytes < 0 {
		classifier.bytes = 0
	}
	// AI classification is request-driven and final on the first inspected
	// request. Once the request decision is confirmed non-AI, later
	// requests on this connection/subject are relayed without further content
	// inspection. They cannot change the session back to AI.
	if finalizeNonAI {
		classifier.decision = localMITMDirect
	}
	return result
}

func (classifier *localMITMSessionClassifier) inspectPayload(
	payload []byte,
	contentType string,
	host string,
) (aitraffic.Result, bool) {
	reservation, terminal, inspect := classifier.beginRequest()
	if !inspect {
		return terminal, false
	}
	limit := reservation.limit()
	if limit > len(payload) {
		limit = len(payload)
	}
	sample := payload[:limit]
	result := aitraffic.Classify(aitraffic.Request{
		ContentType: contentType,
		Body:        sample,
		Host:        host,
	})
	result = reservation.finish(limit, result, host)
	return result, true
}

func (classifier *localMITMSessionClassifier) streamInspectionPending() bool {
	if classifier == nil {
		return false
	}
	classifier.mu.Lock()
	defer classifier.mu.Unlock()
	return classifier.decision == localMITMUndecided
}

func (classifier *localMITMSessionClassifier) budgetExhaustedResult() aitraffic.Result {
	return aitraffic.Result{
		Class:      aitraffic.ClassNonAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Reason:     localMITMNonAIMatchReason,
	}
}
