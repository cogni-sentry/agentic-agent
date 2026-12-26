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

// localMITMSessionClassifier allocates one independent 1 MiB recognition
// context for every request. A non-AI result is not cached across later
// requests: the same endpoint may carry ordinary control traffic and a model
// call at different times.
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
	classifier.requests++
	return localMITMInspectionReservation{
		classifier: classifier,
		reserved:   localMITMSampleBytes,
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
	if result.Class == aitraffic.ClassAI {
		if result.Provider == "" {
			result.Provider = host
		}
		return result
	}
	_ = inspected
	_ = finalizeNonAI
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
	return true
}

func (classifier *localMITMSessionClassifier) budgetExhaustedResult() aitraffic.Result {
	return aitraffic.Result{
		Class:      aitraffic.ClassNonAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Reason:     localMITMNonAIMatchReason,
	}
}
