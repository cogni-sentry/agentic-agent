package explicit

import (
	"agentic-agent/internal/aitraffic"
)

const localMITMNonAIMatchReason = "no known large-language-model message format matched"

// Recognition is intentionally independent per request: a non-AI response on
// one route must never disable inspection of a later model call on the same
// route. The old per-connection method/host/path classifier map therefore
// retained state that no longer affected decisions. Keep the small API used by
// the forwarding and WebSocket paths, but share one stateless classifier
// instead of allocating a map entry and lock for every distinct browser URL.
type localMITMSessionClassifier struct{}

type localMITMSessionClassifiers struct{}

var localMITMStatelessClassifier localMITMSessionClassifier

func (*localMITMSessionClassifiers) forRequest(
	_, _, _ string,
	_ bool,
) *localMITMSessionClassifier {
	return &localMITMStatelessClassifier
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
		classifier = &localMITMStatelessClassifier
	}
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
	return classifier != nil
}

func (classifier *localMITMSessionClassifier) budgetExhaustedResult() aitraffic.Result {
	return aitraffic.Result{
		Class:      aitraffic.ClassNonAI,
		Confidence: aitraffic.ConfidenceConfirmed,
		Reason:     localMITMNonAIMatchReason,
	}
}
