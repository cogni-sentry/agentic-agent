package transparent

import (
	"testing"
	"time"
)

func TestResolveFailureGateDegradesOnlyForSustainedFailures(t *testing.T) {
	var gate resolveFailureGate
	started := time.Unix(100, 0)
	for attempt := 1; attempt < resolveFailureThreshold; attempt++ {
		if gate.record(started.Add(time.Duration(attempt) * time.Second)) {
			t.Fatalf("isolated resolve failure %d triggered global downgrade", attempt)
		}
	}
	if !gate.record(started.Add(resolveFailureThreshold * time.Second)) {
		t.Fatal("sustained resolve failures did not trigger global downgrade")
	}
}

func TestResolveFailureGateResetsAfterSuccessOrWindow(t *testing.T) {
	var gate resolveFailureGate
	started := time.Unix(100, 0)
	gate.record(started)
	gate.record(started.Add(time.Second))
	gate.reset()
	for attempt := 1; attempt < resolveFailureThreshold; attempt++ {
		if gate.record(started.Add(2*time.Second + time.Duration(attempt)*time.Millisecond)) {
			t.Fatalf("success did not reset resolve failure gate at attempt %d", attempt)
		}
	}
	var expired resolveFailureGate
	expired.record(started)
	for attempt := 1; attempt < resolveFailureThreshold; attempt++ {
		if expired.record(started.Add(resolveFailureWindow + time.Duration(attempt)*time.Second)) {
			t.Fatalf("expired failure window did not reset at attempt %d", attempt)
		}
	}
}
