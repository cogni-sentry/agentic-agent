//go:build darwin

package reproxy

import (
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestDarwinResetReportsUnsupportedWithoutFailing(t *testing.T) {
	outcome, err := resetConnection(
		t.Context(),
		connection{Local: "192.0.2.10:50000", Remote: "198.51.100.20:443", PID: 123},
		telemetry.ProcessInfo{},
	)
	if err != nil {
		t.Fatalf("resetConnection returned an error for a platform limitation: %v", err)
	}
	if outcome.Reset || !outcome.Unsupported {
		t.Fatalf("outcome = %#v, want unsupported without reset", outcome)
	}
}
