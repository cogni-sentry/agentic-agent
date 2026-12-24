//go:build darwin

package ui

import (
	"testing"
	"time"
)

func TestParsePSTime(t *testing.T) {
	tests := map[string]time.Duration{
		"01:02.34":      62*time.Second + 340*time.Millisecond,
		"1:02:03.45":    time.Hour + 2*time.Minute + 3450*time.Millisecond,
		"2-01:02:03.45": 49*time.Hour + 2*time.Minute + 3450*time.Millisecond,
		"00:00.01":      10 * time.Millisecond,
		"123:04.56":     123*time.Minute + 4560*time.Millisecond,
	}
	for input, expected := range tests {
		actual, err := parsePSTime(input)
		if err != nil {
			t.Fatalf("parsePSTime(%q): %v", input, err)
		}
		if actual != expected {
			t.Errorf("parsePSTime(%q) = %s, want %s", input, actual, expected)
		}
	}
}

// TestReadProcessUsage verifies the ps(1) parsing path against pid 1.
func TestReadProcessUsage(t *testing.T) {
	usage, err := readProcessUsage(1)
	if err != nil {
		t.Skipf("ps unavailable: %v", err)
	}
	if usage.CPUTime < 0 || usage.ResidentBytes == 0 {
		t.Fatalf("usage = %#v", usage)
	}
}
