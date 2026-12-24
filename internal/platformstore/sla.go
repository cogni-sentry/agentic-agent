package platformstore

import (
	"strings"
	"time"
)

// DefaultAlertDueAt provides an operational SLA when a new medium/high alert
// is created. User-supplied due dates remain authoritative on later updates.
func DefaultAlertDueAt(riskLevel string, now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	switch strings.ToLower(strings.TrimSpace(riskLevel)) {
	case "high":
		return now.UTC().Add(4 * time.Hour)
	case "medium":
		return now.UTC().Add(24 * time.Hour)
	default:
		return now.UTC().Add(72 * time.Hour)
	}
}
