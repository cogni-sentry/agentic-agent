package platformstore

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"agentic-agent/internal/sandbox"
)

// CanonicalIncidentID groups the same session/terminal risk semantics inside a
// ten-minute window. Source alert IDs remain immutable evidence; this identity
// is used only to coordinate status and SLA across AI audit, sandbox, and hunt
// views.
func CanonicalIncidentID(
	sessionID, terminalID string,
	categories []string,
	occurredAt time.Time,
) string {
	normalized := sandbox.CanonicalFindingCategories(categories)
	semanticKey := "unspecified"
	if len(normalized) > 0 {
		semanticKey = normalized[0]
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	value := strings.Join([]string{
		strings.TrimSpace(sessionID),
		strings.TrimSpace(terminalID),
		semanticKey,
		occurredAt.UTC().Truncate(10 * time.Minute).Format(time.RFC3339),
	}, "\x00")
	digest := sha256.Sum256([]byte(value))
	return "incident:" + hex.EncodeToString(digest[:12])
}
