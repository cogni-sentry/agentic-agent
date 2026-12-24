package telemetry

import (
	"sort"
	"strings"
)

// ConfirmedNonAISessionsAfter returns completed non-AI sessions that have not
// yet been handed to the management-plane reporter. The returned cursor also
// skips sessions of other classes so a busy AI workload cannot starve the
// non-AI report. Request and response content is intentionally never included.
func (store *Store) ConfirmedNonAISessionsAfter(
	cursor uint64,
	limit int,
) (sessions []Session, nextCursor uint64) {
	if store == nil {
		return nil, cursor
	}
	if limit <= 0 {
		limit = 200
	}
	store.mu.RLock()
	all := make([]Session, 0, len(store.sessions))
	var newest uint64
	for _, session := range store.sessions {
		if session.sequence > newest {
			newest = session.sequence
		}
		if session.sequence <= cursor {
			continue
		}
		all = append(all, *session)
	}
	store.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool { return all[i].sequence < all[j].sequence })
	nextCursor = cursor
	for _, session := range all {
		if len(sessions) >= limit {
			break
		}
		if strings.EqualFold(session.TrafficClass, "non_ai") &&
			strings.EqualFold(session.ClassificationConfidence, "confirmed") &&
			session.State != "active" {
			copy := session
			copy.ClassificationEvidence = append([]string(nil), session.ClassificationEvidence...)
			copy.AIContent = nil
			sessions = append(sessions, copy)
			nextCursor = session.sequence
			continue
		}
		nextCursor = session.sequence
	}
	if len(sessions) == 0 && nextCursor < newest {
		nextCursor = newest
	}
	return sessions, nextCursor
}
