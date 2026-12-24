package telemetry

import (
	"time"

	"agentic-agent/internal/proxypolicy"
)

func (store *Store) LearnedTrafficDecision(
	process ProcessInfo,
	host string,
	port int,
) (decision, confidence, reason string, ok bool) {
	if store == nil {
		return "", "", "", false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.gatewayPolicy == nil {
		return "", "", "", false
	}
	return proxypolicy.LearnedTrafficDecision(
		store.gatewayPolicy,
		process.Executable,
		process.AppID,
		host,
		port,
		time.Now().UTC(),
	)
}
