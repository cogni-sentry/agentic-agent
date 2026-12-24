package telemetry

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/proxypolicy"
)

const (
	learnedFlowTTL        = 7 * 24 * time.Hour
	learnedFlowMaxEntries = 10000
	learnedFlowNonAIMark  = "terminal confirmed no known AI message schema"
)

type learnedFlowEntry struct {
	target  proxypolicy.LearnedTrafficTarget
	lastHit time.Time
}

type LearnedFlowStatus struct {
	Decision  string    `json:"decision"`
	Host      string    `json:"host,omitempty"`
	Target    string    `json:"target"`
	TargetIP  string    `json:"target_ip"`
	Port      int       `json:"port"`
	ExpiresAt time.Time `json:"expires_at"`
	LastHitAt time.Time `json:"last_hit_at"`
}

type LearnedFlowSnapshot struct {
	Enabled    bool                `json:"enabled"`
	TTLSeconds int64               `json:"ttl_seconds"`
	Capacity   int                 `json:"capacity"`
	Count      int                 `json:"count"`
	Entries    []LearnedFlowStatus `json:"entries,omitempty"`
}

func learnedFlowKey(host, targetIP string, port int) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")) +
		"\x00" + net.JoinHostPort(strings.TrimSpace(targetIP), strconv.Itoa(port))
}

func normalizeLearnedTargetIP(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return ""
	}
	return address.Unmap().String()
}

// RecordConfirmedNonAIDirectTarget remembers a target only after the local
// guard has completed a successful, content-confirmed non-AI exchange. The
// next connection can therefore bypass the proxy while the connection that
// produced the evidence remains on its original route. The record is scoped
// by host, destination IP and port so a shared CDN address cannot bypass
// classification for another domain.
func (store *Store) RecordConfirmedNonAIDirectTarget(host, target string, port int) error {
	if store == nil {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	targetIP := normalizeLearnedTargetIP(target)
	if host == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
		return fmt.Errorf("learned flow host is invalid")
	}
	if targetIP == "" {
		return fmt.Errorf("learned flow destination IP is required")
	}
	if port <= 0 {
		port = 443
	}
	now := time.Now().UTC()
	targetRecord := proxypolicy.LearnedTrafficTarget{
		Host:       host,
		TargetIP:   targetIP,
		Port:       port,
		Decision:   "direct",
		Confidence: "confirmed",
		Reason:     learnedFlowNonAIMark,
		ExpiresAt:  now.Add(learnedFlowTTL),
		UpdatedAt:  now,
	}
	key := learnedFlowKey(host, targetIP, port)
	store.mu.Lock()
	if store.learnedFlows == nil {
		store.learnedFlows = make(map[string]learnedFlowEntry)
	}
	previous, existed := store.learnedFlows[key]
	store.learnedFlows[key] = learnedFlowEntry{target: targetRecord, lastHit: now}
	database := store.persistence
	// A busy non-AI backend can complete thousands of same-target flows per
	// minute. The decision is already cached in memory; rewriting the same
	// learned row for every connection only adds SQLite work. Persist metadata
	// changes immediately and refresh an existing identical record at most once
	// per minute, matching the lookup path below.
	persist := !existed || previous.target.Decision != targetRecord.Decision ||
		previous.target.Confidence != targetRecord.Confidence ||
		previous.target.Reason != targetRecord.Reason ||
		now.Sub(previous.target.UpdatedAt) >= time.Minute
	if database != nil && persist {
		if err := database.SaveLearnedFlowTarget(targetRecord, now); err != nil {
			store.storageError = err.Error()
			store.mu.Unlock()
			return err
		}
	}
	store.pruneLearnedFlowsLocked(now)
	store.mu.Unlock()
	return nil
}

func (store *Store) syncLearnedTrafficTargetsLocked(
	targets []proxypolicy.LearnedTrafficTarget,
	now time.Time,
) {
	if store.learnedFlows == nil {
		store.learnedFlows = make(map[string]learnedFlowEntry)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for key, entry := range store.learnedFlows {
		if !entry.target.ExpiresAt.After(now) {
			delete(store.learnedFlows, key)
			if store.persistence != nil {
				if err := store.persistence.DeleteLearnedFlowTarget(
					entry.target.Host, entry.target.TargetIP, entry.target.Port,
				); err != nil {
					store.storageError = err.Error()
				}
			}
		}
	}
	for _, target := range targets {
		target.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target.Host), "."))
		if target.Host == "" {
			continue
		}
		target.TargetIP = normalizeLearnedTargetIP(target.TargetIP)
		if target.TargetIP == "" {
			continue
		}
		if target.Port <= 0 {
			target.Port = 443
		}
		target.Decision = strings.ToLower(strings.TrimSpace(target.Decision))
		key := learnedFlowKey(target.Host, target.TargetIP, target.Port)
		if target.Decision == "audit" || target.Confidence == "mixed" ||
			(!target.ExpiresAt.IsZero() && !target.ExpiresAt.After(now)) {
			delete(store.learnedFlows, key)
			if store.persistence != nil {
				if err := store.persistence.DeleteLearnedFlowTarget(
					target.Host, target.TargetIP, target.Port,
				); err != nil {
					store.storageError = err.Error()
				}
			}
			continue
		}
		if target.Decision != "direct" {
			continue
		}
		if target.ExpiresAt.IsZero() {
			target.ExpiresAt = now.Add(learnedFlowTTL)
		}
		if target.UpdatedAt.IsZero() {
			target.UpdatedAt = now
		}
		lastHit := now
		previous, existed := store.learnedFlows[key]
		if existed {
			lastHit = previous.lastHit
		}
		entry := learnedFlowEntry{target: target, lastHit: lastHit}
		store.learnedFlows[key] = entry
		unchanged := existed &&
			previous.target.Host == target.Host &&
			previous.target.Decision == target.Decision &&
			previous.target.Confidence == target.Confidence &&
			previous.target.Reason == target.Reason &&
			previous.target.ExpiresAt.Equal(target.ExpiresAt)
		if store.persistence != nil && !unchanged {
			if err := store.persistence.SaveLearnedFlowTarget(target, lastHit); err != nil {
				store.storageError = err.Error()
			}
		}
	}
	store.pruneLearnedFlowsLocked(now)
}

func (store *Store) pruneLearnedFlowsLocked(now time.Time) {
	if len(store.learnedFlows) <= learnedFlowMaxEntries {
		return
	}
	type aged struct {
		key  string
		last time.Time
	}
	items := make([]aged, 0, len(store.learnedFlows))
	for key, entry := range store.learnedFlows {
		items = append(items, aged{key: key, last: entry.lastHit})
	}
	sort.Slice(items, func(left, right int) bool {
		return items[left].last.After(items[right].last)
	})
	for _, item := range items[learnedFlowMaxEntries:] {
		entry := store.learnedFlows[item.key]
		delete(store.learnedFlows, item.key)
		if store.persistence != nil {
			if err := store.persistence.DeleteLearnedFlowTarget(
				entry.target.Host, entry.target.TargetIP, entry.target.Port,
			); err != nil {
				store.storageError = err.Error()
			}
		}
	}
	if store.persistence != nil {
		if err := store.persistence.PruneLearnedFlowTargets(now, learnedFlowMaxEntries); err != nil {
			store.storageError = err.Error()
		}
	}
}

func (store *Store) LearnedTrafficDecisionForTarget(
	process ProcessInfo,
	host string,
	target string,
	port int,
) (decision, confidence, reason string, ok bool) {
	if store == nil {
		return "", "", "", false
	}
	targetIP := normalizeLearnedTargetIP(target)
	if port <= 0 {
		port = 443
	}
	now := time.Now().UTC()
	normalizedHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if normalizedHost != "" && targetIP != "" {
		key := learnedFlowKey(normalizedHost, targetIP, port)
		store.mu.Lock()
		entry, found := store.learnedFlows[key]
		if found && !entry.target.ExpiresAt.After(now) {
			delete(store.learnedFlows, key)
			found = false
			if store.persistence != nil {
				if err := store.persistence.DeleteLearnedFlowTarget(
					entry.target.Host, targetIP, port,
				); err != nil {
					store.storageError = err.Error()
				}
			}
		}
		if found {
			previousHit := entry.lastHit
			entry.lastHit = now
			entry.target.UpdatedAt = now
			store.learnedFlows[key] = entry
			if store.persistence != nil && now.Sub(previousHit) >= time.Minute {
				if err := store.persistence.SaveLearnedFlowTarget(entry.target, now); err != nil {
					store.storageError = err.Error()
				}
			}
			store.mu.Unlock()
			return entry.target.Decision, entry.target.Confidence, entry.target.Reason, true
		}
		store.mu.Unlock()
	}
	store.mu.RLock()
	policy := store.gatewayPolicy
	store.mu.RUnlock()
	return proxypolicy.LearnedTrafficDecisionForTarget(
		policy, process.Executable, process.AppID, host, targetIP, port, now,
	)
}

func (store *Store) LearnedFlowSnapshot() LearnedFlowSnapshot {
	result := LearnedFlowSnapshot{
		Enabled: true, TTLSeconds: int64(learnedFlowTTL / time.Second),
		Capacity: learnedFlowMaxEntries,
	}
	if store == nil {
		return result
	}
	now := time.Now().UTC()
	store.mu.Lock()
	defer store.mu.Unlock()
	for key, entry := range store.learnedFlows {
		if !entry.target.ExpiresAt.After(now) {
			delete(store.learnedFlows, key)
			continue
		}
		result.Entries = append(result.Entries, LearnedFlowStatus{
			Decision: entry.target.Decision, Host: entry.target.Host,
			Target:   entry.target.Host + "@" + net.JoinHostPort(entry.target.TargetIP, strconv.Itoa(entry.target.Port)),
			TargetIP: entry.target.TargetIP, Port: entry.target.Port,
			ExpiresAt: entry.target.ExpiresAt, LastHitAt: entry.lastHit,
		})
	}
	sort.Slice(result.Entries, func(left, right int) bool {
		return result.Entries[left].LastHitAt.After(result.Entries[right].LastHitAt)
	})
	result.Count = len(result.Entries)
	return result
}

func (store *Store) ClearLearnedFlowTarget(host, target string, port int) error {
	if store == nil {
		return nil
	}
	targetIP := normalizeLearnedTargetIP(target)
	if targetIP == "" {
		return fmt.Errorf("learned flow target is invalid")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return fmt.Errorf("learned flow host is invalid")
	}
	if port <= 0 {
		port = 443
	}
	store.mu.Lock()
	delete(store.learnedFlows, learnedFlowKey(host, targetIP, port))
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		return database.DeleteLearnedFlowTarget(host, targetIP, port)
	}
	return nil
}
