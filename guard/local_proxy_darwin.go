//go:build darwin

package main

import (
	"context"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const darwinLocalProxyRefreshInterval = 2 * time.Second

// darwinLocalProxyEndpointRegistry is the shared versioned state for loopback
// proxy endpoints discovered from the current macOS network configuration.
// PF reconciles the pending topology; only after it succeeds does the same
// topology become active for the transparent bridge and process/connection
// matchers. A VPN proxy that appears or changes port after startup therefore
// cannot leave PF and the bridge on different versions.
type darwinLocalProxyEndpointRegistry struct {
	mu      sync.RWMutex
	active  []string
	pending []string
}

func newDarwinLocalProxyEndpointRegistry(initial []string) *darwinLocalProxyEndpointRegistry {
	canonical := canonicalDarwinLocalProxyEndpoints(initial)
	return &darwinLocalProxyEndpointRegistry{
		active:  append([]string(nil), canonical...),
		pending: append([]string(nil), canonical...),
	}
}

// Observe stages a newly discovered endpoint set. The active set is not
// changed until PF has successfully applied rules for the same topology.
func (registry *darwinLocalProxyEndpointRegistry) Observe(values []string) bool {
	next := canonicalDarwinLocalProxyEndpoints(values)
	registry.mu.Lock()
	changed := !slices.Equal(registry.pending, next)
	if changed {
		registry.pending = next
	}
	registry.mu.Unlock()
	return changed
}

func (registry *darwinLocalProxyEndpointRegistry) Pending() []string {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	result := append([]string(nil), registry.pending...)
	registry.mu.RUnlock()
	return result
}

// CommitPending makes the topology that PF just accepted visible to the
// transparent bridge and process/connection matchers.
func (registry *darwinLocalProxyEndpointRegistry) CommitPending() bool {
	if registry == nil {
		return false
	}
	registry.mu.Lock()
	changed := !slices.Equal(registry.active, registry.pending)
	if changed {
		registry.active = append(registry.active[:0], registry.pending...)
	}
	registry.mu.Unlock()
	return changed
}

func (registry *darwinLocalProxyEndpointRegistry) Snapshot() []string {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	result := append([]string(nil), registry.active...)
	registry.mu.RUnlock()
	return result
}

func (registry *darwinLocalProxyEndpointRegistry) Matches(endpoint string) bool {
	if registry == nil {
		return false
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return false
	}
	registry.mu.RLock()
	matched := slices.Contains(registry.active, endpoint)
	registry.mu.RUnlock()
	return matched
}

func canonicalDarwinLocalProxyEndpoints(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func monitorDarwinLocalProxyEndpoints(
	ctx context.Context,
	registry *darwinLocalProxyEndpointRegistry,
	interval time.Duration,
	detect func(context.Context) ([]string, error),
) {
	if registry == nil || detect == nil {
		return
	}
	if interval <= 0 {
		interval = darwinLocalProxyRefreshInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next, err := detect(ctx)
			if err != nil {
				log.Printf("local proxy endpoint refresh failed; keeping previous endpoints: %v", err)
				continue
			}
			if registry.Observe(next) {
				log.Printf(
					"local proxy endpoints observed; waiting for PF synchronization: %v",
					registry.Pending(),
				)
			}
		}
	}
}
