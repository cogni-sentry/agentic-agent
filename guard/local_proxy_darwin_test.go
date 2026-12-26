//go:build darwin

package main

import (
	"context"
	"os/exec"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/pfuid"
)

func TestDarwinLocalProxyEndpointRegistryUpdatesAtomically(t *testing.T) {
	registry := newDarwinLocalProxyEndpointRegistry([]string{
		"127.0.0.1:7890",
		"127.0.0.1:7890",
	})
	if got := registry.Snapshot(); !reflect.DeepEqual(got, []string{"127.0.0.1:7890"}) {
		t.Fatalf("initial endpoints = %v", got)
	}
	if !registry.Matches("127.0.0.1:7890") {
		t.Fatal("initial endpoint was not matched")
	}

	if !registry.Observe([]string{"127.0.0.1:7891"}) {
		t.Fatal("endpoint replacement was not reported as a change")
	}
	if got := registry.Pending(); !reflect.DeepEqual(got, []string{"127.0.0.1:7891"}) {
		t.Fatalf("pending endpoints = %v", got)
	}
	if !registry.Matches("127.0.0.1:7890") ||
		registry.Matches("127.0.0.1:7891") {
		t.Fatal("pending topology became visible before PF committed it")
	}
	if !registry.CommitPending() {
		t.Fatal("pending endpoint replacement was not committed")
	}
	if registry.Matches("127.0.0.1:7890") {
		t.Fatal("removed endpoint remained matched")
	}
	if !registry.Matches("127.0.0.1:7891") {
		t.Fatal("committed replacement endpoint was not matched")
	}
	snapshot := registry.Snapshot()
	snapshot[0] = "127.0.0.1:1"
	if !registry.Matches("127.0.0.1:7891") {
		t.Fatal("mutating a snapshot changed the registry")
	}
}

func TestMonitorDarwinLocalProxyEndpointsPublishesLateDiscovery(t *testing.T) {
	registry := newDarwinLocalProxyEndpointRegistry(nil)
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go monitorDarwinLocalProxyEndpoints(
		ctx,
		registry,
		10*time.Millisecond,
		func(context.Context) ([]string, error) {
			if calls.Add(1) == 1 {
				return nil, nil
			}
			return []string{"127.0.0.1:7891"}, nil
		},
	)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := registry.Pending(); reflect.DeepEqual(got, []string{"127.0.0.1:7891"}) {
			if !registry.CommitPending() ||
				!registry.Matches("127.0.0.1:7891") {
				t.Fatal("late local proxy endpoint was not committed")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("late local proxy endpoint was not observed: %v", registry.Pending())
}

func TestCurrentDarwinLocalProxyEndpointsCanonicalizesDynamicProvider(t *testing.T) {
	endpoints := currentDarwinLocalProxyEndpoints(func() []string {
		return []string{
			"127.0.0.1:7891",
			"127.0.0.1:7890",
			"127.0.0.1:7891",
		}
	})
	want := []string{"127.0.0.1:7890", "127.0.0.1:7891"}
	if !reflect.DeepEqual(endpoints, want) {
		t.Fatalf("dynamic endpoints = %v, want %v", endpoints, want)
	}
}

func TestDarwinDynamicLocalProxyEndpointsRenderValidPFTransitions(t *testing.T) {
	registry := newDarwinLocalProxyEndpointRegistry([]string{"127.0.0.1:7890"})
	render := func(endpoints []string) string {
		rules, err := pfuid.RenderRules(pfuid.RuleConfig{
			RedirectPort:        18082,
			AllUsers:            true,
			DestinationPorts:    "443",
			LocalProxyEndpoints: endpoints,
			GuardEgressSources:  []string{"192.0.2.10"},
		})
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(
			"/sbin/pfctl",
			"-n",
			"-a",
			"com.apple/agenticguard-dynamic-proxy-test",
			"-f",
			"-",
		)
		command.Stdin = strings.NewReader(rules)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("pfctl rejected transition: %v\n%s", err, output)
		}
		return rules
	}

	initial := render(registry.Pending())
	if !strings.Contains(initial, "{ 7890 }") {
		t.Fatalf("initial PF rules do not contain endpoint 7890:\n%s", initial)
	}
	registry.Observe([]string{"127.0.0.1:7891"})
	next := render(registry.Pending())
	if !strings.Contains(next, "{ 7891 }") ||
		strings.Contains(next, "{ 7890 }") {
		t.Fatalf("updated PF rules did not replace endpoint 7890 with 7891:\n%s", next)
	}
	if !registry.Matches("127.0.0.1:7890") ||
		registry.Matches("127.0.0.1:7891") {
		t.Fatal("bridge-visible endpoints diverged before PF update succeeded")
	}
	registry.CommitPending()
	if registry.Matches("127.0.0.1:7890") ||
		!registry.Matches("127.0.0.1:7891") {
		t.Fatal("bridge-visible endpoints were not committed after PF update")
	}
}
