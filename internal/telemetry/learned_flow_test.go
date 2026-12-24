package telemetry

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/proxypolicy"
)

func TestLearnedFlowTargetPersistsAndRevokesAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	store := NewStore(1, now, "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	store.ApplyGatewayPolicy(proxypolicy.Policy{
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{{
			AppID: "browser", Host: "www.baidu.com", TargetIP: "203.0.113.44",
			Port: 443, Decision: "direct", Confidence: "confirmed",
			ExpiresAt: now.Add(learnedFlowTTL), UpdatedAt: now,
		}},
	})
	decision, confidence, _, ok := store.LearnedTrafficDecisionForTarget(
		ProcessInfo{AppID: "different-app"}, "www.baidu.com", "203.0.113.44:443", 443,
	)
	if !ok || decision != "direct" || confidence != "confirmed" {
		t.Fatalf("initial target decision = %q %q %t", decision, confidence, ok)
	}
	if _, _, _, ok := store.LearnedTrafficDecisionForTarget(
		ProcessInfo{AppID: "different-app"}, "other.baidu.com", "203.0.113.44:443", 443,
	); ok {
		t.Fatal("learned flow leaked across domains sharing the same destination IP")
	}
	if snapshot := store.LearnedFlowSnapshot(); snapshot.Count != 1 ||
		snapshot.TTLSeconds != int64((7*24*time.Hour)/time.Second) ||
		snapshot.Capacity != 10000 {
		t.Fatalf("flow snapshot = %#v", snapshot)
	}

	restarted := NewStore(2, now.Add(time.Minute), "", "", "", "", nil)
	if err := restarted.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	decision, _, _, ok = restarted.LearnedTrafficDecisionForTarget(
		ProcessInfo{AppID: "another-app"}, "www.baidu.com", "203.0.113.44:443", 443,
	)
	if !ok || decision != "direct" {
		t.Fatalf("persisted target decision = %q %t", decision, ok)
	}

	restarted.ApplyGatewayPolicy(proxypolicy.Policy{
		LearnedTrafficTargets: []proxypolicy.LearnedTrafficTarget{{
			Host: "www.baidu.com", TargetIP: "203.0.113.44", Port: 443,
			Decision: "audit", Confidence: "mixed",
			ExpiresAt: now.Add(time.Hour), UpdatedAt: now,
		}},
	})
	if snapshot := restarted.LearnedFlowSnapshot(); snapshot.Count != 0 {
		t.Fatalf("audit target remained in direct flow table: %#v", snapshot)
	}
}

func TestLearnedFlowLRUEvictsBeyondCapacity(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	now := time.Now().UTC()
	for index := 0; index < learnedFlowMaxEntries+10; index++ {
		targetIP := fmt.Sprintf("10.%d.%d.%d", index/65536, (index/256)%256, index%256)
		store.learnedFlows[learnedFlowKey(targetIP, targetIP, 443)] = learnedFlowEntry{
			target: proxypolicy.LearnedTrafficTarget{
				Host: targetIP, TargetIP: targetIP, Port: 443, Decision: "direct",
				ExpiresAt: now.Add(learnedFlowTTL),
			},
			lastHit: now.Add(time.Duration(index) * time.Nanosecond),
		}
	}
	store.pruneLearnedFlowsLocked(now)
	if len(store.learnedFlows) != learnedFlowMaxEntries {
		t.Fatalf("learned flow count = %d", len(store.learnedFlows))
	}
	if _, found := store.learnedFlows[learnedFlowKey("10.0.0.0", "10.0.0.0", 443)]; found {
		t.Fatal("oldest learned flow survived capacity eviction")
	}
}

func TestConfirmedNonAIDirectTargetPersistsForNextProxyDecision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConfirmedNonAIDirectTarget(
		"aioperation.internal.example",
		"203.0.113.75:80",
		80,
	); err != nil {
		t.Fatal(err)
	}
	decision, confidence, reason, ok := store.LearnedTrafficDecisionForTarget(
		ProcessInfo{AppID: "com.google.Chrome"},
		"aioperation.internal.example",
		"203.0.113.75:80",
		80,
	)
	if !ok || decision != "direct" || confidence != "confirmed" ||
		reason != learnedFlowNonAIMark {
		t.Fatalf("decision=%q confidence=%q reason=%q ok=%v", decision, confidence, reason, ok)
	}
	if _, _, _, ok := store.LearnedTrafficDecisionForTarget(
		ProcessInfo{}, "other.internal.example", "203.0.113.75:80", 80,
	); ok {
		t.Fatal("confirmed non-AI state leaked to another host on the same IP")
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := NewStore(2, time.Now().UTC(), "", "", "", "", nil)
	reopened, err := OpenSQLite(path, SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := restarted.AttachSQLite(reopened); err != nil {
		t.Fatal(err)
	}
	if decision, _, _, ok := restarted.LearnedTrafficDecisionForTarget(
		ProcessInfo{}, "aioperation.internal.example", "203.0.113.75:80", 80,
	); !ok || decision != "direct" {
		t.Fatalf("persisted decision=%q ok=%v", decision, ok)
	}
}

func TestConfirmedNonAIDirectTargetExpiresByTTL(t *testing.T) {
	store := NewStore(1, time.Now().UTC(), "", "", "", "", nil)
	if err := store.RecordConfirmedNonAIDirectTarget(
		"aioperation.internal.example", "203.0.113.75", 80,
	); err != nil {
		t.Fatal(err)
	}
	key := learnedFlowKey("aioperation.internal.example", "203.0.113.75", 80)
	store.mu.Lock()
	entry := store.learnedFlows[key]
	if time.Until(entry.target.ExpiresAt) < 6*24*time.Hour {
		store.mu.Unlock()
		t.Fatalf("new whitelist entry TTL = %s, want seven days", entry.target.ExpiresAt.Format(time.RFC3339))
	}
	entry.target.ExpiresAt = time.Now().UTC().Add(-time.Second)
	store.learnedFlows[key] = entry
	store.mu.Unlock()
	if _, _, _, ok := store.LearnedTrafficDecisionForTarget(
		ProcessInfo{}, "aioperation.internal.example", "203.0.113.75:80", 80,
	); ok {
		t.Fatal("expired non-AI whitelist target remained active")
	}
	if snapshot := store.LearnedFlowSnapshot(); snapshot.Count != 0 {
		t.Fatalf("expired target remained in snapshot: %#v", snapshot)
	}
	store.mu.RLock()
	_, stillPresent := store.learnedFlows[key]
	store.mu.RUnlock()
	if stillPresent {
		t.Fatal("expired target was not removed from the bounded whitelist")
	}
}
