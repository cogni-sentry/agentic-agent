package explicit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/protocol"
)

const (
	aiRulesPendingKind = "ai-rules"
	aiRulesPendingKey  = "active"
	aiRulesMaxBytes    = 4 << 20
	// Heartbeats are frequent and must not turn an unchanged rule bundle into
	// a periodic full regex compilation. Immediate refreshes are reserved for
	// startup/recovery; steady-state checks stay low frequency.
	aiRulesRefreshInterval = 60 * time.Second
)

func (p *Proxy) requestAIRulesRefresh(force bool) {
	if p == nil || !p.Ready() || p.gatewayForwardTransport == nil {
		return
	}
	now := time.Now().UnixNano()
	if !force {
		last := p.aiRulesRefreshAt.Load()
		if last > 0 && time.Duration(now-last) < aiRulesRefreshInterval {
			return
		}
		if !p.aiRulesRefreshAt.CompareAndSwap(last, now) {
			return
		}
	} else {
		p.aiRulesRefreshAt.Store(now)
	}
	go p.refreshAIRules(context.Background())
}

func (p *Proxy) refreshAIRules(ctx context.Context) {
	if p == nil || !p.Ready() || p.gatewayForwardTransport == nil ||
		!p.aiRulesRefreshRunning.CompareAndSwap(false, true) {
		return
	}
	defer p.aiRulesRefreshRunning.Store(false)
	refreshContext, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint, err := p.gatewayProtocolURL(protocol.PathAIMatchRules)
	if err != nil {
		return
	}
	metaRequest, _ := http.NewRequestWithContext(refreshContext, http.MethodGet, endpoint, nil)
	request, err := http.NewRequestWithContext(refreshContext, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	request.Header = p.metadataHeaders(metaRequest)
	request.Header.Set("Accept", "application/json")
	response, err := p.gatewayForwardTransport.RoundTrip(request)
	if err != nil {
		log.Printf("refresh AI match rules failed: %v", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusNotImplemented {
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, aiRulesMaxBytes+1))
	if err != nil || len(body) > aiRulesMaxBytes || response.StatusCode != http.StatusOK {
		log.Printf("read AI match rules failed status=%d bytes=%d: %v",
			response.StatusCode, len(body), err)
		return
	}
	digest := sha256.Sum256(body)
	if current, ok := p.aiRulesBundleDigest.Load().([sha256.Size]byte); ok &&
		current == digest {
		return
	}
	var bundle aimatch.RuleBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		log.Printf("decode AI match rules failed: %v", err)
		return
	}
	changed, err := aimatch.InstallRuleBundleIfChanged(bundle)
	if err != nil {
		log.Printf("reject incompatible AI match rules bundle: %v", err)
		return
	}
	if changed {
		p.clearIncrementalAIAuditStates()
	}
	if store, storeErr := p.localAICaptureStore(); storeErr == nil {
		if err := store.WritePending(aiRulesPendingKind, aiRulesPendingKey, body); err != nil {
			log.Printf("persist AI match rules failed: %v", err)
			return
		}
	}
	p.aiRulesBundleDigest.Store(digest)
}

func (p *Proxy) loadPersistedAIRules() {
	if p == nil || p.config.Telemetry == nil ||
		strings.TrimSpace(p.config.Telemetry.StoragePath()) == "" {
		return
	}
	store, err := p.localAICaptureStore()
	if err != nil {
		return
	}
	documents, err := store.ListPending(aiRulesPendingKind)
	if err != nil || len(documents) == 0 {
		return
	}
	latest := documents[0]
	for _, candidate := range documents[1:] {
		if candidate.ModTime.After(latest.ModTime) {
			latest = candidate
		}
	}
	var bundle aimatch.RuleBundle
	if err := json.Unmarshal(latest.Data, &bundle); err != nil {
		log.Printf("ignore invalid persisted AI rule bundle: %v", err)
		return
	}
	if err := aimatch.InstallRuleBundle(bundle); err != nil {
		log.Printf("ignore incompatible persisted AI rule bundle: %v", err)
		return
	}
	p.aiRulesBundleDigest.Store(sha256.Sum256(latest.Data))
}
