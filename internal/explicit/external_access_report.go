package explicit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
)

func (p *Proxy) PublishExternalAccessObservations(ctx context.Context) (int, error) {
	if p == nil || p.config.Telemetry == nil {
		return 0, errors.New("external access observation store is unavailable")
	}
	if p.tls == nil || p.healthClient == nil || strings.TrimSpace(p.healthURL) == "" {
		return 0, errors.New("management transport is unavailable")
	}
	snapshot := p.config.Telemetry.ExternalAccessSnapshot()
	if len(snapshot.Observations) == 0 {
		return 0, nil
	}
	batch := protocol.ExternalAccessObservationBatch{
		TerminalID: p.config.TerminalID, GeneratedAt: snapshot.GeneratedAt,
		Observations: make([]protocol.ExternalAccessObservation, 0, len(snapshot.Observations)),
	}
	for _, item := range snapshot.Observations {
		batch.Observations = append(batch.Observations, protocol.ExternalAccessObservation{
			ID: item.ID, AgentID: item.AgentID, AgentName: item.AgentName,
			Host: item.Host, Method: item.Method, APIPath: item.APIPath,
			Action: item.Action, RuleID: item.RuleID,
			DecisionSource: item.DecisionSource, RequestCount: item.RequestCount,
			RequestBytes: item.RequestBytes, FirstSeen: item.FirstSeen, LastSeen: item.LastSeen,
		})
	}
	signaturePayload, err := json.Marshal(batch.Observations)
	if err != nil {
		return 0, fmt.Errorf("encode external access observations: %w", err)
	}
	digest := sha256.Sum256(signaturePayload)
	signature := hex.EncodeToString(digest[:])
	p.networkReportMu.Lock()
	if p.externalAccessLastReport == signature {
		p.networkReportMu.Unlock()
		return len(batch.Observations), nil
	}
	p.networkReportMu.Unlock()
	body, err := json.Marshal(batch)
	if err != nil {
		return 0, fmt.Errorf("encode external access observations: %w", err)
	}

	endpoint := strings.TrimSuffix(p.healthURL, "/healthz") + protocol.PathExternalAccessObservations
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Host = p.tls.ServerName
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
	setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return 0, fmt.Errorf("upload external access observations: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode == http.StatusNotFound {
		// Rolling upgrades: an older management platform ignores this optional
		// observation feed while the terminal continues local enforcement.
		p.networkReportMu.Lock()
		p.externalAccessLastReport = signature
		p.networkReportMu.Unlock()
		return len(batch.Observations), nil
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		return 0, fmt.Errorf("upload external access observations: HTTP %d", response.StatusCode)
	}
	p.networkReportMu.Lock()
	p.externalAccessLastReport = signature
	p.networkReportMu.Unlock()
	return len(batch.Observations), nil
}

// syncExternalAccessPolicy reports the terminal's persisted external-access
// configuration during the heartbeat cycle. If the platform has no policy,
// a non-empty terminal policy seeds it. If the platform already has a policy,
// the returned canonical copy immediately replaces the terminal's local
// divergence and is persisted again by ApplyGatewayPolicy.
func (p *Proxy) syncExternalAccessPolicy(ctx context.Context) error {
	if p == nil || p.config.Telemetry == nil {
		return nil
	}
	if p.tls == nil || p.healthClient == nil || strings.TrimSpace(p.healthURL) == "" {
		return nil
	}
	snapshot := p.config.Telemetry.ExternalAccessSnapshot()
	policy := proxypolicy.ExternalAccessPolicy{
		Enabled:       snapshot.Enabled,
		DefaultAction: snapshot.DefaultAction,
		ForceOverride: snapshot.ForceOverride,
		Rules:         append([]proxypolicy.ExternalAccessRule(nil), snapshot.Rules...),
	}
	digest, err := externalAccessPolicyDigest(policy)
	if err != nil {
		return fmt.Errorf("encode reported external access policy: %w", err)
	}
	p.networkReportMu.Lock()
	if p.externalAccessPolicyLastReport == digest {
		p.networkReportMu.Unlock()
		return nil
	}
	p.networkReportMu.Unlock()
	body, err := json.Marshal(struct {
		TerminalID string                           `json:"terminal_id"`
		Policy     proxypolicy.ExternalAccessPolicy `json:"policy"`
	}{
		TerminalID: p.config.TerminalID,
		Policy:     policy,
	})
	if err != nil {
		return fmt.Errorf("encode external access policy report: %w", err)
	}
	endpoint := strings.TrimSuffix(p.healthURL, "/healthz") + protocol.PathExternalAccessPolicy
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Host = p.tls.ServerName
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
	setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return fmt.Errorf("report external access policy: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotFound {
		// 204: an untouched terminal remains standalone. 404: rolling upgrade
		// against a platform that does not yet understand policy reporting.
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		p.networkReportMu.Lock()
		p.externalAccessPolicyLastReport = digest
		p.networkReportMu.Unlock()
		return nil
	}
	if response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
		return fmt.Errorf("report external access policy: HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(detail)))
	}
	var authoritative proxypolicy.Policy
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&authoritative); err != nil {
		return fmt.Errorf("decode authoritative external access policy: %w", err)
	}
	canonicalDigest, err := externalAccessPolicyDigest(authoritative.ExternalAccess)
	if err != nil {
		return fmt.Errorf("encode authoritative external access policy: %w", err)
	}
	p.applyGatewayPolicy(authoritative)
	if canonicalDigest != digest {
		p.closeActiveConnections()
		if p.gatewayHTTP2 != nil {
			p.gatewayHTTP2.closeSessions()
		}
	}
	p.networkReportMu.Lock()
	p.externalAccessPolicyLastReport = canonicalDigest
	p.networkReportMu.Unlock()
	return nil
}

func externalAccessPolicyDigest(policy proxypolicy.ExternalAccessPolicy) (string, error) {
	policy.UpdatedAt = time.Time{}
	policy.Rules = append([]proxypolicy.ExternalAccessRule(nil), policy.Rules...)
	for index := range policy.Rules {
		policy.Rules[index].UpdatedAt = time.Time{}
	}
	payload, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}
