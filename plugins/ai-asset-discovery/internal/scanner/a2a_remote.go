package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

const (
	remoteA2AMaxBodyBytes = 256 << 10
	remoteA2AMaxCards     = 64
	remoteA2ATimeout      = 3 * time.Second
	remoteA2ATotalBudget  = 10 * time.Second
)

// RemoteA2AConfig is an explicit authorization list. Targets are either full
// https origins (a card URL is derived with /.well-known/agent-card.json) or a
// direct card URL. No ranges, wildcards, IP literals or redirects are accepted.
type RemoteA2AConfig struct {
	Targets        []string `yaml:"targets,omitempty" json:"targets,omitempty"`
	Hosts          []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	AllowLocalhost bool     `yaml:"allow_localhost,omitempty" json:"allow_localhost,omitempty"`
}

// A2ARemoteAudit records one bounded request outcome without echoing headers,
// response bodies, query strings or credentials.
type A2ARemoteAudit struct {
	Target string
	Status string
	Reason string
}

// A2ARemoteScanner probes only explicitly supplied remote Agent Cards. It
// never performs discovery over a network range and never follows redirects.
type A2ARemoteScanner struct {
	config    model.DiscoveryConfig
	client    *http.Client
	lowImpact bool
}

func NewA2ARemoteScanner() *A2ARemoteScanner {
	return &A2ARemoteScanner{client: &http.Client{
		Timeout: remoteA2ATimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("A2A card redirects are not allowed")
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   2 * time.Second,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   2 * time.Second,
			ResponseHeaderTimeout: 2 * time.Second,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   1,
			ForceAttemptHTTP2:     true,
		},
	}}
}

func (scanner *A2ARemoteScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

func (scanner *A2ARemoteScanner) SetLowImpact(enabled bool) {
	if scanner != nil {
		scanner.lowImpact = enabled
	}
}

func (scanner *A2ARemoteScanner) ScanContext(ctx context.Context, config RemoteA2AConfig) ([]model.DiscoveredAgent, []A2ARemoteAudit) {
	var assets []model.DiscoveredAgent
	var audits []A2ARemoteAudit
	if len(config.Targets) == 0 {
		return assets, audits
	}
	if len(config.Targets) > remoteA2AMaxCards {
		config.Targets = config.Targets[:remoteA2AMaxCards]
	}
	if len(config.Hosts) == 0 {
		audits = append(audits, A2ARemoteAudit{Status: "rejected", Reason: "remote A2A host allowlist is required"})
		return assets, audits
	}
	deadline := time.Now().Add(remoteA2ATotalBudget)
	seen := make(map[string]bool)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, raw := range config.Targets {
		target := strings.TrimSpace(raw)
		cardURL, err := remoteA2ACardURL(target, config.AllowLocalhost)
		if err == nil {
			err = remoteA2AAllowedHost(cardURL, config.Hosts)
		}
		if err != nil {
			audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(target), Status: "rejected", Reason: err.Error()})
			continue
		}
		if seen[cardURL] {
			continue
		}
		seen[cardURL] = true
		if scanner.lowImpact {
			if time.Now().After(deadline) {
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "budget_exhausted", Reason: "remote A2A probe budget exhausted"})
				break
			}
			card, status, reason := scanner.fetch(ctx, cardURL)
			if status != "fetched" {
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: status, Reason: reason})
				continue
			}
			asset := buildRemoteA2AAsset(card, cardURL, resultScope(cardURL, scanner.config.Scope))
			if asset == nil {
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "invalid", Reason: "remote card did not declare a usable agent name"})
				continue
			}
			assets = append(assets, *asset)
			audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "verified", Reason: "remote Agent Card fetched"})
			continue
		}
		wg.Add(1)
		go func(cardURL string) {
			defer wg.Done()
			if time.Now().After(deadline) {
				mu.Lock()
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "budget_exhausted", Reason: "remote A2A probe budget exhausted"})
				mu.Unlock()
				return
			}
			card, status, reason := scanner.fetch(ctx, cardURL)
			mu.Lock()
			defer mu.Unlock()
			if status != "fetched" {
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: status, Reason: reason})
				return
			}
			asset := buildRemoteA2AAsset(card, cardURL, resultScope(cardURL, scanner.config.Scope))
			if asset == nil {
				audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "invalid", Reason: "remote card did not declare a usable agent name"})
				return
			}
			assets = append(assets, *asset)
			audits = append(audits, A2ARemoteAudit{Target: redactRemoteA2ATarget(cardURL), Status: "verified", Reason: "remote Agent Card fetched"})
		}(cardURL)
	}
	wg.Wait()
	sort.Slice(assets, func(i, j int) bool { return assets[i].Name < assets[j].Name })
	sort.Slice(audits, func(i, j int) bool { return audits[i].Target < audits[j].Target })
	return assets, audits
}

func remoteA2ACardURL(raw string, allowLocalhost bool) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid remote A2A target")
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return "", errors.New("remote A2A target must not contain credentials, query or fragment")
	}
	if parsed.Scheme != "https" {
		if !(allowLocalhost && parsed.Scheme == "http" && loopbackA2AHost(parsed.Hostname())) {
			return "", errors.New("remote A2A target requires HTTPS")
		}
	}
	if parsed.Hostname() == "" {
		return "", errors.New("remote A2A target requires a host")
	}
	if ip := net.ParseIP(strings.Trim(parsed.Hostname(), "[]")); ip != nil {
		if !(allowLocalhost && ip.IsLoopback()) {
			return "", errors.New("remote A2A target must use an allowlisted DNS host, not an IP literal")
		}
	}
	path := parsed.EscapedPath()
	if path == "" || path == "/" {
		parsed.Path = "/.well-known/agent-card.json"
		parsed.RawPath = ""
	} else if !strings.HasSuffix(strings.TrimSuffix(path, "/"), "/agent-card.json") &&
		!strings.HasSuffix(strings.TrimSuffix(path, "/"), "/.well-known/agent-card.json") {
		return "", errors.New("remote A2A target must be an origin or an Agent Card URL")
	}
	return parsed.String(), nil
}

func remoteA2AAllowedHost(raw string, hosts []string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid remote A2A target")
	}
	for _, allowed := range hosts {
		allowed = strings.ToLower(strings.TrimSpace(allowed))
		if allowed == "" || allowed == "*" || strings.ContainsAny(allowed, "/@?#") {
			return errors.New("remote A2A host allowlist contains an invalid entry")
		}
		if strings.EqualFold(parsed.Hostname(), allowed) {
			return nil
		}
	}
	return errors.New("remote A2A host is not allowlisted")
}

func loopbackA2AHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (scanner *A2ARemoteScanner) fetch(ctx context.Context, cardURL string) (a2aAgentCard, string, string) {
	var card a2aAgentCard
	client := scanner.client
	if client == nil {
		client = NewA2ARemoteScanner().client
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, cardURL, nil)
	if err != nil {
		return card, "unavailable", "create A2A request failed"
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return card, "unavailable", "A2A endpoint is unreachable"
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return card, "unavailable", fmt.Sprintf("A2A endpoint returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > remoteA2AMaxBodyBytes {
		return card, "invalid", "A2A card exceeds response size limit"
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, remoteA2AMaxBodyBytes+1))
	if err != nil || int64(len(body)) > remoteA2AMaxBodyBytes {
		return card, "invalid", "A2A card could not be read within size limit"
	}
	if err := json.Unmarshal(body, &card); err != nil {
		return card, "invalid", "A2A card is not valid JSON"
	}
	if strings.TrimSpace(card.Name) == "" {
		return card, "invalid", "A2A card has no agent name"
	}
	return card, "fetched", ""
}

func buildRemoteA2AAsset(card a2aAgentCard, cardURL, scope string) *model.DiscoveredAgent {
	if strings.TrimSpace(card.Name) == "" {
		return nil
	}
	identity := "a2a-remote|" + strings.ToLower(normalizeA2AURL(cardURL)) + "|" + strings.ToLower(strings.TrimSpace(card.Name))
	capabilities := a2aCapabilities(card)
	risk := &model.RiskInfo{Transport: strings.ToLower(firstText(card.PreferredTransport, "jsonrpc"))}
	if len(card.SecuritySchemes) > 0 {
		risk.Factors = append(risk.Factors, "auth_declared")
	}
	risk.Factors = append(risk.Factors, "remote", "runtime_verified")
	metadata := map[string]any{
		"client": "a2a-remote", "description": card.Description,
		"card_url": redactMCPURL(cardURL), "protocol_version": card.ProtocolVersion,
		"preferred_transport": card.PreferredTransport, "capabilities": capabilities,
		"skills": a2aSkillNames(card.Skills), "skill_count": len(card.Skills),
		"input_modes":      uniqueSorted(card.DefaultInputModes),
		"output_modes":     uniqueSorted(card.DefaultOutputModes),
		"security_schemes": sortedMapKeys(card.SecuritySchemes),
		"config_scope":     scope, "runtime_verified": true, "runtime_source": "agent_card_http",
	}
	asset := &model.DiscoveredAgent{
		Name:         a2aRemoteAssetName(identity),
		DisplayName:  strings.TrimSpace(card.Name),
		Version:      card.Version,
		Confidence:   model.ConfidenceConfirmed,
		AssetType:    model.AssetTypeAgentCard,
		Category:     "a2a_agent",
		Identity:     identity,
		Liveness:     "active",
		InstallPath:  redactMCPURL(cardURL),
		Capabilities: capabilities,
		Risk:         risk,
		Metadata:     metadata,
		Evidence: []model.Evidence{
			{Channel: model.EvidenceNetwork, Source: "a2a_remote", Path: redactMCPURL(cardURL), Proof: "authorized remote Agent Card was fetched", Confidence: model.ConfidenceConfirmed},
			{Channel: model.EvidenceRuntime, Source: "a2a_remote", Path: redactMCPURL(cardURL), Proof: "Agent Card endpoint responded at scan time", Confidence: model.ConfidenceConfirmed},
		},
	}
	if strings.TrimSpace(card.URL) != "" {
		asset.Evidence = append(asset.Evidence, model.Evidence{
			Channel: model.EvidenceNetwork, Source: "a2a_remote",
			Path: redactMCPURL(card.URL), Proof: "Agent Card advertises a remote endpoint",
			Confidence: model.ConfidenceConfirmed,
		})
	}
	for _, skill := range card.Skills {
		if strings.TrimSpace(skill.Name) == "" {
			continue
		}
		asset.Skills = append(asset.Skills, model.Skill{Name: strings.TrimSpace(skill.Name), Description: skill.Description, FilePath: redactMCPURL(cardURL), Format: "a2a"})
	}
	return asset
}

func normalizeA2AURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimSuffix(parsed.String(), "/")
}

func redactRemoteA2ATarget(raw string) string {
	return redactMCPURL(raw)
}

func resultScope(path string, config model.ScopeConfig) string {
	return "remote_authorized"
}

func a2aRemoteAssetName(identity string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(identity)))
	return "a2a-remote:" + hex.EncodeToString(sum[:8])
}

var _ = os.Stat
var _ = filepath.Base
