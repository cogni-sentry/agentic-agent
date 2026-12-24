package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ai-asset-discovery/internal/model"
)

const (
	mcpRuntimeTimeout        = 3 * time.Second
	mcpRuntimeHandshakeLimit = 16 * time.Second
	mcpRuntimeMaxBody        = 512 << 10
	mcpRuntimeMaxServers     = 64
	mcpRuntimeProtocol       = "2025-03-26"
)

// MCPRuntimeConfig authorizes HTTP MCP handshakes. Empty Targets means no
// request is made. Hosts is an explicit allowlist; localhost HTTP is accepted
// only with AllowLocalhost for tests and local development.
type MCPRuntimeConfig struct {
	Targets        []string `yaml:"targets,omitempty" json:"targets,omitempty"`
	Hosts          []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	AllowLocalhost bool     `yaml:"allow_localhost,omitempty" json:"allow_localhost,omitempty"`
}

type mcpRuntimeResult struct {
	AssetName     string
	Endpoint      string
	ServerName    string
	ServerVersion string
	Tools         []string
	ToolCount     int
	Status        string
	Reason        string
}

type MCPRuntimeScanner = mcpRuntimeScanner

func NewMCPRuntimeScanner() *MCPRuntimeScanner { return newMCPRuntimeScanner() }

type mcpRuntimeScanner struct {
	client    *http.Client
	lowImpact bool
}

func newMCPRuntimeScanner() *mcpRuntimeScanner {
	return &mcpRuntimeScanner{client: &http.Client{
		Timeout: mcpRuntimeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("MCP redirects are not allowed")
		},
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   2 * time.Second,
			ResponseHeaderTimeout: 2 * time.Second,
			MaxIdleConns:          8,
			MaxIdleConnsPerHost:   2,
			ForceAttemptHTTP2:     true,
		},
	}}
}

func (scanner *mcpRuntimeScanner) SetLowImpact(enabled bool) {
	if scanner != nil {
		scanner.lowImpact = enabled
	}
}

// Handshake verifies configured remote MCP servers without launching local
// commands. It sends only initialize and tools/list. Tool descriptions and
// schemas are never persisted; only names and counts become evidence.
func (scanner *mcpRuntimeScanner) Handshake(ctx context.Context, assets []model.DiscoveredAgent, config MCPRuntimeConfig) ([]model.DiscoveredAgent, []model.ScanIssue) {
	if len(config.Targets) == 0 {
		return assets, nil
	}
	var issues []model.ScanIssue
	if len(config.Hosts) == 0 {
		return assets, []model.ScanIssue{{Surface: "mcp_runtime", Status: "rejected", Reason: "MCP runtime host allowlist is required"}}
	}
	endpoints := make(map[string][]int)
	for index, asset := range assets {
		if asset.Category != "mcp_server" || asset.Liveness == "disabled" {
			continue
		}
		raw, _ := asset.Metadata["runtime_endpoint"].(string)
		if raw == "" {
			raw, _ = asset.Metadata["url"].(string)
		}
		if raw == "" {
			for _, evidence := range asset.Evidence {
				if evidence.Channel == model.EvidenceNetwork && strings.HasPrefix(evidence.Path, "http") {
					raw = evidence.Path
					break
				}
			}
		}
		if raw == "" {
			continue
		}
		endpoint, err := authorizedMCPEndpoint(raw, config)
		if err != nil {
			continue
		}
		endpoints[endpoint] = append(endpoints[endpoint], index)
	}
	authorized := make(map[string]bool)
	for _, target := range config.Targets {
		endpoint, err := authorizedMCPEndpoint(target, config)
		if err != nil {
			issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(target), Status: "rejected", Reason: err.Error()})
			continue
		}
		authorized[endpoint] = true
	}
	limit := mcpRuntimeMaxServers
	if len(authorized) < limit {
		limit = len(authorized)
	}
	deadline := time.Now().Add(mcpRuntimeHandshakeLimit)
	var mu sync.Mutex
	var wg sync.WaitGroup
	checked := 0
	for endpoint := range authorized {
		if checked >= limit {
			issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Status: "truncated", Reason: "MCP runtime target limit reached"})
			break
		}
		checked++
		if scanner.lowImpact {
			if time.Now().After(deadline) {
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: "budget_exhausted", Reason: "MCP runtime handshake budget exhausted"})
				break
			}
			result, err := scanner.handshake(ctx, endpoint)
			if err != nil {
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: result.Status, Reason: err.Error()})
				continue
			}
			for _, index := range endpoints[endpoint] {
				mergeMCPRuntimeEvidence(&assets[index], result)
			}
			if len(endpoints[endpoint]) == 0 {
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: "orphan_verified", Reason: "runtime handshake succeeded but no matching configured MCP asset was found"})
			}
			continue
		}
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			if time.Now().After(deadline) {
				mu.Lock()
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: "budget_exhausted", Reason: "MCP runtime handshake budget exhausted"})
				mu.Unlock()
				return
			}
			result, err := scanner.handshake(ctx, endpoint)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: result.Status, Reason: err.Error()})
				return
			}
			for _, index := range endpoints[endpoint] {
				mergeMCPRuntimeEvidence(&assets[index], result)
			}
			if len(endpoints[endpoint]) == 0 {
				issues = append(issues, model.ScanIssue{Surface: "mcp_runtime", Path: redactMCPURL(endpoint), Status: "orphan_verified", Reason: "runtime handshake succeeded but no matching configured MCP asset was found"})
			}
		}(endpoint)
	}
	wg.Wait()
	return assets, issues
}

func authorizedMCPEndpoint(raw string, config MCPRuntimeConfig) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("invalid MCP endpoint")
	}
	if parsed.Scheme != "https" && !(config.AllowLocalhost && parsed.Scheme == "http" && loopbackA2AHost(parsed.Hostname())) {
		return "", errors.New("MCP runtime endpoint requires HTTPS")
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return "", errors.New("MCP runtime endpoint must not include credentials, query or fragment")
	}
	if parsed.Hostname() == "" || net.ParseIP(strings.Trim(parsed.Hostname(), "[]")) != nil {
		if !(config.AllowLocalhost && loopbackA2AHost(parsed.Hostname())) {
			return "", errors.New("MCP runtime endpoint must use an allowlisted DNS host")
		}
	}
	allowed := false
	for _, host := range config.Hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || host == "*" || strings.ContainsAny(host, "/@?#") {
			return "", errors.New("MCP runtime host allowlist contains an invalid entry")
		}
		if strings.EqualFold(parsed.Hostname(), host) {
			allowed = true
		}
	}
	if !allowed {
		return "", errors.New("MCP runtime host is not allowlisted")
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func (scanner *mcpRuntimeScanner) handshake(ctx context.Context, endpoint string) (mcpRuntimeResult, error) {
	result := mcpRuntimeResult{Endpoint: redactMCPURL(endpoint), Status: "unavailable"}
	client := scanner.client
	if client == nil {
		client = newMCPRuntimeScanner().client
	}
	initialize := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": mcpRuntimeProtocol,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]string{"name": "agenticguard-discovery", "version": "1"},
		},
	}
	response, status, err := mcpPost(ctx, client, endpoint, initialize)
	result.Status = status
	if err != nil {
		return result, err
	}
	var initResult struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
			Instructions string `json:"instructions"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response, &initResult); err != nil {
		return result, errors.New("MCP initialize response is not valid JSON-RPC")
	}
	if initResult.Error != nil {
		return result, fmt.Errorf("MCP initialize rejected with code %d", initResult.Error.Code)
	}
	result.ServerName = strings.TrimSpace(initResult.Result.ServerInfo.Name)
	result.ServerVersion = strings.TrimSpace(initResult.Result.ServerInfo.Version)

	list := map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/list",
		"params": map[string]any{},
	}
	response, status, err = mcpPost(ctx, client, endpoint, list)
	result.Status = status
	if err != nil {
		return result, err
	}
	var listResult struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response, &listResult); err != nil {
		return result, errors.New("MCP tools/list response is not valid JSON-RPC")
	}
	if listResult.Error != nil {
		return result, fmt.Errorf("MCP tools/list rejected with code %d", listResult.Error.Code)
	}
	var seen = make(map[string]bool)
	for _, tool := range listResult.Result.Tools {
		name := strings.TrimSpace(tool.Name)
		if name == "" || seen[name] || len(result.Tools) >= 256 {
			continue
		}
		seen[name] = true
		result.Tools = append(result.Tools, name)
	}
	result.ToolCount = len(result.Tools)
	result.Status = "verified"
	return result, nil
}

func mcpPost(ctx context.Context, client *http.Client, endpoint string, payload map[string]any) ([]byte, string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "invalid", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "invalid", errors.New("create MCP request failed")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := client.Do(request)
	if err != nil {
		return nil, "unavailable", errors.New("MCP endpoint is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, "unavailable", fmt.Errorf("MCP endpoint returned HTTP %d", response.StatusCode)
	}
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") {
		return readMCPEvent(response.Body)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, mcpRuntimeMaxBody+1))
	if err != nil || len(data) > mcpRuntimeMaxBody {
		return nil, "invalid", errors.New("MCP response exceeds size limit")
	}
	return data, "verified", nil
}

func readMCPEvent(reader io.Reader) ([]byte, string, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), mcpRuntimeMaxBody)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "data:") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if value != "" && value != "[DONE]" {
				return []byte(value), "verified", nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "invalid", errors.New("MCP event stream could not be read")
	}
	return nil, "invalid", errors.New("MCP event stream contained no JSON-RPC data")
}

func mergeMCPRuntimeEvidence(asset *model.DiscoveredAgent, result mcpRuntimeResult) {
	if asset == nil {
		return
	}
	asset.Liveness = "active"
	asset.Confidence = model.ConfidenceConfirmed
	asset.ConfidenceReason = "authorized MCP initialize/tools/list handshake succeeded"
	asset.Evidence = append(asset.Evidence, model.Evidence{
		Channel: model.EvidenceRuntime, Source: "mcp_runtime", Path: result.Endpoint,
		Proof: "MCP initialize and tools/list succeeded", Confidence: model.ConfidenceConfirmed,
	})
	if asset.Risk != nil {
		asset.Risk.Factors = uniqueSorted(append(asset.Risk.Factors, "runtime_verified"))
	}
	if asset.Metadata == nil {
		asset.Metadata = make(map[string]any)
	}
	asset.Metadata["runtime_verified"] = true
	asset.Metadata["runtime_source"] = "mcp_http_jsonrpc"
	asset.Metadata["runtime_endpoint"] = result.Endpoint
	asset.Metadata["runtime_tool_count"] = result.ToolCount
	asset.Metadata["runtime_tools"] = append([]string(nil), result.Tools...)
	if result.ServerName != "" {
		asset.Metadata["runtime_server_name"] = result.ServerName
	}
	if result.ServerVersion != "" {
		asset.Metadata["runtime_server_version"] = result.ServerVersion
	}
	for _, tool := range result.Tools {
		asset.Capabilities = append(asset.Capabilities, "mcp:tool:"+tool)
	}
	asset.Capabilities = uniqueSorted(asset.Capabilities)
}
