package connectors

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	activeProbeBodyBytes = 64 << 10
	activeProbeTimeout   = 1500 * time.Millisecond
	activeProbeBudget    = 12 * time.Second
)

type declaredService struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Product string `json:"product"`
}

// ActiveService is an explicit, caller-authorized endpoint to fingerprint.
// Discovery never accepts address ranges: each endpoint is a separate decision.
type ActiveService struct {
	IP   string
	Port int
}

// ActiveScan fingerprints explicitly supplied endpoints. It performs only
// bounded GET requests and one MCP initialize POST. Port state, server headers
// and fixture product names are never AI evidence by themselves.
func ActiveScan(ctx context.Context, services []ActiveService) (Result, error) {
	if len(services) == 0 {
		return Result{}, fmt.Errorf("at least one active service endpoint is required")
	}
	result := newResult()
	deadline := time.Now().Add(activeProbeBudget)
	for _, service := range services {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		if time.Now().After(deadline) {
			result.issue("active probe budget exhausted before all declared services were checked")
			break
		}
		ip := strings.TrimSpace(service.IP)
		if net.ParseIP(ip) == nil {
			result.issue("invalid active service address %q", ip)
			continue
		}
		if service.Port < 1 || service.Port > 65535 {
			result.issue("invalid active service port %d", service.Port)
			continue
		}
		fingerprint := fingerprintService(ctx, ip, service.Port)
		if fingerprint.Label == "" {
			continue
		}
		result.add(Entity{
			Key:      fmt.Sprintf("service:%s:%d", ip, service.Port),
			Kind:     "service",
			Label:    fingerprint.Label,
			Name:     fingerprint.Product,
			Platform: "network",
			Evidence: fingerprint.Evidence,
		})
	}
	return result.finish(), nil
}

func scanActiveNetwork(root string) (Result, error) {
	data, present, err := readOptional(root, "services.json")
	if err != nil {
		return Result{}, err
	}
	if !present {
		return Result{}, fmt.Errorf("services.json is required for active network scan")
	}
	var declared []declaredService
	if err := decodeJSON(data, &declared); err != nil {
		return Result{}, err
	}
	services := make([]ActiveService, 0, len(declared))
	for _, item := range declared {
		services = append(services, ActiveService{IP: item.IP, Port: item.Port})
	}
	result, err := ActiveScan(context.Background(), services)
	if err != nil {
		return Result{}, err
	}
	result.ScannedFiles = append(result.ScannedFiles, "services.json")
	return result, nil
}

type serviceFingerprint struct {
	Label    string
	Product  string
	Evidence string
}

func newActiveHTTPClient(scheme string) *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: activeProbeTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   activeProbeTimeout,
		ResponseHeaderTimeout: activeProbeTimeout,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   2,
		DisableKeepAlives:     false,
	}
	if scheme == "https" {
		// The endpoint is an individually authorized IP. Self-hosted model
		// servers commonly use private CAs, so certificate trust cannot be the
		// fingerprint signal here. No credentials or redirects are used.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   activeProbeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Redirects are evidence about the endpoint, not permission to follow
			// an arbitrary host. The probe path is rebuilt from the declared IP.
			return http.ErrUseLastResponse
		},
	}
}

type probeResponse struct {
	status      int
	contentType string
	body        []byte
}

func probe(ctx context.Context, client *http.Client, scheme, ip string, port int, method, path string, body []byte) (probeResponse, error) {
	target := (&url.URL{Scheme: scheme, Host: net.JoinHostPort(ip, fmt.Sprint(port)), Path: path}).String()
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return probeResponse{}, err
	}
	request.Header.Set("User-Agent", "AgenticGuard-AssetDiscovery/1")
	request.Header.Set("Accept", "application/json, text/event-stream, text/html")
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return probeResponse{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, activeProbeBodyBytes))
	if err != nil {
		return probeResponse{}, err
	}
	return probeResponse{
		status:      response.StatusCode,
		contentType: strings.ToLower(response.Header.Get("Content-Type")),
		body:        data,
	}, nil
}

func fingerprintService(ctx context.Context, ip string, port int) serviceFingerprint {
	schemes := []string{"http", "https"}
	if port == 443 || port == 8443 {
		schemes = []string{"https", "http"}
	}
	for _, scheme := range schemes {
		fingerprint, responded := fingerprintServiceWithScheme(ctx, scheme, ip, port)
		if fingerprint.Label != "" {
			return fingerprint
		}
		// A valid HTTP response proves this is not a TLS-only endpoint. Only
		// fall back to TLS when the first scheme received no HTTP response at
		// all; this avoids doubling probe time for ordinary HTTP services.
		if responded {
			return serviceFingerprint{}
		}
	}
	return serviceFingerprint{}
}

func fingerprintServiceWithScheme(ctx context.Context, scheme, ip string, port int) (serviceFingerprint, bool) {
	client := newActiveHTTPClient(scheme)
	type probeResult struct {
		response probeResponse
		err      error
	}
	paths := []string{
		"/api/tags",
		"/api/version",
		"/api/v1/version",
		"/version",
		"/api/v1/ping",
		"/api/v0/models",
		"/v1/models",
		"/health/liveliness",
		"/api/config",
		"/info",
		"/sse",
		"/health",
		"/",
	}
	results := make([]probeResult, len(paths))
	done := make(chan struct{}, len(paths))
	for index := range paths {
		go func(index int) {
			response, err := probe(ctx, client, scheme, ip, port, http.MethodGet, paths[index], nil)
			results[index] = probeResult{response: response, err: err}
			done <- struct{}{}
		}(index)
	}
	for range paths {
		<-done
	}

	mcpBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agenticguard","version":"1"}}}`)
	mcpResponse, mcpErr := probe(ctx, client, scheme, ip, port, http.MethodPost, "/mcp", mcpBody)

	byPath := make(map[string]probeResponse, len(paths))
	for index, path := range paths {
		if results[index].err == nil {
			byPath[path] = results[index].response
		}
	}

	if ok, product := mcpInitialize(mcpResponse, mcpErr); ok {
		return serviceFingerprint{Label: LabelAgent, Product: product, Evidence: "MCP initialize POST /mcp returned a JSON-RPC serverInfo result"}, true
	}
	if ok, product := mcpSSE(byPath["/sse"]); ok {
		return serviceFingerprint{Label: LabelAgent, Product: product, Evidence: "MCP SSE GET /sse returned an endpoint event"}, true
	}
	if ok, product := ollamaFingerprint(byPath); ok {
		return serviceFingerprint{Label: LabelLLM, Product: product, Evidence: "Ollama API returned a model inventory and version response"}, true
	}
	if ok, product := openAICompatibleModelServer(byPath); ok {
		return serviceFingerprint{Label: LabelLLM, Product: product, Evidence: "OpenAI-compatible /v1/models returned a model object with product-specific version evidence"}, true
	}
	if ok, product := tgiFingerprint(byPath["/info"]); ok {
		return serviceFingerprint{Label: LabelLLM, Product: product, Evidence: "Text Generation Inference /info returned model_id"}, true
	}
	if ok, product := openWebUIFingerprint(byPath["/api/config"]); ok {
		return serviceFingerprint{Label: LabelLLM, Product: product, Evidence: "Open WebUI /api/config returned the product configuration shape"}, true
	}
	if ok, product := litellmFingerprint(byPath); ok {
		return serviceFingerprint{Label: LabelLLM, Product: product, Evidence: "LiteLLM health and model endpoints returned matching responses"}, true
	}
	if ok, product := agentPlatformFingerprint(byPath); ok {
		return serviceFingerprint{Label: LabelAgent, Product: product, Evidence: "agent platform version endpoint and product HTML title matched"}, true
	}
	// A 404 or other real HTTP response proves plain HTTP worked. When every
	// path returns only 400, the endpoint may have rejected plaintext on a TLS
	// listener (Go's TLS server reports exactly this), so allow one HTTPS pass.
	// This is still bounded and keeps ordinary HTTP services single-pass.
	for index := range paths {
		if results[index].err == nil && results[index].response.status != 0 &&
			results[index].response.status != http.StatusBadRequest {
			return serviceFingerprint{}, true
		}
	}
	return serviceFingerprint{}, false
}

func mcpInitialize(response probeResponse, err error) (bool, string) {
	if err != nil || response.status < 200 || response.status >= 300 ||
		!strings.Contains(response.contentType, "json") {
		return false, ""
	}
	var payload struct {
		JSONRPC string `json:"jsonrpc"`
		Result  struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if json.Unmarshal(response.body, &payload) != nil || payload.JSONRPC != "2.0" ||
		payload.Result.ProtocolVersion == "" || payload.Result.ServerInfo.Name == "" {
		return false, ""
	}
	return true, firstNonEmpty(payload.Result.ServerInfo.Name, "MCP server")
}

func mcpSSE(response probeResponse) (bool, string) {
	if response.status < 200 || response.status >= 300 ||
		!strings.Contains(response.contentType, "text/event-stream") {
		return false, ""
	}
	text := strings.ToLower(string(response.body))
	if !strings.Contains(text, "event:") || !strings.Contains(text, "endpoint") {
		return false, ""
	}
	return true, "MCP SSE server"
}

func ollamaFingerprint(responses map[string]probeResponse) (bool, string) {
	tags := responses["/api/tags"]
	version := responses["/api/version"]
	if tags.status != http.StatusOK || version.status != http.StatusOK {
		return false, ""
	}
	var tagsPayload struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	var versionPayload struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(tags.body, &tagsPayload) != nil || json.Unmarshal(version.body, &versionPayload) != nil ||
		len(tagsPayload.Models) == 0 || versionPayload.Version == "" {
		return false, ""
	}
	return true, "Ollama"
}

func openAICompatibleModelServer(responses map[string]probeResponse) (bool, string) {
	response := responses["/v1/models"]
	if response.status != http.StatusOK {
		return false, ""
	}
	var payload struct {
		Object string `json:"object"`
		Data   []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(response.body, &payload) != nil || payload.Object != "list" || len(payload.Data) == 0 {
		return false, ""
	}
	for _, model := range payload.Data {
		if model.ID == "" {
			return false, ""
		}
	}
	// A models list alone is not proof of an AI server: many non-AI APIs use the
	// same list shape. Require a product-specific companion response.
	if lm := responses["/api/v0/models"]; lm.status == http.StatusOK &&
		(strings.Contains(string(lm.body), `"compatibility_type"`) || strings.Contains(string(lm.body), `"publisher"`)) {
		return true, "LM Studio"
	}
	if version := firstVersionResponse(responses, "/api/version", "/version"); version.status == http.StatusOK &&
		json.Valid(version.body) && strings.Contains(string(version.body), `"version"`) {
		return true, "vLLM-compatible model server"
	}
	return false, ""
}

func firstVersionResponse(responses map[string]probeResponse, paths ...string) probeResponse {
	var fallback probeResponse
	for _, path := range paths {
		response := responses[path]
		if response.status >= 200 && response.status < 300 {
			return response
		}
		if fallback.status == 0 && response.status != 0 {
			fallback = response
		}
	}
	return fallback
}

func tgiFingerprint(response probeResponse) (bool, string) {
	if response.status != http.StatusOK {
		return false, ""
	}
	var payload struct {
		ModelID string `json:"model_id"`
	}
	if json.Unmarshal(response.body, &payload) != nil || payload.ModelID == "" {
		return false, ""
	}
	return true, "Text Generation Inference"
}

func openWebUIFingerprint(response probeResponse) (bool, string) {
	if response.status != http.StatusOK {
		return false, ""
	}
	var payload struct {
		Status  bool   `json:"status"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(response.body, &payload) != nil || !payload.Status || payload.Name == "" || payload.Version == "" {
		return false, ""
	}
	if !strings.Contains(strings.ToLower(payload.Name), "webui") {
		return false, ""
	}
	return true, payload.Name
}

func litellmFingerprint(responses map[string]probeResponse) (bool, string) {
	health := responses["/health/liveliness"]
	if health.status != http.StatusOK || !strings.Contains(strings.ToLower(string(health.body)), "i'm alive") {
		return false, ""
	}
	models := responses["/v1/models"]
	if models.status != http.StatusOK || !strings.Contains(strings.ToLower(string(models.body)), `"object"`) {
		return false, ""
	}
	return true, "LiteLLM"
}

func agentPlatformFingerprint(responses map[string]probeResponse) (bool, string) {
	root := strings.ToLower(string(responses["/"].body))
	if version := responses["/api/v1/version"]; version.status == http.StatusOK &&
		strings.Contains(strings.ToLower(string(version.body)), "langflow") && strings.Contains(root, "langflow") {
		return true, "Langflow"
	}
	if ping := responses["/api/v1/ping"]; ping.status == http.StatusOK &&
		strings.TrimSpace(string(ping.body)) == "pong" && strings.Contains(root, "flowise") {
		return true, "Flowise"
	}
	if strings.Contains(root, "openclaw gateway") || strings.Contains(root, "openclaw") {
		health := responses["/health"]
		if health.status == http.StatusOK && strings.Contains(strings.ToLower(string(health.body)), "openclaw") {
			return true, "OpenClaw Gateway"
		}
	}
	return false, ""
}
