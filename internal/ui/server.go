package ui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/flowid"
	"agentic-agent/internal/markdown"
	"agentic-agent/internal/plugins"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/reproxy"
	"agentic-agent/internal/runtimecapture"
	"agentic-agent/internal/skillscan"
	"agentic-agent/internal/telemetry"
)

// The Guard HTTP console and Desktop render the same compiled React bundle.
// It is generated exclusively from desktop/src; do not add a second web UI.
//
//go:embed desktopweb
var desktopWebFiles embed.FS

type Server struct {
	store             *telemetry.Store
	pid               int
	controller        Controller
	token             string
	resource          resourceSampler
	shutdown          func()
	assetIngest       func(context.Context, assets.InventorySubmission) error
	runtimeStatus     func() runtimecapture.Snapshot
	runtimeSetEnabled func(bool) error
	pluginSnapshots   func() []plugins.Snapshot
	pluginSetEnabled  func(string, bool) error
	skillScanEngine   skillScanEngineController
	snapshotMu        sync.Mutex
	snapshotBody      []byte
	snapshotAt        time.Time
	snapshotTTL       time.Duration
}

type skillScanEngineController interface {
	EngineView() telemetry.SkillScanEngine
	ConfigureEngine(string) (telemetry.SkillScanEngine, error)
	ScanNow() (telemetry.SkillScanEngine, error)
}

// SetAssetIngest receives full filesystem inventory from the app-scoped user
// scanner. Root Guard keeps network and process collection ownership.
func (server *Server) SetAssetIngest(ingest func(context.Context, assets.InventorySubmission) error) *Server {
	server.assetIngest = ingest
	return server
}

func (server *Server) SetADR(status func() runtimecapture.Snapshot, setEnabled func(bool) error) *Server {
	server.runtimeStatus = status
	server.runtimeSetEnabled = setEnabled
	return server
}

func (server *Server) SetRuntimeCapture(
	status func() runtimecapture.Snapshot,
	setEnabled func(bool) error,
) *Server {
	server.runtimeStatus = status
	server.runtimeSetEnabled = setEnabled
	return server
}

func (server *Server) SetPlugins(
	snapshots func() []plugins.Snapshot,
	setEnabled func(string, bool) error,
) *Server {
	server.pluginSnapshots = snapshots
	server.pluginSetEnabled = setEnabled
	return server
}

func (server *Server) SetSkillScanEngine(controller skillScanEngineController) *Server {
	server.skillScanEngine = controller
	return server
}

type Controller interface {
	TrafficEnabled() bool
	SetTrafficEnabled(enabled bool)
	QUICDowngradeEnabled() bool
	SetQUICDowngradeEnabled(enabled bool)
	CheckGateway(ctx context.Context) error
	CloseSession(id string) bool
	SetProcessProxy(policyID string, enabled bool) error
	SetDomainProxy(pattern string, enabled bool) (telemetry.DomainSummary, error)
	RemoveDomainProxy(pattern string) error
	ReapplyExistingConnections(ctx context.Context, policyID string) (reproxy.Result, error)
}

type resourceSampler struct {
	mu            sync.Mutex
	lastSampledAt time.Time
	lastCPUTime   time.Duration
	lastCPUTimeAt time.Time
	last          telemetry.ResourceSnapshot
}

func NewServer(store *telemetry.Store, pid int, controller Controller) *Server {
	return &Server{
		store:      store,
		pid:        pid,
		controller: controller,
		token:      flowid.NewFallback(),
	}
}

// RunResourceSampling records Guard CPU, process memory and storage-volume
// capacity on a fixed cadence, independent of whether a dashboard is open.
func (server *Server) RunResourceSampling(ctx context.Context, interval time.Duration) {
	if server == nil || server.store == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	record := func() {
		sample := server.resource.sample(server.pid, server.store.StoragePath())
		server.store.RecordResourceSample(sample, time.Now().UTC())
	}
	record()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			record()
		}
	}
}

// SetShutdownHandler configures the local graceful-stop endpoint used by the
// installed lifecycle controller. The handler must not require elevation:
// Guard owns its process and can shut itself down after the trusted UI control
// token is presented.
func (server *Server) SetShutdownHandler(handler func()) *Server {
	server.shutdown = handler
	return server
}

func (server *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, path := range []string{
		"/", "/apps", "/activity",
		"/advanced/overview", "/advanced/assets", "/advanced/network", "/advanced/policy", "/advanced/external", "/advanced/diagnostics",
		// Legacy bookmarks continue to open the matching advanced console view.
		"/network", "/agents", "/skills", "/domains", "/diagnostics",
	} {
		mux.HandleFunc(path, server.handleDashboard)
	}
	mux.HandleFunc("/assets/", server.handleWebAsset)
	mux.HandleFunc("/api/snapshot", server.handleSnapshot)
	mux.HandleFunc("/api/control-status", server.handleControlStatus)
	mux.HandleFunc("/api/assets/inventory", server.handleAssetInventory)
	mux.HandleFunc("/api/skills", server.handleSkillsQuery)
	mux.HandleFunc("/api/skills/", server.handleSkillPreview)
	mux.HandleFunc("/api/domains", server.handleDomains)
	mux.HandleFunc("/api/external-access", server.handleExternalAccess)
	mux.HandleFunc("/api/proxy", server.handleProxyControl)
	mux.HandleFunc("/api/quic-downgrade", server.handleQUICDowngradeControl)
	mux.HandleFunc("/api/non-ai-bypass", server.handleNonAIBypassControl)
	mux.HandleFunc("/api/shutdown", server.handleShutdown)
	mux.HandleFunc("/api/reproxy", server.handleReproxy)
	mux.HandleFunc("/api/processes/", server.handleProcessControl)
	mux.HandleFunc("/api/gateway/check", server.handleGatewayCheck)
	mux.HandleFunc("/api/skill-scan-engine", server.handleSkillScanEngine)
	mux.HandleFunc("/api/skill-scan-engine/scan", server.handleSkillScanNow)
	mux.HandleFunc("/api/runtime-capture", server.handleADR)
	mux.HandleFunc("/api/adr", server.handleADR)
	mux.HandleFunc("/api/plugins", server.handlePlugins)
	mux.HandleFunc("/api/plugins/", server.handlePlugin)
	mux.HandleFunc("/api/sessions", server.handleSessionsQuery)
	mux.HandleFunc("/api/sessions/clear", server.handleClearSessions)
	mux.HandleFunc("/api/sessions/", server.handleSessionControl)
	return mux
}

func (server *Server) handleAssetInventory(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.assetIngest == nil {
		http.Error(writer, "asset inventory ingest is unavailable", http.StatusNotImplemented)
		return
	}
	var submission assets.InventorySubmission
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 64<<20))
	if err := decoder.Decode(&submission); err != nil {
		http.Error(writer, "invalid asset inventory: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := server.assetIngest(request.Context(), submission); err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	writeControlJSON(writer, map[string]any{
		"status":  "accepted",
		"assets":  len(submission.Assets),
		"scanned": submission.ScannedAt,
	})
}

func (server *Server) handleShutdown(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.shutdown == nil {
		http.Error(writer, "shutdown control is unavailable", http.StatusNotImplemented)
		return
	}
	writeControlJSON(writer, map[string]any{"status": "stopping"})
	go server.shutdown()
}

func (server *Server) handleDomains(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		page, _ := strconv.Atoi(request.URL.Query().Get("page"))
		pageSize, _ := strconv.Atoi(request.URL.Query().Get("page_size"))
		writeControlJSON(writer, server.store.DomainSummariesSorted(
			request.URL.Query().Get("q"),
			page,
			pageSize,
			request.URL.Query().Get("sort"),
			request.URL.Query().Get("order"),
		))
	case http.MethodPut, http.MethodPost:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		if server.controller == nil {
			http.Error(writer, "domain control is unavailable", http.StatusNotImplemented)
			return
		}
		var body struct {
			Pattern string `json:"pattern"`
			Enabled *bool  `json:"enabled"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || body.Enabled == nil || strings.TrimSpace(body.Pattern) == "" {
			http.Error(writer, "body must contain pattern and enabled", http.StatusBadRequest)
			return
		}
		domain, err := server.controller.SetDomainProxy(body.Pattern, *body.Enabled)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeControlJSON(writer, domain)
	case http.MethodDelete:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		if server.controller == nil {
			http.Error(writer, "domain control is unavailable", http.StatusNotImplemented)
			return
		}
		var body struct {
			Pattern string `json:"pattern"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || strings.TrimSpace(body.Pattern) == "" {
			http.Error(writer, "body must contain pattern", http.StatusBadRequest)
			return
		}
		if err := server.controller.RemoveDomainProxy(body.Pattern); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeControlJSON(writer, map[string]any{"removed": body.Pattern})
	default:
		writer.Header().Set("Allow", "GET, POST, PUT, DELETE")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (server *Server) handleDashboard(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	index, err := fs.ReadFile(desktopWebFiles, "desktopweb/index.html")
	if err != nil {
		http.Error(writer, "embedded Guard web UI is unavailable", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = writer.Write(bytes.ReplaceAll(index, []byte("__UI_TOKEN__"), []byte(server.token)))
}

func (server *Server) handleWebAsset(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", "GET, HEAD")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	root, err := fs.Sub(desktopWebFiles, "desktopweb")
	if err != nil {
		http.Error(writer, "embedded Guard web UI is unavailable", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	http.FileServer(http.FS(root)).ServeHTTP(writer, request)
}

func (server *Server) handleSkillsQuery(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page, _ := strconv.Atoi(request.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(request.URL.Query().Get("page_size"))
	writeControlJSON(writer, server.store.QuerySkills(telemetry.SkillQuery{
		Search:   request.URL.Query().Get("q"),
		Page:     page,
		PageSize: pageSize,
		Sort:     request.URL.Query().Get("sort"),
		Order:    request.URL.Query().Get("order"),
	}))
}

func (server *Server) handleSkillPreview(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/skills/"), "/")
	if id == "" || strings.Contains(id, "/") {
		http.Error(writer, "skill ID is required", http.StatusBadRequest)
		return
	}
	skill, ok := server.store.Skill(id)
	if !ok {
		http.NotFound(writer, request)
		return
	}
	skill, selectedFile := hydrateLocalSkillPreview(skill, request.URL.Query().Get("file"))
	rendered, err := markdown.Render(skill.Content)
	if err != nil {
		http.Error(writer, "markdown rendering failed", http.StatusInternalServerError)
		return
	}
	writeControlJSON(writer, map[string]any{
		"skill":         skill,
		"html":          rendered,
		"selected_file": selectedFile,
	})
}

func (server *Server) handleSessionsQuery(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page, _ := strconv.Atoi(request.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(request.URL.Query().Get("page_size"))
	result := server.store.QuerySessions(telemetry.SessionQuery{
		Search:             request.URL.Query().Get("q"),
		State:              request.URL.Query().Get("state"),
		Route:              request.URL.Query().Get("route"),
		Class:              request.URL.Query().Get("classification"),
		AppIDs:             request.URL.Query()["app_id"],
		BrowserFamilies:    request.URL.Query()["browser_family"],
		ProcessNames:       request.URL.Query()["process_name"],
		ProcessExecutables: request.URL.Query()["process_executable"],
		ContentEvidence:    request.URL.Query().Get("content"),
		Page:               page,
		PageSize:           pageSize,
		Sort:               request.URL.Query().Get("sort"),
		Order:              request.URL.Query().Get("order"),
		Summary:            request.URL.Query().Get("summary") == "1",
	})
	writeControlJSON(writer, result)
}

func (server *Server) handleSnapshot(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	server.snapshotMu.Lock()
	defer server.snapshotMu.Unlock()
	ttl := server.snapshotTTL
	if ttl <= 0 {
		ttl = 500 * time.Millisecond
	}
	if len(server.snapshotBody) > 0 && time.Since(server.snapshotAt) < ttl {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		_, _ = writer.Write(server.snapshotBody)
		return
	}
	resources := server.resource.sample(server.pid, server.store.StoragePath())
	snapshot := server.store.Snapshot(resources)
	payload := struct {
		telemetry.Snapshot
		RuntimeCapture runtimecapture.Snapshot `json:"runtime_capture"`
		ADR            runtimecapture.Snapshot `json:"adr"`
		Plugins        []plugins.Snapshot      `json:"plugins,omitempty"`
	}{Snapshot: snapshot}
	if server.runtimeStatus != nil {
		payload.RuntimeCapture = server.runtimeStatus()
		payload.ADR = payload.RuntimeCapture
	} else {
		payload.RuntimeCapture = runtimecapture.Snapshot{
			Collector: "unavailable", State: "unavailable",
			LastError: "runtime capture manager is unavailable",
		}
		payload.ADR = payload.RuntimeCapture
	}
	if server.pluginSnapshots != nil {
		payload.Plugins = server.pluginSnapshots()
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(payload); err != nil {
		http.Error(writer, "encode snapshot", http.StatusInternalServerError)
		return
	}
	server.snapshotBody = append(server.snapshotBody[:0], body.Bytes()...)
	server.snapshotAt = time.Now()
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	_, _ = writer.Write(server.snapshotBody)
}

type controlStatus struct {
	GuardReady                 bool `json:"guard_ready"`
	ProxyEnabled               bool `json:"proxy_enabled"`
	NetworkInterceptConfigured bool `json:"network_intercept_configured"`
	NetworkInterceptReady      bool `json:"network_intercept_ready"`
	LocalMITMReady             bool `json:"local_mitm_ready"`
	QUICDowngradeEnabled       bool `json:"quic_downgrade_enabled"`
}

// handleControlStatus is the stable, allocation-light state feed for
// independent watchdogs. It must not sample resources, query analytics, or
// serialize the dashboard snapshot.
func (server *Server) handleControlStatus(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	network := server.store.NetworkInterceptStatus()
	localMITM := server.store.LocalMITMHealth()
	proxyEnabled := server.controller != nil && server.controller.TrafficEnabled()
	quicEnabled := server.controller != nil && server.controller.QUICDowngradeEnabled()
	writeControlJSON(writer, controlStatus{
		GuardReady:                 proxyEnabled,
		ProxyEnabled:               proxyEnabled,
		NetworkInterceptConfigured: network.Configured,
		NetworkInterceptReady:      network.Ready,
		LocalMITMReady:             localMITM.Ready,
		QUICDowngradeEnabled:       quicEnabled,
	})
}

func (server *Server) handlePlugins(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if server.pluginSnapshots == nil {
		http.Error(writer, "plugin manager is unavailable", http.StatusNotImplemented)
		return
	}
	writeControlJSON(writer, map[string]any{"items": server.pluginSnapshots()})
}

func (server *Server) handlePlugin(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut {
		writer.Header().Set("Allow", http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.pluginSetEnabled == nil {
		http.Error(writer, "plugin manager is unavailable", http.StatusNotImplemented)
		return
	}
	name := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/plugins/"), "/")
	if name == "" {
		http.Error(writer, "plugin name is required", http.StatusBadRequest)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Enabled == nil {
		http.Error(writer, "body must be {\"enabled\":true|false}", http.StatusBadRequest)
		return
	}
	if err := server.pluginSetEnabled(name, *body.Enabled); err != nil {
		http.Error(writer, err.Error(), http.StatusConflict)
		return
	}
	writeControlJSON(writer, map[string]any{"name": name, "enabled": *body.Enabled})
}

func (server *Server) handleADR(writer http.ResponseWriter, request *http.Request) {
	if server.runtimeStatus == nil {
		http.Error(writer, "runtime capture control is unavailable", http.StatusNotImplemented)
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeControlJSON(writer, server.runtimeStatus())
	case http.MethodPut:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		if server.runtimeSetEnabled == nil {
			http.Error(writer, "runtime capture control is unavailable", http.StatusNotImplemented)
			return
		}
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || body.Enabled == nil {
			http.Error(writer, "body must be {\"enabled\":true|false}", http.StatusBadRequest)
			return
		}
		if err := server.runtimeSetEnabled(*body.Enabled); err != nil {
			http.Error(writer, err.Error(), http.StatusConflict)
			return
		}
		writeControlJSON(writer, server.runtimeStatus())
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (server *Server) handleProxyControl(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut {
		writer.Header().Set("Allow", http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "proxy control is unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Enabled == nil {
		http.Error(writer, "body must be {\"enabled\":true|false}", http.StatusBadRequest)
		return
	}
	server.controller.SetTrafficEnabled(*body.Enabled)
	writeControlJSON(writer, map[string]any{"proxy_enabled": server.controller.TrafficEnabled()})
}

func (server *Server) handleQUICDowngradeControl(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut {
		writer.Header().Set("Allow", http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "QUIC downgrade control is unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Enabled == nil {
		http.Error(writer, "body must be {\"enabled\":true|false}", http.StatusBadRequest)
		return
	}
	server.controller.SetQUICDowngradeEnabled(*body.Enabled)
	writeControlJSON(writer, map[string]any{
		"quic_downgrade_enabled": server.controller.QUICDowngradeEnabled(),
	})
}

func (server *Server) handleNonAIBypassControl(writer http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		writeControlJSON(writer, map[string]any{
			"rules": server.store.LocalNonAIBypassRules(),
		})
	case http.MethodPut:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		var body struct {
			Rules []proxypolicy.NonAIBypassRule `json:"rules"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 256<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			http.Error(writer, "body must be {\"rules\":[...]}", http.StatusBadRequest)
			return
		}
		rules, err := server.store.SetLocalNonAIBypassRules(body.Rules)
		if err != nil {
			writeControlJSONStatus(writer, http.StatusBadRequest, map[string]any{
				"error": err.Error(),
			})
			return
		}
		writeControlJSON(writer, map[string]any{"rules": rules})
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (server *Server) handleReproxy(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "reproxy control is unavailable", http.StatusNotImplemented)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), 15*time.Second)
	defer cancel()
	var body struct {
		PolicyID string `json:"policy_id"`
	}
	if request.ContentLength != 0 {
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			http.Error(writer, "body must contain an optional policy_id", http.StatusBadRequest)
			return
		}
	}
	result, err := server.controller.ReapplyExistingConnections(ctx, strings.TrimSpace(body.PolicyID))
	if err != nil {
		writeControlJSONStatus(writer, http.StatusConflict, map[string]any{
			"error":  err.Error(),
			"result": result,
		})
		return
	}
	writeControlJSON(writer, result)
}

func (server *Server) handleGatewayCheck(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "proxy control is unavailable", http.StatusNotImplemented)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
	defer cancel()
	err := server.controller.CheckGateway(ctx)
	if err != nil {
		writeControlJSONStatus(writer, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeControlJSON(writer, map[string]any{"ok": true})
}

func (server *Server) handleSkillScanEngine(writer http.ResponseWriter, request *http.Request) {
	if server.skillScanEngine == nil {
		http.Error(writer, "第三方 Skill 扫描引擎配置不可用", http.StatusNotImplemented)
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeControlJSON(writer, server.skillScanEngine.EngineView())
	case http.MethodPut:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		var body struct {
			Endpoint string `json:"endpoint"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			http.Error(writer, "请求格式无效，只支持 endpoint 字段", http.StatusBadRequest)
			return
		}
		view, err := server.skillScanEngine.ConfigureEngine(body.Endpoint)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, skillscan.ErrThirdPartyEngineManaged) {
				status = http.StatusConflict
			}
			http.Error(writer, err.Error(), status)
			return
		}
		writeControlJSON(writer, view)
	default:
		writer.Header().Set("Allow", "GET, PUT")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (server *Server) handleSkillScanNow(writer http.ResponseWriter, request *http.Request) {
	if server.skillScanEngine == nil {
		http.Error(writer, "第三方 Skill 扫描引擎配置不可用", http.StatusNotImplemented)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	view, err := server.skillScanEngine.ScanNow()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, skillscan.ErrThirdPartyEngineManaged) ||
			errors.Is(err, skillscan.ErrThirdPartyEngineNotConfigured) {
			status = http.StatusConflict
		}
		http.Error(writer, err.Error(), status)
		return
	}
	writeControlJSON(writer, view)
}

func (server *Server) handleProcessControl(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut {
		writer.Header().Set("Allow", http.MethodPut)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "proxy control is unavailable", http.StatusNotImplemented)
		return
	}
	policyID := strings.TrimPrefix(request.URL.Path, "/api/processes/")
	if policyID == "" || strings.Contains(policyID, "/") {
		http.Error(writer, "process policy ID is required", http.StatusBadRequest)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Enabled == nil {
		http.Error(writer, "body must be {\"enabled\":true|false}", http.StatusBadRequest)
		return
	}
	if err := server.controller.SetProcessProxy(policyID, *body.Enabled); err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}
	writeControlJSON(writer, map[string]any{
		"policy_id":     policyID,
		"proxy_enabled": *body.Enabled,
	})
}

func (server *Server) handleClearSessions(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	writeControlJSON(writer, map[string]any{"removed": server.store.ClearClosed()})
}

func (server *Server) handleSessionControl(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodDelete {
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodDelete)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(request.URL.Path, "/api/sessions/")
	groupHistory := strings.HasSuffix(id, "/history")
	aiContent := strings.HasSuffix(id, "/ai-content")
	if groupHistory {
		id = strings.TrimSuffix(id, "/history")
	}
	if aiContent {
		id = strings.TrimSuffix(id, "/ai-content")
	}
	if (groupHistory || aiContent) && request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if id == "" || strings.Contains(id, "/") {
		http.Error(writer, "session ID is required", http.StatusBadRequest)
		return
	}
	if request.Method == http.MethodGet {
		if groupHistory {
			server.handleSessionHistory(writer, request, id)
			return
		}
		if aiContent {
			server.handleSessionAIContent(writer, request, id)
			return
		}
		session, found := server.store.SessionByID(id)
		if !found {
			http.Error(writer, "session not found", http.StatusNotFound)
			return
		}
		writeControlJSON(writer, session)
		return
	}
	if !server.authorized(request) {
		http.Error(writer, "invalid control token", http.StatusForbidden)
		return
	}
	if server.controller == nil {
		http.Error(writer, "proxy control is unavailable", http.StatusNotImplemented)
		return
	}
	if !server.controller.CloseSession(id) {
		http.Error(writer, "active session not found", http.StatusNotFound)
		return
	}
	writeControlJSON(writer, map[string]any{"closed": id})
}

func (server *Server) authorized(request *http.Request) bool {
	return request.Header.Get("X-AgenticGuard-UI-Token") == server.token
}

func writeControlJSON(writer http.ResponseWriter, value any) {
	writeControlJSONStatus(writer, http.StatusOK, value)
}

func writeControlJSONStatus(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func (sampler *resourceSampler) sample(pid int, storagePath string) telemetry.ResourceSnapshot {
	sampler.mu.Lock()
	defer sampler.mu.Unlock()
	now := time.Now()
	if now.Sub(sampler.lastSampledAt) < 500*time.Millisecond {
		return sampler.last
	}

	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	resources := telemetry.ResourceSnapshot{
		Goroutines:       runtime.NumGoroutine(),
		HeapBytes:        memory.HeapAlloc,
		MemoryTotalBytes: readHostMemoryTotal(),
		MemoryLimitBytes: telemetry.MaxTerminalMemoryBytes,
	}
	usage, err := readProcessUsage(pid)
	if err == nil {
		if !sampler.lastCPUTimeAt.IsZero() {
			elapsed := now.Sub(sampler.lastCPUTimeAt)
			if elapsed > 0 && usage.CPUTime >= sampler.lastCPUTime {
				resources.CPUPercent = float64(usage.CPUTime-sampler.lastCPUTime) / float64(elapsed) * 100
			}
		}
		sampler.lastCPUTime = usage.CPUTime
		sampler.lastCPUTimeAt = now
		resources.ResidentBytes = usage.ResidentBytes
	}
	if used, total, err := readProductDiskUsage(storagePath); err == nil {
		resources.DiskUsedBytes = used
		resources.DiskTotalBytes = total
	}
	sampler.last = resources
	sampler.lastSampledAt = now
	return resources
}

// processUsage is the platform-neutral view of one process sample. CPUTime is
// cumulative, so the sampler derives a percentage from consecutive samples.
type processUsage struct {
	CPUTime       time.Duration
	ResidentBytes uint64
}

func ListenLoopback(address string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return nil, &net.AddrError{Err: "ui listener must be loopback", Addr: address}
	}
	if port == "" {
		return nil, &net.AddrError{Err: "ui listener port is required", Addr: address}
	}
	return net.Listen("tcp", address)
}
