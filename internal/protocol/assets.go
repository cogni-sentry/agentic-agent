package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

const PathAgentInventory = "/agent-inventory"

type AgentSkill struct {
	Name          string           `json:"name"`
	Description   string           `json:"description,omitempty"`
	FilePath      string           `json:"file_path"`
	Format        string           `json:"format,omitempty"`
	Tools         []string         `json:"tools,omitempty"`
	Content       string           `json:"content,omitempty"`
	ContentHash   string           `json:"content_hash,omitempty"`
	ContentStatus string           `json:"content_status,omitempty"`
	Identity      string           `json:"identity,omitempty"`
	HostAssetID   string           `json:"host_asset_id,omitempty"`
	HostName      string           `json:"host_name,omitempty"`
	Files         []AgentSkillFile `json:"files,omitempty"`
}

type AgentSkillFile struct {
	Path              string `json:"path"`
	Content           string `json:"content,omitempty"`
	Size              int64  `json:"size,omitempty"`
	ContentLoaded     bool   `json:"content_loaded,omitempty"`
	Truncated         bool   `json:"truncated,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

type AgentAsset struct {
	ID                    string                   `json:"id"`
	Name                  string                   `json:"name"`
	DisplayName           string                   `json:"display_name"`
	Description           string                   `json:"description,omitempty"`
	Version               string                   `json:"version,omitempty"`
	Confidence            string                   `json:"confidence"`
	ConfidenceScore       int                      `json:"confidence_score,omitempty"`
	ConfidenceReason      string                   `json:"confidence_reason,omitempty"`
	AssetType             string                   `json:"asset_type"`
	Category              string                   `json:"category,omitempty"`
	AssetClass            string                   `json:"asset_class,omitempty"`
	DiscoverySource       string                   `json:"discovery_source,omitempty"`
	Source                string                   `json:"source,omitempty"`
	Identity              string                   `json:"identity,omitempty"`
	Liveness              string                   `json:"liveness,omitempty"`
	InstallPath           string                   `json:"install_path,omitempty"`
	Capabilities          []string                 `json:"capabilities,omitempty"`
	FirstSeen             time.Time                `json:"first_seen,omitempty"`
	LastSeen              time.Time                `json:"last_seen,omitempty"`
	PID                   int                      `json:"pid,omitempty"`
	ProcessName           string                   `json:"process_name,omitempty"`
	Executable            string                   `json:"executable,omitempty"`
	BinaryPath            string                   `json:"binary_path,omitempty"`
	AppID                 string                   `json:"app_id,omitempty"`
	TeamID                string                   `json:"team_id,omitempty"`
	ExtensionID           string                   `json:"extension_id,omitempty"`
	IDEPath               string                   `json:"ide_path,omitempty"`
	Evidence              []string                 `json:"evidence,omitempty"`
	EvidenceDetails       []AgentEvidence          `json:"evidence_details,omitempty"`
	Risk                  *AgentRisk               `json:"risk,omitempty"`
	ObservedDomains       []string                 `json:"observed_domains,omitempty"`
	DomainObservations    []AgentDomainObservation `json:"domain_observations,omitempty"`
	NetworkRequests       int                      `json:"network_requests,omitempty"`
	NetworkBytes          int64                    `json:"network_bytes,omitempty"`
	LastNetworkAt         time.Time                `json:"last_network_at,omitempty"`
	Details               map[string]string        `json:"details,omitempty"`
	Skills                []AgentSkill             `json:"skills,omitempty"`
	SkillCount            int                      `json:"skill_count"`
	Running               bool                     `json:"running"`
	ProxyManageable       bool                     `json:"proxy_manageable"`
	ProxyEnabled          bool                     `json:"proxy_enabled"`
	ProxyStatus           string                   `json:"proxy_status"`
	ProxyReportedEnabled  bool                     `json:"proxy_reported_enabled,omitempty"`
	ProxyReportedStatus   string                   `json:"proxy_reported_status,omitempty"`
	ProxyPolicyConfigured bool                     `json:"proxy_policy_configured,omitempty"`
	ProxyStateDrift       bool                     `json:"proxy_state_drift,omitempty"`
	ProxyDomainReady      bool                     `json:"proxy_domain_ready,omitempty"`
	AuditPolicy           string                   `json:"audit_policy,omitempty"`
	AuditPolicySource     string                   `json:"audit_policy_source,omitempty"`
	AuditPolicyUpdatedAt  time.Time                `json:"audit_policy_updated_at,omitempty"`
	Network               *AgentNetworkEvidence    `json:"network,omitempty"`
}

// AgentProcess is a live executable observation. It is intentionally separate
// from AgentAsset so runtime liveness never has to be inferred from installed
// extensions, Skill files or other non-process inventory rows.
type AgentProcess struct {
	PID        int    `json:"pid,omitempty"`
	PIDs       []int  `json:"pids,omitempty"`
	Name       string `json:"name,omitempty"`
	Executable string `json:"executable"`
	AppID      string `json:"app_id,omitempty"`
	TeamID     string `json:"team_id,omitempty"`
	Instances  int    `json:"instances,omitempty"`
}

type AgentEvidence struct {
	Channel    string `json:"channel"`
	Source     string `json:"source,omitempty"`
	Path       string `json:"path,omitempty"`
	Proof      string `json:"proof,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

// AgentDomainObservation is a bounded, metadata-only timeline for one host a
// local asset was observed talking to. It never contains URLs with query
// strings, request bodies or credentials.
type AgentDomainObservation struct {
	Host         string    `json:"host"`
	FirstSeen    time.Time `json:"first_seen,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
	RequestCount int       `json:"request_count,omitempty"`
	SNI          bool      `json:"sni,omitempty"`
	Sources      []string  `json:"sources,omitempty"`
}

type AgentRisk struct {
	Pinned       *bool    `json:"pinned,omitempty"`
	Factors      []string `json:"factors,omitempty"`
	EnvNames     []string `json:"env_names,omitempty"`
	HeaderNames  []string `json:"header_names,omitempty"`
	Transport    string   `json:"transport,omitempty"`
	AuditSignals []string `json:"audit_signals,omitempty"`
	AuditHash    string   `json:"audit_hash,omitempty"`
}

type AgentScanIssue struct {
	Surface string `json:"surface"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type AgentCoverage struct {
	Complete     bool             `json:"complete"`
	ScannedRoots []string         `json:"scanned_roots,omitempty"`
	Issues       []AgentScanIssue `json:"issues,omitempty"`
	OutOfScope   []string         `json:"out_of_scope,omitempty"`
}

type AgentReviewItem struct {
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Score   int      `json:"score"`
	Signals []string `json:"signals,omitempty"`
}

// DeriveAssetClass maps detailed discovery categories to a stable, small
// taxonomy used by inventory analytics and operator filters.
func DeriveAssetClass(category, assetType string) string {
	derived, _ := deriveAssetClass(category, assetType)
	return derived
}

// NormalizeAssetClass derives the class from the current taxonomy when the
// category is recognized. An unrecognized category may come from a newer
// Guard, so its reported class is preserved instead of being flattened to
// "other" by an older gateway.
func NormalizeAssetClass(class, category, assetType string) string {
	derived, known := deriveAssetClass(category, assetType)
	if known {
		return derived
	}
	if class = strings.ToLower(strings.TrimSpace(class)); class != "" {
		return class
	}
	return derived
}

func deriveAssetClass(category, assetType string) (string, bool) {
	category = strings.ToLower(strings.TrimSpace(category))
	assetType = strings.ToLower(strings.TrimSpace(assetType))
	switch category {
	case "cli_agent", "desktop_assistant", "browser_agent", "web_tool":
		return "agent", true
	case "a2a_agent":
		return "agent", true
	case "browser":
		// Installation alone is software inventory, not AI usage. Gateway
		// observations promote a browser to ai_application when AI traffic is
		// actually observed.
		return "software", true
	case "desktop_app", "ai_application":
		return "ai_application", true
	case "ide_extension":
		return "editor_extension", true
	case "ai_browser_extension":
		return "browser_extension", true
	case "mcp_server":
		return "mcp_server", true
	case "skill", "agent_skill":
		return "agent_skill", true
	case "rag_platform", "rag_component", "vector_database", "embedding_service":
		return "rag_component", true
	case "model_runtime":
		return "model_runtime", true
	case "agent_framework", "model_gateway", "memory_layer", "observability", "sdk_detection":
		return "ai_infrastructure", true
	case "ai_command", "ai_agent_definition", "ai_plugin", "ai_hook",
		"ai_instruction", "ai_output_style", "ai_artifact",
		"ai_secret_exposure", "model_artifact", "ai_workspace":
		return "ai_artifact", true
	case "ai_service", "mcp_service":
		return "network_service", true
	}
	switch assetType {
	case "network", "network_service":
		return "network_service", true
	case "ide_extension":
		return "editor_extension", true
	case "browser_extension":
		return "browser_extension", true
	case "skill":
		return "agent_skill", true
	}
	return "other", false
}

// NormalizeAssetClasses repairs inventory rows produced by older Guards. A
// recognized category is authoritative; unknown future categories retain the
// class supplied by the endpoint.
func NormalizeAssetClasses(inventory *AgentInventory) {
	if inventory == nil {
		return
	}
	for index := range inventory.Assets {
		asset := &inventory.Assets[index]
		asset.AssetClass = NormalizeAssetClass(asset.AssetClass, asset.Category, asset.AssetType)
	}
}

type AgentNetworkEvidence struct {
	Flows         int       `json:"flows"`
	FlowIDs       []string  `json:"flow_ids,omitempty"`
	ActiveFlows   int       `json:"active_flows"`
	RequestCount  int       `json:"request_count"`
	RequestBytes  int64     `json:"request_bytes"`
	ResponseBytes int64     `json:"response_bytes"`
	Protocols     []string  `json:"protocols,omitempty"`
	Endpoints     []string  `json:"endpoints,omitempty"`
	APIs          []string  `json:"apis,omitempty"`
	FirstSeen     time.Time `json:"first_seen,omitempty"`
	LastSeen      time.Time `json:"last_seen,omitempty"`
}

type AgentInventory struct {
	TerminalID         string                   `json:"terminal_id"`
	AppID              string                   `json:"app_id,omitempty"`
	TeamID             string                   `json:"team_id,omitempty"`
	Environment        string                   `json:"environment,omitempty"`
	ScannedAt          time.Time                `json:"scanned_at"`
	ProcessScannedAt   time.Time                `json:"process_scanned_at,omitempty"`
	Assets             []AgentAsset             `json:"assets"`
	Processes          []AgentProcess           `json:"processes,omitempty"`
	ObservedDomains    []string                 `json:"observed_domains,omitempty"`
	DomainObservations []AgentDomainObservation `json:"domain_observations,omitempty"`
	Coverage           AgentCoverage            `json:"coverage"`
	ReviewQueue        []AgentReviewItem        `json:"review_queue,omitempty"`
	ReconcileConflicts []AgentReconcileConflict `json:"reconcile_conflicts,omitempty"`
}

// AgentInventoryMaterialHash identifies stable inventory structure. Runtime
// observations such as PIDs, liveness, byte counters and timestamps are
// deliberately excluded so ordinary traffic cannot invalidate expensive
// management caches multiple times per second.
func AgentInventoryMaterialHash(inventory AgentInventory) string {
	inventory.ScannedAt = time.Time{}
	inventory.ProcessScannedAt = time.Time{}
	assets := make([]AgentAsset, len(inventory.Assets))
	copy(assets, inventory.Assets)
	for index := range assets {
		asset := &assets[index]
		asset.FirstSeen = time.Time{}
		asset.LastSeen = time.Time{}
		asset.LastNetworkAt = time.Time{}
		asset.PID = 0
		asset.Liveness = ""
		asset.Running = false
		asset.NetworkRequests = 0
		asset.NetworkBytes = 0
		asset.Network = nil
		asset.ProxyEnabled = false
		asset.ProxyStatus = ""
		asset.ProxyReportedEnabled = false
		asset.ProxyReportedStatus = ""
		asset.ProxyPolicyConfigured = false
		asset.ProxyStateDrift = false
		asset.ProxyDomainReady = false
		asset.AuditPolicyUpdatedAt = time.Time{}
		observations := make([]AgentDomainObservation, len(asset.DomainObservations))
		copy(observations, asset.DomainObservations)
		for observation := range observations {
			observations[observation].FirstSeen = time.Time{}
			observations[observation].LastSeen = time.Time{}
			observations[observation].RequestCount = 0
		}
		asset.DomainObservations = observations
	}
	inventory.Assets = assets
	processes := make([]AgentProcess, len(inventory.Processes))
	copy(processes, inventory.Processes)
	for index := range processes {
		processes[index].PID = 0
		processes[index].PIDs = nil
		processes[index].Instances = 0
	}
	inventory.Processes = processes
	observations := make([]AgentDomainObservation, len(inventory.DomainObservations))
	copy(observations, inventory.DomainObservations)
	for index := range observations {
		observations[index].FirstSeen = time.Time{}
		observations[index].LastSeen = time.Time{}
		observations[index].RequestCount = 0
	}
	inventory.DomainObservations = observations
	encoded, _ := json.Marshal(inventory)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// AgentReconcileConflict records evidence that two inventory rows shared a
// path or native identity but were deliberately not merged. The rows remain
// separate; the conflict is metadata for operator review, not an asset.
type AgentReconcileConflict struct {
	AssetID      string `json:"asset_id"`
	OtherAssetID string `json:"other_asset_id"`
	Source       string `json:"source,omitempty"`
	OtherSource  string `json:"other_source,omitempty"`
	Reason       string `json:"reason"`
}
