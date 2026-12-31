package telemetry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/proxypolicy"
)

const (
	maxRetainedSessions   = 500
	sessionPruneBatchSize = 32
)

type ProcessInfo struct {
	PID        int    `json:"pid,omitempty"`
	Name       string `json:"name,omitempty"`
	UID        int    `json:"uid,omitempty"`
	Executable string `json:"executable,omitempty"`
	AppID      string `json:"app_id,omitempty"`
	TeamID     string `json:"team_id,omitempty"`
	// Ancestors is resolved when the process owns a connection and is used only
	// for App policy inheritance.
	Ancestors []ProcessInfo `json:"-"`
}

type SessionGroupSummary struct {
	Key           string    `json:"key"`
	Count         int       `json:"count"`
	RequestBytes  int64     `json:"request_bytes"`
	ResponseBytes int64     `json:"response_bytes"`
	StartedAt     time.Time `json:"started_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	DurationMS    int64     `json:"duration_ms"`
	State         string    `json:"state"`
	ErrorCount    int       `json:"error_count"`
}

const (
	CaptureSourceMITM         = "mitm"
	CaptureSourceLocalHistory = "local_history"
)

type Session struct {
	ID                       string               `json:"id"`
	Mode                     string               `json:"mode"`
	Route                    string               `json:"route,omitempty"`
	Protocol                 string               `json:"protocol"`
	State                    string               `json:"state"`
	Source                   string               `json:"source"`
	Destination              string               `json:"destination"`
	GuardEndpoint            string               `json:"guard_endpoint,omitempty"`
	Process                  ProcessInfo          `json:"process"`
	Method                   string               `json:"method,omitempty"`
	Host                     string               `json:"host,omitempty"`
	Path                     string               `json:"path,omitempty"`
	StatusCode               int                  `json:"status_code,omitempty"`
	RequestBytes             int64                `json:"request_bytes"`
	ResponseBytes            int64                `json:"response_bytes"`
	TrafficClass             string               `json:"traffic_class,omitempty"`
	ClassificationConfidence string               `json:"classification_confidence,omitempty"`
	ClassificationReason     string               `json:"classification_reason,omitempty"`
	ClassificationEvidence   []string             `json:"classification_evidence,omitempty"`
	LocalRoute               string               `json:"local_route,omitempty"`
	ChatSessionID            string               `json:"chat_session_id,omitempty"`
	CaptureSource            string               `json:"capture_source,omitempty"`
	SourceSessionID          string               `json:"source_session_id,omitempty"`
	ConversationTitle        string               `json:"conversation_title,omitempty"`
	Workspace                string               `json:"workspace,omitempty"`
	AIContent                *AIContent           `json:"ai_content,omitempty"`
	LatencyMS                int64                `json:"latency_ms"`
	StartedAt                time.Time            `json:"started_at"`
	UpdatedAt                time.Time            `json:"updated_at"`
	EndedAt                  *time.Time           `json:"ended_at,omitempty"`
	DurationMS               int64                `json:"duration_ms"`
	Error                    string               `json:"error,omitempty"`
	Group                    *SessionGroupSummary `json:"group,omitempty"`
	sequence                 uint64
}

type HeartbeatSnapshot struct {
	Healthy             bool      `json:"healthy"`
	LastAttempt         time.Time `json:"last_attempt,omitempty"`
	LastSuccess         time.Time `json:"last_success,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	LatencyMS           int64     `json:"latency_ms"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
}

type Snapshot struct {
	// ProgramScanAt is absent until a successful process enumeration in this Guard instance.
	ProgramScanAt *time.Time `json:"program_scan_at,omitempty"`

	GeneratedAt    time.Time                `json:"generated_at"`
	Guard          GuardSnapshot            `json:"guard"`
	Gateway        GatewaySnapshot          `json:"gateway"`
	Heartbeat      HeartbeatSnapshot        `json:"heartbeat"`
	Resources      ResourceSnapshot         `json:"resources"`
	Processes      []ProcessSummary         `json:"processes"`
	Sessions       []Session                `json:"sessions"`
	Assets         []AssetSummary           `json:"assets"`
	AssetScan      AssetScanSnapshot        `json:"asset_scan"`
	SkillScan      SkillScanSnapshot        `json:"skill_scan"`
	PlatformAudit  PlatformAuditSnapshot    `json:"platform_audit"`
	Domains        []DomainSummary          `json:"domains"`
	Network        NetworkInterceptSnapshot `json:"network_intercept"`
	LocalMITM      LocalMITMHealthSnapshot  `json:"local_mitm"`
	Analytics      AnalyticsSnapshot        `json:"analytics"`
	ExternalAccess ExternalAccessSnapshot   `json:"external_access"`
	AIRegex        AIRegexIdentity          `json:"ai_regex"`
}

type AIRegexIdentity struct {
	EngineVersion      string `json:"engine_version"`
	NormalizerVersion  string `json:"normalizer_version"`
	RulesetVersion     string `json:"ruleset_version"`
	RulesetFingerprint string `json:"ruleset_fingerprint"`
}

type LocalMITMHealthSnapshot struct {
	Supported          bool      `json:"supported"`
	Ready              bool      `json:"ready"`
	CertificateTrusted bool      `json:"certificate_trusted"`
	State              string    `json:"state,omitempty"`
	Message            string    `json:"message,omitempty"`
	FingerprintSHA256  string    `json:"fingerprint_sha256,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
	CheckedAt          time.Time `json:"checked_at,omitempty"`
}

type NetworkInterceptSnapshot struct {
	Configured          bool      `json:"configured"`
	Enabled             bool      `json:"enabled"`
	Ready               bool      `json:"ready"`
	Mode                string    `json:"mode,omitempty"`
	State               string    `json:"state,omitempty"`
	Message             string    `json:"message,omitempty"`
	Listen              string    `json:"listen,omitempty"`
	DestinationHosts    string    `json:"destination_hosts,omitempty"`
	DestinationPorts    string    `json:"destination_ports,omitempty"`
	PassThroughPorts    []int     `json:"pass_through_ports,omitempty"`
	LocalProxyEndpoints []string  `json:"local_proxy_endpoints,omitempty"`
	GuardEgressSources  []string  `json:"guard_egress_sources,omitempty"`
	IPv6                bool      `json:"ipv6"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// DomainCatalog returns the terminal-wide domain directory. Unlike the
// per-asset observations, it deliberately includes direct traffic that could
// not be attributed to a discovered asset, so operators can still create a
// proxy rule for that destination.
func (store *Store) DomainCatalog() ([]string, []DomainObservation) {
	if store == nil {
		return nil, nil
	}
	store.mu.RLock()
	sessions := make([]Session, 0, len(store.sessions))
	for _, session := range store.sessions {
		sessions = append(sessions, *session)
	}
	store.mu.RUnlock()
	return domainCatalogFromSessions(sessions)
}

func domainCatalogFromSessions(sessions []Session) ([]string, []DomainObservation) {
	observations := make(map[string]*DomainObservation)
	for _, session := range sessions {
		host := observedDestinationHost(session.Host)
		if host == "" {
			host = observedDestinationHost(session.Destination)
		}
		if host == "" {
			continue
		}
		observation := observations[host]
		if observation == nil {
			observation = &DomainObservation{Host: host}
			observations[host] = observation
		}
		if !session.StartedAt.IsZero() &&
			(observation.FirstSeen.IsZero() || session.StartedAt.Before(observation.FirstSeen)) {
			observation.FirstSeen = session.StartedAt
		}
		if session.UpdatedAt.After(observation.LastSeen) {
			observation.LastSeen = session.UpdatedAt
		}
		observation.RequestCount++
		if !containsString(observation.Sources, "guard_session") {
			observation.Sources = append(observation.Sources, "guard_session")
		}
	}
	result := make([]DomainObservation, 0, len(observations))
	domains := make([]string, 0, len(observations))
	for _, observation := range observations {
		observation.Sources = append([]string(nil), observation.Sources...)
		result = append(result, *observation)
		domains = append(domains, observation.Host)
	}
	sort.Strings(domains)
	sort.Slice(result, func(i, j int) bool {
		if !result[i].LastSeen.Equal(result[j].LastSeen) {
			return result[i].LastSeen.After(result[j].LastSeen)
		}
		return result[i].Host < result[j].Host
	})
	return domains, result
}

type AssetSummary struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	DisplayName        string              `json:"display_name"`
	Description        string              `json:"description,omitempty"`
	Version            string              `json:"version,omitempty"`
	Confidence         string              `json:"confidence"`
	ConfidenceScore    int                 `json:"confidence_score,omitempty"`
	ConfidenceReason   string              `json:"confidence_reason,omitempty"`
	AssetType          string              `json:"asset_type"`
	Category           string              `json:"category,omitempty"`
	AssetClass         string              `json:"asset_class,omitempty"`
	DiscoverySource    string              `json:"discovery_source,omitempty"`
	Source             string              `json:"source,omitempty"`
	Identity           string              `json:"identity,omitempty"`
	Liveness           string              `json:"liveness,omitempty"`
	InstallPath        string              `json:"install_path,omitempty"`
	Capabilities       []string            `json:"capabilities,omitempty"`
	FirstSeen          time.Time           `json:"first_seen,omitempty"`
	PID                int                 `json:"pid,omitempty"`
	ProcessName        string              `json:"process_name,omitempty"`
	Executable         string              `json:"executable,omitempty"`
	BinaryPath         string              `json:"binary_path,omitempty"`
	AppID              string              `json:"app_id,omitempty"`
	TeamID             string              `json:"team_id,omitempty"`
	ExtensionID        string              `json:"extension_id,omitempty"`
	IDEPath            string              `json:"ide_path,omitempty"`
	Evidence           []string            `json:"evidence,omitempty"`
	EvidenceDetails    []AssetEvidence     `json:"evidence_details,omitempty"`
	Risk               *AssetRisk          `json:"risk,omitempty"`
	ObservedDomains    []string            `json:"observed_domains,omitempty"`
	DomainObservations []DomainObservation `json:"domain_observations,omitempty"`
	NetworkRequests    int                 `json:"network_requests,omitempty"`
	NetworkBytes       int64               `json:"network_bytes,omitempty"`
	LastNetworkAt      time.Time           `json:"last_network_at,omitempty"`
	Details            map[string]string   `json:"details,omitempty"`
	SkillNames         []string            `json:"skill_names,omitempty"`
	Skills             []AssetSkill        `json:"skills,omitempty"`
	LocalSessions      []AssetLocalSession `json:"local_sessions,omitempty"`
	SkillCount         int                 `json:"skill_count"`
	Running            bool                `json:"running"`
	ProxyManageable    bool                `json:"proxy_manageable"`
	PolicyID           string              `json:"policy_id,omitempty"`
	ProxyEnabled       bool                `json:"proxy_enabled"`
	Status             string              `json:"status"`
	LastSeen           time.Time           `json:"last_seen"`
}

type AssetSkill struct {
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
	Files         []AssetSkillFile `json:"files,omitempty"`
}

// AssetLocalSession is a bounded record read from an AI application's own
// local history store. Content uses the same role-aware structure as AI
// network sessions, but remains terminal-only: it is intentionally excluded
// from the management inventory payload, including titles and message text.
type AssetLocalSession struct {
	ID                string              `json:"id"`
	Title             string              `json:"title,omitempty"`
	Source            string              `json:"source,omitempty"`
	CaptureSource     string              `json:"capture_source,omitempty"`
	Workspace         string              `json:"workspace,omitempty"`
	Model             string              `json:"model,omitempty"`
	CreatedAt         time.Time           `json:"created_at,omitempty"`
	UpdatedAt         time.Time           `json:"updated_at,omitempty"`
	Turns             int                 `json:"turns,omitempty"`
	UserMessages      int                 `json:"user_messages,omitempty"`
	AssistantMessages int                 `json:"assistant_messages,omitempty"`
	ToolCalls         int                 `json:"tool_calls,omitempty"`
	Content           *AIContentStructure `json:"content,omitempty"`
	Truncated         bool                `json:"truncated,omitempty"`
}

type AssetSkillFile struct {
	Path              string `json:"path"`
	Content           string `json:"content,omitempty"`
	Size              int64  `json:"size,omitempty"`
	ContentLoaded     bool   `json:"content_loaded,omitempty"`
	Truncated         bool   `json:"truncated,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

type AssetScanSnapshot struct {
	LastScan         time.Time         `json:"last_scan,omitempty"`
	LastMode         string            `json:"last_mode,omitempty"`
	DurationMS       int64             `json:"duration_ms"`
	CPUPercent       float64           `json:"cpu_percent"`
	CPUBudgetPercent float64           `json:"cpu_budget_percent"`
	NextDelayMS      int64             `json:"next_delay_ms"`
	Error            string            `json:"error,omitempty"`
	SyncError        string            `json:"sync_error,omitempty"`
	Coverage         AssetCoverage     `json:"coverage"`
	ReviewQueue      []AssetReviewItem `json:"review_queue,omitempty"`
}

type AssetEvidence struct {
	Channel    string `json:"channel"`
	Source     string `json:"source,omitempty"`
	Path       string `json:"path,omitempty"`
	Proof      string `json:"proof,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

type DomainObservation struct {
	Host         string    `json:"host"`
	FirstSeen    time.Time `json:"first_seen,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
	RequestCount int       `json:"request_count,omitempty"`
	SNI          bool      `json:"sni,omitempty"`
	Sources      []string  `json:"sources,omitempty"`
}

type AssetRisk struct {
	Pinned       *bool    `json:"pinned,omitempty"`
	Factors      []string `json:"factors,omitempty"`
	EnvNames     []string `json:"env_names,omitempty"`
	HeaderNames  []string `json:"header_names,omitempty"`
	Transport    string   `json:"transport,omitempty"`
	AuditSignals []string `json:"audit_signals,omitempty"`
	AuditHash    string   `json:"audit_hash,omitempty"`
}

type AssetScanIssue struct {
	Surface string `json:"surface"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type AssetCoverage struct {
	Complete     bool             `json:"complete"`
	ScannedRoots []string         `json:"scanned_roots,omitempty"`
	Issues       []AssetScanIssue `json:"issues,omitempty"`
	OutOfScope   []string         `json:"out_of_scope,omitempty"`
}

type AssetReviewItem struct {
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Score   int      `json:"score"`
	Signals []string `json:"signals,omitempty"`
}

type SkillScanSnapshot struct {
	AutoScan     bool            `json:"auto_scan"`
	LastSync     time.Time       `json:"last_sync,omitempty"`
	LastError    string          `json:"last_error,omitempty"`
	Total        int             `json:"total"`
	Scanned      int             `json:"scanned"`
	Partial      int             `json:"partial"`
	Pending      int             `json:"pending"`
	TooLarge     int             `json:"too_large"`
	Errors       int             `json:"errors"`
	LastDuration int64           `json:"last_duration_ms"`
	Items        []SkillScanItem `json:"items,omitempty"`
	Engine       SkillScanEngine `json:"engine"`
}

type SkillScanEngine struct {
	ManagementConfigured bool       `json:"management_configured"`
	Configured           bool       `json:"configured"`
	Endpoint             string     `json:"endpoint,omitempty"`
	RateLimited          bool       `json:"rate_limited"`
	ManualScanPending    bool       `json:"manual_scan_pending"`
	RetryAt              *time.Time `json:"retry_at,omitempty"`
	Message              string     `json:"message,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
}

type SkillScanAlert struct {
	ID             string  `json:"id,omitempty"`
	Severity       string  `json:"severity"`
	Category       string  `json:"category,omitempty"`
	Stage          string  `json:"stage,omitempty"`
	File           string  `json:"file,omitempty"`
	Line           int     `json:"line,omitempty"`
	Column         int     `json:"column,omitempty"`
	Description    string  `json:"description"`
	Evidence       string  `json:"evidence,omitempty"`
	Recommendation string  `json:"recommendation,omitempty"`
	Confidence     float64 `json:"confidence,omitempty"`
}

type SkillScanStats struct {
	DiscoveredUnits     int   `json:"discovered_units,omitempty"`
	ScannedUnits        int   `json:"scanned_units,omitempty"`
	RiskUnits           int   `json:"risk_units,omitempty"`
	SkippedUnits        int   `json:"skipped_units,omitempty"`
	Files               int   `json:"files,omitempty"`
	Bytes               int64 `json:"bytes,omitempty"`
	IOCs                int   `json:"iocs,omitempty"`
	LLMRequests         int   `json:"llm_requests,omitempty"`
	Segments            int   `json:"segments,omitempty"`
	SecondaryReviews    int   `json:"secondary_reviews,omitempty"`
	SecondaryAgentSteps int   `json:"secondary_agent_steps,omitempty"`
}

type SkillScanItem struct {
	SkillID         string           `json:"skill_id"`
	Path            string           `json:"path"`
	Digest          string           `json:"digest,omitempty"`
	Status          string           `json:"status"`
	RiskLevel       string           `json:"risk_level,omitempty"`
	RiskScore       int              `json:"risk_score"`
	Summary         string           `json:"summary,omitempty"`
	UnitDescription string           `json:"unit_description,omitempty"`
	Error           string           `json:"error,omitempty"`
	Message         string           `json:"message,omitempty"`
	Engine          string           `json:"engine,omitempty"`
	ScanID          string           `json:"scan_id,omitempty"`
	BranchID        string           `json:"branch_id,omitempty"`
	Source          string           `json:"source,omitempty"`
	CacheHit        bool             `json:"cache_hit,omitempty"`
	Confidence      *float64         `json:"primary_confidence,omitempty"`
	Alerts          []SkillScanAlert `json:"alerts,omitempty"`
	Stats           *SkillScanStats  `json:"stats,omitempty"`
	UpdatedAt       time.Time        `json:"updated_at"`
	ScannedAt       *time.Time       `json:"scanned_at,omitempty"`
}

type GuardSnapshot struct {
	PID                  int       `json:"pid"`
	Ready                bool      `json:"ready"`
	ProxyEnabled         bool      `json:"proxy_enabled"`
	QUICDowngradeEnabled bool      `json:"quic_downgrade_enabled"`
	StartedAt            time.Time `json:"started_at"`
	UptimeMS             int64     `json:"uptime_ms"`
	Listen               string    `json:"listen,omitempty"`
	BridgeSocket         string    `json:"bridge_socket,omitempty"`
	ActiveFlows          int       `json:"active_flows"`
	TotalFlows           uint64    `json:"total_flows"`
	StoragePath          string    `json:"storage_path,omitempty"`
	StorageError         string    `json:"storage_error,omitempty"`
	PolicyConfigured     bool      `json:"policy_configured"`
	PolicyRevision       string    `json:"policy_revision,omitempty"`
}

type GatewaySnapshot struct {
	Configured bool   `json:"configured"`
	Address    string `json:"address,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	Error      string `json:"error,omitempty"`
}

type ResourceSnapshot struct {
	CPUPercent       float64 `json:"cpu_percent"`
	ResidentBytes    uint64  `json:"resident_bytes"`
	MemoryTotalBytes uint64  `json:"memory_total_bytes"`
	MemoryLimitBytes uint64  `json:"memory_limit_bytes"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	Goroutines       int     `json:"goroutines"`
	HeapBytes        uint64  `json:"heap_bytes"`
	ActiveSessions   int     `json:"active_sessions"`
}

type ProcessSummary struct {
	// MainPIDs identifies the outermost running instances of a macOS bundle executable.
	MainPIDs         []int    `json:"main_pids,omitempty"`
	PID              int      `json:"pid,omitempty"`
	PIDs             []int    `json:"pids,omitempty"`
	Name             string   `json:"name,omitempty"`
	Names            []string `json:"names,omitempty"`
	UID              int      `json:"uid,omitempty"`
	Executable       string   `json:"executable,omitempty"`
	ProgramPath      string   `json:"program_path,omitempty"`
	PolicyID         string   `json:"policy_id,omitempty"`
	AppID            string   `json:"app_id,omitempty"`
	TeamID           string   `json:"team_id,omitempty"`
	ProxyEnabled     bool     `json:"proxy_enabled"`
	Status           string   `json:"status"`
	LastError        string   `json:"last_error,omitempty"`
	ErrorFlows       int      `json:"error_flows"`
	InterruptedFlows int      `json:"interrupted_flows"`
	ActiveFlows      int      `json:"active_flows"`
	TotalFlows       int      `json:"total_flows"`
	RequestBytes     int64    `json:"request_bytes"`
	ResponseBytes    int64    `json:"response_bytes"`
	Observed         bool     `json:"observed"`

	// Running is unknown before the first local scan. LastSeen is the most recent verified sighting.
	Running  *bool      `json:"running"`
	LastSeen *time.Time `json:"last_seen,omitempty"`

	latestErrorAt    time.Time
	latestSuccessAt  time.Time
	latestErrorSeq   uint64
	latestSuccessSeq uint64
}

type processObservation struct {
	Process  ProcessInfo
	LastSeen time.Time
}

type BeginOptions struct {
	ID                       string
	Mode                     string
	Route                    string
	Protocol                 string
	Source                   string
	Destination              string
	GuardEndpoint            string
	Process                  ProcessInfo
	Method                   string
	Host                     string
	Path                     string
	TrafficClass             string
	ClassificationConfidence string
	ClassificationReason     string
	ClassificationEvidence   []string
	LocalRoute               string
}

type EndOptions struct {
	State         string
	Route         string
	StatusCode    int
	RequestBytes  int64
	ResponseBytes int64
	Error         string
	Latency       time.Duration
}

type Store struct {
	mu                         sync.RWMutex
	pid                        int
	startedAt                  time.Time
	ready                      bool
	proxyEnabled               bool
	quicDowngradeEnabled       bool
	listen                     string
	bridge                     string
	gateway                    string
	serverName                 string
	gatewayConfigured          bool
	gatewayError               string
	sessions                   map[string]*Session
	total                      uint64
	heartbeat                  HeartbeatSnapshot
	resolver                   ProcessResolver
	processPaths               []string
	processNames               []string
	bypassUnmatched            bool
	processOverrides           map[string]bool
	domainOverrides            map[string]bool
	observations               map[string]processObservation
	processObserver            func(ProcessInfo)
	processPersistence         chan struct{}
	programScanMu              sync.Mutex
	programScan                programScan
	currentProcesses           map[string][]ProcessInfo
	hasProcessSnapshot         bool
	processSnapshotAt          time.Time
	recentAISessions           []Session
	recentAISessionsAt         time.Time
	securitySessions           []Session
	securitySessionsAt         time.Time
	persistence                *SQLiteDB
	sessionPersistence         *sessionPersistenceQueue
	storageError               string
	assets                     map[string]AssetSummary
	protectedProgramPaths      map[string]struct{}
	assetLastScan              time.Time
	assetScanMode              string
	assetScanDuration          time.Duration
	assetScanCPU               float64
	assetScanBudget            float64
	assetScanDelay             time.Duration
	assetScanError             string
	assetSyncError             string
	assetCoverage              AssetCoverage
	assetReviewQueue           []AssetReviewItem
	skillScan                  SkillScanSnapshot
	platformAudit              PlatformAuditSnapshot
	gatewayPolicy              *proxypolicy.Policy
	externalAccessLocal        *proxypolicy.ExternalAccessPolicy
	externalAccessSource       string
	externalAccessRevision     string
	externalAccessObservations map[string]*externalAccessObservationState
	externalAccessSequence     uint64
	learnedFlows               map[string]learnedFlowEntry
	nonAIBypassLocal           []proxypolicy.NonAIBypassRule
	networkIntercept           NetworkInterceptSnapshot
	localMITM                  LocalMITMHealthSnapshot
}

const processObservationRefreshInterval = 30 * time.Second

// Increment this when terminal traffic classification changes enough that
// previously cached network-derived AI assets may no longer be valid. Cached
// assets with older versions are discarded on the next catalog replacement;
// current AI traffic is observed again and recreated with the new version.
const networkAIAssetClassificationVersion = "3"

func NewStore(pid int, startedAt time.Time, gateway, serverName, listen, bridgeSocket string, resolver ProcessResolver) *Store {
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	return &Store{
		pid:                   pid,
		startedAt:             startedAt,
		proxyEnabled:          true,
		quicDowngradeEnabled:  false,
		listen:                listen,
		bridge:                bridgeSocket,
		gateway:               gateway,
		serverName:            serverName,
		gatewayConfigured:     strings.TrimSpace(gateway) != "",
		sessions:              make(map[string]*Session),
		resolver:              resolver,
		processOverrides:      make(map[string]bool),
		domainOverrides:       make(map[string]bool),
		observations:          make(map[string]processObservation),
		processPersistence:    make(chan struct{}, 64),
		assets:                make(map[string]AssetSummary),
		protectedProgramPaths: make(map[string]struct{}),
		assetCoverage:         AssetCoverage{Complete: false},
		learnedFlows:          make(map[string]learnedFlowEntry),
	}
}

func (store *Store) ReplaceAssets(assets []AssetSummary, scannedAt time.Time) {
	store.replaceAssets(assets, scannedAt, true)
}

// ReplaceAssetsInMemory applies a runtime-only inventory refresh without
// rewriting the persisted asset catalog. Process PID/liveness changes do not
// alter durable asset or Skill metadata; rewriting tens of thousands of Skill
// file entries and their JSON payloads every process scan creates otherwise
// unnecessary SQLite/GC spikes.
func (store *Store) ReplaceAssetsInMemory(assets []AssetSummary, scannedAt time.Time) {
	store.replaceAssets(assets, scannedAt, false)
}

// UpdateAssetMetadata updates metadata for already-known assets without
// changing their first/last observation times or the scan cursor. Local
// application history uses this path so reading an old offline session does
// not make a closed application look like it was just observed.
func (store *Store) UpdateAssetMetadata(assets []AssetSummary) {
	store.mu.Lock()
	for _, candidate := range assets {
		existing, found := store.assets[candidate.ID]
		if !found {
			continue
		}
		candidate.FirstSeen = existing.FirstSeen
		candidate.LastSeen = existing.LastSeen
		// Normalized conversations live only in the terminal sessions table.
		// The asset catalog carries identity and capability metadata, not a
		// second mutable copy of application transcripts.
		candidate.LocalSessions = nil
		store.decorateAssetLocked(&candidate)
		store.assets[candidate.ID] = candidate
	}
	database := store.persistence
	scannedAt := store.assetLastScan
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.ReplaceAssets(assetsSnapshot(store), scannedAt))
		store.refreshAnalyticsAssets()
	}
}

func (store *Store) replaceAssets(assets []AssetSummary, scannedAt time.Time, persist bool) {
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	store.mu.Lock()
	previousFirstSeen := make(map[string]time.Time, len(store.assets))
	networkAssets := make(map[string]AssetSummary)
	for id, asset := range store.assets {
		if !asset.FirstSeen.IsZero() {
			previousFirstSeen[id] = asset.FirstSeen
		}
		if isTerminalNetworkAsset(asset) && isCurrentNetworkAsset(asset) {
			networkAssets[id] = asset
		}
	}
	store.assets = make(map[string]AssetSummary, len(assets))
	for _, asset := range assets {
		if asset.ID == "" {
			continue
		}
		if isTerminalNetworkAsset(asset) && !isCurrentNetworkAsset(asset) {
			continue
		}
		if asset.DisplayName == "" {
			asset.DisplayName = asset.Name
		}
		// Local transcript content is normalized into the unified sessions
		// table by the security consumer. Keeping a second copy in the public
		// asset catalog made the UI and storage paths drift apart.
		asset.LocalSessions = nil
		if firstSeen := previousFirstSeen[asset.ID]; !firstSeen.IsZero() {
			asset.FirstSeen = firstSeen
		} else if asset.FirstSeen.IsZero() {
			asset.FirstSeen = scannedAt
		}
		asset.LastSeen = scannedAt
		store.decorateAssetLocked(&asset)
		store.assets[asset.ID] = asset
	}
	for id, asset := range networkAssets {
		if _, exists := store.assets[id]; !exists {
			store.assets[id] = asset
		}
	}
	store.rebuildProtectedProgramPathsLocked()
	store.assetLastScan = scannedAt
	store.assetScanError = ""
	database := store.persistence
	store.mu.Unlock()
	if database != nil && persist {
		store.recordStorageError(database.ReplaceAssets(assetsSnapshot(store), scannedAt))
		store.refreshAnalyticsAssets()
	}
}

// RecordNetworkAIAsset creates terminal-owned inventory from a successful
// local MITM protocol classification. The platform receives this as ordinary
// endpoint inventory and does not infer or create the asset from Gateway
// traffic. DiscoverySource and EvidenceDetails distinguish network discovery
// from process, package, file, IDE and Skill discovery.
func (store *Store) RecordNetworkAIAsset(
	host string,
	provider string,
	protocol string,
	process ProcessInfo,
	reason string,
	evidence []string,
	observedAt time.Time,
) {
	if store == nil {
		return
	}
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" {
		return
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	process = ApplicationIdentity(process)
	// Loopback is the application's local MCP/tool transport, not an
	// independently discovered remote AI service. Keep this evidence on the
	// calling app asset and never mint network-ai:127.0.0.1 or ::1.
	if observedDestinationHost(host) == "" {
		store.recordLoopbackAIAssetEvidence(
			host, provider, protocol, process, reason, evidence, observedAt,
		)
		return
	}
	displayName := strings.TrimSpace(provider)
	if displayName == "" {
		displayName = host
	}
	id := "network-ai:" + host
	assetType := "network_session"
	category := "ai_service"
	capability := "ai_session"
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "mcp":
		assetType = "network_mcp"
		category = "mcp_service"
		capability = "mcp:remote"
	case "a2a":
		assetType = "network_agent"
		category = "a2a_agent"
		capability = "a2a:remote"
	case "embedding_http":
		capability = "ai_embedding"
	}
	store.mu.Lock()
	asset, exists := store.assets[id]
	if !exists {
		asset = AssetSummary{
			ID:              id,
			Name:            host,
			DisplayName:     displayName,
			Description:     "AI service session classified by terminal local MITM",
			Confidence:      "confirmed",
			AssetType:       assetType,
			Category:        category,
			AssetClass:      "network_service",
			DiscoverySource: "terminal_network",
			Source:          "network",
			Identity:        "network-ai|" + host,
			Liveness:        "observed",
			Capabilities:    []string{capability},
			FirstSeen:       observedAt,
			Details:         make(map[string]string),
		}
	}
	asset.DisplayName = displayName
	asset.AssetType = assetType
	asset.Category = category
	asset.Capabilities = appendUniqueStrings(asset.Capabilities, capability)
	asset.LastSeen = observedAt
	asset.LastNetworkAt = observedAt
	asset.NetworkRequests++
	asset.ProcessName = firstNonEmptyAssetValue(process.Name, process.Executable, asset.ProcessName)
	asset.Executable = firstNonEmptyAssetValue(process.Executable, asset.Executable)
	asset.AppID = firstNonEmptyAssetValue(process.AppID, asset.AppID)
	asset.TeamID = firstNonEmptyAssetValue(process.TeamID, asset.TeamID)
	if asset.Details == nil {
		asset.Details = make(map[string]string)
	}
	asset.Details["classification_version"] = networkAIAssetClassificationVersion
	asset.Details["discovery_method"] = "local_mitm_ai_session"
	asset.Details["host"] = host
	asset.Details["provider"] = strings.TrimSpace(provider)
	asset.Details["protocol"] = strings.TrimSpace(protocol)
	asset.Details["classification_reason"] = strings.TrimSpace(reason)
	asset.Details["classification_evidence"] = strings.Join(evidence, "; ")
	observedProcess := firstNonEmptyAssetValue(process.Executable, process.Name)
	asset.Details["observed_process"] = observedProcess
	if observedProcess != "" {
		asset.Details["observed_processes"] = strings.Join(
			appendUniqueStrings(strings.Split(asset.Details["observed_processes"], "; "), observedProcess),
			"; ",
		)
	}
	asset.ObservedDomains = appendUniqueStrings(asset.ObservedDomains, host)
	foundObservation := false
	for index := range asset.DomainObservations {
		if strings.EqualFold(asset.DomainObservations[index].Host, host) {
			asset.DomainObservations[index].LastSeen = observedAt
			asset.DomainObservations[index].RequestCount++
			asset.DomainObservations[index].Sources = appendUniqueStrings(asset.DomainObservations[index].Sources, "local_mitm")
			foundObservation = true
			break
		}
	}
	if !foundObservation {
		asset.DomainObservations = append(asset.DomainObservations, DomainObservation{
			Host: host, FirstSeen: observedAt, LastSeen: observedAt,
			RequestCount: 1, SNI: true, Sources: []string{"local_mitm"},
		})
	}
	proof := strings.TrimSpace(reason)
	if len(evidence) > 0 {
		proof = strings.TrimSpace(reason + "; " + strings.Join(evidence, "; "))
	}
	asset.EvidenceDetails = mergeAssetEvidence(asset.EvidenceDetails, AssetEvidence{
		Channel: "network", Source: "local_mitm_ai_session",
		Proof: proof, Confidence: "confirmed",
	})
	store.assets[id] = asset
	store.rebuildProtectedProgramPathsLocked()
	scannedAt := store.assetLastScan
	if scannedAt.IsZero() {
		scannedAt = observedAt
	}
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.ReplaceAssets(assetsSnapshot(store), scannedAt))
		store.refreshAnalyticsAssets()
	}
}

func isTerminalNetworkAsset(asset AssetSummary) bool {
	return strings.EqualFold(strings.TrimSpace(asset.DiscoverySource), "terminal_network")
}

func isCurrentNetworkAsset(asset AssetSummary) bool {
	if strings.TrimSpace(asset.Details["classification_version"]) !=
		networkAIAssetClassificationVersion {
		return false
	}
	// Replacements also drop legacy assets whose identifier was a bare IP or
	// loopback name. networkServiceAssetTarget applies the canonical
	// remote-destination filter used by network inventory and evidence views.
	_, validRemoteService := networkServiceAssetTarget(asset)
	return validRemoteService
}

func (store *Store) recordLoopbackAIAssetEvidence(
	host, provider, protocol string,
	process ProcessInfo,
	reason string,
	evidence []string,
	observedAt time.Time,
) {
	store.mu.Lock()
	assets := make([]AssetSummary, 0, len(store.assets))
	for _, asset := range store.assets {
		assets = append(assets, asset)
	}
	index := networkEvidenceAssetIndex(assets, process, "")
	if index < 0 {
		store.mu.Unlock()
		return
	}
	asset := assets[index]
	appName := firstNonEmptyAssetValue(process.Name, process.Executable, asset.DisplayName, asset.Name)
	proofParts := []string{
		"本地回环调用：" + host,
		"调用应用：" + appName,
		"协议：" + firstNonEmptyAssetValue(protocol, "unknown"),
		"本地回环证据不作为独立远端 AI 资产",
	}
	if value := strings.TrimSpace(provider); value != "" {
		proofParts = append(proofParts, "提供方："+value)
	}
	if value := strings.TrimSpace(reason); value != "" {
		proofParts = append(proofParts, "识别依据："+value)
	}
	proofParts = append(proofParts, evidence...)
	asset.EvidenceDetails = mergeAssetEvidence(asset.EvidenceDetails, AssetEvidence{
		Channel: "local_transport", Source: "loopback_ai_session",
		Path: host, Proof: strings.Join(proofParts, "; "),
		Confidence: "confirmed",
	})
	if asset.Details == nil {
		asset.Details = make(map[string]string)
	}
	asset.Details["local_loopback_transport"] = host
	asset.Details["local_loopback_protocol"] = strings.TrimSpace(protocol)
	asset.Details["local_loopback_last_seen"] = observedAt.Format(time.RFC3339)
	store.assets[asset.ID] = asset
	scannedAt := store.assetLastScan
	if scannedAt.IsZero() {
		scannedAt = observedAt
	}
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.ReplaceAssets(assetsSnapshot(store), scannedAt))
		store.refreshAnalyticsAssets()
	}
}

func firstNonEmptyAssetValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func appendUniqueStrings(values []string, extra ...string) []string {
	seen := make(map[string]struct{}, len(values)+len(extra))
	result := make([]string, 0, len(values)+len(extra))
	for _, value := range append(append([]string(nil), values...), extra...) {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}

func mergeAssetEvidence(values []AssetEvidence, candidate AssetEvidence) []AssetEvidence {
	for index := range values {
		if values[index].Channel == candidate.Channel &&
			values[index].Source == candidate.Source {
			if len(candidate.Proof) > len(values[index].Proof) {
				values[index].Proof = candidate.Proof
			}
			values[index].Confidence = candidate.Confidence
			return values
		}
	}
	if len(values) >= 16 {
		copy(values, values[len(values)-15:])
		values = values[:15]
	}
	return append(values, candidate)
}

// TouchAssetScan records a successful lightweight scan without rewriting the
// asset catalog or changing LastSeen when the discovered inventory is unchanged.
func (store *Store) TouchAssetScan(scannedAt time.Time) {
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	store.mu.Lock()
	store.assetLastScan = scannedAt
	store.assetScanError = ""
	store.mu.Unlock()
}

func (store *Store) RecordAssetScanStats(mode string, duration time.Duration, scannedAt time.Time) {
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	store.mu.Lock()
	store.assetLastScan = scannedAt
	store.assetScanMode = mode
	store.assetScanDuration = duration
	store.assetScanError = ""
	store.mu.Unlock()
}

// RecordAssetScanResult updates all user-visible fields from the same scan,
// preventing CPU or interval values from a previous scan being shown beside a
// newer mode and duration.
func (store *Store) RecordAssetScanResult(
	mode string,
	duration time.Duration,
	scannedAt time.Time,
	cpuPercent, budgetPercent float64,
	nextDelay time.Duration,
) {
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}
	store.mu.Lock()
	store.assetLastScan = scannedAt
	store.assetScanMode = mode
	store.assetScanDuration = duration
	store.assetScanCPU = cpuPercent
	store.assetScanBudget = budgetPercent
	store.assetScanDelay = nextDelay
	store.assetScanError = ""
	store.mu.Unlock()
}

func (store *Store) RecordAssetScanBudget(cpuPercent, budgetPercent float64, nextDelay time.Duration) {
	store.mu.Lock()
	store.assetScanCPU = cpuPercent
	store.assetScanBudget = budgetPercent
	store.assetScanDelay = nextDelay
	store.mu.Unlock()
}

// SetAssetReport stores coverage and the open-world review queue beside the
// discovered asset catalog. They are uploaded with the same inventory.
func (store *Store) SetAssetReport(coverage AssetCoverage, reviewQueue []AssetReviewItem) {
	store.mu.Lock()
	store.assetCoverage = AssetCoverage{
		Complete:     coverage.Complete,
		ScannedRoots: append([]string(nil), coverage.ScannedRoots...),
		Issues:       append([]AssetScanIssue(nil), coverage.Issues...),
		OutOfScope:   append([]string(nil), coverage.OutOfScope...),
	}
	store.assetReviewQueue = make([]AssetReviewItem, 0, len(reviewQueue))
	for _, item := range reviewQueue {
		item.Signals = append([]string(nil), item.Signals...)
		store.assetReviewQueue = append(store.assetReviewQueue, item)
	}
	database := store.persistence
	coverageSnapshot := cloneAssetCoverage(store.assetCoverage)
	reviewSnapshot := cloneAssetReviewQueue(store.assetReviewQueue)
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.SaveAssetReport(coverageSnapshot, reviewSnapshot))
	}
}

func (store *Store) AssetReport() (AssetCoverage, []AssetReviewItem) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	coverage := AssetCoverage{
		Complete:     store.assetCoverage.Complete,
		ScannedRoots: append([]string(nil), store.assetCoverage.ScannedRoots...),
		Issues:       append([]AssetScanIssue(nil), store.assetCoverage.Issues...),
		OutOfScope:   append([]string(nil), store.assetCoverage.OutOfScope...),
	}
	review := make([]AssetReviewItem, 0, len(store.assetReviewQueue))
	for _, item := range store.assetReviewQueue {
		item.Signals = append([]string(nil), item.Signals...)
		review = append(review, item)
	}
	return coverage, review
}

func (store *Store) RecordAssetScanError(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err == nil {
		store.assetScanError = ""
	} else {
		store.assetScanError = err.Error()
	}
}

func (store *Store) RecordAssetSyncError(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err == nil {
		store.assetSyncError = ""
	} else {
		store.assetSyncError = err.Error()
	}
}

func (store *Store) decorateAssetLocked(asset *AssetSummary) {
	// IDE extensions are capabilities hosted by an editor, not independent
	// network origins. They may inherit the host executable as discovery
	// context, but must never acquire the host's policy or control switch.
	if strings.EqualFold(strings.TrimSpace(asset.AssetType), "ide_extension") {
		asset.ProxyManageable = false
		asset.PolicyID = ""
		asset.ProxyEnabled = false
		asset.Status = "unavailable"
		return
	}
	proxyPath := strings.TrimSpace(asset.Executable)
	if proxyPath == "" {
		proxyPath = strings.TrimSpace(asset.BinaryPath)
	}
	asset.ProxyManageable = proxyPath != ""
	asset.PolicyID = ""
	asset.ProxyEnabled = false
	if !asset.ProxyManageable {
		asset.Status = "unavailable"
		return
	}
	process := ProcessInfo{Name: asset.ProcessName, Executable: proxyPath}
	asset.PolicyID = processPolicyID(process)
	asset.ProxyEnabled = store.processProxyEnabledLocked(process)
	if asset.ProxyEnabled {
		asset.Status = "proxied"
	} else {
		asset.Status = "unproxied"
	}
}

func (store *Store) ObserveProcess(process ProcessInfo) {
	if process.Executable == "" && process.Name == "" && process.AppID == "" {
		return
	}
	policyID := processPolicyID(process)
	now := time.Now().UTC()
	store.mu.Lock()
	observation := store.observations[policyID]
	merged := mergeProcess(observation.Process, process)
	changed := !sameProcessMetadata(merged, observation.Process)
	persist := changed || observation.LastSeen.IsZero() ||
		now.Sub(observation.LastSeen) >= processObservationRefreshInterval
	var observer func(ProcessInfo)
	if persist {
		observation.Process = merged
		observation.LastSeen = now
		store.observations[policyID] = observation
		if changed {
			observer = store.processObserver
		}
	}
	store.upsertCurrentProcessLocked(policyID, merged)
	database := store.persistence
	store.mu.Unlock()
	if database != nil && persist {
		write := observation
		select {
		case store.processPersistence <- struct{}{}:
			go func() {
				defer func() { <-store.processPersistence }()
				store.recordStorageError(
					database.SaveProcessObservation(
						policyID, write.Process, write.LastSeen,
					),
				)
			}()
		default:
			// Observations are refreshed by the periodic process scan. Do not
			// block network policy on a saturated fallback persistence queue.
		}
	}
	if observer != nil {
		observer(merged)
	}
}

// ObserveProcesses records a batch of running applications, for example the
// output of a periodic process enumeration. Compared with ObserveProcess it
// skips entries whose identity did not change since the last refresh so a
// watcher can run every few seconds without hammering the SQLite store.
func (store *Store) ObserveProcesses(processes []ProcessInfo, refreshInterval time.Duration) int {
	if refreshInterval <= 0 {
		refreshInterval = 30 * time.Second
	}
	now := time.Now().UTC()
	type pendingSave struct {
		policyID string
		process  ProcessInfo
		lastSeen time.Time
	}
	var saves []pendingSave
	type pendingObserver struct {
		process  ProcessInfo
		observer func(ProcessInfo)
	}
	var observers []pendingObserver
	store.mu.Lock()
	database := store.persistence
	for _, process := range processes {
		if process.Executable == "" && process.Name == "" && process.AppID == "" {
			continue
		}
		policyID := processPolicyID(process)
		observation := store.observations[policyID]
		merged := mergeProcess(observation.Process, process)
		changed := !sameProcessMetadata(merged, observation.Process)
		if !changed && now.Sub(observation.LastSeen) < refreshInterval {
			continue
		}
		observation.Process = merged
		observation.LastSeen = now
		store.observations[policyID] = observation
		store.upsertCurrentProcessLocked(policyID, merged)
		saves = append(saves, pendingSave{policyID: policyID, process: merged, lastSeen: now})
		if changed && store.processObserver != nil {
			observers = append(observers, pendingObserver{
				process: merged, observer: store.processObserver,
			})
		}
	}
	store.mu.Unlock()
	if database != nil {
		for _, save := range saves {
			store.recordStorageError(database.SaveProcessObservation(save.policyID, save.process, save.lastSeen))
		}
	}
	for _, notification := range observers {
		notification.observer(notification.process)
	}
	return len(saves)
}

// SetProcessObserver registers a lightweight, non-blocking notification for a
// newly observed application identity. Proxy decision traffic calls this path
// for every connection; the observer must only enqueue work, not inspect files
// or wait for a scan.
func (store *Store) SetProcessObserver(observer func(ProcessInfo)) {
	if store == nil {
		return
	}
	store.mu.Lock()
	store.processObserver = observer
	store.mu.Unlock()
}

func (store *Store) upsertCurrentProcessLocked(policyID string, process ProcessInfo) {
	if !store.hasProcessSnapshot || process.PID <= 0 || strings.TrimSpace(process.Executable) == "" {
		return
	}
	instances := store.currentProcesses[policyID]
	for index := range instances {
		if instances[index].PID == process.PID {
			instances[index] = mergeProcess(instances[index], process)
			store.currentProcesses[policyID] = instances
			return
		}
	}
	store.currentProcesses[policyID] = append(instances, process)
}

// ReplaceRunningProcesses stores the authoritative snapshot from a periodic
// process enumeration. Unlike observations, this set is replaced on every
// successful scan, so a process that exits immediately stops being reported as
// running. The snapshot is persisted as part of the next asset inventory sync.
func (store *Store) ReplaceRunningProcesses(processes []ProcessInfo, observedAt time.Time) {
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	current := make(map[string][]ProcessInfo)
	seen := make(map[string]struct{}, len(processes))
	for _, process := range processes {
		process.Executable = strings.TrimSpace(process.Executable)
		if process.Executable == "" {
			continue
		}
		process.Name = strings.TrimSpace(process.Name)
		key := processPolicyID(process) + "\x00" + strconv.Itoa(process.PID)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		policyID := processPolicyID(process)
		current[policyID] = append(current[policyID], process)
	}
	for policyID := range current {
		sort.Slice(current[policyID], func(i, j int) bool {
			return current[policyID][i].PID < current[policyID][j].PID
		})
	}
	store.mu.Lock()
	store.currentProcesses = current
	store.hasProcessSnapshot = true
	store.processSnapshotAt = observedAt.UTC()
	store.mu.Unlock()
	paths := make(map[int]string, len(processes))
	for _, process := range processes {
		if process.PID > 0 && process.Executable != "" {
			paths[process.PID] = process.Executable
		}
	}
	store.RecordProgramScan(paths, nil, observedAt)
}

// CurrentProcesses returns the latest process snapshot in stable path/PID
// order. It never falls back to historical observations.
func (store *Store) CurrentProcesses() []ProcessInfo {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return flattenCurrentProcesses(store.currentProcesses)
}

func (store *Store) ProcessSnapshotAt() time.Time {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.processSnapshotAt
}

func flattenCurrentProcesses(current map[string][]ProcessInfo) []ProcessInfo {
	result := make([]ProcessInfo, 0)
	for _, processes := range current {
		result = append(result, processes...)
	}
	sort.Slice(result, func(i, j int) bool {
		left := strings.ToLower(strings.ReplaceAll(result[i].Executable, `\`, "/"))
		right := strings.ToLower(strings.ReplaceAll(result[j].Executable, `\`, "/"))
		if left != right {
			return left < right
		}
		return result[i].PID < result[j].PID
	})
	return result
}

func (store *Store) runningProgramsLocked() []ProcessInfo {
	if !store.hasProcessSnapshot {
		seen := make(map[string]struct{}, len(store.observations))
		result := make([]ProcessInfo, 0, len(store.observations))
		for _, observation := range store.observations {
			process := observation.Process
			if strings.TrimSpace(process.Executable) == "" {
				continue
			}
			policyID := processPolicyID(process)
			if _, duplicate := seen[policyID]; duplicate {
				continue
			}
			seen[policyID] = struct{}{}
			result = append(result, process)
		}
		return result
	}
	result := make([]ProcessInfo, 0, len(store.currentProcesses))
	for _, instances := range store.currentProcesses {
		if len(instances) == 0 {
			continue
		}
		process := instances[0]
		for _, instance := range instances[1:] {
			process = mergeProcess(process, instance)
		}
		result = append(result, process)
	}
	return result
}

func sameProcessMetadata(left, right ProcessInfo) bool {
	return left.PID == right.PID &&
		left.Name == right.Name &&
		left.UID == right.UID &&
		left.Executable == right.Executable &&
		left.AppID == right.AppID &&
		left.TeamID == right.TeamID
}

// ProxiedPrograms returns the observed programs whose policy currently routes
// them through the gateway, deduplicated by policy and sorted by path. The
// Windows agent derives its firewall fence from this list, so it reflects every
// dashboard toggle without a restart.
func (store *Store) ProxiedPrograms() []ProcessInfo {
	store.mu.RLock()
	defer store.mu.RUnlock()
	programs := store.runningProgramsLocked()
	seen := make(map[string]struct{}, len(programs))
	result := make([]ProcessInfo, 0, len(programs))
	for _, process := range programs {
		if strings.TrimSpace(process.Executable) == "" {
			continue
		}
		if !store.processProxyEnabledLocked(process) {
			continue
		}
		policyID := processPolicyID(process)
		if _, duplicate := seen[policyID]; duplicate {
			continue
		}
		seen[policyID] = struct{}{}
		result = append(result, process)
	}
	sort.Slice(result, func(left, right int) bool {
		return strings.ToLower(result[left].Executable) < strings.ToLower(result[right].Executable)
	})
	return result
}

// RuntimeCaptureTargets returns the selected AI Agent process tree for
// management-platform distributed runtime collectors. Existing descendants
// are included because collectors must attribute helper processes created by
// the selected agent before the next process-create event arrives.
func (store *Store) RuntimeCaptureTargets() []ProcessInfo {
	return store.runtimeCaptureTargets(true)
}

func (store *Store) runtimeCaptureTargets(includeDescendants bool) []ProcessInfo {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if !store.proxyEnabled {
		return nil
	}
	agentPrograms := make(map[string]struct{})
	for _, asset := range store.assets {
		if !isAIAgentAsset(asset) {
			continue
		}
		for _, candidate := range []string{asset.Executable, asset.BinaryPath, asset.InstallPath} {
			if program := processProgramPath(strings.TrimSpace(candidate)); program != "" {
				agentPrograms[proxypolicy.CanonicalProcessPath(program)] = struct{}{}
			}
		}
	}
	seenPID := make(map[int]struct{})
	result := make([]ProcessInfo, 0)
	rootProcesses := make(map[int]ProcessInfo)
	for _, process := range flattenCurrentProcesses(store.currentProcesses) {
		if process.PID <= 0 ||
			ProcessTreeContainsAgenticGuard(process) ||
			!store.processProxyEnabledLocked(process) {
			continue
		}
		belongsToAgent := false
		selectedAncestor := false
		for index, candidate := range append([]ProcessInfo{process}, process.Ancestors...) {
			program := proxypolicy.CanonicalProcessPath(processProgramPath(candidate.Executable))
			if _, ok := agentPrograms[program]; ok {
				belongsToAgent = true
				selectedAncestor = index > 0
				if index == 0 {
					rootProcesses[process.PID] = process
				}
				break
			}
		}
		if !belongsToAgent && store.gatewayAgentProcessSelectedLocked(process) {
			belongsToAgent = true
			rootProcesses[process.PID] = process
		}
		if !belongsToAgent || (!includeDescendants && selectedAncestor) {
			continue
		}
		if _, exists := seenPID[process.PID]; exists {
			continue
		}
		seenPID[process.PID] = struct{}{}
		result = append(result, process)
	}
	if includeDescendants && len(rootProcesses) > 0 {
		// The inventory snapshot can be older than the runtime collection window.
		// Reconcile live descendants from /proc at collection start so a short
		// helper that already exists is targeted without a 15/30-second asset
		// refresh. This stays a userspace tracepoint design and only scans the
		// selected AI Agent trees.
		for _, process := range liveProcessDescendants(rootProcesses) {
			if _, exists := seenPID[process.PID]; exists ||
				ProcessTreeContainsAgenticGuard(process) ||
				!store.processProxyEnabledLocked(process) {
				continue
			}
			seenPID[process.PID] = struct{}{}
			result = append(result, process)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].PID != result[j].PID {
			return result[i].PID < result[j].PID
		}
		return result[i].Executable < result[j].Executable
	})
	return result
}

func isAIAgentAsset(asset AssetSummary) bool {
	assetClass := strings.ToLower(strings.TrimSpace(asset.AssetClass))
	if assetClass != "" {
		return assetClass == "agent"
	}
	switch strings.ToLower(strings.TrimSpace(asset.Category)) {
	case "desktop_assistant", "cli_agent", "browser_agent", "a2a_agent":
		return true
	default:
		return false
	}
}

func isDefaultProtectedAIAsset(asset AssetSummary) bool {
	if isAIAgentAsset(asset) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(asset.AssetClass), "ai_application") {
		return true
	}
	// Browsers are shared software rather than Agent processes, but they are
	// first-class AI entry points. Confirmed manageable browsers default to an
	// actual MITM attempt; an explicit user policy override remains authoritative
	// for the resulting protection decision.
	category := strings.ToLower(strings.Join([]string{
		asset.Category, asset.AssetClass, asset.Name, asset.DisplayName,
	}, " "))
	return asset.ProxyManageable && !strings.EqualFold(asset.Confidence, "ghost") &&
		(strings.Contains(category, "browser") ||
			strings.Contains(category, "safari") ||
			strings.Contains(category, "chrome") ||
			strings.Contains(category, "firefox") ||
			strings.Contains(category, "microsoft edge") ||
			strings.Contains(category, "brave"))
}

// ObservedPrograms returns every observed program with a readable image path,
// deduplicated by policy and sorted. Windows uses it when the operator wants the
// firewall fence to cover all dynamically discovered applications rather than
// only the policy-enabled ones: the fence then acts as the redirect/selector and
// the guard policy still decides gateway versus direct for every flow.
func (store *Store) ObservedPrograms() []ProcessInfo {
	store.mu.RLock()
	defer store.mu.RUnlock()
	programs := store.runningProgramsLocked()
	seen := make(map[string]struct{}, len(programs))
	result := make([]ProcessInfo, 0, len(programs))
	for _, process := range programs {
		if strings.TrimSpace(process.Executable) == "" {
			continue
		}
		policyID := processPolicyID(process)
		if _, duplicate := seen[policyID]; duplicate {
			continue
		}
		seen[policyID] = struct{}{}
		result = append(result, process)
	}
	sort.Slice(result, func(left, right int) bool {
		return strings.ToLower(result[left].Executable) < strings.ToLower(result[right].Executable)
	})
	return result
}

// ConfigureProcessPolicy sets the startup defaults used when a PF-observed
// program has no explicit override from the UI.
func (store *Store) ConfigureProcessPolicy(paths, names []string, bypassUnmatched bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.processPaths = append([]string(nil), paths...)
	store.processNames = append([]string(nil), names...)
	store.bypassUnmatched = bypassUnmatched
}

func (store *Store) AttachSQLite(database *SQLiteDB) error {
	if database == nil {
		return nil
	}
	if err := database.RecoverInterruptedSessions(); err != nil {
		return err
	}
	policies, err := database.LoadProcessPolicies()
	if err != nil {
		return err
	}
	domainPolicies, err := database.LoadDomainPolicies()
	if err != nil {
		return err
	}
	externalAccessLocal, hasExternalAccessLocal, err := database.LoadExternalAccessPolicy()
	if err != nil {
		return err
	}
	externalAccessSource, externalAccessRevision, hasExternalAccessOrigin, err := database.LoadExternalAccessPolicyOrigin()
	if err != nil {
		return err
	}
	lastSeen, err := database.loadProgramLastSeen()
	if err != nil {
		return err
	}
	observations, err := database.LoadProcessObservations()
	if err != nil {
		return err
	}
	sessions, err := database.LoadSessions(maxRetainedSessions)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if clearLegacyDomainOnlyAIClassification(session) {
			if err := database.SaveSession(session); err != nil {
				return err
			}
		}
	}
	assets, assetLastScan, err := database.LoadAssets()
	if err != nil {
		return err
	}
	assetCoverage, assetReview, err := database.LoadAssetReport()
	if err != nil {
		return err
	}
	proxyEnabled, hasProxyEnabled, err := database.LoadProxyEnabled()
	if err != nil {
		return err
	}
	quicDowngradeEnabled, hasQUICDowngradeEnabled, err :=
		database.LoadQUICDowngradeEnabled()
	if err != nil {
		return err
	}
	learnedFlows, err := database.LoadLearnedFlowTargets(10000)
	if err != nil {
		return err
	}
	nonAIBypassLocal, _, err := database.LoadNonAIBypassRules()
	if err != nil {
		return err
	}

	store.mu.Lock()
	store.persistence = database
	store.sessionPersistence = newSessionPersistenceQueue(
		database.SaveSession,
		store.recordStorageError,
		defaultSessionPersistenceInterval,
		database.SaveSessions,
	)
	store.learnedFlows = make(map[string]learnedFlowEntry, len(learnedFlows))
	store.nonAIBypassLocal = append(
		store.nonAIBypassLocal[:0], nonAIBypassLocal...,
	)
	for _, entry := range learnedFlows {
		store.learnedFlows[learnedFlowKey(entry.Target.Host, entry.Target.TargetIP, entry.Target.Port)] = learnedFlowEntry{
			target: entry.Target, lastHit: entry.LastHit,
		}
	}
	store.processOverrides = policies
	store.domainOverrides = domainPolicies
	if hasExternalAccessLocal {
		store.externalAccessLocal = &externalAccessLocal
		if hasExternalAccessOrigin {
			store.externalAccessSource = externalAccessSource
			store.externalAccessRevision = externalAccessRevision
		} else {
			store.externalAccessSource = "local"
		}
	}
	store.observations = observations
	store.programScan.lastSeen = lastSeen
	store.sessions = make(map[string]*Session, len(sessions))
	for _, session := range sessions {
		store.sessions[session.ID] = session
	}
	store.total = uint64(len(sessions))
	store.assets = make(map[string]AssetSummary, len(assets))
	removedLegacyNetworkAssets := false
	for _, asset := range assets {
		if isTerminalNetworkAsset(asset) && !isCurrentNetworkAsset(asset) {
			removedLegacyNetworkAssets = true
			continue
		}
		store.decorateAssetLocked(&asset)
		store.assets[asset.ID] = asset
	}
	store.assetLastScan = assetLastScan
	store.assetCoverage = assetCoverage
	store.assetReviewQueue = assetReview
	if hasProxyEnabled {
		store.proxyEnabled = proxyEnabled
	}
	if hasQUICDowngradeEnabled {
		store.quicDowngradeEnabled = quicDowngradeEnabled
	}
	skillCount := store.skillScan.Total
	store.mu.Unlock()
	if removedLegacyNetworkAssets {
		store.recordStorageError(database.ReplaceAssets(assetsSnapshot(store), assetLastScan))
	}
	if database != nil && database.analytics != nil {
		store.recordStorageError(database.analytics.RefreshAssets(store.Assets(), skillCount, assetLastScan))
	}
	return nil
}

// clearLegacyDomainOnlyAIClassification repairs sessions written by releases
// that treated a Provider domain or generic API path as confirmed AI evidence.
// Sessions containing any protocol/body evidence are retained as-is.
func clearLegacyDomainOnlyAIClassification(session *Session) bool {
	if session == nil ||
		!strings.EqualFold(strings.TrimSpace(session.TrafficClass), "ai") ||
		!strings.EqualFold(strings.TrimSpace(session.ClassificationConfidence), "confirmed") {
		return false
	}
	legacyDomainOrPathEvidence := false
	for _, evidence := range session.ClassificationEvidence {
		evidence = strings.TrimSpace(evidence)
		switch {
		case evidence == "AI provider host",
			evidence == "AI generation RPC path",
			strings.HasPrefix(evidence, "AI protocol path "),
			strings.HasPrefix(evidence, "AI semantic "):
			legacyDomainOrPathEvidence = true
		default:
			// Any schema, message-role, RPC-method or stream-reconstruction
			// evidence proves that the old verdict had actual content support.
			return false
		}
	}
	if !legacyDomainOrPathEvidence {
		return false
	}
	session.TrafficClass = "non_ai"
	session.ClassificationConfidence = "confirmed"
	session.ClassificationReason = "legacy domain/path-only AI classification cleared"
	session.ClassificationEvidence = nil
	session.AIContent = nil
	return true
}

func assetsSnapshot(store *Store) []AssetSummary {
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]AssetSummary, 0, len(store.assets))
	for _, asset := range store.assets {
		snapshot := cloneAssetSummary(asset)
		store.decorateAssetLocked(&snapshot)
		result = append(result, snapshot)
	}
	return result
}

// cloneAssetSummary detaches every mutable field before an asset leaves the
// store lock. Enrichment and publishing may read the returned catalog while
// network classification updates an existing asset's Details map in place.
// Sharing that map produced a fatal concurrent map read/write during an asset
// publish, so snapshots must own their collections rather than copying only
// the top-level struct.
func cloneAssetSummary(asset AssetSummary) AssetSummary {
	clone := asset
	clone.Capabilities = append([]string(nil), asset.Capabilities...)
	clone.Evidence = append([]string(nil), asset.Evidence...)
	clone.EvidenceDetails = append([]AssetEvidence(nil), asset.EvidenceDetails...)
	clone.ObservedDomains = append([]string(nil), asset.ObservedDomains...)
	clone.SkillNames = append([]string(nil), asset.SkillNames...)
	if asset.Details != nil {
		clone.Details = make(map[string]string, len(asset.Details))
		for key, value := range asset.Details {
			clone.Details[key] = value
		}
	}
	if asset.Risk != nil {
		risk := *asset.Risk
		risk.Factors = append([]string(nil), asset.Risk.Factors...)
		risk.EnvNames = append([]string(nil), asset.Risk.EnvNames...)
		risk.HeaderNames = append([]string(nil), asset.Risk.HeaderNames...)
		risk.AuditSignals = append([]string(nil), asset.Risk.AuditSignals...)
		clone.Risk = &risk
	}
	if asset.DomainObservations != nil {
		clone.DomainObservations = make([]DomainObservation, len(asset.DomainObservations))
		for index, observation := range asset.DomainObservations {
			clone.DomainObservations[index] = observation
			clone.DomainObservations[index].Sources = append([]string(nil), observation.Sources...)
		}
	}
	if asset.Skills != nil {
		clone.Skills = make([]AssetSkill, len(asset.Skills))
		for index, skill := range asset.Skills {
			clone.Skills[index] = skill
			clone.Skills[index].Tools = append([]string(nil), skill.Tools...)
			// Files are immutable metadata and can be very numerous after a
			// full inventory. Copying that catalog for every one-second live
			// publish check dominates Guard CPU without protecting any field
			// that is updated in place.
			clone.Skills[index].Files = skill.Files
		}
	}
	if asset.LocalSessions != nil {
		clone.LocalSessions = make([]AssetLocalSession, len(asset.LocalSessions))
		for index, session := range asset.LocalSessions {
			clone.LocalSessions[index] = session
			clone.LocalSessions[index].Content = cloneAIStructure(session.Content)
		}
	}
	return clone
}

func (store *Store) Assets() []AssetSummary {
	return assetsSnapshot(store)
}

// EnrichAssetsWithNetworkEvidence adds locally observed destination metadata
// to a discovered asset catalog. Guard sessions cover both proxied and direct
// browser traffic, so the platform can offer domains before they ever reach
// the gateway. The function is deterministic for a given session snapshot and
// safe to call on every inventory refresh.
func (store *Store) EnrichAssetsWithNetworkEvidence(assets []AssetSummary) []AssetSummary {
	if len(assets) == 0 {
		return assets
	}
	store.mu.RLock()
	sessions := make([]Session, 0, len(store.sessions))
	for _, session := range store.sessions {
		sessions = append(sessions, *session)
	}
	store.mu.RUnlock()
	return enrichAssetsWithNetworkEvidence(assets, sessions)
}

func enrichAssetsWithNetworkEvidence(assets []AssetSummary, sessions []Session) []AssetSummary {
	type networkEvidence struct {
		domains      map[string]struct{}
		observations map[string]*DomainObservation
		requests     int
		bytes        int64
		lastSeen     time.Time
		loopback     map[string]time.Time
	}
	evidenceByAsset := make(map[int]*networkEvidence)
	for _, session := range sessions {
		host := observedDestinationHost(session.Host)
		if host == "" && session.Destination != "" {
			host = observedDestinationHost(session.Destination)
		}
		rawHost := normalizedDestinationHost(session.Host)
		if rawHost == "" {
			rawHost = normalizedDestinationHost(session.Destination)
		}
		isLoopback := host == "" && rawHost != "" && localLoopbackDestination(rawHost)
		if host == "" && !isLoopback {
			continue
		}
		// Assign each network session to at most one asset. Sharing one
		// application-family aggregate across every asset in the bundle
		// double-counts the same traffic throughout the inventory.
		assetIndex := networkEvidenceAssetIndex(assets, session.Process, host)
		if assetIndex < 0 {
			continue
		}
		evidence := evidenceByAsset[assetIndex]
		if evidence == nil {
			evidence = &networkEvidence{
				domains:      make(map[string]struct{}),
				observations: make(map[string]*DomainObservation),
				loopback:     make(map[string]time.Time),
			}
			evidenceByAsset[assetIndex] = evidence
		}
		if isLoopback {
			if session.UpdatedAt.After(evidence.loopback[rawHost]) {
				evidence.loopback[rawHost] = session.UpdatedAt
			}
			if session.UpdatedAt.After(evidence.lastSeen) {
				evidence.lastSeen = session.UpdatedAt
			}
			continue
		}
		evidence.domains[host] = struct{}{}
		observation := evidence.observations[host]
		if observation == nil {
			observation = &DomainObservation{Host: host}
			evidence.observations[host] = observation
		}
		if !session.StartedAt.IsZero() && (observation.FirstSeen.IsZero() || session.StartedAt.Before(observation.FirstSeen)) {
			observation.FirstSeen = session.StartedAt
		}
		if session.UpdatedAt.After(observation.LastSeen) {
			observation.LastSeen = session.UpdatedAt
		}
		if !containsString(observation.Sources, "guard_session") {
			observation.Sources = append(observation.Sources, "guard_session")
		}
		observation.RequestCount++
		evidence.requests++
		evidence.bytes += session.RequestBytes + session.ResponseBytes
		if session.UpdatedAt.After(evidence.lastSeen) {
			evidence.lastSeen = session.UpdatedAt
		}
	}
	result := make([]AssetSummary, len(assets))
	for index, asset := range assets {
		result[index] = asset
		evidence := evidenceByAsset[index]
		if target, networkService := networkServiceAssetTarget(asset); networkService {
			// A network service asset represents one destination. Local
			// observations must not inherit unrelated domains or bytes from an
			// observed host application; existing catalog totals are already
			// scoped to this destination and remain authoritative.
			result[index].ObservedDomains = []string{target}
			observations := make(map[string]DomainObservation)
			for _, existing := range asset.DomainObservations {
				if observedDestinationHost(existing.Host) == target {
					existing.Sources = append([]string(nil), existing.Sources...)
					observations[target] = existing
				}
			}
			if evidence != nil {
				mergeNetworkObservation(observations, target, evidence.observations[target])
				if result[index].NetworkRequests == 0 {
					result[index].NetworkRequests = evidence.requests
				}
				if result[index].NetworkBytes == 0 {
					result[index].NetworkBytes = evidence.bytes
				}
				if evidence.lastSeen.After(result[index].LastNetworkAt) {
					result[index].LastNetworkAt = evidence.lastSeen
				}
			}
			result[index].DomainObservations = sortedDomainObservationValues(observations)
			continue
		}
		if evidence == nil {
			continue
		}
		if len(evidence.loopback) > 0 {
			hosts := make([]string, 0, len(evidence.loopback))
			for host := range evidence.loopback {
				hosts = append(hosts, host)
			}
			sort.Strings(hosts)
			appName := firstNonEmptyAssetValue(
				asset.ProcessName, asset.DisplayName, asset.Name,
			)
			result[index].EvidenceDetails = mergeAssetEvidence(
				result[index].EvidenceDetails,
				AssetEvidence{
					Channel: "local_transport", Source: "loopback_ai_session",
					Path: strings.Join(hosts, ", "),
					Proof: fmt.Sprintf(
						"本地回环调用：%s；调用应用：%s；本地回环证据归属到实际应用，不作为独立远端 AI 资产",
						strings.Join(hosts, ", "), appName,
					),
					Confidence: "confirmed",
				},
			)
		}
		domains := make(map[string]struct{}, len(asset.ObservedDomains)+len(evidence.domains))
		for _, domain := range asset.ObservedDomains {
			if domain != "" {
				domains[domain] = struct{}{}
			}
		}
		for domain := range evidence.domains {
			domains[domain] = struct{}{}
		}
		result[index].ObservedDomains = sortedStringSet(domains)

		observations := make(map[string]DomainObservation, len(asset.DomainObservations)+len(evidence.observations))
		for _, observation := range asset.DomainObservations {
			observations[observation.Host] = observation
		}
		for host, observation := range evidence.observations {
			mergeNetworkObservation(observations, host, observation)
		}
		result[index].DomainObservations = sortedDomainObservationValues(observations)
		result[index].NetworkRequests = evidence.requests
		result[index].NetworkBytes = evidence.bytes
		result[index].LastNetworkAt = evidence.lastSeen
	}
	return result
}

func mergeNetworkObservation(
	observations map[string]DomainObservation,
	host string,
	observation *DomainObservation,
) {
	if observation == nil {
		return
	}
	existing := observations[host]
	merged := *observation
	merged.Sources = append([]string(nil), observation.Sources...)
	if !existing.FirstSeen.IsZero() && (merged.FirstSeen.IsZero() || existing.FirstSeen.Before(merged.FirstSeen)) {
		merged.FirstSeen = existing.FirstSeen
	}
	if existing.LastSeen.After(merged.LastSeen) {
		merged.LastSeen = existing.LastSeen
	}
	for _, source := range existing.Sources {
		if source != "guard_session" && !containsString(merged.Sources, source) {
			merged.Sources = append(merged.Sources, source)
		}
	}
	if existing.RequestCount > merged.RequestCount && !containsString(existing.Sources, "guard_session") {
		merged.RequestCount = existing.RequestCount
	}
	observations[host] = merged
}

func networkServiceAssetTarget(asset AssetSummary) (string, bool) {
	if asset.Source != "network" && asset.AssetType != "network_session" &&
		asset.AssetClass != "network_service" && asset.Category != "ai_service" {
		return "", false
	}
	for _, candidate := range []string{
		asset.Details["host"],
		strings.TrimPrefix(asset.Identity, "network-ai|"),
		asset.Name,
		asset.DisplayName,
	} {
		if host := observedDestinationHost(candidate); host != "" {
			return host, true
		}
	}
	return "", false
}

func processNetworkAsset(asset AssetSummary) bool {
	executable := strings.TrimSpace(firstNonEmptyValue(asset.Executable, asset.BinaryPath))
	if executable == "" || asset.Source == "network" ||
		asset.AssetType == "network_session" || asset.AssetType == "config" ||
		asset.Category == "mcp_server" || asset.AssetClass == "network_service" {
		return false
	}
	kind := classifyAnalyticsAsset(asset)
	return kind != "mcp" && kind != "service" && kind != "skill"
}

func exactNetworkEvidenceAsset(asset AssetSummary) bool {
	if processNetworkAsset(asset) {
		return true
	}
	executable := strings.TrimSpace(firstNonEmptyValue(asset.Executable, asset.BinaryPath))
	return executable != "" && asset.AssetType == "config" &&
		classifyAnalyticsAsset(asset) == "mcp"
}

func networkEvidenceAssetIndex(assets []AssetSummary, process ProcessInfo, host string) int {
	for index, asset := range assets {
		if target, ok := networkServiceAssetTarget(asset); ok && target == host {
			return index
		}
	}
	exactAssets := make([]int, 0, len(assets))
	familyAssets := make([]int, 0, len(assets))
	for index, asset := range assets {
		if processNetworkAsset(asset) {
			exactAssets = append(exactAssets, index)
			familyAssets = append(familyAssets, index)
		} else if exactNetworkEvidenceAsset(asset) {
			// Exact config executables can still own their own sessions, but
			// they never participate in application-bundle family fallback.
			exactAssets = append(exactAssets, index)
		}
	}
	if len(exactAssets) == 0 && len(familyAssets) == 0 {
		return -1
	}
	processChain := append([]ProcessInfo{process}, process.Ancestors...)
	for _, candidate := range processChain {
		executable := normalizeNetworkEvidencePath(candidate.Executable)
		if executable == "" {
			continue
		}
		// Exact executable ownership is unambiguous and is checked before any
		// application-bundle fallback. This keeps ChatGPT Desktop and the
		// Codex CLI nested under the same .app on their own rows.
		for _, index := range exactAssets {
			assetExecutable := normalizeNetworkEvidencePath(
				firstNonEmptyValue(assets[index].Executable, assets[index].BinaryPath),
			)
			if assetExecutable == executable {
				return index
			}
		}
		program := normalizeNetworkEvidencePath(processProgramPath(candidate.Executable))
		bestIndex, bestPrefix, bestRank := -1, -1, -1
		for _, index := range familyAssets {
			assetExecutable := firstNonEmptyValue(assets[index].Executable, assets[index].BinaryPath)
			if program == "" ||
				normalizeNetworkEvidencePath(processProgramPath(assetExecutable)) != program {
				continue
			}
			prefix := sharedNetworkEvidencePathPrefix(executable, normalizeNetworkEvidencePath(assetExecutable))
			rank := processAssetOwnerRank(assets[index])
			if prefix > bestPrefix ||
				(prefix == bestPrefix && rank > bestRank) ||
				(prefix == bestPrefix && rank == bestRank &&
					(bestIndex < 0 || assets[index].ID < assets[bestIndex].ID)) {
				bestIndex, bestPrefix, bestRank = index, prefix, rank
			}
		}
		if bestIndex >= 0 {
			return bestIndex
		}
	}
	// Trusted bridge sessions may carry the routed application's signing
	// identity without a corresponding local socket owner.
	if strings.TrimSpace(process.Executable) != "" {
		appID := strings.ToLower(strings.TrimSpace(process.AppID))
		if appID != "" {
			bestIndex, bestRank := -1, -1
			for _, index := range familyAssets {
				if strings.ToLower(strings.TrimSpace(assets[index].AppID)) != appID {
					continue
				}
				rank := processAssetOwnerRank(assets[index])
				if rank > bestRank || (rank == bestRank &&
					(bestIndex < 0 || assets[index].ID < assets[bestIndex].ID)) {
					bestIndex, bestRank = index, rank
				}
			}
			if bestIndex >= 0 {
				return bestIndex
			}
		}
	}
	return -1
}

func normalizeNetworkEvidencePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(value))
}

func sharedNetworkEvidencePathPrefix(left, right string) int {
	limit := min(len(left), len(right))
	index := 0
	for index < limit && left[index] == right[index] {
		index++
	}
	return index
}

func processAssetOwnerRank(asset AssetSummary) int {
	category := strings.ToLower(strings.TrimSpace(asset.Category))
	assetType := strings.ToLower(strings.TrimSpace(asset.AssetType))
	if category == "desktop_app" || category == "ai_application" ||
		assetType == "desktop_app" || assetType == "ai_application" {
		return 3
	}
	if assetType == "process" {
		return 2
	}
	return 1
}

func observedDestinationHost(value string) string {
	value = normalizedDestinationHost(value)
	if value == "" || net.ParseIP(value) != nil || value == "localhost" || strings.HasSuffix(value, ".localhost") {
		return ""
	}
	return value
}

func normalizedDestinationHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.Trim(value, "[]"), ".")
	return value
}

func localLoopbackDestination(value string) bool {
	host := normalizedDestinationHost(value)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func sortedStringSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func sortedDomainObservationValues(values map[string]DomainObservation) []DomainObservation {
	result := make([]DomainObservation, 0, len(values))
	for _, item := range values {
		if item.Host == "" {
			continue
		}
		item.Sources = append([]string(nil), item.Sources...)
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if !result[i].LastSeen.Equal(result[j].LastSeen) {
			return result[i].LastSeen.After(result[j].LastSeen)
		}
		return result[i].Host < result[j].Host
	})
	return result
}

func (store *Store) AssetScanTime() time.Time {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.assetLastScan
}

func (store *Store) Close() error {
	store.mu.Lock()
	database := store.persistence
	sessionPersistence := store.sessionPersistence
	store.persistence = nil
	store.sessionPersistence = nil
	store.mu.Unlock()
	sessionPersistence.Close()
	if database != nil {
		return database.Close()
	}
	return nil
}

func (store *Store) persistSession(session *Session) {
	if store == nil || session == nil {
		return
	}
	store.mu.RLock()
	queue := store.sessionPersistence
	database := store.persistence
	if queue != nil && queue.enqueue(session) {
		store.mu.RUnlock()
		return
	}
	store.mu.RUnlock()
	if database != nil {
		store.recordStorageError(database.SaveSession(session))
	}
}

func (store *Store) flushSessionPersistence() {
	if store == nil {
		return
	}
	store.mu.RLock()
	queue := store.sessionPersistence
	store.mu.RUnlock()
	queue.TryFlush()
}

func (store *Store) flushSessionPersistenceNow() {
	if store == nil {
		return
	}
	store.mu.RLock()
	queue := store.sessionPersistence
	store.mu.RUnlock()
	queue.TryFlushNow()
}

func (store *Store) dropSessionPersistence(ids []string) {
	if store == nil || len(ids) == 0 {
		return
	}
	store.mu.RLock()
	queue := store.sessionPersistence
	store.mu.RUnlock()
	queue.DropSessions(ids)
}

func (store *Store) StoragePath() string {
	if store == nil {
		return ""
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.persistence == nil {
		return ""
	}
	return store.persistence.Path()
}

// ProcessProxyEnabled returns whether the current program policy routes a
// process through the gateway.
func (store *Store) ProcessProxyEnabled(process ProcessInfo) bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.processProxyEnabledLocked(process)
}

// ProcessMatchesPolicyID reports whether a process or one of its policy
// ancestors belongs to the opaque program policy ID.
func ProcessMatchesPolicyID(policyID string, process ProcessInfo) bool {
	candidates := append([]ProcessInfo{process}, process.Ancestors...)
	for _, candidate := range candidates {
		if processPolicyID(candidate) == policyID {
			return true
		}
	}
	return false
}

// ProcessManaged reports whether a process belongs to an explicitly managed
// policy, even when gateway routing is currently disabled.
func (store *Store) ProcessManaged(process ProcessInfo) bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	candidates := append([]ProcessInfo{process}, process.Ancestors...)
	for _, candidate := range candidates {
		if store.processManagedDirectLocked(candidate) {
			return true
		}
	}
	return false
}

func (store *Store) processManagedDirectLocked(process ProcessInfo) bool {
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured {
		_, matched := proxypolicy.ProcessDecision(store.gatewayPolicy, process.Executable, process.Name, process.AppID)
		if matched {
			return true
		}
	}
	id := processPolicyID(process)
	if _, ok := store.processOverrides[id]; ok {
		return true
	}
	for _, prefix := range store.processPaths {
		if prefix != "" && strings.HasPrefix(process.Executable, prefix) {
			return true
		}
	}
	programName := processProgramName(process)
	for _, prefix := range store.processNames {
		if prefix != "" &&
			(strings.HasPrefix(process.Name, prefix) || strings.HasPrefix(programName, prefix)) {
			return true
		}
	}
	return false
}

// SetProcessProxy changes the proxy policy for an observed program. The
// policy ID is the opaque value exposed in ProcessSummary.PolicyID.
func (store *Store) SetProcessProxy(policyID string, enabled bool) error {
	decoded, err := base64.RawURLEncoding.DecodeString(policyID)
	if err != nil || !strings.HasPrefix(string(decoded), "program:") || len(decoded) <= len("program:") {
		return errors.New("invalid process policy ID")
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if err := database.SaveProcessPolicy(policyID, enabled); err != nil {
			store.recordStorageError(err)
			return err
		}
	}
	store.mu.Lock()
	store.processOverrides[policyID] = enabled
	store.mu.Unlock()
	return nil
}

func (store *Store) processProxyEnabledLocked(process ProcessInfo) bool {
	// AgenticGuard's own processes and their descendants are a hard direct
	// boundary. Central policy and an individual UI override must not be able to
	// route guard, the desktop app, or their helpers back into Guard.
	if ProcessTreeContainsAgenticGuard(process) {
		return false
	}
	// Confirmed browsers are AI entry points even though they are not Agent
	// processes. Explicit UI overrides still win; otherwise the protected asset
	// path below applies to Chrome, Safari and their networking helpers.
	for _, candidate := range append([]ProcessInfo{process}, process.Ancestors...) {
		if enabled, ok := store.processOverrides[processPolicyID(candidate)]; ok {
			return enabled
		}
	}
	if !store.processBelongsToAIAgentAssetLocked(process) {
		return false
	}
	// Walk from the process itself toward the desktop root. The nearest process
	// with an explicit or policy decision wins, so selecting an App covers
	// helpers such as Codex/codex.exe while an explicit child override remains
	// authoritative.
	if enabled, decided := store.processProxyDecisionLocked(process); decided {
		return enabled
	}
	for _, ancestor := range process.Ancestors {
		if enabled, decided := store.processProxyDecisionLocked(ancestor); decided {
			return enabled
		}
	}
	// Recognized AI Agents are audited by default. Explicit UI or gateway
	// decisions above can still opt an agent out.
	return true
}

func (store *Store) processBelongsToAIAgentAssetLocked(process ProcessInfo) bool {
	for _, candidate := range append([]ProcessInfo{process}, process.Ancestors...) {
		path := proxypolicy.CanonicalProcessPath(processProgramPath(candidate.Executable))
		if path == "" {
			continue
		}
		for agentPath := range store.protectedProgramPaths {
			if path == agentPath || strings.HasPrefix(path, agentPath+"/") ||
				strings.HasPrefix(agentPath, path+"/") {
				return true
			}
		}
	}
	return store.gatewayAgentProcessSelectedLocked(process)
}

func (store *Store) gatewayAgentProcessSelectedLocked(process ProcessInfo) bool {
	if store.gatewayPolicy == nil || !store.gatewayPolicy.Configured {
		return false
	}
	for _, candidate := range append([]ProcessInfo{process}, process.Ancestors...) {
		for _, rule := range store.gatewayPolicy.Processes {
			if strings.TrimSpace(rule.AgentID) != "" &&
				proxypolicy.ProcessRuleMatches(
					rule, candidate.Executable, candidate.Name, candidate.AppID,
				) {
				return true
			}
		}
	}
	return false
}

func (store *Store) rebuildProtectedProgramPathsLocked() {
	store.protectedProgramPaths = make(map[string]struct{})
	for _, asset := range store.assets {
		if !isDefaultProtectedAIAsset(asset) {
			continue
		}
		for _, candidate := range []string{asset.Executable, asset.BinaryPath, asset.InstallPath} {
			if path := proxypolicy.CanonicalProcessPath(processProgramPath(candidate)); path != "" {
				store.protectedProgramPaths[path] = struct{}{}
			}
		}
	}
}

func (store *Store) processProxyDecisionLocked(process ProcessInfo) (bool, bool) {
	// An explicit toggle from the guard UI always wins. Central policy is only
	// the default for programs the operator has not touched.
	id := processPolicyID(process)
	if enabled, ok := store.processOverrides[id]; ok {
		return enabled, true
	}
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured {
		if enabled, matched := proxypolicy.ProcessDecision(store.gatewayPolicy, process.Executable, process.Name, process.AppID); matched {
			return enabled, true
		}
	}
	if len(store.processPaths) == 0 && len(store.processNames) == 0 {
		return false, false
	}
	for _, prefix := range store.processPaths {
		if prefix != "" && strings.HasPrefix(process.Executable, prefix) {
			return true, true
		}
	}
	programName := processProgramName(process)
	for _, prefix := range store.processNames {
		if prefix != "" &&
			(strings.HasPrefix(process.Name, prefix) || strings.HasPrefix(programName, prefix)) {
			return true, true
		}
	}
	return false, false
}

// ApplyGatewayPolicy atomically replaces the gateway-managed proxy policy.
// When central policy is disabled, guard-local process and domain overrides
// become effective again.
func (store *Store) ApplyGatewayPolicy(policy proxypolicy.Policy) {
	var managedExternal proxypolicy.ExternalAccessPolicy
	var releasedExternal proxypolicy.ExternalAccessPolicy
	managedExternalReady := false
	releaseOverride := policy.Configured && !policy.ExternalAccess.ForceOverride
	var storageErr error
	if policy.Configured {
		var err error
		managedExternal, err = proxypolicy.NormalizeExternalAccess(policy.ExternalAccess, time.Now().UTC())
		if err == nil && managedExternal.ForceOverride {
			managedExternalReady = true
			if encoded, encodeErr := json.Marshal(managedExternal); encodeErr == nil {
				store.mu.RLock()
				database := store.persistence
				store.mu.RUnlock()
				if database != nil {
					storageErr = database.SaveExternalAccessPolicy(encoded, managedExternal.UpdatedAt)
					if storageErr == nil {
						storageErr = database.SaveExternalAccessPolicyOrigin("platform", policy.Revision)
					}
				}
			}
		} else if err == nil {
			releasedExternal = managedExternal
		}
	}
	store.mu.Lock()
	if !policy.Configured && len(policy.LearnedTrafficTargets) == 0 &&
		len(policy.ProcessProofRules) == 0 {
		store.gatewayPolicy = nil
		store.mu.Unlock()
		return
	}
	copied := policy
	copied.Domains = append([]proxypolicy.DomainRule(nil), policy.Domains...)
	copied.Processes = append([]proxypolicy.ProcessRule(nil), policy.Processes...)
	copied.PrivateNetworks = append([]string(nil), policy.PrivateNetworks...)
	copied.Assets = append([]proxypolicy.AssetRule(nil), policy.Assets...)
	copied.ExternalAccess = policy.ExternalAccess
	if managedExternalReady {
		copied.ExternalAccess = managedExternal
	}
	copied.ExternalAccess.Rules = append(
		[]proxypolicy.ExternalAccessRule(nil), policy.ExternalAccess.Rules...,
	)
	copied.LearnedTrafficTargets = append(
		[]proxypolicy.LearnedTrafficTarget(nil),
		policy.LearnedTrafficTargets...,
	)
	for index := range copied.Assets {
		copied.Assets[index].ProcessPaths = append([]string(nil), policy.Assets[index].ProcessPaths...)
		copied.Assets[index].ProcessNames = append([]string(nil), policy.Assets[index].ProcessNames...)
		copied.Assets[index].AppIDs = append([]string(nil), policy.Assets[index].AppIDs...)
		copied.Assets[index].Hosts = append([]string(nil), policy.Assets[index].Hosts...)
		copied.Assets[index].Networks = append([]string(nil), policy.Assets[index].Networks...)
		copied.Assets[index].Ports = append([]int(nil), policy.Assets[index].Ports...)
	}
	store.gatewayPolicy = &copied
	releasedOverride := false
	if managedExternalReady {
		// Central policy is authoritative while managed. Persist the same
		// canonical copy so an offline restart continues using the last
		// platform decision from SQLite.
		store.externalAccessLocal = &copied.ExternalAccess
		store.externalAccessSource = "platform"
		store.externalAccessRevision = policy.Revision
	} else if releaseOverride && store.externalAccessLocal != nil &&
		(store.externalAccessSource == "platform" || store.externalAccessLocal.ForceOverride) {
		// Turning off platform override hands the last applied policy back to
		// the terminal. Its configuration is kept unchanged and becomes local.
		released := releasedExternal
		store.externalAccessLocal = &released
		store.externalAccessSource = "local"
		store.externalAccessRevision = ""
		releasedOverride = true
	}
	store.refreshExternalAccessDecisionsLocked()
	store.syncLearnedTrafficTargetsLocked(copied.LearnedTrafficTargets, time.Now().UTC())
	store.mu.Unlock()
	if releasedOverride && storageErr == nil {
		store.mu.RLock()
		database := store.persistence
		store.mu.RUnlock()
		if database != nil {
			encoded, encodeErr := json.Marshal(releasedExternal)
			if encodeErr != nil {
				storageErr = encodeErr
			} else {
				storageErr = database.SaveExternalAccessPolicy(encoded, releasedExternal.UpdatedAt)
				if storageErr == nil {
					storageErr = database.SaveExternalAccessPolicyOrigin("local", "")
				}
			}
		}
	}
	store.recordStorageError(storageErr)
}

func (store *Store) SetNetworkIntercept(snapshot NetworkInterceptSnapshot) {
	if store == nil {
		return
	}
	snapshot.UpdatedAt = time.Now().UTC()
	store.mu.Lock()
	store.networkIntercept = snapshot
	store.mu.Unlock()
}

func (store *Store) NetworkInterceptStatus() NetworkInterceptSnapshot {
	if store == nil {
		return NetworkInterceptSnapshot{}
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.networkIntercept
}

func (store *Store) SetLocalMITMHealth(snapshot LocalMITMHealthSnapshot) {
	if store == nil {
		return
	}
	store.mu.Lock()
	store.localMITM = snapshot
	store.mu.Unlock()
}

func (store *Store) LocalMITMHealth() LocalMITMHealthSnapshot {
	if store == nil {
		return LocalMITMHealthSnapshot{}
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.localMITM
}

func (store *Store) SetLocalNonAIBypassRules(
	rules []proxypolicy.NonAIBypassRule,
) ([]proxypolicy.NonAIBypassRule, error) {
	normalized, err := proxypolicy.NormalizeNonAIBypassRules(rules)
	if err != nil {
		return nil, err
	}
	store.mu.Lock()
	store.nonAIBypassLocal = append(store.nonAIBypassLocal[:0], normalized...)
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		if saveErr := database.SaveNonAIBypassRules(normalized); saveErr != nil {
			store.recordStorageError(saveErr)
			return normalized, saveErr
		}
	}
	return normalized, nil
}

func (store *Store) LocalNonAIBypassRules() []proxypolicy.NonAIBypassRule {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return append([]proxypolicy.NonAIBypassRule(nil), store.nonAIBypassLocal...)
}

func (store *Store) NonAIBypassAllowed(
	process ProcessInfo,
	host string,
	port int,
) bool {
	if store == nil {
		return false
	}
	store.mu.RLock()
	local := append([]proxypolicy.NonAIBypassRule(nil), store.nonAIBypassLocal...)
	var managed []proxypolicy.NonAIBypassRule
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured {
		managed = append(
			[]proxypolicy.NonAIBypassRule(nil),
			store.gatewayPolicy.NonAIBypassRules...,
		)
	}
	store.mu.RUnlock()
	for _, rules := range [][]proxypolicy.NonAIBypassRule{managed, local} {
		if proxypolicy.NonAIBypassDecision(
			rules,
			process.AppID,
			process.Executable,
			host,
			port,
		) {
			return true
		}
	}
	return false
}

func (store *Store) GatewayPolicyRevision() string {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.gatewayPolicy == nil {
		return ""
	}
	return store.gatewayPolicy.Revision
}

func (store *Store) GatewayRuntimeCaptureEnabled() bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.gatewayPolicy != nil && store.gatewayPolicy.RuntimeCaptureEnabled
}

func (store *Store) GatewayPrivateNetworks() []string {
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.gatewayPolicy == nil {
		return nil
	}
	return append([]string(nil), store.gatewayPolicy.PrivateNetworks...)
}

func (store *Store) SetReady(ready bool) {
	store.mu.Lock()
	store.ready = ready
	store.mu.Unlock()
}

func (store *Store) SetProxyEnabled(enabled bool) {
	store.mu.Lock()
	store.proxyEnabled = enabled
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.SaveProxyEnabled(enabled))
	}
}

func (store *Store) ProxyEnabled() bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.proxyEnabled
}

func (store *Store) SetQUICDowngradeEnabled(enabled bool) {
	store.mu.Lock()
	store.quicDowngradeEnabled = enabled
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.SaveQUICDowngradeEnabled(enabled))
	}
}

func (store *Store) QUICDowngradeEnabled() bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.quicDowngradeEnabled
}

func (store *Store) ClearClosed() int {
	store.mu.Lock()
	removed := 0
	for id, session := range store.sessions {
		if session.State != "active" {
			delete(store.sessions, id)
			removed++
		}
	}
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		if _, err := database.ClearClosed(); err != nil {
			store.recordStorageError(err)
		}
	}
	return removed
}

func (store *Store) RecordHeartbeat(err error, latency time.Duration) {
	now := time.Now().UTC()
	store.mu.Lock()
	defer store.mu.Unlock()
	store.heartbeat.LastAttempt = now
	store.heartbeat.LatencyMS = latency.Milliseconds()
	if err != nil {
		store.heartbeat.Healthy = false
		store.heartbeat.LastError = err.Error()
		store.heartbeat.ConsecutiveFailures++
		return
	}
	store.heartbeat.Healthy = true
	store.heartbeat.LastSuccess = now
	store.heartbeat.LastError = ""
	store.heartbeat.ConsecutiveFailures = 0
}

func (store *Store) Begin(options BeginOptions) {
	now := time.Now().UTC()
	if options.ID == "" {
		options.ID = now.Format("20060102T150405.000000000")
	}
	if options.Protocol == "" {
		options.Protocol = "tcp"
	}
	classification := Session{
		TrafficClass:             options.TrafficClass,
		ClassificationConfidence: options.ClassificationConfidence,
		ClassificationReason:     options.ClassificationReason,
		ClassificationEvidence:   append([]string(nil), options.ClassificationEvidence...),
	}
	normalizeSessionClassification(&classification)
	session := &Session{
		ID:                       options.ID,
		Mode:                     options.Mode,
		Route:                    options.Route,
		Protocol:                 options.Protocol,
		State:                    "active",
		Source:                   options.Source,
		Destination:              options.Destination,
		GuardEndpoint:            options.GuardEndpoint,
		Process:                  options.Process,
		Method:                   options.Method,
		Host:                     options.Host,
		Path:                     options.Path,
		TrafficClass:             classification.TrafficClass,
		ClassificationConfidence: classification.ClassificationConfidence,
		ClassificationReason:     classification.ClassificationReason,
		ClassificationEvidence:   classification.ClassificationEvidence,
		LocalRoute:               strings.TrimSpace(options.LocalRoute),
		StartedAt:                now,
		UpdatedAt:                now,
	}

	store.mu.Lock()
	store.pruneLocked()
	store.total++
	session.sequence = store.total
	store.sessions[session.ID] = session
	store.mu.Unlock()
	store.persistSession(session)

	// Trusted bridge identities may intentionally have no PID. Resolving their
	// loopback source would replace the trusted application identity.
	hasTrustedIdentity := session.Process.Name != "" || session.Process.Executable != "" ||
		session.Process.AppID != "" || session.Process.TeamID != ""
	if session.Process.PID == 0 && !hasTrustedIdentity && store.resolver != nil && options.Source != "" {
		go store.resolveProcess(session.ID, options.Source)
	}
}

func (store *Store) BeginWithOptions(id string, options BeginOptions) {
	options.ID = id
	store.Begin(options)
}

// SetClassification records the terminal-local routing reason. It is bounded
// evidence only and never contains request payloads or credentials.
func (store *Store) SetClassification(
	id, class, confidence, reason string,
	evidence []string,
	localRoute string,
) {
	if store == nil {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	classification := Session{
		TrafficClass:             strings.TrimSpace(class),
		ClassificationConfidence: strings.TrimSpace(confidence),
		ClassificationReason:     strings.TrimSpace(reason),
		ClassificationEvidence:   append([]string(nil), evidence...),
	}
	normalizeSessionClassification(&classification)
	session.TrafficClass = classification.TrafficClass
	session.ClassificationConfidence = classification.ClassificationConfidence
	session.ClassificationReason = classification.ClassificationReason
	session.ClassificationEvidence = classification.ClassificationEvidence
	if session.TrafficClass != "ai" {
		session.AIContent = nil
	}
	session.LocalRoute = strings.TrimSpace(localRoute)
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	autoProtectPolicyID := ""
	if strings.EqualFold(session.TrafficClass, "ai") &&
		strings.TrimSpace(session.Process.Executable) != "" &&
		!ProcessTreeContainsAgenticGuard(session.Process) {
		policyID := processPolicyID(session.Process)
		if _, explicit := store.processOverrides[policyID]; !explicit &&
			!store.processProxyEnabledLocked(session.Process) {
			autoProtectPolicyID = policyID
		}
	}
	store.mu.Unlock()
	store.persistSession(&copied)
	if autoProtectPolicyID != "" {
		// Confirmed AI traffic is evidence that the observed application uses an
		// AI service. Remember that discovery as an explicit local protection
		// decision so the next launch receives the same audited route without
		// waiting for another manual opt-in. An existing user decision remains
		// authoritative.
		store.recordStorageError(store.SetProcessProxy(autoProtectPolicyID, true))
	}
}

// SetChatSessionID records the provider conversation identity already
// extracted from an AI request. It keeps separate conversations distinct while
// retaining every turn that belongs to the same conversation.
func (store *Store) SetChatSessionID(id, chatSessionID string) {
	if store == nil {
		return
	}
	chatSessionID = cleanPreviewText(chatSessionID, 256)
	if chatSessionID == "" {
		return
	}
	normalizedChatSessionID := canonicalCaptureSessionID(chatSessionID)
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok || !strings.EqualFold(session.TrafficClass, "ai") {
		store.mu.Unlock()
		return
	}
	captureSource := strings.ToLower(strings.TrimSpace(session.CaptureSource))
	if strings.EqualFold(strings.TrimSpace(session.Mode), "local_mitm") {
		captureSource = CaptureSourceMITM
		session.CaptureSource = captureSource
		session.SourceSessionID = canonicalCaptureSessionID(chatSessionID)
	}
	shadowed := make([]string, 0)
	if captureSource == CaptureSourceMITM {
		appID := strings.ToLower(strings.TrimSpace(session.Process.AppID))
		for candidateID, candidate := range store.sessions {
			if candidateID == id || candidate == nil ||
				!strings.EqualFold(candidate.CaptureSource, CaptureSourceLocalHistory) {
				continue
			}
			if canonicalCaptureSessionID(candidate.SourceSessionID) != normalizedChatSessionID {
				continue
			}
			if !preferredMITMAppCompatible(appID, candidate.Process.AppID) {
				continue
			}
			delete(store.sessions, candidateID)
			shadowed = append(shadowed, candidateID)
		}
	}
	session.ChatSessionID = chatSessionID
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	database := store.persistence
	store.mu.Unlock()
	store.dropSessionPersistence(shadowed)
	store.persistSession(&copied)
	if database != nil {
		for _, shadowedID := range shadowed {
			store.recordStorageError(database.DeleteSession(shadowedID))
		}
	}
}

// SetCaptureProvenance records where a normalized AI conversation came from.
// SourceSessionID is the application/provider conversation identity before
// Guard adds its own route or display prefixes.
func (store *Store) SetCaptureProvenance(id, captureSource, sourceSessionID string) bool {
	if store == nil {
		return false
	}
	captureSource = strings.ToLower(strings.TrimSpace(captureSource))
	sourceSessionID = canonicalCaptureSessionID(cleanPreviewText(sourceSessionID, 256))
	if captureSource == "" {
		return false
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return false
	}
	if captureSource == CaptureSourceLocalHistory &&
		store.hasPreferredMITMCaptureLocked(
			session.Process.AppID, sourceSessionID,
		) {
		delete(store.sessions, id)
		database := store.persistence
		store.mu.Unlock()
		store.dropSessionPersistence([]string{id})
		if database != nil {
			store.recordStorageError(database.DeleteSession(id))
		}
		return false
	}
	if session.CaptureSource == captureSource &&
		session.SourceSessionID == sourceSessionID {
		store.mu.Unlock()
		return true
	}
	session.CaptureSource = captureSource
	session.SourceSessionID = sourceSessionID
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
	return true
}

func (store *Store) SetConversationMetadata(id, title, workspace string) {
	if store == nil {
		return
	}
	title = cleanPreviewText(title, 256)
	workspace = cleanPreviewText(workspace, 1024)
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	if session.ConversationTitle == title && session.Workspace == workspace {
		store.mu.Unlock()
		return
	}
	session.ConversationTitle = title
	session.Workspace = workspace
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

// BackfillLocalConversationMetadata upgrades rows written before capture
// provenance and readable local metadata were unified into the sessions table.
// The already-validated message content is left untouched.
func (store *Store) BackfillLocalConversationMetadata(
	id, sourceSessionID, title, workspace string,
) bool {
	if store == nil {
		return false
	}
	sourceSessionID = canonicalCaptureSessionID(sourceSessionID)
	title = cleanPreviewText(title, 256)
	workspace = cleanPreviewText(workspace, 1024)
	store.mu.Lock()
	session, resident := store.sessions[id]
	if resident && strings.EqualFold(strings.TrimSpace(session.Mode), "local_history") {
		changed := false
		if !strings.EqualFold(session.CaptureSource, CaptureSourceMITM) &&
			(session.CaptureSource != CaptureSourceLocalHistory ||
				session.SourceSessionID != sourceSessionID) {
			session.CaptureSource = CaptureSourceLocalHistory
			session.SourceSessionID = sourceSessionID
			changed = true
		}
		if title != "" && session.ConversationTitle != title {
			session.ConversationTitle = title
			changed = true
		}
		if workspace != "" && session.Workspace != workspace {
			session.Workspace = workspace
			changed = true
		}
		if !changed {
			store.mu.Unlock()
			return true
		}
		session.UpdatedAt = time.Now().UTC()
		copied := *session
		store.mu.Unlock()
		store.persistSession(&copied)
		return true
	}
	database := store.persistence
	store.mu.Unlock()
	if database == nil {
		return false
	}
	updated, err := database.BackfillLocalConversationMetadata(
		id, sourceSessionID, title, workspace,
	)
	store.recordStorageError(err)
	return updated
}

// HasPreferredMITMCapture reports whether Guard already captured the same
// application conversation through MITM. Local transcript ingestion uses this
// as a fallback guard and avoids creating a second session for network traffic
// that was already decrypted successfully.
func (store *Store) HasPreferredMITMCapture(appID, sourceSessionID string) bool {
	if store == nil {
		return false
	}
	sourceSessionID = canonicalCaptureSessionID(sourceSessionID)
	appID = strings.ToLower(strings.TrimSpace(appID))
	if sourceSessionID == "" {
		return false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.hasPreferredMITMCaptureLocked(appID, sourceSessionID)
}

func (store *Store) hasPreferredMITMCaptureLocked(appID, sourceSessionID string) bool {
	for _, session := range store.sessions {
		if session == nil || !strings.EqualFold(session.TrafficClass, "ai") ||
			!strings.EqualFold(session.CaptureSource, CaptureSourceMITM) {
			continue
		}
		if canonicalCaptureSessionID(session.SourceSessionID) != sourceSessionID {
			continue
		}
		if !preferredMITMAppCompatible(session.Process.AppID, appID) {
			continue
		}
		return true
	}
	return false
}

// preferredMITMAppCompatible treats an Electron/application helper bundle as
// the owning application for fallback arbitration. Network-service helpers
// commonly append a suffix (for example ".helper" or ".network.helper"), while
// the corresponding local transcript records the base bundle identifier.
// Missing attribution is also compatible when the provider conversation ID is
// identical, because the MITM message is still the preferred capture.
func preferredMITMAppCompatible(networkAppID, sourceAppID string) bool {
	networkAppID = canonicalPreferredMITMAppID(networkAppID)
	sourceAppID = canonicalPreferredMITMAppID(sourceAppID)
	if networkAppID == "" || sourceAppID == "" {
		return true
	}
	return networkAppID == sourceAppID ||
		strings.HasPrefix(networkAppID, sourceAppID+".")
}

func canonicalPreferredMITMAppID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	// Doubao's shell bundle, browser bundle and Chromium network helper use
	// different reverse-DNS families even though they own one conversation.
	if value == "com.bot.neotix.doubao" ||
		strings.HasPrefix(value, "com.bot.neotix.doubao.") ||
		value == "com.bot.pc.doubao" ||
		strings.HasPrefix(value, "com.bot.pc.doubao.") {
		return "com.bot.pc.doubao"
	}
	return value
}

func canonicalCaptureSessionID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(value, "rollout-") && len(value) > 36 {
		candidate := value[len(value)-36:]
		if isUUIDConversationID(candidate) {
			return candidate
		}
	}
	if strings.HasPrefix(value, "session-") {
		candidate := strings.TrimPrefix(value, "session-")
		if isUUIDConversationID(candidate) {
			return candidate
		}
	}
	return value
}

func isUUIDConversationID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range value {
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return false
			}
		default:
			if !((character >= '0' && character <= '9') ||
				(character >= 'a' && character <= 'f')) {
				return false
			}
		}
	}
	return true
}

// SetAIContent stores a bounded content preview only after the traffic has
// been classified as AI. Non-AI traffic never enters this path.
func (store *Store) SetAIContent(id string, content AIContent) {
	if store == nil {
		return
	}
	var requestTruncated, responseTruncated bool
	content.RequestStructure, requestTruncated = BoundAIContentStructureForStorageWithStatus(
		content.RequestStructure,
	)
	content.ResponseStructure, responseTruncated = BoundAIContentStructureForStorageWithStatus(
		content.ResponseStructure,
	)
	content.Truncated = content.Truncated || requestTruncated || responseTruncated
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok || !strings.EqualFold(session.TrafficClass, "ai") {
		store.mu.Unlock()
		return
	}
	content.RequestPreview, _ = boundPreview(content.RequestPreview, MaxAIContentChars)
	content.ResponsePreview, _ = boundPreview(content.ResponsePreview, MaxAIContentChars)
	content.Model = cleanPreviewText(content.Model, 128)
	if content.CapturedAt.IsZero() {
		content.CapturedAt = time.Now().UTC()
	}
	if session.AIContent == nil {
		session.AIContent = &AIContent{}
	}
	if content.RequestPreview != "" {
		session.AIContent.RequestPreview = content.RequestPreview
	}
	if content.Model != "" {
		session.AIContent.Model = content.Model
	}
	if content.RequestStructure != nil {
		session.AIContent.RequestStructure = content.RequestStructure
	}
	if content.ResponseStructure != nil {
		session.AIContent.ResponseStructure = content.ResponseStructure
	}
	if content.Truncated {
		// SetAIContent merges request and response previews independently.
		// A complete response update must not erase that the earlier request
		// preview was already bounded or truncated.
		session.AIContent.Truncated = true
	}
	session.AIContent.CapturedAt = content.CapturedAt
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	if session.AIContent != nil {
		contentCopy := *session.AIContent
		copied.AIContent = &contentCopy
	}
	database := store.persistence
	if database != nil && session.AIContent != nil {
		// Full role-aware bodies are detail-only data. They are written to
		// SQLite from copied, but must not stay resident beside up to 500
		// session summaries. The next update merges into the persisted JSON in
		// SaveSession, so later response updates cannot erase request bodies.
		session.AIContent.RequestStructure = nil
		session.AIContent.ResponseStructure = nil
	}
	store.mu.Unlock()
	store.persistSession(&copied)
}

// SetAIRequestMatch stores the terminal-side deterministic result together
// with the request it evaluated. The result is immutable and contains no raw
// matched value.
func (store *Store) SetAIRequestMatch(id string, result *aimatch.Result) {
	store.setAIMatch(id, result, false)
}

// SetAIResponseMatch stores the terminal-side deterministic result for the
// complete rebuilt response. A partial response can only carry incomplete or
// unavailable coverage and never a final no-match result.
func (store *Store) SetAIResponseMatch(id string, result *aimatch.Result) {
	store.setAIMatch(id, result, true)
}

func (store *Store) setAIMatch(id string, result *aimatch.Result, response bool) {
	if store == nil || result == nil {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok || !strings.EqualFold(session.TrafficClass, "ai") {
		store.mu.Unlock()
		return
	}
	if session.AIContent == nil {
		session.AIContent = &AIContent{}
	}
	if response {
		session.AIContent.ResponseMatch = result
	} else {
		session.AIContent.RequestMatch = result
	}
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	contentCopy := *session.AIContent
	copied.AIContent = &contentCopy
	store.mu.Unlock()
	store.persistSession(&copied)
}

// RecordAIResponse adds a response preview after an AI response stream ends.
func (store *Store) RecordAIResponse(
	id, preview string,
	structure *AIContentStructure,
	truncated bool,
	upstreamError string,
) {
	if store == nil || (strings.TrimSpace(preview) == "" && strings.TrimSpace(upstreamError) == "") {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok || !strings.EqualFold(session.TrafficClass, "ai") {
		store.mu.Unlock()
		return
	}
	if strings.TrimSpace(preview) != "" {
		clean, cleanTruncated := boundPreview(preview, MaxAIContentChars)
		if session.AIContent == nil {
			session.AIContent = &AIContent{CapturedAt: time.Now().UTC()}
		}
		var structureTruncated bool
		structure, structureTruncated = BoundAIContentStructureForStorageWithStatus(structure)
		session.AIContent.ResponsePreview = clean
		session.AIContent.ResponseStructure = structure
		// Request and response previews are populated independently. Keep a
		// prior request truncation when a complete response arrives later.
		session.AIContent.Truncated = session.AIContent.Truncated ||
			truncated || structureTruncated || cleanTruncated
	}
	if strings.TrimSpace(upstreamError) != "" {
		session.Error = cleanPreviewText(upstreamError, 512)
		session.State = "error"
	}
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	if session.AIContent != nil {
		contentCopy := *session.AIContent
		copied.AIContent = &contentCopy
	}
	database := store.persistence
	if database != nil && session.AIContent != nil {
		session.AIContent.RequestStructure = nil
		session.AIContent.ResponseStructure = nil
	}
	store.mu.Unlock()
	store.persistSession(&copied)
}

func (store *Store) RecordLatency(id string, latency time.Duration) {
	if store == nil {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	session.LatencyMS = latency.Milliseconds()
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

func (store *Store) End(id string, options EndOptions) {
	now := time.Now().UTC()
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	if options.State == "" {
		options.State = "closed"
	}
	session.State = options.State
	session.Route = options.Route
	session.StatusCode = options.StatusCode
	session.RequestBytes = options.RequestBytes
	session.ResponseBytes = options.ResponseBytes
	session.Error = options.Error
	if options.Latency > 0 {
		session.LatencyMS = options.Latency.Milliseconds()
	}
	session.UpdatedAt = now
	session.EndedAt = &now
	session.DurationMS = now.Sub(session.StartedAt).Milliseconds()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

func (store *Store) resolveProcess(id, source string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	process, err := store.resolver.Lookup(ctx, source)
	if err != nil || process.PID == 0 {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	session.Process = mergeProcess(session.Process, process)
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

func (store *Store) UpdateProcess(id string, process ProcessInfo) {
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	session.Process = mergeProcess(session.Process, process)
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

// UpdateRoute updates the live route shown by the UI without waiting for the
// connection to close. This matters for long-lived CONNECT tunnels that fail
// open after their telemetry record has already been created.
func (store *Store) UpdateRoute(id, route string) {
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok {
		store.mu.Unlock()
		return
	}
	if session.Route == route {
		store.mu.Unlock()
		return
	}
	session.Route = route
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

// UpdateResponseBytes records the body size learned after an unknown-length
// response such as chunked HTTP/2. The session may already be closed because
// callers cannot consume an application response body before handing it back.
func (store *Store) UpdateResponseBytes(id string, responseBytes int64) {
	if store == nil || responseBytes <= 0 {
		return
	}
	store.mu.Lock()
	session, ok := store.sessions[id]
	if !ok || responseBytes <= session.ResponseBytes {
		store.mu.Unlock()
		return
	}
	session.ResponseBytes = responseBytes
	session.UpdatedAt = time.Now().UTC()
	copied := *session
	store.mu.Unlock()
	store.persistSession(&copied)
}

func (store *Store) Snapshot(resources ResourceSnapshot) Snapshot {
	now := time.Now().UTC()
	store.tryRecordResourceSample(resources, now)
	store.flushSessionPersistence()
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	recentAISessions := store.snapshotRecentAISessions(database, now)
	securitySessions := store.snapshotSecuritySessions(database, now)
	var sessionTotal, sessionAI, sessionNonAI int64
	var sessionCountsKnown bool
	if database != nil {
		total, ai, nonAI, err := database.SessionCounts()
		if err != nil {
			store.recordStorageError(err)
		} else {
			sessionTotal, sessionAI, sessionNonAI = total, ai, nonAI
			sessionCountsKnown = true
		}
	}
	var analytics AnalyticsSnapshot
	if database != nil && database.analytics != nil {
		snapshot, err := database.analytics.Snapshot(DefaultAnalyticsWindow, now)
		store.recordStorageError(err)
		analytics = snapshot
	}
	if sessionCountsKnown {
		// The UI uses these fields as tab counts next to the paginated session
		// list. Override the analytics store's independently retained totals so
		// every advertised row is actually queryable from the primary store.
		analytics.Traffic.RetainedSessions = sessionTotal
		analytics.Traffic.RetainedAI = sessionAI
		analytics.Traffic.RetainedNonAI = sessionNonAI
	}
	store.mu.RLock()
	defer store.mu.RUnlock()

	result := Snapshot{
		GeneratedAt:    now,
		Analytics:      analytics,
		ExternalAccess: store.externalAccessSnapshotLocked(now),
		AIRegex: AIRegexIdentity{
			EngineVersion:      aimatch.EngineVersion,
			NormalizerVersion:  aimatch.NormalizerVersion,
			RulesetVersion:     aimatch.CurrentRulesetVersion(),
			RulesetFingerprint: aimatch.CurrentRuleFingerprint(),
		},
		Guard: GuardSnapshot{
			PID:                  store.pid,
			Ready:                store.ready,
			ProxyEnabled:         store.proxyEnabled,
			QUICDowngradeEnabled: store.quicDowngradeEnabled,
			StartedAt:            store.startedAt,
			UptimeMS:             now.Sub(store.startedAt).Milliseconds(),
			Listen:               store.listen,
			BridgeSocket:         store.bridge,
			TotalFlows:           store.total,
			StorageError:         store.storageError,
			PolicyConfigured:     store.gatewayPolicy != nil && store.gatewayPolicy.Configured,
			PolicyRevision:       policyRevision(store.gatewayPolicy),
		},
		Gateway: GatewaySnapshot{
			Configured: store.gatewayConfigured,
			Address:    store.gateway,
			ServerName: store.serverName,
			Error:      store.gatewayError,
		},
		Heartbeat: store.heartbeat,
		Resources: resources,
		Network:   store.networkIntercept,
		LocalMITM: store.localMITM,
		Sessions:  make([]Session, 0, maxSnapshotSessions+maxSnapshotSecuritySessions),
		Assets:    make([]AssetSummary, 0, len(store.assets)),
		Domains:   make([]DomainSummary, 0),
		AssetScan: AssetScanSnapshot{
			LastScan:         store.assetLastScan,
			LastMode:         store.assetScanMode,
			DurationMS:       store.assetScanDuration.Milliseconds(),
			CPUPercent:       store.assetScanCPU,
			CPUBudgetPercent: store.assetScanBudget,
			NextDelayMS:      store.assetScanDelay.Milliseconds(),
			Error:            store.assetScanError,
			SyncError:        store.assetSyncError,
			Coverage:         cloneAssetCoverage(store.assetCoverage),
			ReviewQueue:      cloneAssetReviewQueue(store.assetReviewQueue),
		},
		SkillScan:     store.skillScan,
		PlatformAudit: store.platformAudit,
	}
	if store.persistence != nil {
		result.Guard.StoragePath = store.persistence.Path()
	}
	inMemory := make([]*Session, 0, len(store.sessions))
	for _, session := range store.sessions {
		inMemory = append(inMemory, session)
		if session.State == "active" {
			result.Guard.ActiveFlows++
		}
	}
	sort.Slice(inMemory, func(left, right int) bool {
		return inMemory[left].StartedAt.After(inMemory[right].StartedAt)
	})
	seenSessions := make(map[string]struct{}, len(result.Sessions)+len(recentAISessions))
	addSnapshotSession := func(session *Session) {
		if session == nil {
			return
		}
		if _, exists := seenSessions[session.ID]; exists {
			return
		}
		copied := *session
		// The dashboard polls this snapshot continuously but only uses these
		// rows for session counts and target totals. Keep the bounded plaintext
		// previews for compatibility, but leave the much larger role-aware
		// structures on the explicitly requested session API.
		copied.AIContent = compactAIContentForSnapshot(session.AIContent)
		copied.ClassificationEvidence = nil
		result.Sessions = append(result.Sessions, copied)
		seenSessions[session.ID] = struct{}{}
	}
	// Preserve currently active flows regardless of age, then fill the normal
	// snapshot window from the newest in-memory sessions. Older security and
	// substantive AI rows are supplied by their dedicated persisted caches.
	for _, session := range inMemory {
		if session.State != "active" || len(result.Sessions) >= maxSnapshotSessions {
			continue
		}
		addSnapshotSession(session)
	}
	for _, session := range inMemory {
		if len(result.Sessions) >= maxSnapshotSessions {
			break
		}
		addSnapshotSession(session)
	}
	for _, session := range recentAISessions {
		addSnapshotSession(&session)
	}
	for _, session := range securitySessions {
		addSnapshotSession(&session)
	}
	sort.Slice(result.Sessions, func(left, right int) bool {
		return result.Sessions[left].StartedAt.After(result.Sessions[right].StartedAt)
	})
	result.Resources.ActiveSessions = result.Guard.ActiveFlows
	if !store.programScan.at.IsZero() {
		at := store.programScan.at
		result.ProgramScanAt = &at
	}
	result.Processes = store.summarizeProcesses(result.Sessions)
	result.Domains = store.summarizeDomainsLocked()
	for _, asset := range store.assets {
		store.decorateAssetLocked(&asset)
		result.Assets = append(result.Assets, compactAssetForSnapshot(asset))
	}
	result.Assets = enrichAssetsWithNetworkEvidence(result.Assets, result.Sessions)
	sort.Slice(result.Assets, func(i, j int) bool {
		if result.Assets[i].Running != result.Assets[j].Running {
			return result.Assets[i].Running
		}
		return result.Assets[i].DisplayName < result.Assets[j].DisplayName
	})
	result.Sessions = compactSessionsForSnapshot(result.Sessions, maxSnapshotSessions)
	return result
}

const securitySessionRefreshInterval = 5 * time.Minute
const recentAISessionRefreshInterval = 10 * time.Second

// snapshotRecentAISessions keeps the persisted fallback used by the concise
// dashboard without querying the same JSON rows on every five-second poll.
// Live sessions still come directly from the in-memory store.
func (store *Store) snapshotRecentAISessions(database *SQLiteDB, now time.Time) []Session {
	store.mu.RLock()
	cached := append([]Session(nil), store.recentAISessions...)
	lastRefresh := store.recentAISessionsAt
	store.mu.RUnlock()
	if database == nil || (!lastRefresh.IsZero() && now.Sub(lastRefresh) < recentAISessionRefreshInterval) {
		return cached
	}

	store.mu.Lock()
	if store.recentAISessionsAt.After(lastRefresh) {
		cached = append(cached[:0], store.recentAISessions...)
		store.mu.Unlock()
		return cached
	}
	store.recentAISessionsAt = now
	store.mu.Unlock()

	items, err := database.LoadRecentAISessions(20)
	if err != nil {
		store.recordStorageError(err)
		return cached
	}
	store.mu.Lock()
	store.recentAISessions = append(store.recentAISessions[:0], items...)
	cached = append(cached[:0], items...)
	store.mu.Unlock()
	return cached
}

// snapshotSecuritySessions keeps a bounded, persisted view of risk-bearing AI
// sessions. The ordinary dashboard snapshot is intentionally small, but a
// high-volume app must not be able to evict every older security finding.
func (store *Store) snapshotSecuritySessions(database *SQLiteDB, now time.Time) []Session {
	store.mu.RLock()
	cached := append([]Session(nil), store.securitySessions...)
	lastRefresh := store.securitySessionsAt
	store.mu.RUnlock()
	if database == nil || (!lastRefresh.IsZero() && now.Sub(lastRefresh) < securitySessionRefreshInterval) {
		return cached
	}

	store.mu.Lock()
	// A concurrent snapshot may already be refreshing the cache.
	if store.securitySessionsAt.After(lastRefresh) {
		cached = append(cached[:0], store.securitySessions...)
		store.mu.Unlock()
		return cached
	}
	store.securitySessionsAt = now
	store.mu.Unlock()

	items, err := database.LoadRecentSecuritySessions(maxSnapshotSecuritySessions)
	if err != nil {
		store.recordStorageError(err)
		return cached
	}
	store.mu.Lock()
	store.securitySessions = append(store.securitySessions[:0], items...)
	cached = append(cached[:0], items...)
	store.mu.Unlock()
	return cached
}

func compactAIContentForSnapshot(content *AIContent) *AIContent {
	if content == nil {
		return nil
	}
	return &AIContent{
		Model:           content.Model,
		RequestPreview:  content.RequestPreview,
		ResponsePreview: content.ResponsePreview,
		RequestMatch:    normalizeCurrentAIRegexResult(content.RequestMatch),
		ResponseMatch:   normalizeCurrentAIRegexResult(content.ResponseMatch),
		Truncated:       content.Truncated,
		CapturedAt:      content.CapturedAt,
	}
}

// SetGatewayConfiguration records whether management credentials were usable.
// Invalid or absent credentials degrade to local-only operation and remain
// visible to the UI without preventing Guard from starting.
func (store *Store) SetGatewayConfiguration(configured bool, address, serverName, configError string) {
	if store == nil {
		return
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.gatewayConfigured = configured
	store.gatewayError = strings.TrimSpace(configError)
	if configured {
		store.gateway = strings.TrimSpace(address)
		store.serverName = strings.TrimSpace(serverName)
	} else {
		store.gateway = ""
		store.serverName = ""
		store.ready = false
		store.heartbeat.Healthy = false
		store.heartbeat.LastError = ""
		store.heartbeat.ConsecutiveFailures = 0
	}
}

// RecordResourceSample writes one bounded resource observation to the
// dedicated analytics database without materializing a full dashboard snapshot.
func (store *Store) RecordResourceSample(resources ResourceSnapshot, sampledAt time.Time) {
	if store == nil {
		return
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil && database.analytics != nil {
		store.recordStorageError(database.analytics.RecordResources(resources, sampledAt))
	}
}

func (store *Store) tryRecordResourceSample(
	resources ResourceSnapshot,
	sampledAt time.Time,
) {
	if store == nil {
		return
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil && database.analytics != nil {
		store.recordStorageError(
			database.analytics.TryRecordResources(resources, sampledAt),
		)
	}
}

const (
	maxSnapshotSessions         = 100
	maxSnapshotSecuritySessions = 60
)

func compactSessionsForSnapshot(sessions []Session, limit int) []Session {
	if len(sessions) <= limit {
		return sessions
	}
	compacted := make([]Session, 0, limit)
	selected := make([]bool, len(sessions))
	securityLimit := limit * 3 / 5
	if securityLimit > maxSnapshotSecuritySessions {
		securityLimit = maxSnapshotSecuritySessions
	}
	securityCount := 0
	// Risk-bearing sessions have their own bounded reservation. Otherwise a
	// busy, benign AI app can fill the normal AI quota and make an older
	// security finding disappear from the dashboard without being resolved.
	for index, session := range sessions {
		if securityCount >= securityLimit {
			break
		}
		if selected[index] || !sessionHasSecurityEvidence(&session) {
			continue
		}
		selected[index] = true
		compacted = append(compacted, session)
		securityCount++
	}
	aiLimit := limit / 5
	aiCount := 0
	// Preserve recent substantive AI activity before filling the remaining
	// slots with live flows. The result still contains currently active
	// sessions, but a busy terminal can no longer hide every AI conversation
	// behind ordinary background connections.
	for pass := 0; pass < 2 && aiCount < aiLimit; pass++ {
		for index, session := range sessions {
			if aiCount >= aiLimit-securityCount {
				break
			}
			if selected[index] || normalizeTrafficClass(session.TrafficClass) != "ai" {
				continue
			}
			substantive := sessionHasSubstantiveAIContent(&session)
			if (pass == 0) != substantive {
				continue
			}
			selected[index] = true
			compacted = append(compacted, session)
			aiCount++
		}
	}
	for index, session := range sessions {
		if len(compacted) >= limit {
			break
		}
		if !selected[index] && session.State == "active" {
			selected[index] = true
			compacted = append(compacted, session)
		}
	}
	for index, session := range sessions {
		if len(compacted) >= limit {
			break
		}
		if !selected[index] {
			selected[index] = true
			compacted = append(compacted, session)
		}
	}
	sort.Slice(compacted, func(left, right int) bool {
		return compacted[left].StartedAt.After(compacted[right].StartedAt)
	})
	return compacted
}

func sessionHasSecurityEvidence(session *Session) bool {
	if session == nil || session.AIContent == nil {
		return false
	}
	for _, result := range []*aimatch.Result{
		session.AIContent.RequestMatch,
		session.AIContent.ResponseMatch,
	} {
		if result == nil {
			continue
		}
		if result.Status != "" && result.Status != aimatch.CoverageComplete {
			return true
		}
		if len(result.Matches) > 0 {
			return true
		}
	}
	return false
}

// compactAssetForSnapshot drops high-cardinality file listings from the
// frequently polled dashboard snapshot. The complete bounded file catalog is
// still available through the on-demand Skill API and asset inventory export.
func compactAssetForSnapshot(asset AssetSummary) AssetSummary {
	if len(asset.Skills) == 0 {
		return asset
	}
	skills := make([]AssetSkill, len(asset.Skills))
	for index, skill := range asset.Skills {
		skill.Content = ""
		skill.Files = nil
		skills[index] = skill
	}
	asset.Skills = skills
	return asset
}

func cloneAssetCoverage(coverage AssetCoverage) AssetCoverage {
	return AssetCoverage{
		Complete:     coverage.Complete,
		ScannedRoots: append([]string(nil), coverage.ScannedRoots...),
		Issues:       append([]AssetScanIssue(nil), coverage.Issues...),
		OutOfScope:   append([]string(nil), coverage.OutOfScope...),
	}
}

func cloneAssetReviewQueue(items []AssetReviewItem) []AssetReviewItem {
	result := make([]AssetReviewItem, 0, len(items))
	for _, item := range items {
		item.Signals = append([]string(nil), item.Signals...)
		result = append(result, item)
	}
	return result
}

func policyRevision(policy *proxypolicy.Policy) string {
	if policy == nil || !policy.Configured {
		return ""
	}
	return policy.Revision
}

func (store *Store) recordStorageError(err error) {
	if err == nil {
		return
	}
	store.mu.Lock()
	store.storageError = err.Error()
	store.mu.Unlock()
}

func (store *Store) SetSkillScanSnapshot(snapshot SkillScanSnapshot) {
	store.mu.Lock()
	store.skillScan = snapshot
	database := store.persistence
	store.mu.Unlock()
	if database != nil {
		store.recordStorageError(database.analytics.RefreshAssets(store.Assets(), snapshot.Total, time.Now().UTC()))
	}
}

// SetPlatformAuditSnapshot replaces the bounded management-platform review
// window shown by the terminal, including evidence quotes for verification.
func (store *Store) SetPlatformAuditSnapshot(snapshot PlatformAuditSnapshot) {
	if store == nil {
		return
	}
	snapshot.Items = append([]PlatformAuditItem(nil), snapshot.Items...)
	store.mu.Lock()
	defer store.mu.Unlock()
	store.platformAudit = snapshot
}

func (store *Store) refreshAnalyticsAssets() {
	store.mu.RLock()
	database := store.persistence
	skills := store.skillScan.Total
	store.mu.RUnlock()
	if database != nil && database.analytics != nil {
		store.recordStorageError(database.analytics.RefreshAssets(store.Assets(), skills, time.Now().UTC()))
	}
}

func (store *Store) pruneLocked() {
	if len(store.sessions) < maxRetainedSessions {
		return
	}
	type candidate struct {
		id        string
		startedAt time.Time
	}
	candidates := make([]candidate, 0, maxRetainedSessions)
	for id, session := range store.sessions {
		if session.State == "active" {
			continue
		}
		candidates = append(candidates, candidate{id: id, startedAt: session.StartedAt})
	}
	// Prune a small batch in one map pass. Scanning all retained sessions on
	// every new request made the high-churn proxy path O(retained sessions)
	// under the store's global lock.
	sort.Slice(candidates, func(left, right int) bool {
		return candidates[left].startedAt.Before(candidates[right].startedAt)
	})
	remove := min(len(candidates), sessionPruneBatchSize)
	for _, oldest := range candidates[:remove] {
		delete(store.sessions, oldest.id)
	}
}

func (store *Store) summarizeProcesses(sessions []Session) []ProcessSummary {
	summaries := make(map[string]*ProcessSummary)
	programs := store.runningProgramsLocked()
	for _, process := range programs {
		policyID := processPolicyID(process)
		summary := &ProcessSummary{
			Name:         process.Name,
			UID:          process.UID,
			Executable:   process.Executable,
			ProgramPath:  processProgramPath(process.Executable),
			PolicyID:     policyID,
			AppID:        process.AppID,
			TeamID:       process.TeamID,
			ProxyEnabled: store.processProxyEnabledLocked(process),
			Observed:     true,
		}
		summaries[policyID] = summary
	}
	for _, session := range sessions {
		process := session.Process
		policyID := processPolicyID(process)
		summary := summaries[policyID]
		if summary == nil {
			if strings.TrimSpace(process.Executable) == "" {
				// Sessions are still retained and exported, but an unresolved
				// socket owner must not become a synthetic program row.
				continue
			}
			summary = &ProcessSummary{
				Name:        process.Name,
				UID:         process.UID,
				Executable:  process.Executable,
				ProgramPath: processProgramPath(process.Executable),
				PolicyID:    policyID,
				AppID:       process.AppID,
				TeamID:      process.TeamID,
			}
			summary.ProxyEnabled = store.processProxyEnabledLocked(process)
			summaries[policyID] = summary
		}
		summary.ProxyEnabled = summary.ProxyEnabled || store.processProxyEnabledLocked(process)
		mergeSummaryIdentity(summary, process)
		summary.Observed = true
		summary.TotalFlows++
		summary.RequestBytes += session.RequestBytes
		summary.ResponseBytes += session.ResponseBytes
		if session.State == "active" {
			summary.ActiveFlows++
		}
		if isGuardInterruption(session.Error) {
			summary.InterruptedFlows++
		} else if strings.TrimSpace(session.Error) != "" {
			summary.ErrorFlows++
			if session.Error != "" &&
				eventNewer(session.UpdatedAt, session.sequence,
					summary.latestErrorAt, summary.latestErrorSeq) {
				summary.LastError = session.Error
				summary.latestErrorAt = session.UpdatedAt
				summary.latestErrorSeq = session.sequence
			}
		} else if eventNewer(session.UpdatedAt, session.sequence,
			summary.latestSuccessAt, summary.latestSuccessSeq) {
			summary.latestSuccessAt = session.UpdatedAt
			summary.latestSuccessSeq = session.sequence
		}
	}
	result := make([]ProcessSummary, 0, len(summaries))
	for _, summary := range summaries {
		store.programScan.apply(summary)
		switch {
		case !summary.latestErrorAt.IsZero() &&
			!eventNewer(summary.latestSuccessAt, summary.latestSuccessSeq,
				summary.latestErrorAt, summary.latestErrorSeq):
			summary.Status = "error"
		case summary.ProxyEnabled:
			summary.Status = "proxied"
		default:
			summary.Status = "unproxied"
		}
		if eventNewer(summary.latestSuccessAt, summary.latestSuccessSeq,
			summary.latestErrorAt, summary.latestErrorSeq) {
			summary.LastError = ""
		}
		result = append(result, *summary)
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].ActiveFlows != result[right].ActiveFlows {
			return result[left].ActiveFlows > result[right].ActiveFlows
		}
		return result[left].TotalFlows > result[right].TotalFlows
	})
	return result
}

func isGuardInterruption(err string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(err)), "guard restarted while")
}

func eventNewer(at time.Time, sequence uint64, current time.Time, currentSequence uint64) bool {
	if sequence != 0 && currentSequence != 0 {
		return sequence > currentSequence
	}
	return at.After(current)
}

// mergeSummaryIdentity fills identity fields used to associate traffic with an application.
func mergeSummaryIdentity(summary *ProcessSummary, process ProcessInfo) {
	if summary.AppID == "" {
		summary.AppID = process.AppID
	}
	if summary.TeamID == "" {
		summary.TeamID = process.TeamID
	}
	if summary.UID == 0 {
		summary.UID = process.UID
	}
}

func processPolicyID(process ProcessInfo) string {
	key := "program:" + processProgramPath(process.Executable)
	if key == "program:" {
		key = "process:" + process.Name + ":" + process.AppID
	}
	return base64.RawURLEncoding.EncodeToString([]byte(key))
}

func processProgramPath(executable string) string {
	if index := strings.Index(executable, ".app/"); index >= 0 {
		return executable[:index+len(".app")]
	}
	return executable
}

func processProgramName(process ProcessInfo) string {
	if programPath := processProgramPath(process.Executable); programPath != "" {
		name := filepath.Base(programPath)
		return strings.TrimSuffix(name, ".app")
	}
	return process.Name
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func mergeProcess(configured, observed ProcessInfo) ProcessInfo {
	if observed.PID > 0 {
		if observed.Name != "" {
			configured.Name = observed.Name
		}
		if observed.UID != 0 {
			configured.UID = observed.UID
		}
		if observed.Executable != "" {
			configured.Executable = observed.Executable
		}
	}
	if configured.PID == 0 {
		configured.PID = observed.PID
	}
	if configured.Name == "" {
		configured.Name = observed.Name
	}
	if configured.UID == 0 {
		configured.UID = observed.UID
	}
	if configured.Executable == "" {
		configured.Executable = observed.Executable
	}
	if configured.AppID == "" {
		configured.AppID = observed.AppID
	}
	if configured.TeamID == "" {
		configured.TeamID = observed.TeamID
	}
	if len(observed.Ancestors) > 0 {
		configured.Ancestors = append([]ProcessInfo(nil), observed.Ancestors...)
	}
	return configured
}
