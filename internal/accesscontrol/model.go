package accesscontrol

import (
	"encoding/json"
	"time"
)

const (
	ScopeEID    = "eid"
	ScopeIID    = "iid"
	ScopeAID    = "aid"
	ScopeGrant  = "grant"
	ScopeTermID = "terminal"
)

type Identity struct {
	AID               string    `json:"aid"`
	PID               string    `json:"pid"`
	ProductAID        string    `json:"product_aid,omitempty"`
	IID               string    `json:"iid,omitempty"`
	Name              string    `json:"name"`
	Type              string    `json:"type"`
	Principal         bool      `json:"principal"`
	Category          string    `json:"category,omitempty"`
	AssetClass        string    `json:"asset_class,omitempty"`
	Publisher         string    `json:"publisher,omitempty"`
	Version           string    `json:"version,omitempty"`
	Status            string    `json:"status"`
	TrustState        string    `json:"trust_state"`
	Owner             string    `json:"owner,omitempty"`
	BusinessUnit      string    `json:"business_unit,omitempty"`
	Tags              []string  `json:"tags,omitempty"`
	InstanceCount     int       `json:"instance_count"`
	TerminalCount     int       `json:"terminal_count"`
	TerminalNames     []string  `json:"terminal_names,omitempty"`
	RunningInstances  int       `json:"running_instances"`
	ActiveExecutions  int       `json:"active_executions"`
	ResourceCount     int       `json:"resource_count"`
	GrantCount        int       `json:"grant_count"`
	PolicyMode        string    `json:"policy_mode"`
	Coverage          string    `json:"coverage"`
	Risk              string    `json:"risk"`
	LastSeen          time.Time `json:"last_seen,omitempty"`
	Evidence          []string  `json:"evidence,omitempty"`
	NativeIdentity    string    `json:"native_identity,omitempty"`
	AliasAIDs         []string  `json:"alias_aids,omitempty"`
	CredentialMode    string    `json:"credential_mode,omitempty"`
	SigningEnabled    bool      `json:"signing_enabled"`
	SigningEligible   bool      `json:"signing_eligible"`
	SigningStatus     string    `json:"signing_status,omitempty"`
	SigningReason     string    `json:"signing_reason,omitempty"`
	SigningUpdatedAt  time.Time `json:"signing_updated_at,omitempty"`
	Conflict          bool      `json:"conflict,omitempty"`
	RecommendedAction string    `json:"recommended_action,omitempty"`
}

type Instance struct {
	IID           string    `json:"iid"`
	AID           string    `json:"aid"`
	ProductAID    string    `json:"product_aid,omitempty"`
	TerminalID    string    `json:"terminal_id"`
	AppID         string    `json:"app_id,omitempty"`
	TeamID        string    `json:"team_id,omitempty"`
	Executable    string    `json:"executable,omitempty"`
	InstallKey    string    `json:"install_key,omitempty"`
	Version       string    `json:"version,omitempty"`
	Status        string    `json:"status"`
	Running       bool      `json:"running"`
	LastSeen      time.Time `json:"last_seen,omitempty"`
	Evidence      []string  `json:"evidence,omitempty"`
	ProxyStatus   string    `json:"proxy_status,omitempty"`
	DiscoveryType string    `json:"discovery_type,omitempty"`
}

type Resource struct {
	ResourceID     string    `json:"resource_id"`
	AID            string    `json:"aid,omitempty"`
	Name           string    `json:"name"`
	Type           string    `json:"type"`
	Protocol       string    `json:"protocol,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
	Host           string    `json:"host,omitempty"`
	Path           string    `json:"path,omitempty"`
	Capability     string    `json:"capability,omitempty"`
	Version        string    `json:"version,omitempty"`
	Status         string    `json:"status"`
	TrustState     string    `json:"trust_state"`
	Owner          string    `json:"owner,omitempty"`
	BusinessUnit   string    `json:"business_unit,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	CallerAIDs     []string  `json:"caller_aids,omitempty"`
	CallerCount    int       `json:"caller_count"`
	RequestCount   int       `json:"request_count"`
	LastSeen       time.Time `json:"last_seen,omitempty"`
	PolicyMode     string    `json:"policy_mode"`
	SchemaHash     string    `json:"schema_hash,omitempty"`
	Capabilities   []string  `json:"capabilities,omitempty"`
	CredentialMode string    `json:"credential_mode,omitempty"`
	Recommended    string    `json:"recommended_action,omitempty"`
}

type CatalogSummary struct {
	Identities            int            `json:"identities"`
	VerifiedIdentities    int            `json:"verified_identities"`
	ManagedIdentities     int            `json:"managed_identities"`
	Unresolved            int            `json:"unresolved"`
	Unprotected           int            `json:"unprotected"`
	OwnedIdentities       int            `json:"owned_identities"`
	RunningInstances      int            `json:"running_instances"`
	Resources             int            `json:"resources"`
	ProtectedResources    int            `json:"protected_resources"`
	UnprotectedResources  int            `json:"unprotected_resources"`
	Decisions             int            `json:"decisions"`
	Denied                int            `json:"denied"`
	PendingApproval       int            `json:"pending_approval"`
	CoveragePercent       float64        `json:"coverage_percent"`
	ByType                []CountItem    `json:"by_type"`
	ProtocolCoverage      []ProtocolStat `json:"protocol_coverage"`
	AgentOwnedCredentials int            `json:"agent_owned_credentials"`
	GatewayCredentials    int            `json:"gateway_credentials"`
	UnknownCredentials    int            `json:"unknown_credentials"`
	SigningEnabled        int            `json:"signing_enabled"`
	SigningEligible       int            `json:"signing_eligible"`
}

type CountItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type ProtocolStat struct {
	Protocol  string `json:"protocol"`
	Total     int    `json:"total"`
	Granted   int    `json:"granted"`
	Observed  int    `json:"observed"`
	Protected int    `json:"protected"`
}

type Catalog struct {
	Identities []Identity     `json:"identities"`
	Instances  []Instance     `json:"instances"`
	Resources  []Resource     `json:"resources"`
	Summary    CatalogSummary `json:"summary"`
}

type Metadata struct {
	Kind           string    `json:"kind"`
	ID             string    `json:"id"`
	Owner          string    `json:"owner,omitempty"`
	BusinessUnit   string    `json:"business_unit,omitempty"`
	Status         string    `json:"status,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	SigningEnabled bool      `json:"signing_enabled,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
}

type IdentityAlias struct {
	AliasAID     string    `json:"alias_aid"`
	CanonicalAID string    `json:"canonical_aid"`
	Reason       string    `json:"reason,omitempty"`
	CreatedBy    string    `json:"created_by,omitempty"`
	CreatedAt    time.Time `json:"created_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

type Revocation struct {
	RevocationID string     `json:"revocation_id"`
	Scope        string     `json:"scope"`
	TargetID     string     `json:"target_id"`
	Reason       string     `json:"reason"`
	CreatedBy    string     `json:"created_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

type ApprovalGrant struct {
	ApprovalID string    `json:"approval_id"`
	AID        string    `json:"aid"`
	Action     string    `json:"action"`
	ResourceID string    `json:"resource_id,omitempty"`
	Host       string    `json:"host,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	CreatedBy  string    `json:"created_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type Decision struct {
	DecisionID     string          `json:"decision_id"`
	OccurredAt     time.Time       `json:"occurred_at"`
	TerminalID     string          `json:"terminal_id,omitempty"`
	FlowID         string          `json:"flow_id,omitempty"`
	TID            string          `json:"tid,omitempty"`
	AID            string          `json:"aid,omitempty"`
	IID            string          `json:"iid,omitempty"`
	EID            string          `json:"eid,omitempty"`
	IdentityName   string          `json:"identity_name,omitempty"`
	IdentityType   string          `json:"identity_type,omitempty"`
	AppID          string          `json:"app_id,omitempty"`
	ProcessPath    string          `json:"process_path,omitempty"`
	ProcessStart   string          `json:"process_start,omitempty"`
	ExecutableHash string          `json:"executable_sha256,omitempty"`
	BootID         string          `json:"boot_id,omitempty"`
	Action         string          `json:"action"`
	ResourceID     string          `json:"resource_id,omitempty"`
	ResourceName   string          `json:"resource_name,omitempty"`
	ResourceType   string          `json:"resource_type,omitempty"`
	Host           string          `json:"host,omitempty"`
	Method         string          `json:"method,omitempty"`
	Path           string          `json:"path,omitempty"`
	Decision       string          `json:"decision"`
	Reason         string          `json:"reason"`
	MatchedRules   []string        `json:"matched_rules,omitempty"`
	PolicyMode     string          `json:"policy_mode"`
	PolicyRevision string          `json:"policy_revision,omitempty"`
	LatencyMS      float64         `json:"latency_ms"`
	Trace          json.RawMessage `json:"trace,omitempty"`
}

type DecisionTrace struct {
	SubjectResolved      bool         `json:"subject_resolved"`
	ResourceResolved     bool         `json:"resource_resolved"`
	WouldDecision        string       `json:"would_decision,omitempty"`
	WouldReason          string       `json:"would_reason,omitempty"`
	EnforcementMode      string       `json:"enforcement_mode,omitempty"`
	ProcessProofVerified bool         `json:"process_proof_verified"`
	ProcessProofMismatch bool         `json:"process_proof_mismatch,omitempty"`
	TaskInferred         bool         `json:"task_inferred"`
	Metadata             Metadata     `json:"metadata,omitempty"`
	RevokedBy            string       `json:"revoked_by,omitempty"`
	RuleResults          []RuleResult `json:"rule_results,omitempty"`
	DefaultApplied       bool         `json:"default_applied"`
}

type RuleResult struct {
	RuleID  string `json:"rule_id"`
	Effect  string `json:"effect"`
	Matched bool   `json:"matched"`
	Reason  string `json:"reason,omitempty"`
}

type DecisionFilter struct {
	Query      string
	Decision   string
	Action     string
	PolicyMode string
	TerminalID string
	AssetID    string
	AssetIDs   []string
	ResourceID string
	Hours      int
	Page       int
	PageSize   int
}

type DecisionPage struct {
	Items    []Decision `json:"items"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
	Pages    int        `json:"pages"`
	Total    int        `json:"total"`
}
