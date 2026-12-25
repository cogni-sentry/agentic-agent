// Package model defines the core data structures for AI asset discovery.
package model

// Confidence level for asset identification results.
type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed"
	ConfidencePossible  Confidence = "possible"
	ConfidenceGhost     Confidence = "ghost"
)

// AssetType categorizes the discovered AI asset.
type AssetType string

const (
	AssetTypeProcess          AssetType = "process"
	AssetTypeFile             AssetType = "file"
	AssetTypeIDEExtension     AssetType = "ide_extension"
	AssetTypeBrowserExtension AssetType = "browser_extension"
	AssetTypeConfig           AssetType = "config"
	AssetTypeDatabase         AssetType = "database"
	AssetTypePackage          AssetType = "package"
	AssetTypeApplication      AssetType = "application"
	AssetTypeBinary           AssetType = "binary"
	AssetTypeProbe            AssetType = "probe"
	AssetTypeArtifact         AssetType = "artifact"
	AssetTypeAgentCard        AssetType = "agent_card"
	AssetTypeSkill            AssetType = "skill"
)

// ProcessInfo holds information about a running process.
type ProcessInfo struct {
	PID             int    `json:"pid"`
	Name            string `json:"name"`
	CmdLine         string `json:"cmdline"`
	CWD             string `json:"cwd"`
	Executable      string `json:"executable"`
	PPID            int    `json:"ppid"`
	User            string `json:"user"`
	EvidenceQuality string `json:"evidence_quality,omitempty"`
}

const ProcessEvidenceNameOnly = "name_only"

// FileEvidence records a file or directory match.
type FileEvidence struct {
	Path       string `json:"path"`
	RuleSource string `json:"rule_source"` // which detection rule name
	MatchType  string `json:"match_type"`  // file, dir, content
	Content    string `json:"content,omitempty"`
}

// IDEExtension represents a discovered IDE extension.
type IDEExtension struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Version      string         `json:"version"`
	Publisher    string         `json:"publisher"`
	Description  string         `json:"description"`
	IsAI         bool           `json:"is_ai"`
	HasAgent     bool           `json:"has_agent"`
	IDEPath      string         `json:"ide_path"`
	ExtPath      string         `json:"ext_path"`
	Config       map[string]any `json:"config,omitempty"`
	AgentSignals []string       `json:"agent_signals,omitempty"`
}

// DiscoveredAgent is the final result of discovering one AI agent instance.
type DiscoveredAgent struct {
	Name             string            `json:"name"`
	DisplayName      string            `json:"display_name"`
	Description      string            `json:"description,omitempty"`
	Version          string            `json:"version"`
	Confidence       Confidence        `json:"confidence"`
	ConfidenceScore  int               `json:"confidence_score,omitempty"`
	ConfidenceReason string            `json:"confidence_reason,omitempty"`
	AssetType        AssetType         `json:"asset_type"`
	Category         string            `json:"category,omitempty"`
	Identity         string            `json:"identity,omitempty"`
	Liveness         string            `json:"liveness,omitempty"`
	InstallPath      string            `json:"install_path,omitempty"`
	Capabilities     []string          `json:"capabilities,omitempty"`
	Process          *ProcessInfo      `json:"process,omitempty"`
	Files            []FileEvidence    `json:"files,omitempty"`
	Extension        *IDEExtension     `json:"extension,omitempty"`
	Package          *PackageInfo      `json:"package,omitempty"`
	Binary           *BinaryInfo       `json:"binary,omitempty"`
	Probe            *ProbeInfo        `json:"probe,omitempty"`
	Application      *ApplicationInfo  `json:"application,omitempty"`
	Config           map[string]any    `json:"config,omitempty"`
	Skills           []Skill           `json:"skills,omitempty"`
	SkillDir         string            `json:"skill_dir,omitempty"` // root directory where skills were discovered
	Metadata         map[string]any    `json:"metadata,omitempty"`
	Evidence         []Evidence        `json:"evidence,omitempty"`
	Risk             *RiskInfo         `json:"risk,omitempty"`
	Correlation      *AssetCorrelation `json:"correlation,omitempty"`
}

// AssetDeployment records one client-visible deployment of a logical
// programmable asset. The same MCP server or skill can be declared by several
// agents without becoming several unrelated capabilities.
type AssetDeployment struct {
	Client      string `json:"client,omitempty"`
	Path        string `json:"path,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Liveness    string `json:"liveness,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// AssetCorrelation describes copies and variants of one native MCP server,
// skill or AI artifact across local agents and projects.
type AssetCorrelation struct {
	LineageID   string            `json:"lineage_id"`
	Kind        string            `json:"kind"`
	State       string            `json:"state"` // single | mirrored | variants
	Clients     []string          `json:"clients,omitempty"`
	Variants    int               `json:"variants"`
	Deployments []AssetDeployment `json:"deployments,omitempty"`
}

// Skill represents a discovered AI agent skill.
// Follows the Agent Skills specification: https://agentskills.io/specification
// Skills are directories containing a SKILL.md file with YAML frontmatter.
type Skill struct {
	Name            string         `json:"name"`
	DisplayName     string         `json:"display_name,omitempty"`
	Description     string         `json:"description"`
	Version         string         `json:"version,omitempty"`
	License         string         `json:"license,omitempty"`       // from Agent Skills spec
	Compatibility   string         `json:"compatibility,omitempty"` // from Agent Skills spec, e.g. ">=1.0.0"
	Tools           []SkillTool    `json:"tools,omitempty"`
	Parameters      map[string]any `json:"parameters,omitempty"`
	PromptTemplate  string         `json:"prompt_template,omitempty"`
	TriggerPatterns []string       `json:"trigger_patterns,omitempty"`
	Dependencies    []string       `json:"dependencies,omitempty"`
	FilePath        string         `json:"file_path"`
	Format          string         `json:"format"` // markdown, yaml, json
	Metadata        map[string]any `json:"metadata,omitempty"`
	// ContentHash is the SHA-256 of the whole skill folder using the same
	// deterministic algorithm as ADR Discovery. It changes when a script or
	// supporting file changes, not only when SKILL.md changes.
	ContentHash   string `json:"content_hash,omitempty"`
	ContentStatus string `json:"content_status,omitempty"`
	HostAssetID   string `json:"host_asset_id,omitempty"`
	HostName      string `json:"host_name,omitempty"`
	Identity      string `json:"identity,omitempty"`
}

// SkillTool is a tool referenced by a Skill.
type SkillTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

// ============================================================
// Package-based detection
// ============================================================

// PackageInfo holds information about an installed software package.
type PackageInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Manager string `json:"manager"` // npm, pip, apt, brew, cargo, gem, etc.
	Path    string `json:"path,omitempty"`
	Scope   string `json:"scope,omitempty"` // global, project, user
}

// ApplicationInfo is authoritative installed-software metadata read from an
// operating system inventory. It proves installation, not execution.
type ApplicationInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name,omitempty"`
	Version     string   `json:"version,omitempty"`
	Publisher   string   `json:"publisher,omitempty"`
	InstallPath string   `json:"install_path"`
	Executable  string   `json:"executable,omitempty"`
	Source      string   `json:"source"`
	Scope       string   `json:"scope,omitempty"`
	Description string   `json:"description,omitempty"`
	Categories  []string `json:"categories,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// BinaryInfo holds information about a discovered CLI binary in PATH.
type BinaryInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
}

// ============================================================
// Command-based probing (type + version)
// ============================================================

// ProbeInfo holds the result of executing a probe command.
type ProbeInfo struct {
	Command string `json:"command"`
	Output  string `json:"output,omitempty"`
	Matched bool   `json:"matched"`
}
