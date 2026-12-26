// Package plugin exposes a stable integration surface for embedding
// ai-asset-discovery without coupling callers to internal scanner packages.
package plugin

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/discovery"
	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/scanner"
)

func firstNonEmptyIdentity(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return "unknown"
}

func extensionIdentity(extension *model.IDEExtension) string {
	if extension == nil {
		return ""
	}
	if value := strings.TrimSpace(extension.ID); value != "" {
		return "extension:" + strings.ToLower(value)
	}
	if value := strings.TrimSpace(extension.ExtPath); value != "" {
		return filepath.ToSlash(value)
	}
	return ""
}

const APIVersion = "2"

type ScanMode string

const (
	ScanFull      ScanMode = "full"
	ScanProcesses ScanMode = "processes"
)

type Options struct {
	HomeDir            string
	HomeDirs           []string
	SearchPaths        []string
	Mode               ScanMode
	LowImpact          bool
	DedicatedCPUBudget bool
	CPUBudgetPercent   float64
	DisableCPUPacing   bool
	ForcePrivileged    bool
	HomeOnly           bool
}

type Process struct {
	PID        int    `json:"pid"`
	Name       string `json:"name"`
	CmdLine    string `json:"cmdline,omitempty"`
	CWD        string `json:"cwd,omitempty"`
	Executable string `json:"executable,omitempty"`
	PPID       int    `json:"ppid,omitempty"`
	User       string `json:"user,omitempty"`
}

type Skill struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	FilePath      string   `json:"file_path"`
	Format        string   `json:"format,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	ContentHash   string   `json:"content_hash,omitempty"`
	ContentStatus string   `json:"content_status,omitempty"`
	Identity      string   `json:"identity,omitempty"`
	HostAssetID   string   `json:"host_asset_id,omitempty"`
	HostName      string   `json:"host_name,omitempty"`
}

type Evidence struct {
	Channel    string `json:"channel"`
	Source     string `json:"source,omitempty"`
	Path       string `json:"path,omitempty"`
	Proof      string `json:"proof,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

type Risk struct {
	Pinned       *bool    `json:"pinned,omitempty"`
	Factors      []string `json:"factors,omitempty"`
	EnvNames     []string `json:"env_names,omitempty"`
	HeaderNames  []string `json:"header_names,omitempty"`
	Transport    string   `json:"transport,omitempty"`
	AuditSignals []string `json:"audit_signals,omitempty"`
	AuditHash    string   `json:"audit_hash,omitempty"`
}

type AssetDeployment struct {
	Client      string `json:"client,omitempty"`
	Path        string `json:"path,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Liveness    string `json:"liveness,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type Correlation struct {
	LineageID   string            `json:"lineage_id"`
	Kind        string            `json:"kind"`
	State       string            `json:"state"`
	Clients     []string          `json:"clients,omitempty"`
	Variants    int               `json:"variants"`
	Deployments []AssetDeployment `json:"deployments,omitempty"`
}

type ScanIssue struct {
	Surface string `json:"surface"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type Coverage struct {
	Complete     bool        `json:"complete"`
	ScannedRoots []string    `json:"scanned_roots,omitempty"`
	Issues       []ScanIssue `json:"issues,omitempty"`
	OutOfScope   []string    `json:"out_of_scope,omitempty"`
}

type ReviewItem struct {
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Score   int      `json:"score"`
	Signals []string `json:"signals,omitempty"`
}

type Asset struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	DisplayName      string         `json:"display_name"`
	Description      string         `json:"description,omitempty"`
	Version          string         `json:"version,omitempty"`
	Confidence       string         `json:"confidence"`
	ConfidenceScore  int            `json:"confidence_score,omitempty"`
	ConfidenceReason string         `json:"confidence_reason,omitempty"`
	AssetType        string         `json:"asset_type"`
	Category         string         `json:"category,omitempty"`
	Identity         string         `json:"identity,omitempty"`
	Liveness         string         `json:"liveness,omitempty"`
	InstallPath      string         `json:"install_path,omitempty"`
	Capabilities     []string       `json:"capabilities,omitempty"`
	Process          *Process       `json:"process,omitempty"`
	BinaryPath       string         `json:"binary_path,omitempty"`
	ExtensionID      string         `json:"extension_id,omitempty"`
	IDEPath          string         `json:"ide_path,omitempty"`
	Evidence         []string       `json:"evidence,omitempty"`
	EvidenceDetails  []Evidence     `json:"evidence_details,omitempty"`
	Risk             *Risk          `json:"risk,omitempty"`
	Correlation      *Correlation   `json:"correlation,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
	SkillNames       []string       `json:"skill_names,omitempty"`
	Skills           []Skill        `json:"skills,omitempty"`
	SkillCount       int            `json:"skill_count"`
}

type Summary struct {
	TotalAgents     int            `json:"total_agents"`
	ConfirmedAgents int            `json:"confirmed_agents"`
	PossibleAgents  int            `json:"possible_agents"`
	GhostAgents     int            `json:"ghost_agents"`
	TotalSkills     int            `json:"total_skills"`
	ByType          map[string]int `json:"by_type"`
	Errors          []string       `json:"errors,omitempty"`
}

// ProcessTable exposes executable paths and parent PIDs from the same successful scan.
type ProcessTable = scanner.ProcessTable

type Result struct {
	ProcessTable *ProcessTable `json:"-"`
	APIVersion   string        `json:"api_version"`
	Summary      Summary       `json:"summary"`
	Assets       []Asset       `json:"assets"`
	ReviewQueue  []ReviewItem  `json:"review_queue,omitempty"`
	Coverage     Coverage      `json:"coverage"`
}

type Plugin struct {
	engine    *discovery.Engine
	rulesHash [sha256.Size]byte
	homeDir   string
	cached    *discovery.Result
}

var discoveryMu sync.Mutex

func New() *Plugin {
	return &Plugin{}
}

func (plugin *Plugin) Discover(ctx context.Context, rules []byte) (Result, error) {
	return plugin.DiscoverWithOptions(ctx, rules, Options{})
}

func (plugin *Plugin) DiscoverWithOptions(ctx context.Context, rules []byte, options Options) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if len(rules) == 0 {
		return Result{}, errors.New("asset discovery rules are required")
	}
	discoveryMu.Lock()
	defer discoveryMu.Unlock()
	if options.HomeDir != "" {
		restore := config.SetHomeDirectory(options.HomeDir)
		defer restore()
	}
	rulesHash := sha256.Sum256(rules)
	reuseEngine := options.Mode == ScanProcesses &&
		plugin.engine != nil &&
		plugin.cached != nil &&
		plugin.rulesHash == rulesHash &&
		plugin.homeDir == options.HomeDir
	if !reuseEngine {
		plugin.engine = discovery.NewEngine()
		if err := plugin.engine.LoadRulesFromBytes(rules); err != nil {
			plugin.engine = nil
			plugin.cached = nil
			return Result{}, fmt.Errorf("load asset discovery rules: %w", err)
		}
		plugin.rulesHash = rulesHash
		plugin.homeDir = options.HomeDir
		plugin.cached = nil
	}
	plugin.engine.SetLowImpact(options.LowImpact)
	plugin.engine.SetDedicatedCPUBudget(options.DedicatedCPUBudget)
	plugin.engine.SetCPUBudgetPercent(options.CPUBudgetPercent)
	plugin.engine.SetCPUPacingDisabled(options.DisableCPUPacing)
	homeDirs := append([]string(nil), options.HomeDirs...)
	if options.HomeDir != "" {
		homeDirs = append(homeDirs, options.HomeDir)
	}
	plugin.engine.SetExecutionPolicy(scanner.ExecutionPolicy{
		ForcePrivileged: options.ForcePrivileged,
		HomeDirs:        homeDirs,
		SearchPaths:     append([]string(nil), options.SearchPaths...),
		HomeOnly:        options.HomeOnly,
	}, options.HomeDir)

	var discovered *discovery.Result
	var err error
	if options.Mode == ScanProcesses && reuseEngine {
		discovered, err = plugin.engine.RunProcessOnlyContext(ctx, plugin.cached)
	} else if options.Mode == ScanProcesses {
		discovered, err = plugin.engine.RunBootstrapProcessesContext(ctx)
	} else {
		discovered, err = plugin.engine.RunContext(ctx)
	}
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil && discovered == nil {
		return Result{}, err
	}
	plugin.cached = discovered
	return convertResult(discovered), nil
}

func convertResult(discovered *discovery.Result) Result {
	result := Result{
		APIVersion:   APIVersion,
		ProcessTable: discovered.ProcessTable,
		Summary: Summary{
			TotalAgents:     discovered.Summary.TotalAgents,
			ConfirmedAgents: discovered.Summary.ConfirmedAgents,
			PossibleAgents:  discovered.Summary.PossibleAgents,
			GhostAgents:     discovered.Summary.GhostAgents,
			TotalSkills:     discovered.Summary.TotalSkills,
			ByType:          discovered.Summary.ByType,
			Errors:          append([]string(nil), discovered.Summary.Errors...),
		},
		Assets:      make([]Asset, 0, len(discovered.Agents)),
		ReviewQueue: make([]ReviewItem, 0, len(discovered.Review)),
		Coverage:    convertCoverage(discovered.Coverage),
	}
	for _, item := range discovered.Agents {
		result.Assets = append(result.Assets, convertAsset(item))
	}
	for _, item := range discovered.Review {
		result.ReviewQueue = append(result.ReviewQueue, ReviewItem{
			Name: item.Name, Path: item.Path, Score: item.Score,
			Signals: append([]string(nil), item.Signals...),
		})
	}
	return result
}

func convertAsset(item model.DiscoveredAgent) Asset {
	identity := firstNonEmptyIdentity(
		item.Identity,
		item.InstallPath,
		extensionIdentity(item.Extension),
		item.Name,
	)
	asset := Asset{
		ID:               identity,
		Name:             item.Name,
		DisplayName:      item.DisplayName,
		Description:      item.Description,
		Version:          item.Version,
		Confidence:       string(item.Confidence),
		ConfidenceScore:  item.ConfidenceScore,
		ConfidenceReason: item.ConfidenceReason,
		AssetType:        string(item.AssetType),
		Category:         item.Category,
		Identity:         identity,
		Liveness:         item.Liveness,
		InstallPath:      item.InstallPath,
		Capabilities:     append([]string(nil), item.Capabilities...),
		SkillCount:       len(item.Skills),
	}
	if asset.DisplayName == "" {
		asset.DisplayName = asset.Name
	}
	if item.Process != nil {
		asset.Process = &Process{
			PID:        item.Process.PID,
			Name:       item.Process.Name,
			CmdLine:    item.Process.CmdLine,
			CWD:        item.Process.CWD,
			Executable: item.Process.Executable,
			PPID:       item.Process.PPID,
			User:       item.Process.User,
		}
	}
	if item.Binary != nil {
		asset.BinaryPath = item.Binary.Path
	}
	if item.Application != nil {
		if asset.InstallPath == "" {
			asset.InstallPath = item.Application.InstallPath
		}
		for _, value := range []string{item.Application.InstallPath, item.Application.Executable} {
			if value != "" {
				asset.Evidence = append(asset.Evidence, value)
			}
		}
	}
	if item.Extension != nil {
		asset.ExtensionID = item.Extension.ID
		asset.IDEPath = item.Extension.IDEPath
	}
	for _, evidence := range item.Files {
		if evidence.Path != "" {
			asset.Evidence = append(asset.Evidence, evidence.Path)
		}
	}
	for _, evidence := range item.Evidence {
		asset.EvidenceDetails = append(asset.EvidenceDetails, Evidence{
			Channel: string(evidence.Channel), Source: evidence.Source,
			Path: evidence.Path, Proof: evidence.Proof,
			Confidence: string(evidence.Confidence),
		})
	}
	if item.Risk != nil {
		asset.Risk = &Risk{
			Pinned:       item.Risk.Pinned,
			Factors:      append([]string(nil), item.Risk.Factors...),
			EnvNames:     append([]string(nil), item.Risk.EnvNames...),
			HeaderNames:  append([]string(nil), item.Risk.HeaderNames...),
			Transport:    item.Risk.Transport,
			AuditSignals: append([]string(nil), item.Risk.AuditSignals...),
			AuditHash:    item.Risk.AuditHash,
		}
	}
	if item.Correlation != nil {
		correlation := &Correlation{
			LineageID: item.Correlation.LineageID,
			Kind:      item.Correlation.Kind,
			State:     item.Correlation.State,
			Clients:   append([]string(nil), item.Correlation.Clients...),
			Variants:  item.Correlation.Variants,
		}
		for _, deployment := range item.Correlation.Deployments {
			correlation.Deployments = append(correlation.Deployments, AssetDeployment{
				Client:      deployment.Client,
				Path:        deployment.Path,
				Scope:       deployment.Scope,
				Liveness:    deployment.Liveness,
				Fingerprint: deployment.Fingerprint,
			})
		}
		asset.Correlation = correlation
	}
	if item.Package != nil {
		asset.Evidence = append(asset.Evidence, item.Package.Name+"@"+item.Package.Version)
	}
	if len(item.Metadata) > 0 {
		asset.Metadata = make(map[string]any, len(item.Metadata))
		for key, value := range item.Metadata {
			asset.Metadata[key] = value
		}
	}
	if item.Binary != nil {
		asset.Evidence = append(asset.Evidence, item.Binary.Path)
	}
	if item.Extension != nil {
		asset.Evidence = append(asset.Evidence, item.Extension.ExtPath)
	}
	for _, skill := range item.Skills {
		if skill.Name != "" {
			asset.SkillNames = append(asset.SkillNames, skill.Name)
		}
		converted := Skill{
			Name:          skill.Name,
			Description:   skill.Description,
			FilePath:      skill.FilePath,
			Format:        skill.Format,
			ContentHash:   skill.ContentHash,
			ContentStatus: skill.ContentStatus,
			Identity:      skill.Identity,
			HostAssetID:   skill.HostAssetID,
			HostName:      skill.HostName,
		}
		for _, tool := range skill.Tools {
			if tool.Name != "" {
				converted.Tools = append(converted.Tools, tool.Name)
			}
		}
		asset.Skills = append(asset.Skills, converted)
	}
	return asset
}

func convertCoverage(coverage model.ScanCoverage) Coverage {
	result := Coverage{
		Complete:     coverage.Complete,
		ScannedRoots: append([]string(nil), coverage.ScannedRoots...),
		OutOfScope:   append([]string(nil), coverage.OutOfScope...),
	}
	for _, issue := range coverage.Issues {
		result.Issues = append(result.Issues, ScanIssue{
			Surface: issue.Surface, Path: issue.Path, Status: issue.Status, Reason: issue.Reason,
		})
	}
	return result
}
