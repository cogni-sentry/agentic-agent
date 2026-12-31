package assetdiscovery

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	assetplugin "github.com/ai-asset-discovery/plugin"

	"agentic-agent/internal/assets"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

//go:embed agents.yaml
var rules []byte

const (
	localConversationRefreshInterval          = 30 * time.Second
	maxLocalConversationSnapshotTransferBytes = 32 << 20
)

type Plugin struct {
	client                  *assetplugin.Plugin
	clients                 map[string]*assetplugin.Plugin
	mu                      sync.RWMutex
	scanMu                  sync.Mutex
	skillFilesMu            sync.Mutex
	skillFiles              map[string][]telemetry.AssetSkillFile
	report                  assets.Report
	homeDir                 string
	homeDirs                []string
	homeOnly                bool
	platformRoots           map[string]string
	assetAPIPaths           []string
	lowImpact               bool
	dedicatedCPUBudget      bool
	cpuBudgetPercent        float64
	disableCPUPacing        bool
	cpuPacer                func(context.Context)
	forcePrivileged         bool
	deepSeekSessions        map[string][]telemetry.AssetLocalSession
	deepSeekBundles         map[string][]string
	localConversations      map[string][]localConversationRecord
	localConversationIssues []localConversationIssue
	localRefreshAt          time.Time
}

func New() *Plugin {
	return &Plugin{client: assetplugin.New()}
}

func newWithHomeDirectory(homeDir string) *Plugin {
	return &Plugin{client: assetplugin.New(), homeDir: homeDir, homeOnly: true}
}

func (plugin *Plugin) WithLowImpact(enabled bool) *Plugin {
	plugin.lowImpact = enabled
	return plugin
}

func (plugin *Plugin) WithDedicatedCPUBudget(enabled bool) *Plugin {
	plugin.dedicatedCPUBudget = enabled
	return plugin
}

func (plugin *Plugin) WithCPUBudgetPercent(percent float64) *Plugin {
	plugin.cpuBudgetPercent = percent
	return plugin
}

// WithCPUPacingDisabled disables the discovery engine's cooperative CPU pacer
// without disabling low-impact scanning. The outer pacer is configured
// separately so a one-shot user scan can omit its optional CPU budget.
func (plugin *Plugin) WithCPUPacingDisabled(disabled bool) *Plugin {
	plugin.disableCPUPacing = disabled
	return plugin
}

// WithCPUPacer installs an outer budget check covering local transcript
// adapters and post-processing in addition to the discovery engine's internal
// phase pacing.
func (plugin *Plugin) WithCPUPacer(pace func(context.Context)) *Plugin {
	plugin.cpuPacer = pace
	return plugin
}

func (plugin *Plugin) paceCPU(ctx context.Context) {
	if plugin != nil && plugin.cpuPacer != nil {
		plugin.cpuPacer(ctx)
	}
}

// WithHomeDirectories configures every interactive user profile that should be
// inventoried. A machine-wide agent runs as SYSTEM, so relying on its own
// os.UserHomeDir silently omits relocated and multi-user profiles.
func (plugin *Plugin) WithHomeDirectories(homeDirs []string) *Plugin {
	plugin.homeDirs = normalizeHomeDirectories(homeDirs)
	return plugin
}

// WithPlatformExports configures authorized, already-materialized export
// directories. Each surface (identity, gateway, lowcode, saas, cloud, or
// network) reads only the files below its own directory.
func (plugin *Plugin) WithPlatformExports(roots map[string]string) *Plugin {
	plugin.platformRoots = make(map[string]string, len(roots))
	for surface, root := range roots {
		if strings.TrimSpace(surface) != "" && strings.TrimSpace(root) != "" {
			plugin.platformRoots[strings.TrimSpace(surface)] = strings.TrimSpace(root)
		}
	}
	return plugin
}

// LocalConversationSnapshots returns the unredacted transient view discovered
// by the local transcript adapters. The inventory keeps only the bounded,
// display-safe AssetLocalSession copy; security consumers receive this
// separate snapshot with the same row identity and message order.
func (plugin *Plugin) LocalConversationSnapshots() []assets.LocalConversationSnapshot {
	if plugin == nil {
		return nil
	}
	plugin.mu.RLock()
	defer plugin.mu.RUnlock()
	byKey := make(map[string]assets.LocalConversationSnapshot)
	for home, records := range plugin.localConversations {
		for _, record := range records {
			if len(record.Analysis) == 0 || strings.TrimSpace(record.Session.ID) == "" {
				continue
			}
			source := strings.TrimSpace(record.Session.Source)
			if source == "" {
				source = strings.TrimSpace(record.Evidence.Source)
			}
			appName := ""
			if len(record.AssetNames) > 0 {
				appName = record.AssetNames[0]
			}
			if strings.EqualFold(record.AppID, workBuddyAppID) ||
				strings.EqualFold(record.AppID, workBuddyGenericAppID) {
				appName = "WorkBuddy"
			} else if strings.EqualFold(record.AppID, doubaoAppID) {
				appName = "Doubao"
			}
			provider, targetHost, protocol := localConversationRouting(
				record.AppID, source,
			)
			snapshot := assets.LocalConversationSnapshot{
				Home: home, Source: source,
				CaptureSource: strings.TrimSpace(record.Session.CaptureSource),
				AppID:         strings.TrimSpace(record.AppID),
				AppName:       appName,
				Provider:      provider,
				TargetHost:    targetHost,
				Protocol:      protocol,
				SessionID:     strings.TrimSpace(record.Session.ID),
				Model:         record.Session.Model,
				Title:         record.Session.Title,
				Workspace:     record.Session.Workspace,
				UpdatedAt:     record.Session.UpdatedAt,
				Messages:      append([]telemetry.AIMessagePreview(nil), record.Analysis...),
				Truncated:     record.AnalysisTrunc,
			}
			for _, message := range snapshot.Messages {
				if message.Truncated {
					snapshot.Truncated = true
					break
				}
			}
			key := strings.Join([]string{
				home, snapshot.Source, snapshot.AppID, snapshot.SessionID,
			}, "\x00")
			previous, found := byKey[key]
			if !found || len(snapshot.Messages) > len(previous.Messages) ||
				len(snapshot.Messages) == len(previous.Messages) &&
					snapshot.UpdatedAt.After(previous.UpdatedAt) {
				byKey[key] = snapshot
			}
		}
	}
	result := make([]assets.LocalConversationSnapshot, 0, len(byKey))
	for _, snapshot := range byKey {
		result = append(result, snapshot)
	}
	sort.Slice(result, func(left, right int) bool {
		if !result[left].UpdatedAt.Equal(result[right].UpdatedAt) {
			return result[left].UpdatedAt.After(result[right].UpdatedAt)
		}
		leftKey := result[left].Home + "\x00" + result[left].Source +
			"\x00" + result[left].AppID + "\x00" + result[left].SessionID
		rightKey := result[right].Home + "\x00" + result[right].Source +
			"\x00" + result[right].AppID + "\x00" + result[right].SessionID
		return leftKey < rightKey
	})
	return boundLocalConversationSnapshots(
		result, maxLocalConversationSnapshotTransferBytes,
	)
}

func boundLocalConversationSnapshots(
	snapshots []assets.LocalConversationSnapshot,
	limit int,
) []assets.LocalConversationSnapshot {
	if limit <= 0 {
		return nil
	}
	bounded := make([]assets.LocalConversationSnapshot, 0, len(snapshots))
	transferBytes := 0
	for _, snapshot := range snapshots {
		size := localConversationSnapshotTransferSize(snapshot)
		if size > limit {
			// Preserve the stable row identity but discard an unbounded
			// transcript before crossing the parent/child IPC contract.
			snapshot.Messages = nil
			snapshot.Truncated = true
			size = localConversationSnapshotTransferSize(snapshot)
		}
		if transferBytes+size > limit {
			break
		}
		transferBytes += size
		bounded = append(bounded, snapshot)
	}
	return bounded
}

func localConversationJSONStringSize(value string) int {
	if value == "" {
		return 0
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return len(value)
	}
	return len(encoded)
}

func localConversationSnapshotTransferSize(
	snapshot assets.LocalConversationSnapshot,
) int {
	// Fixed slack covers JSON field names, punctuation, timestamps, booleans,
	// and numeric fields. Every variable string is measured as its encoded JSON
	// form so escaping cannot hide a large transfer.
	size := 512
	size += localConversationJSONStringSize(snapshot.Home)
	size += localConversationJSONStringSize(snapshot.Source)
	size += localConversationJSONStringSize(snapshot.CaptureSource)
	size += localConversationJSONStringSize(snapshot.AppID)
	size += localConversationJSONStringSize(snapshot.AppName)
	size += localConversationJSONStringSize(snapshot.Provider)
	size += localConversationJSONStringSize(snapshot.TargetHost)
	size += localConversationJSONStringSize(snapshot.Protocol)
	size += localConversationJSONStringSize(snapshot.SessionID)
	size += localConversationJSONStringSize(snapshot.Model)
	size += localConversationJSONStringSize(snapshot.Title)
	size += localConversationJSONStringSize(snapshot.Workspace)
	for _, message := range snapshot.Messages {
		size += 128
		size += localConversationJSONStringSize(message.Role)
		size += localConversationJSONStringSize(message.Event)
		size += localConversationJSONStringSize(message.Content)
		size += localConversationJSONStringSize(message.ToolName)
		size += localConversationJSONStringSize(message.ToolUseID)
		for _, call := range message.ToolCalls {
			size += localConversationJSONStringSize(call)
		}
		for _, detail := range message.ToolCallDetails {
			size += 64
			size += localConversationJSONStringSize(detail.ID)
			size += localConversationJSONStringSize(detail.Name)
			size += localConversationJSONStringSize(detail.Arguments)
		}
	}
	return size
}

// RefreshLocalConversations updates only the bounded application transcript
// adapters. Certificate-pinned clients cannot expose model messages through
// network MITM, so refreshing these files independently avoids waiting for a
// full filesystem or Skill inventory pass. A concurrent full/process scan owns
// scanMu and the caller simply retries on its next tick.
func (plugin *Plugin) RefreshLocalConversations(
	ctx context.Context,
) ([]assets.LocalConversationSnapshot, error) {
	if plugin == nil {
		return nil, nil
	}
	if !plugin.scanMu.TryLock() {
		return nil, assets.ErrLocalConversationRefreshBusy
	}
	defer plugin.scanMu.Unlock()
	homes := discoverHomeDirectories(plugin.homeDir, plugin.homeDirs)
	if len(homes) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conversations, issues := discoverMonitoredLocalConversationHistoryWithIssues(ctx, homes)
	plugin.paceCPU(ctx)
	plugin.mu.Lock()
	plugin.localConversations = conversations
	plugin.localConversationIssues = append(
		plugin.localConversationIssues[:0], issues...,
	)
	plugin.localRefreshAt = time.Now()
	plugin.mu.Unlock()
	return plugin.LocalConversationSnapshots(), nil
}

func localConversationRouting(appID, source string) (provider, host, protocol string) {
	switch {
	case strings.EqualFold(appID, workBuddyAppID) ||
		strings.EqualFold(appID, workBuddyGenericAppID) ||
		strings.Contains(strings.ToLower(source), "workbuddy"):
		return "workbuddy", "workbuddy.local", "local-workbuddy"
	case strings.EqualFold(appID, doubaoAppID) ||
		strings.Contains(strings.ToLower(source), "doubao"):
		return "doubao", "doubao.local", "local-doubao"
	default:
		normalized := normalizedAssetName(source)
		if normalized == "" {
			normalized = "unknown"
		}
		return normalized, normalized + ".local", "local-" + normalized
	}
}

func (plugin *Plugin) Scan(ctx context.Context, mode assets.ScanMode) ([]telemetry.AssetSummary, error) {
	plugin.scanMu.Lock()
	defer plugin.scanMu.Unlock()

	discoveryMode := assetplugin.ScanFull
	if mode == assets.ScanProcesses {
		discoveryMode = assetplugin.ScanProcesses
	}
	homes := discoverHomeDirectories(plugin.homeDir, plugin.homeDirs)
	if len(homes) > 0 && (mode == assets.ScanFull ||
		plugin.localConversations == nil ||
		time.Since(plugin.localRefreshAt) >= localConversationRefreshInterval) {
		// Local transcript adapters are bounded and normally complete in
		// milliseconds. Run them before the broad filesystem/application walk
		// so a long or timed-out asset scan cannot suppress newly observed
		// certificate-pinned conversations.
		discover := discoverLocalConversationHistoryWithIssues
		if mode == assets.ScanProcesses {
			discover = discoverMonitoredLocalConversationHistoryWithIssues
		}
		conversations, issues := discover(ctx, homes)
		plugin.paceCPU(ctx)
		plugin.mu.Lock()
		plugin.localConversations = conversations
		plugin.localConversationIssues = append(
			plugin.localConversationIssues[:0], issues...,
		)
		plugin.localRefreshAt = time.Now()
		plugin.mu.Unlock()
	}
	plugin.mu.RLock()
	localConversations := plugin.localConversations
	plugin.mu.RUnlock()
	ambientPath := os.Getenv("PATH")
	searchPaths := scopedSearchPaths(ambientPath, homes)
	if plugin.homeOnly {
		searchPaths = scopedHomeSearchPaths(homes)
	}
	results := make([]assetplugin.Result, 0, len(homes))
	if len(homes) == 0 {
		result, err := plugin.clientForHome("").DiscoverWithOptions(ctx, rules, assetplugin.Options{
			SearchPaths:        searchPaths,
			Mode:               discoveryMode,
			LowImpact:          plugin.lowImpact,
			HomeOnly:           plugin.homeOnly,
			DedicatedCPUBudget: plugin.dedicatedCPUBudget,
			CPUBudgetPercent:   plugin.cpuBudgetPercent,
			DisableCPUPacing:   plugin.disableCPUPacing,
			ForcePrivileged:    plugin.forcePrivileged,
		})
		if err != nil {
			return nil, err
		}
		plugin.paceCPU(ctx)
		results = append(results, result)
	} else if mode == assets.ScanProcesses {
		// Process inventory is machine-wide. Keep the primary home so its plugin
		// instance reuses the full-scan cache instead of triggering a full scan
		// every 15 seconds.
		result, err := plugin.clientForHome(homes[0]).DiscoverWithOptions(ctx, rules, assetplugin.Options{
			HomeDir:            homes[0],
			HomeDirs:           homes,
			SearchPaths:        searchPaths,
			Mode:               discoveryMode,
			LowImpact:          plugin.lowImpact,
			HomeOnly:           plugin.homeOnly,
			DedicatedCPUBudget: plugin.dedicatedCPUBudget,
			CPUBudgetPercent:   plugin.cpuBudgetPercent,
			DisableCPUPacing:   plugin.disableCPUPacing,
			ForcePrivileged:    plugin.forcePrivileged,
		})
		if err != nil {
			return nil, err
		}
		plugin.paceCPU(ctx)
		results = append(results, result)
	} else {
		for _, home := range homes {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			result, err := plugin.clientForHome(home).DiscoverWithOptions(ctx, rules, assetplugin.Options{
				HomeDir:            home,
				HomeDirs:           homes,
				SearchPaths:        searchPaths,
				Mode:               discoveryMode,
				LowImpact:          plugin.lowImpact,
				HomeOnly:           plugin.homeOnly,
				DedicatedCPUBudget: plugin.dedicatedCPUBudget,
				CPUBudgetPercent:   plugin.cpuBudgetPercent,
				DisableCPUPacing:   plugin.disableCPUPacing,
				ForcePrivileged:    plugin.forcePrivileged,
			})
			if err != nil {
				return nil, err
			}
			plugin.paceCPU(ctx)
			results = append(results, result)
		}
	}
	result := mergeDiscoveryResults(results)
	if len(homes) > 0 && (mode == assets.ScanFull || plugin.deepSeekSessions == nil) {
		plugin.deepSeekSessions, plugin.deepSeekBundles =
			discoverDeepSeekHarnessLocalState(ctx, homes)
		plugin.paceCPU(ctx)
	}
	if len(homes) == 0 {
		result.Coverage.Complete = false
		result.Coverage.Issues = append(result.Coverage.Issues, assetplugin.ScanIssue{
			Surface: "user_profiles",
			Status:  "unavailable",
			Reason:  "no accessible user home directory was found",
		})
	}
	plugin.setReport(result)
	summaries := make([]telemetry.AssetSummary, 0, len(result.Assets))
	refreshedSkillFiles := make(map[string]bool)
	for _, asset := range result.Assets {
		summary := telemetry.AssetSummary{
			ID:               asset.ID,
			Name:             asset.Name,
			DisplayName:      asset.DisplayName,
			Description:      asset.Description,
			Version:          asset.Version,
			Confidence:       asset.Confidence,
			ConfidenceScore:  asset.ConfidenceScore,
			ConfidenceReason: asset.ConfidenceReason,
			AssetType:        asset.AssetType,
			Category:         asset.Category,
			AssetClass:       protocol.DeriveAssetClass(asset.Category, asset.AssetType),
			DiscoverySource:  "endpoint",
			Source:           "endpoint",
			Identity:         asset.Identity,
			Liveness:         asset.Liveness,
			InstallPath:      asset.InstallPath,
			Capabilities:     append([]string(nil), asset.Capabilities...),
			BinaryPath:       asset.BinaryPath,
			ExtensionID:      asset.ExtensionID,
			IDEPath:          asset.IDEPath,
			Evidence:         append([]string(nil), asset.Evidence...),
			SkillNames:       append([]string(nil), asset.SkillNames...),
			SkillCount:       asset.SkillCount,
		}
		if summary.Description == "" {
			summary.Description = assetDetailText(asset.Metadata, "description")
		}
		for _, evidence := range asset.EvidenceDetails {
			summary.EvidenceDetails = append(summary.EvidenceDetails, telemetry.AssetEvidence{
				Channel: evidence.Channel, Source: evidence.Source, Path: evidence.Path,
				Proof: evidence.Proof, Confidence: evidence.Confidence,
			})
		}
		if asset.Risk != nil {
			summary.Risk = &telemetry.AssetRisk{
				Pinned:       asset.Risk.Pinned,
				Factors:      append([]string(nil), asset.Risk.Factors...),
				EnvNames:     append([]string(nil), asset.Risk.EnvNames...),
				HeaderNames:  append([]string(nil), asset.Risk.HeaderNames...),
				Transport:    asset.Risk.Transport,
				AuditSignals: append([]string(nil), asset.Risk.AuditSignals...),
				AuditHash:    asset.Risk.AuditHash,
			}
		}
		if details := assetDetails(asset); len(details) > 0 {
			summary.Details = details
		}
		for _, skill := range asset.Skills {
			// Inventory is metadata-only. Skill bodies and directory snapshots
			// can contain private prompts, scripts and internal documents, so
			// they are fetched only by the explicit, bounded skill-scan path.
			// Keeping files as metadata also prevents a 15-second refresh from
			// re-reading and re-uploading megabytes of unchanged content.
			var files []telemetry.AssetSkillFile
			if asset.AssetType == "skill" || asset.Category == "skill" {
				files = plugin.skillFileMetadata(skill.FilePath, mode == assets.ScanFull)
				refreshedSkillFiles[filepath.Clean(skill.FilePath)] = true
			}
			contentStatus := skill.ContentStatus
			if contentStatus == "" || contentStatus == "complete" {
				contentStatus = "not_transferred"
			}
			summary.Skills = append(summary.Skills, telemetry.AssetSkill{
				Name:          skill.Name,
				Description:   skill.Description,
				FilePath:      skill.FilePath,
				Format:        skill.Format,
				Tools:         append([]string(nil), skill.Tools...),
				ContentHash:   skill.ContentHash,
				ContentStatus: contentStatus,
				Identity:      skill.Identity,
				HostAssetID:   skill.HostAssetID,
				HostName:      skill.HostName,
				Files:         files,
			})
		}
		enrichDeepSeekHarnessAsset(
			asset, &summary, plugin.deepSeekSessions, plugin.deepSeekBundles,
		)
		localConversationHome := localConversationHomeForSummary(
			summary, localConversations,
		)
		attachLocalConversationHistory(
			&summary, localConversationHome, localConversations,
		)
		if asset.Process != nil {
			summary.PID = asset.Process.PID
			summary.ProcessName = asset.Process.Name
			summary.Running = asset.Process.PID > 0
			summary.Executable = processExecutable(asset.Process.Executable, asset.Process.CmdLine)
		}
		summaries = append(summaries, summary)
	}
	summaries = promoteSessionBackedLocalConversationAssets(
		summaries, localConversations,
	)
	if mode == assets.ScanFull {
		plugin.pruneSkillFileMetadata(refreshedSkillFiles)
	}
	if mode == assets.ScanFull {
		platformAssets, platformReport, platformErr := plugin.scanPlatformExports(ctx)
		if platformErr != nil {
			return nil, platformErr
		}
		summaries = append(summaries, platformAssets...)
		plugin.appendReport(platformReport)
		apiAssets, apiReport, apiErr := plugin.scanPlatformAPISources(ctx)
		if apiErr != nil {
			return nil, apiErr
		}
		summaries = append(summaries, apiAssets...)
		plugin.appendReport(apiReport)
	}
	for index := range summaries {
		preferredAppExecutable := applicationExecutable(summaries[index].Evidence)
		if preferredAppExecutable != "" &&
			(summaries[index].Category == "browser" || summaries[index].Category == "desktop_app") {
			summaries[index].Executable = preferredAppExecutable
			summaries[index].ProcessName = filepath.Base(preferredAppExecutable)
		}
		if summaries[index].Executable == "" {
			summaries[index].Executable = preferredAppExecutable
			if summaries[index].Executable == "" && summaries[index].AssetType == "ide_extension" {
				summaries[index].Executable = ideHostExecutable(summaries[index].IDEPath)
			}
			if summaries[index].Executable != "" && summaries[index].ProcessName == "" {
				summaries[index].ProcessName = filepath.Base(summaries[index].Executable)
			}
		}
		if summaries[index].Executable != "" {
			if summaries[index].ProcessName == "" ||
				strings.HasPrefix(summaries[index].ProcessName, string(filepath.Separator)) {
				summaries[index].ProcessName = filepath.Base(summaries[index].Executable)
			}
			identity := telemetry.ProcessInfo{Executable: summaries[index].Executable}
			telemetry.EnrichProcessIdentity(ctx, &identity)
			if summaries[index].AppID == "" {
				summaries[index].AppID = identity.AppID
			}
			if summaries[index].TeamID == "" {
				summaries[index].TeamID = identity.TeamID
			}
		}
		promoteApplicationLiveness(&summaries[index])
	}
	summaries = filterAssetsOutsideConfiguredHomes(summaries, homes)
	plugin.paceCPU(ctx)
	return filterGuardOwnProcesses(mergeAssetSummaries(summaries)), nil
}

func promoteApplicationLiveness(summary *telemetry.AssetSummary) {
	if summary == nil || summary.Liveness != "declared_only" {
		return
	}
	if summary.Category != "browser" && summary.Category != "desktop_app" {
		return
	}
	if executableCandidate(summary.Executable) {
		summary.Liveness = "installed"
	}
}

// promoteSessionBackedLocalConversationAssets closes the gap between a
// confirmed transcript and a package-only fallback asset. A Linux client can
// have an Agent profile and local conversations without a desktop package, so
// the scanner only emits a possible workspace artifact. A confirmed transcript
// is stronger application evidence and promotes that one fallback in place to
// the same canonical identity used by installed/running application discovery.
func promoteSessionBackedLocalConversationAssets(
	summaries []telemetry.AssetSummary,
	recordsByHome map[string][]localConversationRecord,
) []telemetry.AssetSummary {
	for home, records := range recordsByHome {
		for _, record := range records {
			if !strings.EqualFold(
				strings.TrimSpace(record.Evidence.Confidence), "confirmed",
			) || strings.TrimSpace(record.Session.ID) == "" ||
				len(record.AssetNames) == 0 ||
				len(record.FallbackAssetNames) == 0 {
				continue
			}
			canonicalName, displayName := localConversationApplicationNames(record)
			if canonicalName == "" ||
				localConversationHasApplicationAsset(summaries, record) {
				continue
			}
			index := -1
			for candidate := range summaries {
				if localConversationHomeForSummary(
					summaries[candidate], recordsByHome,
				) != home ||
					!localConversationFallbackMatches(
						summaries[candidate], record.FallbackAssetNames,
					) {
					continue
				}
				index = candidate
				break
			}
			if index < 0 {
				continue
			}
			summary := &summaries[index]
			category := strings.TrimSpace(record.ApplicationCategory)
			if category == "" {
				category = "ai_application"
			}
			summary.ID = canonicalName
			summary.Name = canonicalName
			summary.DisplayName = displayName
			summary.AssetType = "application"
			summary.Category = category
			summary.AssetClass = protocol.DeriveAssetClass(
				category, summary.AssetType,
			)
			summary.Confidence = "confirmed"
			summary.ConfidenceScore = 90
			summary.ConfidenceReason =
				"confirmed local conversation history owned by the application"
			summary.AppID = strings.TrimSpace(record.AppID)
			summary.Identity = canonicalName
			if summary.AppID != "" {
				summary.Identity = "application:local_history|" +
					strings.ToLower(summary.AppID)
			}
			summary.Liveness = "observed"
			if summary.Details == nil {
				summary.Details = make(map[string]string, 1)
			}
			summary.Details["discovery_method"] = "local_history"
			attachLocalConversationHistory(summary, home, recordsByHome)
		}
	}
	return summaries
}

func localConversationHasApplicationAsset(
	summaries []telemetry.AssetSummary,
	record localConversationRecord,
) bool {
	canonicalName, _ := localConversationApplicationNames(record)
	for index := range summaries {
		summary := &summaries[index]
		if canonicalName != "" &&
			(normalizedAssetName(summary.Name) == canonicalName ||
				normalizedAssetName(summary.ID) == canonicalName) {
			return true
		}
		if record.AppID != "" &&
			strings.EqualFold(strings.TrimSpace(summary.AppID), record.AppID) {
			return true
		}
	}
	return false
}

func localConversationFallbackMatches(
	summary telemetry.AssetSummary,
	fallbacks []string,
) bool {
	for _, fallback := range fallbacks {
		fallback = normalizedAssetName(fallback)
		if fallback != "" &&
			(normalizedAssetName(summary.Name) == fallback ||
				normalizedAssetName(summary.ID) == fallback) {
			return true
		}
	}
	return false
}

func localConversationApplicationNames(
	record localConversationRecord,
) (canonical, display string) {
	for _, name := range record.AssetNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		canonical = normalizedAssetName(name)
		display = name
		break
	}
	if canonical == "" {
		return "", ""
	}
	for _, name := range record.AssetNames[1:] {
		if name = strings.TrimSpace(name); name != "" {
			display = name
		}
	}
	return canonical, display
}

func (plugin *Plugin) skillFileMetadata(path string, refresh bool) []telemetry.AssetSkillFile {
	key := filepath.Clean(path)
	plugin.skillFilesMu.Lock()
	defer plugin.skillFilesMu.Unlock()
	if !refresh && plugin.skillFiles != nil {
		if files, found := plugin.skillFiles[key]; found {
			return cloneSkillFiles(files)
		}
	}
	files := readSkillFileMetadata(path)
	if plugin.skillFiles == nil {
		plugin.skillFiles = make(map[string][]telemetry.AssetSkillFile)
	}
	plugin.skillFiles[key] = cloneSkillFiles(files)
	return files
}

func (plugin *Plugin) pruneSkillFileMetadata(seen map[string]bool) {
	plugin.skillFilesMu.Lock()
	defer plugin.skillFilesMu.Unlock()
	for path := range plugin.skillFiles {
		if !seen[path] {
			delete(plugin.skillFiles, path)
		}
	}
}

func cloneSkillFiles(files []telemetry.AssetSkillFile) []telemetry.AssetSkillFile {
	return append([]telemetry.AssetSkillFile(nil), files...)
}

func mergeAssetSummaries(items []telemetry.AssetSummary) []telemetry.AssetSummary {
	items = mergeUniqueExecutableProbeEvidence(items)
	items = mergeUniquePackageEvidence(items)
	result := make([]telemetry.AssetSummary, 0, len(items))
	indexByKey := make(map[string]int, len(items))
	for _, item := range items {
		key := assetSummaryMergeKey(item)
		index, found := indexByKey[key]
		if !found {
			indexByKey[key] = len(result)
			result = append(result, item)
			continue
		}
		existing := &result[index]
		if assetSummaryTypeRank(item.AssetType) > assetSummaryTypeRank(existing.AssetType) ||
			assetSummaryTypeRank(item.AssetType) == assetSummaryTypeRank(existing.AssetType) &&
				item.ConfidenceScore > existing.ConfidenceScore {
			mergeAssetSummaryFields(&item, *existing)
			*existing = item
		} else {
			mergeAssetSummaryFields(existing, item)
		}
	}
	return result
}

// mergeUniqueExecutableProbeEvidence joins a successful version probe to the
// single concrete executable that the same rule found in PATH. Package
// evidence is handled afterwards so a different global package prefix/version
// can remain a separate installation instead of being discarded as ambiguous.
func mergeUniqueExecutableProbeEvidence(items []telemetry.AssetSummary) []telemetry.AssetSummary {
	if len(items) < 2 {
		return items
	}
	type productKey struct {
		name, category, class string
	}
	groups := make(map[productKey][]int)
	for index, item := range items {
		if item.AssetType != "probe" && item.AssetType != "binary" {
			continue
		}
		key := productKey{
			name:     strings.ToLower(strings.TrimSpace(firstNonEmpty(item.Name, item.DisplayName))),
			category: strings.ToLower(strings.TrimSpace(item.Category)),
			class:    strings.ToLower(strings.TrimSpace(item.AssetClass)),
		}
		if key.name != "" {
			groups[key] = append(groups[key], index)
		}
	}
	replacements := make(map[int]telemetry.AssetSummary)
	skips := make(map[int]bool)
	for _, indexes := range groups {
		var probeIndexes, binaryIndexes []int
		for _, index := range indexes {
			switch items[index].AssetType {
			case "probe":
				probeIndexes = append(probeIndexes, index)
			case "binary":
				binaryIndexes = append(binaryIndexes, index)
			}
		}
		if len(probeIndexes) != 1 || len(binaryIndexes) != 1 {
			continue
		}
		probeIndex, binaryIndex := probeIndexes[0], binaryIndexes[0]
		if packageVersionConflicts(items[binaryIndex], items[probeIndex]) {
			continue
		}
		merged := items[probeIndex]
		mergeAssetSummaryFields(&merged, items[binaryIndex])
		replacements[probeIndex] = merged
		skips[binaryIndex] = true
	}
	if len(skips) == 0 {
		return items
	}
	result := make([]telemetry.AssetSummary, 0, len(items)-len(skips))
	for index, item := range items {
		if skips[index] {
			continue
		}
		if replacement, ok := replacements[index]; ok {
			item = replacement
		}
		result = append(result, item)
	}
	return result
}

// mergeUniquePackageEvidence treats a global package as supporting evidence
// for one concrete installation of the same product. A package-only install
// remains its own possible asset, while a running process or PATH binary gains
// the package version and install evidence without creating a second row.
func mergeUniquePackageEvidence(items []telemetry.AssetSummary) []telemetry.AssetSummary {
	if len(items) < 2 {
		return items
	}
	type productKey struct {
		name, category, class string
	}
	groups := make(map[productKey][]int)
	for index, item := range items {
		key := productKey{
			name:     strings.ToLower(strings.TrimSpace(firstNonEmpty(item.Name, item.DisplayName))),
			category: strings.ToLower(strings.TrimSpace(item.Category)),
			class:    strings.ToLower(strings.TrimSpace(item.AssetClass)),
		}
		if key.name != "" {
			groups[key] = append(groups[key], index)
		}
	}
	skip := make(map[int]bool)
	for _, indexes := range groups {
		packageIndexes := make([]int, 0, 1)
		installationIndexes := make([]int, 0, 1)
		ambiguous := false
		for _, index := range indexes {
			if itemHasPackageEvidence(items[index]) {
				packageIndexes = append(packageIndexes, index)
				continue
			}
			switch items[index].AssetType {
			case "process", "application", "binary", "probe", "config", "file", "ide_extension":
				if firstNonEmpty(items[index].Executable, items[index].InstallPath, items[index].BinaryPath) != "" {
					installationIndexes = append(installationIndexes, index)
				}
			}
		}
		if ambiguous || len(packageIndexes) != 1 || len(installationIndexes) != 1 {
			continue
		}
		packageIndex := packageIndexes[0]
		installationIndex := installationIndexes[0]
		// Two global package prefixes can hold different versions of the same
		// CLI. A conflicting package version is not evidence for the concrete
		// PATH binary and must remain a separate installation candidate.
		if packageVersionConflicts(items[installationIndex], items[packageIndex]) {
			continue
		}
		mergeAssetSummaryFields(&items[installationIndex], items[packageIndex])
		skip[packageIndex] = true
	}
	if len(skip) == 0 {
		return items
	}
	result := make([]telemetry.AssetSummary, 0, len(items)-len(skip))
	for index, item := range items {
		if !skip[index] {
			result = append(result, item)
		}
	}
	return result
}

func packageVersionConflicts(installation, packageAsset telemetry.AssetSummary) bool {
	installedVersion := strings.TrimSpace(installation.Version)
	packageVersion := strings.TrimSpace(packageAsset.Version)
	if packageVersion == "" {
		for _, evidence := range packageAsset.EvidenceDetails {
			if evidence.Channel != "package" {
				continue
			}
			if nameVersion := strings.LastIndex(evidence.Proof, "@"); nameVersion >= 0 &&
				nameVersion < len(evidence.Proof)-1 {
				packageVersion = strings.TrimSpace(evidence.Proof[nameVersion+1:])
			}
		}
	}
	return installedVersion != "" && packageVersion != "" && installedVersion != packageVersion
}

func itemHasPackageEvidence(item telemetry.AssetSummary) bool {
	if item.AssetType == "package" {
		return true
	}
	for _, evidence := range item.EvidenceDetails {
		if evidence.Channel == "package" {
			return true
		}
	}
	return false
}

func filterAssetsOutsideConfiguredHomes(
	items []telemetry.AssetSummary,
	homes []string,
) []telemetry.AssetSummary {
	if len(homes) == 0 {
		return items
	}
	result := make([]telemetry.AssetSummary, 0, len(items))
	for _, item := range items {
		outside := false
		for _, path := range []string{item.Executable, item.InstallPath, item.BinaryPath} {
			if strings.TrimSpace(path) == "" {
				continue
			}
			candidate := filepath.Clean(path)
			if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
				candidate = resolved
			}
			if !pathWithinConfiguredHome(candidate, homes) {
				outside = true
				break
			}
		}
		if !outside {
			result = append(result, item)
		}
	}
	return result
}

func assetSummaryMergeKey(item telemetry.AssetSummary) string {
	category := strings.ToLower(strings.TrimSpace(item.Category))
	class := strings.ToLower(strings.TrimSpace(item.AssetClass))
	name := strings.ToLower(strings.TrimSpace(firstNonEmpty(item.Name, item.DisplayName)))
	path := firstNonEmpty(item.Executable, item.InstallPath, item.BinaryPath)
	if path != "" && category != "" && class != "" {
		switch item.AssetType {
		case "process", "application", "file", "binary", "ide_extension", "browser_extension", "config":
			return "path\x00" + strings.ToLower(filepath.Clean(path)) + "\x00" + category + "\x00" + class + "\x00" + name
		}
	}
	return "id\x00" + firstNonEmpty(item.ID, item.Name, item.DisplayName)
}

func assetSummaryTypeRank(assetType string) int {
	switch assetType {
	case "process":
		return 6
	case "binary":
		return 5
	case "application":
		return 5
	case "ide_extension", "browser_extension":
		return 4
	case "config":
		return 3
	case "package":
		return 2
	case "file":
		return 1
	default:
		return 0
	}
}

func mergeAssetSummaryFields(dst *telemetry.AssetSummary, src telemetry.AssetSummary) {
	if dst.PID == 0 {
		dst.PID = src.PID
	}
	if dst.ProcessName == "" {
		dst.ProcessName = src.ProcessName
	}
	if dst.Executable == "" {
		dst.Executable = src.Executable
	}
	if dst.InstallPath == "" {
		dst.InstallPath = src.InstallPath
	}
	if dst.BinaryPath == "" {
		dst.BinaryPath = src.BinaryPath
	}
	if dst.ExtensionID == "" {
		dst.ExtensionID = src.ExtensionID
	}
	if dst.IDEPath == "" {
		dst.IDEPath = src.IDEPath
	}
	if dst.AppID == "" {
		dst.AppID = src.AppID
	}
	if dst.TeamID == "" {
		dst.TeamID = src.TeamID
	}
	if dst.Version == "" {
		dst.Version = src.Version
	}
	if dst.Description == "" {
		dst.Description = src.Description
	}
	if assetSummaryTypeRank(src.AssetType) > assetSummaryTypeRank(dst.AssetType) {
		dst.AssetType = src.AssetType
	}
	if assetConfidenceQuality(src.Confidence, src.ConfidenceScore) >
		assetConfidenceQuality(dst.Confidence, dst.ConfidenceScore) {
		dst.Confidence = src.Confidence
		dst.ConfidenceScore = src.ConfidenceScore
		dst.ConfidenceReason = src.ConfidenceReason
	}
	if src.Running || dst.Running {
		dst.Running = true
		if dst.Liveness == "" || dst.Liveness == "inactive" || dst.Liveness == "installed" {
			dst.Liveness = "running"
		}
	}
	dst.Evidence = appendUniqueStrings(dst.Evidence, src.Evidence...)
	dst.SkillNames = appendUniqueStrings(dst.SkillNames, src.SkillNames...)
	dst.Capabilities = appendUniqueStrings(dst.Capabilities, src.Capabilities...)
	dst.LocalSessions = mergeLocalConversationSessions(dst.LocalSessions, src.LocalSessions)
	seenEvidence := make(map[string]bool, len(dst.EvidenceDetails))
	for _, evidence := range dst.EvidenceDetails {
		seenEvidence[evidence.Channel+"\x00"+evidence.Source+"\x00"+evidence.Path+"\x00"+evidence.Proof] = true
	}
	for _, evidence := range src.EvidenceDetails {
		key := evidence.Channel + "\x00" + evidence.Source + "\x00" + evidence.Path + "\x00" + evidence.Proof
		if !seenEvidence[key] {
			seenEvidence[key] = true
			dst.EvidenceDetails = append(dst.EvidenceDetails, evidence)
		}
	}
	seenSkills := make(map[string]bool, len(dst.Skills))
	for _, skill := range dst.Skills {
		seenSkills[skill.Name+"\x00"+skill.FilePath] = true
	}
	for _, skill := range src.Skills {
		key := skill.Name + "\x00" + skill.FilePath
		if seenSkills[key] {
			continue
		}
		seenSkills[key] = true
		skill.HostAssetID = dst.ID
		dst.Skills = append(dst.Skills, skill)
	}
	dst.SkillCount = len(dst.Skills)
	if dst.Details == nil && len(src.Details) > 0 {
		dst.Details = make(map[string]string, len(src.Details))
	}
	for key, value := range src.Details {
		if dst.Details[key] == "" {
			dst.Details[key] = value
		}
	}
	if dst.Risk == nil {
		dst.Risk = src.Risk
	}
	if dst.FirstSeen.IsZero() || !src.FirstSeen.IsZero() && src.FirstSeen.Before(dst.FirstSeen) {
		dst.FirstSeen = src.FirstSeen
	}
	if src.LastSeen.After(dst.LastSeen) {
		dst.LastSeen = src.LastSeen
	}
}

func assetConfidenceQuality(confidence string, score int) int {
	return assetConfidenceRank(confidence)*1000 + min(999, max(0, score))
}

func assetConfidenceRank(confidence string) int {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "confirmed":
		return 3
	case "possible":
		return 2
	case "ghost":
		return 1
	default:
		return 0
	}
}

func appendUniqueStrings(values []string, extra ...string) []string {
	seen := make(map[string]bool, len(values)+len(extra))
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range extra {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		values = append(values, value)
	}
	return values
}

func (plugin *Plugin) clientForHome(home string) *assetplugin.Plugin {
	if plugin.homeDir != "" {
		if plugin.client == nil {
			plugin.client = assetplugin.New()
		}
		return plugin.client
	}
	if plugin.clients == nil {
		plugin.clients = make(map[string]*assetplugin.Plugin)
	}
	client := plugin.clients[home]
	if client == nil {
		client = assetplugin.New()
		plugin.clients[home] = client
	}
	return client
}

func mergeDiscoveryResults(results []assetplugin.Result) assetplugin.Result {
	merged := assetplugin.Result{
		APIVersion: assetplugin.APIVersion,
		Coverage: assetplugin.Coverage{
			Complete: true,
		},
		Summary: assetplugin.Summary{ByType: make(map[string]int)},
	}
	if len(results) == 0 {
		merged.Coverage.Complete = false
		return merged
	}
	seenAssets := make(map[string]bool)
	seenIssues := make(map[string]bool)
	seenReviews := make(map[string]bool)
	seenRoots := make(map[string]bool)
	seenOutOfScope := make(map[string]bool)
	for _, result := range results {
		// The process table is machine-wide; consecutive home scans must not union exited PIDs.
		if result.ProcessTable != nil {
			merged.ProcessTable = result.ProcessTable
		}
		merged.Coverage.Complete = merged.Coverage.Complete && result.Coverage.Complete
		for _, root := range result.Coverage.ScannedRoots {
			if root != "" && !seenRoots[root] {
				seenRoots[root] = true
				merged.Coverage.ScannedRoots = append(merged.Coverage.ScannedRoots, root)
			}
		}
		for _, outOfScope := range result.Coverage.OutOfScope {
			if outOfScope != "" && !seenOutOfScope[outOfScope] {
				seenOutOfScope[outOfScope] = true
				merged.Coverage.OutOfScope = append(merged.Coverage.OutOfScope, outOfScope)
			}
		}
		for _, issue := range result.Coverage.Issues {
			key := issue.Surface + "\x00" + issue.Path + "\x00" + issue.Status + "\x00" + issue.Reason
			if !seenIssues[key] {
				seenIssues[key] = true
				merged.Coverage.Issues = append(merged.Coverage.Issues, issue)
			}
		}
		for _, asset := range result.Assets {
			key := firstNonEmpty(asset.ID, asset.Identity, asset.InstallPath, asset.Name)
			if key == "" || seenAssets[key] {
				continue
			}
			seenAssets[key] = true
			merged.Assets = append(merged.Assets, asset)
		}
		for _, item := range result.ReviewQueue {
			key := item.Name + "\x00" + item.Path
			if seenReviews[key] {
				continue
			}
			seenReviews[key] = true
			merged.ReviewQueue = append(merged.ReviewQueue, item)
		}
		merged.Summary.Errors = append(merged.Summary.Errors, result.Summary.Errors...)
	}
	merged.Summary.TotalAgents = len(merged.Assets)
	for _, asset := range merged.Assets {
		switch asset.Confidence {
		case "confirmed":
			merged.Summary.ConfirmedAgents++
		case "possible":
			merged.Summary.PossibleAgents++
		case "ghost":
			merged.Summary.GhostAgents++
		}
		merged.Summary.ByType[asset.AssetType]++
		merged.Summary.TotalSkills += asset.SkillCount
	}
	return merged
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func filterGuardOwnProcesses(items []telemetry.AssetSummary) []telemetry.AssetSummary {
	self, err := os.Executable()
	if err != nil {
		return items
	}
	self = filepath.Clean(self)
	filtered := make([]telemetry.AssetSummary, 0, len(items))
	for _, item := range items {
		if item.AssetType == "process" &&
			(sameExecutablePath(item.Executable, self) ||
				sameExecutablePath(item.InstallPath, self)) {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func sameExecutablePath(left, right string) bool {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(left), filepath.Clean(right))
}

// assetDetails keeps the protocol-facing configuration facts that scanners
// already extracted, while excluding raw secrets and unbounded nested values.
func assetDetails(asset assetplugin.Asset) map[string]string {
	type entry struct {
		name string
		read func() string
	}
	metadata := func(key string) string { return assetDetailText(asset.Metadata, key) }
	entries := []entry{
		{"client", func() string { return metadata("client") }},
		{"config_scope", func() string { return metadata("config_scope") }},
		{"transport", func() string { return metadata("transport") }},
		{"server_identity", func() string { return metadata("server_identity") }},
		{"protocol_version", func() string { return metadata("protocol_version") }},
		{"preferred_transport", func() string { return metadata("preferred_transport") }},
		{"card_url", func() string { return metadata("card_url") }},
		{"security_schemes", func() string { return metadata("security_schemes") }},
		{"input_modes", func() string { return metadata("input_modes") }},
		{"output_modes", func() string { return metadata("output_modes") }},
		{"artifact_kind", func() string { return metadata("artifact_kind") }},
		{"hook_event", func() string { return metadata("hook_event") }},
		{"hook_matcher", func() string { return metadata("hook_matcher") }},
		{"hook_timeout", func() string { return metadata("hook_timeout") }},
		{"content_hash", func() string { return metadata("content_hash") }},
		{"config_fingerprint", func() string { return metadata("config_fingerprint") }},
		{"application_id", func() string { return metadata("application_id") }},
		{"bundle_id", func() string { return metadata("bundle_id") }},
		{"software_source", func() string { return metadata("software_source") }},
		{"install_scope", func() string { return metadata("install_scope") }},
		{"application_executable", func() string { return metadata("application_executable") }},
		{"publisher", func() string { return metadata("publisher") }},
		{"classification_signal", func() string { return metadata("classification_signal") }},
		{"classification_reason", func() string { return metadata("classification_reason") }},
	}
	result := make(map[string]string)
	for _, item := range entries {
		if value := item.read(); value != "" {
			result[item.name] = value
		}
	}
	if asset.Correlation != nil {
		result["asset_lineage_id"] = asset.Correlation.LineageID
		result["asset_lineage_kind"] = asset.Correlation.Kind
		result["deployment_state"] = asset.Correlation.State
		result["deployment_clients"] = strings.Join(asset.Correlation.Clients, ", ")
		result["deployment_count"] = strconv.Itoa(len(asset.Correlation.Deployments))
		result["variant_count"] = strconv.Itoa(asset.Correlation.Variants)
	}
	return result
}

func assetDetailText(metadata map[string]any, key string) string {
	switch typed := metadata[key].(type) {
	case string:
		return strings.TrimSpace(typed)
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case []string:
		return strings.Join(typed, ", ")
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			if value, ok := item.(string); ok && strings.TrimSpace(value) != "" {
				values = append(values, strings.TrimSpace(value))
			}
		}
		return strings.Join(values, ", ")
	default:
		return ""
	}
}

func (plugin *Plugin) LastReport() assets.Report {
	plugin.mu.RLock()
	defer plugin.mu.RUnlock()
	report := assets.Report{
		ProcessPaths:     plugin.report.ProcessPaths,
		ProcessParents:   plugin.report.ProcessParents,
		ProcessScannedAt: plugin.report.ProcessScannedAt,
		Coverage: telemetry.AssetCoverage{
			Complete:     plugin.report.Coverage.Complete,
			ScannedRoots: append([]string(nil), plugin.report.Coverage.ScannedRoots...),
			Issues:       append([]telemetry.AssetScanIssue(nil), plugin.report.Coverage.Issues...),
			OutOfScope:   append([]string(nil), plugin.report.Coverage.OutOfScope...),
		},
	}
	for _, issue := range plugin.localConversationIssues {
		report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
			Surface: issue.Surface,
			Path:    issue.Path,
			Status:  issue.Status,
			Reason:  issue.Reason,
		})
	}
	if len(plugin.localConversationIssues) > 0 {
		report.Coverage.Complete = false
	}
	for _, item := range plugin.report.ReviewQueue {
		item.Signals = append([]string(nil), item.Signals...)
		report.ReviewQueue = append(report.ReviewQueue, item)
	}
	return report
}

func (plugin *Plugin) setReport(result assetplugin.Result) {
	report := assets.Report{
		Coverage: telemetry.AssetCoverage{
			Complete:     result.Coverage.Complete,
			ScannedRoots: append([]string(nil), result.Coverage.ScannedRoots...),
			OutOfScope:   append([]string(nil), result.Coverage.OutOfScope...),
		},
	}
	// Windows supplies a native snapshot through its existing platform watcher.
	if runtime.GOOS != "windows" && result.ProcessTable != nil {
		report.ProcessPaths = result.ProcessTable.Paths
		report.ProcessParents = result.ProcessTable.Parents
		report.ProcessScannedAt = result.ProcessTable.ObservedAt
	}
	for _, issue := range result.Coverage.Issues {
		report.Coverage.Issues = append(report.Coverage.Issues, telemetry.AssetScanIssue{
			Surface: issue.Surface, Path: issue.Path, Status: issue.Status, Reason: issue.Reason,
		})
	}
	for _, item := range result.ReviewQueue {
		report.ReviewQueue = append(report.ReviewQueue, telemetry.AssetReviewItem{
			Name: item.Name, Path: item.Path, Score: item.Score,
			Signals: append([]string(nil), item.Signals...),
		})
	}
	plugin.mu.Lock()
	plugin.report = report
	plugin.mu.Unlock()
}

func ideHostExecutable(idePath string) string {
	normalized := filepath.ToSlash(strings.ToLower(idePath))
	var candidates []string
	switch {
	case strings.Contains(normalized, "/.vscode/extensions"), strings.Contains(normalized, "/.vscode-oss/extensions"):
		candidates = []string{"/Applications/Visual Studio Code.app", "/usr/share/code"}
	case strings.Contains(normalized, "/.cursor/extensions"):
		candidates = []string{"/Applications/Cursor.app"}
	case strings.Contains(normalized, "/.windsurf/extensions"):
		candidates = []string{"/Applications/Windsurf.app"}
	case strings.Contains(normalized, "/.trae/extensions"):
		candidates = []string{"/Applications/Trae.app"}
	case strings.Contains(normalized, "/.antigravity/extensions"):
		candidates = []string{"/Applications/Antigravity.app"}
	}
	for _, candidate := range candidates {
		if executable := applicationExecutable([]string{candidate}); executable != "" {
			return executable
		}
	}
	return ""
}

func readSkillFiles(skillFile string) []telemetry.AssetSkillFile {
	files := walkSkillFiles(skillFile)
	var total int64
	const maxTotalBytes = 512 << 10
	for index := range files {
		files[index].ContentLoaded = false
		files[index].UnavailableReason = ""
		path := filepath.Join(filepath.Dir(skillFile), filepath.FromSlash(files[index].Path))
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if files[index].UnavailableReason != "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			files[index].UnavailableReason = "文件读取失败"
			continue
		}
		if bytes.IndexByte(data, 0) >= 0 {
			files[index].UnavailableReason = "二进制文件不提供文本预览"
			continue
		}
		remaining := maxTotalBytes - total
		if remaining <= 0 {
			files[index].Truncated = true
			files[index].UnavailableReason = "该 Skill 的预览内容已达到 512 KiB 总额度"
			continue
		}
		if int64(len(data)) > remaining {
			data = data[:remaining]
			files[index].Truncated = true
			files[index].UnavailableReason = "内容超过预览总额度"
		}
		files[index].Content = string(data)
		files[index].ContentLoaded = true
		total += int64(len(data))
	}
	return files
}

// readSkillFileMetadata lists a skill directory without reading any file
// bodies. Inventory synchronization only needs the shape, size and truncation
// status; the controlled skill scanner still uses readSkillFiles for an
// explicitly authorized archive upload.
func readSkillFileMetadata(skillFile string) []telemetry.AssetSkillFile {
	return walkSkillFiles(skillFile)
}

func walkSkillFiles(skillFile string) []telemetry.AssetSkillFile {
	const maxFiles = 25000
	const maxTotalBytes = 512 << 10
	const maxFileBytes = 128 << 10
	root := filepath.Dir(skillFile)
	var files []telemetry.AssetSkillFile
	var total int64
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".svn", ".hg", "node_modules", ".venv", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if len(files) >= maxFiles {
			return filepath.SkipAll
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) {
			return nil
		}
		file := telemetry.AssetSkillFile{Path: filepath.ToSlash(relative), Size: info.Size()}
		if info.Size() > maxFileBytes {
			file.Truncated = true
			file.UnavailableReason = "文件超过 128 KiB 预览上限"
			files = append(files, file)
			return nil
		}
		if total >= maxTotalBytes {
			file.UnavailableReason = "该 Skill 的预览内容已达到 512 KiB 总额度"
			files = append(files, file)
			return nil
		}
		// Account for the text-preview budget even though inventory does not
		// load the body. This keeps metadata-only and preview walks consistent.
		if total+info.Size() > maxTotalBytes {
			file.Truncated = true
			file.UnavailableReason = "文件超出 Skill 文本预览总额度"
			files = append(files, file)
			return nil
		}
		total += info.Size()
		files = append(files, file)
		return nil
	})
	mainFile := filepath.Base(skillFile)
	sort.SliceStable(files, func(i, j int) bool {
		leftMain := filepath.Base(files[i].Path) == mainFile
		rightMain := filepath.Base(files[j].Path) == mainFile
		if leftMain != rightMain {
			return leftMain
		}
		return files[i].Path < files[j].Path
	})
	return files
}

// readA2ASkillPreview returns only the inventory-relevant portions of an Agent
// Card. Raw card bytes are not exposed because cards may embed credentials in
// endpoint URLs or authentication metadata.
func readA2ASkillPreview(cardPath string) (string, []telemetry.AssetSkillFile) {
	const maxBytes = 128 << 10
	info, err := os.Stat(cardPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return "", nil
	}
	data, err := os.ReadFile(cardPath)
	if err != nil {
		return "", nil
	}
	var card map[string]any
	if err := json.Unmarshal(data, &card); err != nil {
		return "", nil
	}
	preview := map[string]any{}
	for _, key := range []string{
		"name", "description", "version", "protocolVersion", "preferredTransport",
		"capabilities", "skills", "securitySchemes", "defaultInputModes", "defaultOutputModes",
	} {
		if value, exists := card[key]; exists {
			preview[key] = value
		}
	}
	if endpoint, ok := card["url"].(string); ok {
		preview["url"] = redactAssetURL(endpoint)
	}
	if schemes, ok := card["securitySchemes"].(map[string]any); ok {
		summarized := make(map[string]string, len(schemes))
		for name, raw := range schemes {
			if scheme, ok := raw.(map[string]any); ok {
				if kind, ok := scheme["type"].(string); ok && strings.TrimSpace(kind) != "" {
					summarized[name] = strings.TrimSpace(kind)
				}
			}
		}
		if len(summarized) > 0 {
			preview["securitySchemes"] = summarized
		} else {
			delete(preview, "securitySchemes")
		}
	}
	encoded, err := json.MarshalIndent(preview, "", "  ")
	if err != nil {
		return "", nil
	}
	content := string(encoded)
	return content, []telemetry.AssetSkillFile{{
		Path: filepath.Base(cardPath), Content: content, Size: info.Size(), ContentLoaded: true,
	}}
}

func redactAssetURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.User = nil
	return parsed.String()
}

func processExecutable(reported, commandLine string) string {
	if executableCandidate(reported) {
		return reported
	}
	fields := strings.Fields(commandLine)
	if len(fields) > 0 && executableCandidate(fields[0]) {
		return fields[0]
	}
	return ""
}

func executableCandidate(path string) bool {
	if !filepath.IsAbs(path) || strings.Contains(path, ".loctable") || path == "/usr/lib/dyld" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	// Windows does not expose Unix execute bits through os.FileMode. A regular
	// absolute file is sufficient evidence there and is how installed desktop
	// applications are represented.
	return runtime.GOOS == "windows" || info.Mode().Perm()&0o111 != 0
}

func applicationExecutable(evidence []string) string {
	for _, candidate := range evidence {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if runtime.GOOS == "darwin" && strings.HasSuffix(candidate, ".app") {
			macOSDir := filepath.Join(candidate, "Contents", "MacOS")
			entries, err := os.ReadDir(macOSDir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				path := filepath.Join(macOSDir, entry.Name())
				if executableCandidate(path) {
					return path
				}
			}
		}
		if executableCandidate(candidate) {
			return candidate
		}
	}
	return ""
}
