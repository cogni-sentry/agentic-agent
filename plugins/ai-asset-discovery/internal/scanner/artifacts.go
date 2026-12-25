package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

// ArtifactScanner inventories programmable surfaces that can change an AI
// agent's behavior without looking like an installed application.
type ArtifactScanner struct {
	config model.DiscoveryConfig
}

func NewArtifactScanner() *ArtifactScanner { return &ArtifactScanner{} }

func (scanner *ArtifactScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

func (scanner *ArtifactScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	var result []model.DiscoveredAgent
	for _, rule := range rules {
		if rule.Artifacts == nil {
			continue
		}
		for _, item := range rule.Artifacts.Paths {
			if !PlatformPathEligible(item.OS, item.Path) {
				continue
			}
			result = append(result, scanner.scanPath(rule, item)...)
		}
		for _, item := range rule.Artifacts.ConfigPaths {
			if !PlatformPathEligible(item.OS, item.Path) {
				continue
			}
			result = append(result, scanner.scanConfig(rule, item)...)
		}
	}
	result = deduplicateArtifacts(result)
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func (scanner *ArtifactScanner) scanPath(rule model.AgentRule, item model.ArtifactPath) []model.DiscoveredAgent {
	expanded, err := config.ExpandPath(item.Path)
	if err != nil {
		return nil
	}
	patterns := []string{expanded}
	if strings.ContainsAny(expanded, "*?[") {
		patterns, err = filepath.Glob(expanded)
		if err != nil {
			return nil
		}
	}
	var result []model.DiscoveredAgent
	for _, path := range patterns {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		kind := item.Kind
		if kind == "" {
			kind = "ai_artifact"
		}
		if kind == "plugin" {
			if !info.IsDir() || !looksLikePluginDirectory(path, scanner.config.Artifacts) {
				continue
			}
		}
		name := filepath.Base(path)
		if !info.IsDir() {
			name = strings.TrimSuffix(name, filepath.Ext(name))
		}
		if kind == "plugin" && info.IsDir() {
			if manifestName := pluginManifestName(path, scanner.config.Artifacts); manifestName != "" {
				name = manifestName
			}
		}
		category := item.Category
		if category == "" {
			category = "ai_artifact"
		}
		assetType := item.AssetType
		if assetType == "" {
			assetType = model.AssetTypeArtifact
		}
		identityPrefix := string(assetType)
		if assetType == model.AssetTypeArtifact {
			identityPrefix = "artifact"
		}
		identity := identityPrefix + "|" + kind + "|" + canonicalConfigPath(path)
		contentHash := ""
		if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 8<<20 {
			contentHash = fileSHA256(path)
		}
		assetName := artifactAssetName(kind, path)
		evidenceSource := "artifact"
		evidenceProof := "programmable AI artifact is present"
		if assetType != model.AssetTypeArtifact {
			assetName = storageAssetName(assetType, kind, path)
			evidenceSource = identityPrefix
			evidenceProof = "AI application configuration or local data store is present"
		}
		result = append(result, model.DiscoveredAgent{
			Name:        assetName,
			DisplayName: name,
			Confidence:  model.ConfidenceConfirmed,
			AssetType:   assetType,
			Category:    category,
			Identity:    identity,
			Liveness:    "declared_only",
			InstallPath: path,
			Evidence: []model.Evidence{{
				Channel: model.EvidenceFilesystem, Source: evidenceSource, Path: path,
				Proof:      evidenceProof,
				Confidence: model.ConfidenceConfirmed,
			}},
			Metadata: map[string]any{
				"artifact_kind": kind,
				"client":        item.Client,
				"config_scope":  artifactScope(path, scanner.config.Scope),
				"content_hash":  contentHash,
			},
		})
	}
	return result
}

func looksLikePluginDirectory(path string, config model.ArtifactDiscoveryConfig) bool {
	if containsFold(config.PluginContainerNames, filepath.Base(path)) {
		return false
	}
	for _, manifestName := range config.PluginManifestFiles {
		manifest := filepath.Join(path, filepath.FromSlash(manifestName))
		if info, err := os.Stat(manifest); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	// Claude Code accepts a plain installed plugin directory. Codex and Cursor
	// caches contain many structural directories, so require a plugin manifest
	// there to avoid inventorying the cache itself.
	normalized := filepath.ToSlash(strings.ToLower(path))
	for _, marker := range config.PlainPluginMarkers {
		marker = strings.Trim(filepath.ToSlash(strings.ToLower(strings.TrimSpace(marker))), "/")
		if marker != "" && strings.Contains(normalized, "/"+marker+"/") {
			return true
		}
	}
	return false
}

func pluginManifestName(path string, config model.ArtifactDiscoveryConfig) string {
	for _, manifestName := range config.PluginManifestFiles {
		manifestPath := filepath.Join(path, filepath.FromSlash(manifestName))
		info, err := os.Stat(manifestPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			continue
		}
		var manifest struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(data, &manifest) == nil && strings.TrimSpace(manifest.Name) != "" {
			return strings.TrimSpace(manifest.Name)
		}
	}
	return ""
}

func (scanner *ArtifactScanner) scanConfig(rule model.AgentRule, item model.ArtifactConfigPath) []model.DiscoveredAgent {
	expanded, err := config.ExpandPath(item.Path)
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(expanded)
	if err != nil || len(data) > 8<<20 {
		return nil
	}
	if strings.EqualFold(item.Kind, "hooks") {
		category := item.Category
		if category == "" {
			category = "ai_artifact"
		}
		return parseHookAssets(expanded, data, item.Client, category, scanner.config)
	}
	return nil
}

func parseHookAssets(
	configPath string,
	data []byte,
	client string,
	category string,
	config model.DiscoveryConfig,
) []model.DiscoveredAgent {
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		return nil
	}
	hooks := hookEventLists(document)
	if len(hooks) == 0 {
		return nil
	}
	events := make([]string, 0, len(hooks))
	for event := range hooks {
		events = append(events, event)
	}
	sort.Strings(events)
	var result []model.DiscoveredAgent
	for _, event := range events {
		groups := hooks[event]
		for groupIndex, rawGroup := range groups {
			group, ok := rawGroup.(map[string]any)
			if !ok {
				continue
			}
			matcher, _ := group["matcher"].(string)
			entries, nested := group["hooks"].([]any)
			if !nested {
				if _, flat := group["command"].(string); !flat {
					continue
				}
				entries = []any{group}
			}
			for hookIndex, rawHook := range entries {
				hook, ok := rawHook.(map[string]any)
				if !ok {
					continue
				}
				asset := buildHookAsset(
					configPath, event, matcher, hook, groupIndex, hookIndex,
					client, category, config,
				)
				if asset.Identity != "" {
					result = append(result, asset)
				}
			}
		}
	}
	return result
}

// hookEventLists accepts the shapes Magpie documents for native hooks:
// Claude/Codex/Gemini nested groups, Cursor's flat version-1 entries,
// ZCode's hooks.events map and Antigravity's named top-level hook objects.
func hookEventLists(document map[string]any) map[string][]any {
	if rawHooks, ok := document["hooks"].(map[string]any); ok {
		if events, ok := rawHooks["events"].(map[string]any); ok {
			return hookArrays(events)
		}
		if events := hookArrays(rawHooks); len(events) > 0 {
			return events
		}
	}
	// Antigravity keeps several named hooks at the root. Merge entries from
	// each named hook into one event view; group indices still preserve the
	// exact configured entry.
	named := make(map[string][]any)
	keys := make([]string, 0, len(document))
	for key := range document {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		object, ok := document[key].(map[string]any)
		if !ok {
			continue
		}
		for event, entries := range hookArrays(object) {
			named[event] = append(named[event], entries...)
		}
	}
	return named
}

func hookArrays(events map[string]any) map[string][]any {
	result := make(map[string][]any)
	for event, raw := range events {
		if entries, ok := raw.([]any); ok && len(entries) > 0 {
			result[event] = entries
		}
	}
	return result
}

func buildHookAsset(
	configPath, event, matcher string,
	hook map[string]any,
	groupIndex, hookIndex int,
	client, category string,
	config model.DiscoveryConfig,
) model.DiscoveredAgent {
	command, _ := hook["command"].(string)
	if strings.TrimSpace(command) == "" {
		return model.DiscoveredAgent{}
	}
	identity := "hook|" + canonicalConfigPath(configPath) + "|" +
		event + "|" + matcher + "|" + itoa(groupIndex) + "|" + itoa(hookIndex)
	redactedCommand := redactedHookCommand(command, config.Redaction)
	fingerprint := hookCommandFingerprint(event, matcher, redactedCommand)
	metadata := map[string]any{
		"artifact_kind": "hook", "client": client,
		"hook_event": event, "hook_matcher": matcher,
		"command":      redactedCommand,
		"config_scope": artifactScope(configPath, config.Scope),
		"content_hash": fingerprint,
	}
	if timeout, ok := hook["timeout"]; ok {
		metadata["hook_timeout"] = timeout
	}
	return model.DiscoveredAgent{
		Name:        artifactAssetName("hook", identity),
		DisplayName: event + " Hook",
		Confidence:  model.ConfidenceConfirmed,
		AssetType:   model.AssetTypeArtifact,
		Category:    category,
		Identity:    identity,
		Liveness:    "declared_only",
		InstallPath: configPath,
		Evidence: []model.Evidence{{
			Channel: model.EvidenceConfig, Source: "hook", Path: configPath,
			Proof:      "agent lifecycle hook is configured",
			Confidence: model.ConfidenceConfirmed,
		}},
		Metadata: metadata,
	}
}

func hookCommandFingerprint(event, matcher, command string) string {
	sum := sha256.Sum256([]byte(
		strings.TrimSpace(event) + "\x00" +
			strings.TrimSpace(matcher) + "\x00" +
			strings.TrimSpace(command),
	))
	return hex.EncodeToString(sum[:])
}

func redactedHookCommand(command string, config model.RedactionConfig) string {
	tokens := strings.Fields(command)
	sensitiveNext := false
	for index, token := range tokens {
		lower := strings.ToLower(token)
		if sensitiveNext {
			tokens[index] = "[redacted]"
			sensitiveNext = false
			continue
		}
		if containsFold(config.SecretArgs, lower) {
			sensitiveNext = true
			continue
		}
		sensitive := hasFoldPrefix(config.SecretPrefixes, lower)
		for _, parameter := range config.SecretQueryParameters {
			if strings.Contains(lower, strings.ToLower(parameter)+"=") {
				sensitive = true
				break
			}
		}
		if sensitive {
			tokens[index] = redactSensitiveToken(token, config.SecretQueryParameters)
		}
	}
	return strings.Join(tokens, " ")
}

func redactSensitiveToken(token string, parameters []string) string {
	if parsed, err := url.Parse(token); err == nil && parsed.Scheme != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.Fragment = ""
		return parsed.String()
	}
	lower := strings.ToLower(token)
	for _, parameter := range parameters {
		marker := strings.ToLower(strings.TrimSpace(parameter)) + "="
		if marker == "=" {
			continue
		}
		index := strings.Index(lower, marker)
		if index < 0 {
			continue
		}
		valueStart := index + len(marker)
		valueEnd := len(token)
		if separator := strings.IndexAny(token[valueStart:], "&;"); separator >= 0 {
			valueEnd = valueStart + separator
		}
		return token[:valueStart] + "[redacted]" + token[valueEnd:]
	}
	return "[redacted]"
}

func hasFoldPrefix(values []string, target string) bool {
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && strings.HasPrefix(target, value) {
			return true
		}
	}
	return false
}

func deduplicateArtifacts(assets []model.DiscoveredAgent) []model.DiscoveredAgent {
	seen := make(map[string]bool)
	result := make([]model.DiscoveredAgent, 0, len(assets))
	for _, asset := range assets {
		if asset.Identity == "" || seen[asset.Identity] {
			continue
		}
		seen[asset.Identity] = true
		result = append(result, asset)
	}
	return result
}

func artifactAssetName(kind, value string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(canonicalConfigPath(value))))
	return "artifact:" + slug(kind) + ":" + hex.EncodeToString(sum[:8])
}

func storageAssetName(assetType model.AssetType, kind, value string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(canonicalConfigPath(value))))
	return slug(string(assetType)) + ":" + slug(kind) + ":" + hex.EncodeToString(sum[:8])
}

func artifactScope(path string, config model.ScopeConfig) string {
	return filesystemConfigScope(path, config)
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func fileSHA256(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, (8<<20)+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}
