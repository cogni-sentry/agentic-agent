package ide

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/scanner"
)

// Scanner scans IDE extensions for AI agents.
// The scanner is IDE-agnostic: all IDE-specific knowledge (manifest file name,
// matching fields, agent directory probes) comes from the rule YAML, not from Go.
type Scanner struct {
	// manifestCache holds parsed manifest maps keyed by ExtPath,
	// used internally for matching/checking without leaking into output.
	manifestCache map[string]map[string]any
}

// NewScanner creates a new IDE scanner.
func NewScanner() *Scanner {
	return &Scanner{
		manifestCache: make(map[string]map[string]any),
	}
}

// Scan scans IDE extensions and returns matched agents.
func (s *Scanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	var results []model.DiscoveredAgent
	knownExtensions := make(map[string]bool)
	for _, rule := range rules {
		if rule.IDE == nil {
			continue
		}
		for _, id := range rule.IDE.ExtIDs {
			knownExtensions[strings.ToLower(id)] = true
		}
	}

	for _, rule := range rules {
		if rule.IDE == nil {
			continue
		}
		matched := s.scanIDERule(rule)
		results = append(results, matched...)
	}
	for _, rule := range rules {
		if rule.IDE == nil || !rule.IDE.DiscoverAllAI {
			continue
		}
		results = append(results, s.scanGenericAIExtensions(rule, knownExtensions)...)
	}
	return results, nil
}

// scanGenericAIExtensions discovers manifest-declared AI functionality without
// requiring every extension to be enumerated in advance. Explicit extension
// rules retain priority and are not duplicated by this pass.
func (s *Scanner) scanGenericAIExtensions(rule model.AgentRule, known map[string]bool) []model.DiscoveredAgent {
	byID := make(map[string]model.DiscoveredAgent)
	for _, scanPath := range s.resolveScanPaths(rule.IDE) {
		if !scanner.PlatformPathEligible(scanPath.OS, scanPath.Path) {
			continue
		}
		expandedPath, err := config.ExpandPath(scanPath.Path)
		if err != nil {
			continue
		}
		extensions, err := s.scanExtensionsDir(expandedPath, rule.IDE)
		if err != nil {
			continue
		}
		for _, ext := range extensions {
			extensionID := strings.ToLower(strings.TrimSpace(ext.ID))
			if extensionID == "" || explicitExtensionMatch(known, ext.ID) {
				continue
			}
			manifest := s.getCachedManifest(ext)
			isAI, confidence, signals := classifyAIExtension(manifest)
			if !isAI {
				continue
			}
			extCopy := *ext
			extCopy.IsAI = true
			extCopy.AgentSignals = append([]string(nil), signals...)
			extCopy.HasAgent = hasAgentSignals(signals)
			asset := model.DiscoveredAgent{
				Name:        extensionAssetName(ext.ID),
				DisplayName: firstManifestText(ext.Name, ext.ID),
				Version:     ext.Version,
				Confidence:  model.Confidence(confidence),
				AssetType:   model.AssetTypeIDEExtension,
				Category:    "ide_extension",
				Extension:   &extCopy,
			}
			// VS Code keeps old extension versions on disk. Inventory the
			// installed extension ID once and prefer its highest version.
			if existing, ok := byID[extensionID]; !ok ||
				compareVersion(asset.Version, existing.Version) > 0 {
				byID[extensionID] = asset
			}
		}
	}
	results := make([]model.DiscoveredAgent, 0, len(byID))
	for _, asset := range byID {
		results = append(results, asset)
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].Extension.ID < results[j].Extension.ID
	})
	return results
}

func compareVersion(left, right string) int {
	leftParts := strings.FieldsFunc(left, func(value rune) bool {
		return value == '.' || value == '-' || value == '+' || value == '_'
	})
	rightParts := strings.FieldsFunc(right, func(value rune) bool {
		return value == '.' || value == '-' || value == '+' || value == '_'
	})
	for index := 0; index < max(len(leftParts), len(rightParts)); index++ {
		var leftPart, rightPart string
		if index < len(leftParts) {
			leftPart = leftParts[index]
		}
		if index < len(rightParts) {
			rightPart = rightParts[index]
		}
		leftNumber, leftErr := strconv.ParseUint(leadingDigits(leftPart), 10, 64)
		rightNumber, rightErr := strconv.ParseUint(leadingDigits(rightPart), 10, 64)
		if leftErr == nil && rightErr == nil {
			switch {
			case leftNumber > rightNumber:
				return 1
			case leftNumber < rightNumber:
				return -1
			}
			continue
		}
		if comparison := strings.Compare(strings.ToLower(leftPart), strings.ToLower(rightPart)); comparison != 0 {
			return comparison
		}
	}
	return 0
}

func leadingDigits(value string) string {
	for index, character := range value {
		if character < '0' || character > '9' {
			return value[:index]
		}
	}
	return value
}

func explicitExtensionMatch(known map[string]bool, extensionID string) bool {
	for pattern := range known {
		if strings.EqualFold(extensionID, pattern) || matchGlob(extensionID, pattern) {
			return true
		}
	}
	return false
}

func classifyAIExtension(manifest map[string]any) (bool, string, []string) {
	if manifest == nil {
		return false, "", nil
	}
	var signals []string
	var chatParticipants any
	if contributes, ok := manifest["contributes"].(map[string]any); ok {
		// These contributions expose an AI surface owned by the extension.
		// Tool, skill, and MCP providers are intentionally not included:
		// ordinary language/debugging extensions expose those APIs so that
		// the IDE's AI client can call them; that does not make the extension
		// itself an AI product.
		for _, key := range []string{"chatAgents", "languageModels"} {
			if value, exists := contributes[key]; exists && hasCollectionValue(value) {
				signals = append(signals, "contributes:"+key)
			}
		}
		if value, exists := contributes["chatParticipants"]; exists && hasCollectionValue(value) {
			chatParticipants = value
		}
	}
	definitiveTerms := []string{
		"copilot", "claude", "chatgpt", "openai", "anthropic",
		"gemini", "mcp", "model context protocol", "qwen", "deepseek",
		"ollama", "localai", "mistral", "llama", "hugging face", "cohere",
		"perplexity", "groq", "windsurf", "codeium", "cline",
		"tabnine", "sourcegraph", "replit", "bedrock", "vertex ai", "litellm",
	}
	genericTerms := []string{
		"llm", "large language model", "language model",
		"generative ai", "ai assistant", "ai chat", "ai code", "ai coding",
		"agentic",
	}

	// A provider in the product name is strong evidence. A provider mentioned
	// only in the description may mean "works with Copilot", so it remains a
	// possible integration instead of confirming that the extension is AI.
	productText := manifestProductText(manifest)
	identityText := manifestIdentityText(manifest)
	if countDistinctTerms(productText, definitiveTerms) > 0 {
		signals = append(signals, "manifest:ai-provider")
	}

	metadataText := manifestMetadataText(manifest)
	genericSignals := countDistinctTerms(identityText+" "+metadataText, genericTerms)
	if genericSignals > 0 {
		signals = append(signals, "manifest:ai-metadata")
	}
	if hasAICategory(manifest) && genericSignals > 0 {
		signals = append(signals, "manifest:ai-category")
	}
	if chatParticipants != nil {
		encoded, _ := json.Marshal(chatParticipants)
		participantText := strings.ToLower(string(encoded))
		if len(signals) > 0 ||
			countDistinctTerms(participantText, definitiveTerms) > 0 ||
			countDistinctTerms(participantText, genericTerms) > 0 {
			// VS Code's chatParticipants extension point is also used by
			// non-AI participants such as @remote for running commands over
			// SSH. Do not classify the participant from the contribution
			// point alone; require AI product metadata or AI terms in the
			// participant declaration.
			signals = append(signals, "contributes:chatParticipants")
		}
	}

	// Keep command inspection bounded to commands. Searching the entire
	// contributes tree would classify language tools merely because their
	// model-facing descriptions contain words such as "language model".
	if contributes, ok := manifest["contributes"].(map[string]any); ok {
		encoded, _ := json.Marshal(contributes["commands"])
		lower := strings.ToLower(string(encoded))
		for _, marker := range []string{
			"aitranslation", "ai_translation", "ai-translation",
		} {
			if strings.Contains(lower, marker) {
				signals = append(signals, "contributes:ai-command")
				break
			}
		}
	}

	signals = uniqueSortedStrings(signals)
	for _, signal := range signals {
		if signal == "contributes:chatAgents" ||
			signal == "contributes:languageModels" ||
			signal == "manifest:ai-provider" {
			return true, "confirmed", signals
		}
	}
	if len(signals) > 0 {
		return true, "possible", signals
	}
	return false, "", nil
}

func manifestIdentityText(manifest map[string]any) string {
	var parts []string
	for _, key := range []string{"name", "displayName", "description"} {
		if value, ok := manifest[key].(string); ok {
			parts = append(parts, value)
		}
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func manifestProductText(manifest map[string]any) string {
	var parts []string
	for _, key := range []string{"publisher", "name", "displayName"} {
		if value, ok := manifest[key].(string); ok {
			parts = append(parts, value)
		}
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func manifestMetadataText(manifest map[string]any) string {
	var parts []string
	for _, key := range []string{"keywords", "categories"} {
		if values, ok := manifest[key].([]any); ok {
			for _, value := range values {
				if text, ok := value.(string); ok {
					parts = append(parts, text)
				}
			}
		}
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func hasAICategory(manifest map[string]any) bool {
	values, _ := manifest["categories"].([]any)
	for _, value := range values {
		category, _ := value.(string)
		switch strings.ToLower(strings.TrimSpace(category)) {
		case "ai", "artificial intelligence", "machine learning":
			return true
		}
	}
	return false
}

func countDistinctTerms(text string, terms []string) int {
	count := 0
	for _, term := range terms {
		if containsTerm(text, term) {
			count++
		}
	}
	return count
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func containsTerm(text, term string) bool {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return false
	}
	start := 0
	for {
		index := strings.Index(text[start:], term)
		if index < 0 {
			return false
		}
		index += start
		beforeOK := index == 0 || !isWordByte(text[index-1])
		after := index + len(term)
		afterOK := after == len(text) || !isWordByte(text[after])
		if beforeOK && afterOK {
			return true
		}
		start = index + 1
	}
}

func isWordByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '_'
}

func hasCollectionValue(value any) bool {
	switch typed := value.(type) {
	case []any:
		return len(typed) > 0
	case map[string]any:
		return len(typed) > 0
	default:
		return false
	}
}

func hasAgentSignals(signals []string) bool {
	for _, signal := range signals {
		if strings.Contains(signal, "chatAgents") {
			return true
		}
	}
	return false
}

func extensionAssetName(extensionID string) string {
	extensionID = strings.ToLower(strings.TrimSpace(extensionID))
	var builder strings.Builder
	lastDash := false
	for _, value := range extensionID {
		if value >= 'a' && value <= 'z' || value >= '0' && value <= '9' {
			builder.WriteRune(value)
			lastDash = false
		} else if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(builder.String(), "-")
}

func firstManifestText(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// resolveScanPaths builds the list of extension-scan root directories from
// a rule. Only ScanPaths entries are used (no hardcoded platform presets).
func (s *Scanner) resolveScanPaths(ideRule *model.IDERule) []model.IDEScanPath {
	var out []model.IDEScanPath
	for _, sp := range ideRule.ScanPaths {
		if sp.Path != "" {
			out = append(out, sp)
		}
	}
	return out
}

func (s *Scanner) scanIDERule(rule model.AgentRule) []model.DiscoveredAgent {
	var results []model.DiscoveredAgent
	ideRule := rule.IDE

	// Resolve scan paths: rule-driven IDEScanPath entries
	scanPaths := s.resolveScanPaths(ideRule)

	for _, sp := range scanPaths {
		// Skip OS-scoped paths that don't match the current platform.
		if !scanner.PlatformPathEligible(sp.OS, sp.Path) {
			continue
		}

		expandedPath, err := config.ExpandPath(sp.Path)
		if err != nil {
			continue
		}

		extensions, err := s.scanExtensionsDir(expandedPath, ideRule)
		if err != nil {
			continue
		}

		for _, ext := range extensions {
			matched := s.matchExtension(ext, ideRule)
			if !matched {
				continue
			}

			// Clone the extension to avoid mutating shared state
			extCopy := *ext
			hasAgent := s.checkAgentCapability(&extCopy, ideRule)

			agent := model.DiscoveredAgent{
				Name:        rule.Name,
				DisplayName: rule.DisplayName,
				Confidence:  model.Confidence(rule.MinConfidence),
				AssetType:   model.AssetTypeIDEExtension,
				Category:    rule.Category,
				Extension:   &extCopy,
			}
			manifestPath := filepath.Join(extCopy.ExtPath, rule.IDE.ManifestFile)
			if info, statErr := os.Stat(manifestPath); statErr == nil && info.Mode().IsRegular() {
				agent.Files = append(agent.Files, model.FileEvidence{
					Path: manifestPath, RuleSource: rule.Name, MatchType: "ide_extension_manifest",
				})
			}

			if hasAgent {
				agent.Confidence = "confirmed"
			}

			// Extract config
			if len(ideRule.ConfigKeys) > 0 && extCopy.Config == nil {
				extCopy.Config = make(map[string]any)
			}
			for _, ck := range ideRule.ConfigKeys {
				if val := s.extractConfigValue(&extCopy, ck.KeyPath); val != "" {
					extCopy.Config[ck.Field] = val
				}
			}

			results = append(results, agent)
		}
	}
	return results
}

// matchExtension checks whether an extension matches the rule's criteria.
func (s *Scanner) matchExtension(ext *model.IDEExtension, rule *model.IDERule) bool {
	hasExtIDs := len(rule.ExtIDs) > 0
	hasKeywords := len(rule.Keywords) > 0
	hasDeps := len(rule.Depends) > 0

	// Priority 1: Exact extension ID matching — when ExtIDs are specified,
	// ONLY match by ExtIDs (no keyword fallback, to prevent cross-contamination
	// where e.g. "github-copilot" rule's keyword "AI" matches Continue or Cline).
	if hasExtIDs {
		for _, id := range rule.ExtIDs {
			if strings.EqualFold(ext.ID, id) || matchGlob(ext.ID, id) {
				ext.IsAI = true
				return true
			}
		}
		return false
	}

	// Priority 2: Keyword / dependency heuristics (only when NO ExtIDs are specified)
	if hasKeywords || hasDeps {
		return s.isAIExtensionByHeuristics(ext, rule)
	}

	return false
}

// isAIExtensionByHeuristics tries keyword, dependency, and display-name matching.
// This is only called when ExtIDs are not set, or as a fallback.
func (s *Scanner) isAIExtensionByHeuristics(ext *model.IDEExtension, rule *model.IDERule) bool {
	manifest := s.getCachedManifest(ext)
	if manifest == nil {
		return false
	}

	// Check keywords against categories, extension keywords, and display name
	for _, kw := range rule.Keywords {
		kwLower := strings.ToLower(kw)
		// categories
		if cats, ok := manifest["categories"].([]any); ok {
			for _, c := range cats {
				if cs, ok := c.(string); ok && strings.Contains(strings.ToLower(cs), kwLower) {
					ext.IsAI = true
					return true
				}
			}
		}
		// keywords
		if kws, ok := manifest["keywords"].([]any); ok {
			for _, k := range kws {
				if ks, ok := k.(string); ok && strings.Contains(strings.ToLower(ks), kwLower) {
					ext.IsAI = true
					return true
				}
			}
		}
		// displayName
		if dn, ok := manifest["displayName"].(string); ok && strings.Contains(strings.ToLower(dn), kwLower) {
			ext.IsAI = true
			return true
		}
	}

	// Check dependencies
	for _, dep := range rule.Depends {
		depLower := strings.ToLower(dep)
		if deps, ok := manifest["dependencies"].(map[string]any); ok {
			for depName := range deps {
				if strings.Contains(strings.ToLower(depName), depLower) {
					ext.IsAI = true
					return true
				}
			}
		}
	}

	return false
}

func (s *Scanner) scanExtensionsDir(extDir string, ideRule *model.IDERule) ([]*model.IDEExtension, error) {
	entries, err := os.ReadDir(extDir)
	if err != nil {
		return nil, err
	}

	manifestFile := ideRule.ManifestFile
	if manifestFile == "" {
		manifestFile = "package.json"
	}

	var extensions []*model.IDEExtension
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pkgPath := filepath.Join(extDir, e.Name(), manifestFile)
		manifest, err := s.readManifest(pkgPath)
		if err != nil {
			continue
		}

		ext := buildExtension(manifest, extDir, e.Name())
		// Cache manifest in-memory for subsequent checks — does NOT leak into JSON.
		s.manifestCache[ext.ExtPath] = manifest
		extensions = append(extensions, ext)
	}
	return extensions, nil
}

// buildExtension populates an IDEExtension from a generic manifest map.
func buildExtension(manifest map[string]any, extDir, subDir string) *model.IDEExtension {
	publisher, _ := manifest["publisher"].(string)
	name, _ := manifest["name"].(string)
	displayName, _ := manifest["displayName"].(string)
	version, _ := manifest["version"].(string)
	description, _ := manifest["description"].(string)
	extPath := filepath.Join(extDir, subDir)
	displayName = resolveManifestLocalization(extPath, displayName)
	description = resolveManifestLocalization(extPath, description)
	if displayName == "" || strings.HasPrefix(displayName, "%") {
		displayName = name
	}
	if strings.HasPrefix(description, "%") {
		description = ""
	}

	ext := &model.IDEExtension{
		ID:          fmt.Sprintf("%s.%s", publisher, name),
		Name:        displayName,
		Version:     version,
		Publisher:   publisher,
		Description: description,
		IDEPath:     extDir,
		ExtPath:     extPath,
	}
	if ext.Name == "" {
		ext.Name = name
	}
	return ext
}

func resolveManifestLocalization(extPath, value string) string {
	value = strings.TrimSpace(value)
	if len(value) < 3 || value[0] != '%' || value[len(value)-1] != '%' {
		return value
	}
	key := value[1 : len(value)-1]
	data, err := os.ReadFile(filepath.Join(extPath, "package.nls.json"))
	if err != nil {
		return value
	}
	var messages map[string]string
	if err := json.Unmarshal(data, &messages); err != nil {
		return value
	}
	for candidate, text := range messages {
		if strings.EqualFold(candidate, key) {
			return strings.TrimSpace(text)
		}
	}
	return value
}

// getCachedManifest returns the manifest cached during scanExtensionsDir,
// or reads it from disk as fallback.
func (s *Scanner) getCachedManifest(ext *model.IDEExtension) map[string]any {
	if m, ok := s.manifestCache[ext.ExtPath]; ok && m != nil {
		return m
	}
	// Fallback: read from disk (use default manifest file name)
	pkgPath := filepath.Join(ext.ExtPath, "package.json")
	m, err := s.readManifest(pkgPath)
	if err != nil {
		return nil
	}
	s.manifestCache[ext.ExtPath] = m
	return m
}

func (s *Scanner) readManifest(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Scanner) checkAgentCapability(ext *model.IDEExtension, rule *model.IDERule) bool {
	var signals []string

	manifest := s.getCachedManifest(ext)
	if manifest == nil {
		return false
	}

	// Check activationEvents for "agent"
	if aeList, ok := manifest["activationEvents"].([]any); ok {
		for _, ae := range aeList {
			if a, ok := ae.(string); ok && strings.Contains(strings.ToLower(a), "agent") {
				signals = append(signals, "activation:agent")
				break
			}
		}
	}

	// Check contributes.agent
	if contributes, ok := manifest["contributes"].(map[string]any); ok {
		if _, ok := contributes["agent"]; ok {
			signals = append(signals, "contributes:agent")
		}
	}

	// Check main entry for agent export
	if main, ok := manifest["main"].(string); ok && strings.Contains(strings.ToLower(main), "agent") {
		signals = append(signals, "main:agent")
	}

	// Check for agent-specific directories — rule-driven
	agentDirs := rule.AgentDirs
	if len(agentDirs) == 0 {
		agentDirs = []string{"dist/agent", "out/agent", "skills", "tools"}
	}
	for _, dir := range agentDirs {
		checkPath := filepath.Join(ext.ExtPath, dir)
		if info, err := os.Stat(checkPath); err == nil && info.IsDir() {
			signals = append(signals, "dir:"+dir)
		}
	}

	// Check for agent signals from rule inside main source file
	if main, ok := manifest["main"].(string); ok && main != "" {
		mainPath := filepath.Join(ext.ExtPath, main)
		if data, err := os.ReadFile(mainPath); err == nil {
			content := string(data)
			if len(content) > 102400 {
				content = content[:102400]
			}
			for _, sig := range rule.AgentSignals {
				if strings.Contains(content, sig) {
					signals = append(signals, "code:"+sig)
				}
			}
		}
	}

	ext.AgentSignals = signals
	ext.HasAgent = len(signals) > 0
	return ext.HasAgent
}

func (s *Scanner) extractConfigValue(ext *model.IDEExtension, keyPath string) string {
	manifest := s.getCachedManifest(ext)
	if manifest == nil {
		return ""
	}

	keys := strings.Split(keyPath, ".")
	current := any(manifest)
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = m[key]
		if current == nil {
			return ""
		}
	}
	if str, ok := current.(string); ok {
		return str
	}
	return ""
}

func matchGlob(input, pattern string) bool {
	// Simple wildcard matching: * matches anything
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return strings.EqualFold(input, pattern)
	}

	remaining := input
	for i, part := range parts {
		if part == "" {
			if i == len(parts)-1 {
				return true
			}
			continue
		}
		idx := strings.Index(strings.ToLower(remaining), strings.ToLower(part))
		if idx < 0 {
			return false
		}
		remaining = remaining[idx+len(part):]
		if i == 0 && idx != 0 {
			return false
		}
	}
	return len(parts[len(parts)-1]) == 0 || strings.HasSuffix(strings.ToLower(input), strings.ToLower(parts[len(parts)-1]))
}
