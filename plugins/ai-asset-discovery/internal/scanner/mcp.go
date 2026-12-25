package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

// MCPScanner discovers configured MCP servers from client JSON, TOML and YAML
// files. The MCP server, rather than only the host application, is the asset.
type MCPScanner struct {
	config      model.DiscoveryConfig
	searchPaths []string
}

func NewMCPScanner() *MCPScanner { return &MCPScanner{} }

func (scanner *MCPScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

// SetSearchPaths sets explicit read-only lookup directories for MCP launcher
// commands without relying on a mutated process-global PATH.
func (scanner *MCPScanner) SetSearchPaths(paths []string) {
	if scanner != nil {
		scanner.searchPaths = append([]string(nil), paths...)
	}
}

// MCPConfigAudit is emitted for every configured declaration site so callers
// can distinguish a missing optional config from a file they could not parse.
type MCPConfigAudit struct {
	Path     string
	Status   string
	Reason   string
	Declared int
	Found    int
}

type mcpDefinition struct {
	Name         string
	Command      string
	Args         []string
	URL          string
	Transport    string
	Disabled     bool
	EnvNames     []string
	HeaderNames  []string
	Capabilities []string
	OAuth        bool
	// ConfigFingerprint hashes the semantic launch declaration and env/header
	// names. Secret values are excluded so credential rotation does not fork
	// the logical asset lineage.
	ConfigFingerprint string
}

type mcpConfigResult struct {
	Definitions []mcpDefinition
	Declared    int
	Errors      []string
	Truncated   bool
}

func (scanner *MCPScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	assets, _ := scanner.ScanDetailed(rules)
	return assets, nil
}

// ScanDetailed returns both the server assets and per-config coverage facts.
func (scanner *MCPScanner) ScanDetailed(rules []model.AgentRule) ([]model.DiscoveredAgent, []MCPConfigAudit) {
	var results []model.DiscoveredAgent
	var audits []MCPConfigAudit
	seen := make(map[string]struct{})
	for _, rule := range rules {
		if rule.MCP == nil {
			continue
		}
		for _, configPath := range rule.MCP.ConfigPaths {
			if !PlatformPathEligible(configPath.OS, configPath.Path) {
				continue
			}
			paths, err := expandConfigPaths(configPath.Path)
			if err != nil {
				audits = append(audits, MCPConfigAudit{
					Path: configPath.Path, Status: "unavailable", Reason: err.Error(),
				})
				continue
			}
			if len(paths) == 0 {
				audits = append(audits, MCPConfigAudit{Path: configPath.Path, Status: "missing"})
				continue
			}
			for _, path := range paths {
				identityPath := canonicalConfigPath(path)
				scanned := scanMCPConfig(path, scanner.config.MCP, configPath.ServerKeys)
				audit := MCPConfigAudit{
					Path: path, Status: "scanned", Declared: scanned.Declared,
					Found: len(scanned.Definitions), Reason: strings.Join(scanned.Errors, "; "),
				}
				if scanned.Truncated {
					audit.Status = "truncated"
				} else if len(scanned.Definitions) == 0 && len(scanned.Errors) > 0 {
					audit.Status = "malformed"
				}
				audits = append(audits, audit)
				for _, definition := range scanned.Definitions {
					name := mcpAssetName(rule.Name, identityPath, definition.Name)
					if _, ok := seen[name]; ok {
						continue
					}
					seen[name] = struct{}{}
					client := strings.TrimSpace(configPath.Client)
					if client == "" {
						client = inferMCPClient(path)
					}
					if client == "" {
						client = rule.DisplayName
					}
					results = append(results,
						scanner.buildMCPAsset(rule, path, definition, name, client))
				}
			}
		}
	}
	results = mergeMCPScopePrecedence(results)
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	sort.Slice(audits, func(i, j int) bool { return audits[i].Path < audits[j].Path })
	return results, audits
}

func canonicalConfigPath(path string) string {
	absolute, err := filepath.Abs(path)
	if err == nil {
		path = absolute
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}

func expandConfigPaths(pattern string) ([]string, error) {
	expanded, err := config.ExpandPath(pattern)
	if err != nil {
		return nil, err
	}
	if !strings.ContainsAny(expanded, "*?[") {
		if _, err := os.Stat(expanded); err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		return []string{expanded}, nil
	}
	matches, err := filepath.Glob(expanded)
	if err != nil {
		return nil, err
	}
	existing := make([]string, 0, len(matches))
	for _, match := range matches {
		if _, err := os.Stat(match); err == nil {
			existing = append(existing, match)
		}
	}
	return existing, nil
}

func scanMCPConfig(path string, config model.MCPDiscoveryConfig, serverKeys []string) mcpConfigResult {
	info, err := os.Stat(path)
	if err != nil {
		return mcpConfigResult{Errors: []string{err.Error()}}
	}
	if !info.Mode().IsRegular() {
		return mcpConfigResult{Errors: []string{"config path is not a regular file"}}
	}
	if info.Size() > 8<<20 {
		return mcpConfigResult{
			Truncated: true, Errors: []string{"config exceeds 8 MiB parser limit"},
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return mcpConfigResult{Errors: []string{err.Error()}}
	}
	extension := strings.ToLower(filepath.Ext(path))
	if extension == ".toml" {
		return parseMCPTOML(string(data))
	}
	var root map[string]any
	if extension == ".yaml" || extension == ".yml" {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return mcpConfigResult{Errors: []string{err.Error()}}
		}
	} else if err := json.Unmarshal(data, &root); err != nil {
		return mcpConfigResult{Errors: []string{err.Error()}}
	}
	if len(serverKeys) == 0 {
		serverKeys = config.ServerKeys
	}
	return findMCPServers(root, 0, serverKeys)
}

func findMCPServers(value map[string]any, depth int, serverKeys []string) mcpConfigResult {
	if depth > 4 {
		return mcpConfigResult{Errors: []string{"MCP config nesting exceeds depth limit"}}
	}
	result := mcpConfigResult{}
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		child := value[key]
		normalized := strings.ToLower(strings.TrimSpace(key))
		if containsFold(serverKeys, normalized) {
			definitions, declared, errors := parseMCPServerCollection(child)
			if declared > 0 {
				result.Declared += declared
				result.Definitions = append(result.Definitions, definitions...)
				result.Errors = append(result.Errors, errors...)
				continue
			}
		}
		if nested, ok := child.(map[string]any); ok {
			nestedResult := findMCPServers(nested, depth+1, serverKeys)
			result.Declared += nestedResult.Declared
			result.Definitions = append(result.Definitions, nestedResult.Definitions...)
			result.Errors = append(result.Errors, nestedResult.Errors...)
			result.Truncated = result.Truncated || nestedResult.Truncated
		}
	}
	return result
}

func parseMCPServerCollection(value any) ([]mcpDefinition, int, []string) {
	var servers []map[string]any
	var errors []string
	declared := 0
	switch typed := value.(type) {
	case map[string]any:
		names := make([]string, 0, len(typed))
		for name := range typed {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			raw, ok := typed[name].(map[string]any)
			if !ok {
				errors = append(errors, fmt.Sprintf("%s: MCP server definition is not a mapping", name))
				continue
			}
			withName := make(map[string]any, len(raw)+1)
			for key, item := range raw {
				withName[key] = item
			}
			if _, exists := withName["name"]; !exists {
				withName["name"] = name
			}
			if mcpBuiltinDeclaration(withName) {
				continue
			}
			servers = append(servers, withName)
			declared++
		}
	case []any:
		for index, raw := range typed {
			definition, ok := raw.(map[string]any)
			if !ok {
				errors = append(errors, fmt.Sprintf("entry %d: MCP server definition is not a mapping", index))
				continue
			}
			if mcpBuiltinDeclaration(definition) {
				continue
			}
			servers = append(servers, definition)
			declared++
		}
	default:
		return nil, 0, []string{"MCP server collection is not a mapping or array"}
	}
	if len(errors) > 0 && declared == 0 {
		return nil, 0, errors
	}
	result := make([]mcpDefinition, 0, declared)
	for _, definition := range servers {
		name, _ := definition["name"].(string)
		if strings.TrimSpace(name) == "" {
			name, _ = definition["id"].(string)
		}
		if strings.TrimSpace(name) == "" {
			name, _ = definition["serverName"].(string)
		}
		item, err := parseMCPServerDefinition(strings.TrimSpace(name), definition)
		if err != nil {
			label := strings.TrimSpace(name)
			if label == "" {
				label = "unnamed"
			}
			errors = append(errors, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		result = append(result, item)
	}
	return result, declared, errors
}

// mcpBuiltinDeclaration identifies host-provided extensions, which are not
// MCP servers. Goose, for example, lists its native "developer" extension in
// the same mapping as launchable MCP servers; counting it as a declaration
// would falsely mark the configuration as partially parsed and incomplete.
func mcpBuiltinDeclaration(definition map[string]any) bool {
	value, _ := definition["type"].(string)
	if value == "" {
		value, _ = definition["transport"].(string)
	}
	return mcpBuiltinType(value)
}

func mcpBuiltinType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "builtin", "built-in":
		return true
	default:
		return false
	}
}

func parseMCPServerDefinition(name string, definition map[string]any) (mcpDefinition, error) {
	item := mcpDefinition{Name: strings.TrimSpace(name)}
	item.Command, _ = definition["command"].(string)
	if item.Command == "" {
		item.Command, _ = definition["cmd"].(string)
	}
	item.URL, _ = definition["url"].(string)
	if item.URL == "" {
		item.URL, _ = definition["endpoint"].(string)
	}
	item.Transport, _ = definition["type"].(string)
	if item.Transport == "" {
		item.Transport, _ = definition["transport"].(string)
	}
	item.Capabilities = mcpDeclaredCapabilities(definition)
	item.OAuth = mcpDefinitionUsesOAuth(definition)
	item.Disabled, _ = definition["disabled"].(bool)
	if enabled, ok := definition["enabled"].(bool); ok && !enabled {
		item.Disabled = true
	}
	switch args := definition["args"].(type) {
	case nil:
	case []any:
		for _, arg := range args {
			text, ok := arg.(string)
			if !ok {
				return item, fmt.Errorf("args must be an array of strings")
			}
			item.Args = append(item.Args, text)
		}
	case string:
		return item, fmt.Errorf("args must be an array, not a string")
	default:
		return item, fmt.Errorf("args must be an array of strings")
	}
	if env, exists := definition["env"]; exists {
		values, ok := env.(map[string]any)
		if !ok {
			return item, fmt.Errorf("env must be a mapping")
		}
		item.EnvNames = sortedMapKeys(values)
	}
	if headers, exists := definition["headers"]; exists {
		values, ok := headers.(map[string]any)
		if !ok {
			return item, fmt.Errorf("headers must be a mapping")
		}
		item.HeaderNames = sortedMapKeys(values)
	}
	if item.Name == "" || (item.Command == "" && item.URL == "") {
		return item, fmt.Errorf("server must declare a command or URL")
	}
	item.URL = redactMCPURL(item.URL)
	item.Transport = normalizedMCPTransport(item)
	item.ConfigFingerprint = mcpConfigFingerprint(item)
	return item, nil
}

func sortedMapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		key = strings.TrimSpace(key)
		if key != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// mcpConfigFingerprint uses only parsed, format-neutral fields. A JSON and
// TOML declaration of the same server therefore share a fingerprint even
// though their syntax differs. It includes env/header names but not values, so
// rotating a credential never forks the logical asset lineage.
func mcpConfigFingerprint(definition mcpDefinition) string {
	payload := struct {
		Name        string   `json:"name"`
		Command     string   `json:"command"`
		Args        []string `json:"args,omitempty"`
		URL         string   `json:"url,omitempty"`
		Transport   string   `json:"transport,omitempty"`
		Disabled    bool     `json:"disabled,omitempty"`
		EnvNames    []string `json:"env_names,omitempty"`
		HeaderNames []string `json:"header_names,omitempty"`
	}{
		Name: definition.Name, Command: definition.Command, Args: definition.Args,
		URL: definition.URL, Transport: definition.Transport,
		Disabled: definition.Disabled, EnvNames: uniqueSorted(definition.EnvNames),
		HeaderNames: uniqueSorted(definition.HeaderNames),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(fmt.Sprintf("%#v", payload))
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func parseMCPTOML(content string) mcpConfigResult {
	definitions := make(map[string]*mcpDefinition)
	declared := make(map[string]struct{})
	current := ""
	sectionKind := ""
	var errors []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.Trim(strings.TrimSpace(line), "[]")
			current = ""
			sectionKind = ""
			parts := strings.Split(section, ".")
			serverIndex := -1
			for i, part := range parts {
				if part == "mcp_servers" || part == "mcpServers" {
					serverIndex = i
					break
				}
			}
			if serverIndex < 0 || len(parts) <= serverIndex+1 {
				continue
			}
			current = strings.Trim(parts[serverIndex+1], `"'`)
			if len(parts) > serverIndex+2 {
				sectionKind = strings.ToLower(parts[serverIndex+2])
			}
			if current != "" && definitions[current] == nil {
				definitions[current] = &mcpDefinition{Name: current}
			}
			if current != "" {
				declared[current] = struct{}{}
			}
			continue
		}
		if current == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		definition := definitions[current]
		if strings.HasPrefix(key, "env.") || sectionKind == "env" {
			name := strings.TrimPrefix(key, "env.")
			name = strings.Trim(name, `"'`)
			definition.EnvNames = append(definition.EnvNames, name)
			continue
		}
		if strings.HasPrefix(key, "headers.") || sectionKind == "headers" {
			name := strings.TrimPrefix(key, "headers.")
			name = strings.Trim(name, `"'`)
			definition.HeaderNames = append(definition.HeaderNames, name)
			continue
		}
		switch key {
		case "command":
			definition.Command = parseTOMLString(value)
		case "url", "endpoint":
			definition.URL = parseTOMLString(value)
		case "type", "transport":
			definition.Transport = parseTOMLString(value)
		case "args":
			args, err := parseTOMLStringArrayStrict(value)
			if err != nil {
				errors = append(errors, current+": "+err.Error())
				delete(definitions, current)
				current = ""
				continue
			}
			definition.Args = args
		case "disabled":
			definition.Disabled = strings.EqualFold(value, "true")
		case "capabilities", "capability":
			definition.Capabilities = uniqueSorted(append(
				definition.Capabilities, parseTOMLString(value),
			))
		case "auth", "authorization":
			if strings.Contains(strings.ToLower(value), "oauth") {
				definition.OAuth = true
			}
		}
	}
	result := mcpConfigResult{Errors: errors}
	for _, definition := range definitions {
		if mcpBuiltinType(definition.Transport) {
			delete(declared, definition.Name)
			continue
		}
		if definition.Command == "" && definition.URL == "" {
			errors = append(errors, definition.Name+": server must declare a command or URL")
			continue
		}
		definition.URL = redactMCPURL(definition.URL)
		definition.Transport = normalizedMCPTransport(*definition)
		definition.ConfigFingerprint = mcpConfigFingerprint(*definition)
		definition.EnvNames = uniqueSorted(definition.EnvNames)
		definition.HeaderNames = uniqueSorted(definition.HeaderNames)
		definition.Capabilities = uniqueSorted(definition.Capabilities)
		result.Definitions = append(result.Definitions, *definition)
	}
	result.Declared = len(declared)
	result.Errors = errors
	sort.Slice(result.Definitions, func(i, j int) bool {
		return result.Definitions[i].Name < result.Definitions[j].Name
	})
	return result
}

func parseTOMLString(value string) string {
	value = strings.TrimSpace(value)
	if unquoted, err := strconv.Unquote(value); err == nil {
		return unquoted
	}
	return strings.Trim(value, `"'`)
}

func parseTOMLStringArrayStrict(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
		return nil, fmt.Errorf("args must be an array")
	}
	value = strings.TrimSpace(value[1 : len(value)-1])
	if value == "" {
		return nil, nil
	}
	var result []string
	var token strings.Builder
	quote := rune(0)
	escaped := false
	flush := func() error {
		item := strings.TrimSpace(token.String())
		token.Reset()
		if item == "" {
			return nil
		}
		result = append(result, parseTOMLString(item))
		return nil
	}
	for _, char := range value {
		switch {
		case escaped:
			token.WriteRune(char)
			escaped = false
		case char == '\\' && quote != 0:
			token.WriteRune(char)
			escaped = true
		case quote != 0:
			token.WriteRune(char)
			if char == quote {
				quote = 0
			}
		case char == '"' || char == '\'':
			quote = char
			token.WriteRune(char)
		case char == ',':
			if err := flush(); err != nil {
				return nil, err
			}
		default:
			token.WriteRune(char)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("args contains an unterminated string")
	}
	_ = flush()
	return result, nil
}

// Kept for package-level tests and callers that used the permissive helper.
func parseTOMLStringArray(value string) []string {
	parsed, _ := parseTOMLStringArrayStrict(value)
	return parsed
}

func normalizedMCPTransport(definition mcpDefinition) string {
	transport := strings.ToLower(strings.TrimSpace(definition.Transport))
	switch transport {
	case "stdio", "sse", "http", "streamable-http":
		if transport == "streamable-http" {
			return "http"
		}
		return transport
	}
	if definition.Command != "" {
		return "stdio"
	}
	if strings.HasSuffix(strings.ToLower(definition.URL), "/sse") {
		return "sse"
	}
	return "http"
}

// mcpDeclaredCapabilities records only capability surfaces that the server or
// client explicitly declares. It does not infer tool count from arbitrary keys,
// and never copies values that may contain credentials.
func mcpDeclaredCapabilities(definition map[string]any) []string {
	var capabilities []string
	if raw, ok := definition["capabilities"].(map[string]any); ok {
		for _, key := range sortedMapKeys(raw) {
			if value, exists := raw[key]; exists && mcpCapabilityEnabled(value) {
				capabilities = append(capabilities, "mcp:"+strings.ToLower(key))
			}
		}
	}
	if raw, ok := definition["capabilities"].([]any); ok {
		for _, value := range raw {
			if name, _ := value.(string); strings.TrimSpace(name) != "" {
				capabilities = append(capabilities, "mcp:"+strings.ToLower(strings.TrimSpace(name)))
			}
		}
	}
	for _, key := range []string{"tools", "resources", "prompts", "resourceTemplates"} {
		if value, exists := definition[key]; exists && mcpCapabilityEnabled(value) {
			capabilities = append(capabilities, "mcp:"+strings.ToLower(key))
		}
	}
	return uniqueSorted(capabilities)
}

// mcpCapabilityEnabled uses protocol semantics rather than host-language truth:
// an empty object is a valid capability declaration (for example `tools: {}`),
// while false or nil explicitly disables a capability.
func mcpCapabilityEnabled(value any) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case map[string]any:
		if enabled, ok := typed["enabled"].(bool); ok {
			return enabled
		}
		return true
	case []any:
		return len(typed) > 0
	case string:
		return strings.TrimSpace(typed) != ""
	case bool:
		return typed
	default:
		return true
	}
}

func mcpDefinitionUsesOAuth(definition map[string]any) bool {
	for _, key := range []string{"oauth", "authorization", "auth"} {
		if raw, exists := definition[key]; exists {
			encoded := strings.ToLower(fmt.Sprintf("%v", raw))
			if strings.Contains(encoded, "oauth") || strings.Contains(encoded, "bearer") {
				return true
			}
		}
	}
	return false
}

func (scanner *MCPScanner) buildMCPAsset(
	rule model.AgentRule,
	configPath string,
	definition mcpDefinition,
	name string,
	client string,
) model.DiscoveredAgent {
	config := scanner.config
	category := rule.Category
	if category == "" {
		category = "mcp_server"
	}
	scope := mcpConfigScope(configPath, config.Scope)
	pinned := mcpPinned(definition, config.MCP)
	risk := &model.RiskInfo{
		Pinned: pinned, EnvNames: append([]string(nil), definition.EnvNames...),
		HeaderNames: append([]string(nil), definition.HeaderNames...),
		Transport:   definition.Transport,
	}
	if definition.Disabled {
		risk.Factors = append(risk.Factors, "disabled")
	}
	if pinned != nil && !*pinned {
		risk.Factors = append(risk.Factors, "unpinned")
	}
	if definition.URL != "" {
		risk.Factors = append(risk.Factors, "remote")
	}
	if definition.OAuth {
		risk.Factors = append(risk.Factors, "oauth")
	}
	evidence := []model.Evidence{{
		Channel: model.EvidenceConfig, Source: "mcp", Path: configPath,
		Proof:      "MCP server declaration in " + scope + " configuration",
		Confidence: mcpDefinitionConfidence(definition),
	}}
	liveness := "declared_only"
	if definition.Disabled {
		// A disabled declaration is inventory evidence, not an active server.
		// Keep it visible for review and configuration history, but never
		// present it as a confirmed running or enabled MCP surface.
		liveness = "disabled"
	}
	asset := model.DiscoveredAgent{
		Name:        name,
		DisplayName: definition.Name,
		Confidence:  mcpDefinitionConfidence(definition),
		AssetType:   model.AssetTypeConfig,
		Category:    category,
		Identity:    mcpLaunchIdentity(definition),
		Liveness:    liveness,
		InstallPath: configPath,
		Files: []model.FileEvidence{{
			Path: configPath, RuleSource: rule.Name, MatchType: "mcp_config",
		}},
		Evidence:     evidence,
		Risk:         risk,
		Capabilities: append([]string(nil), definition.Capabilities...),
	}
	if definition.Command != "" {
		executable := scanner.resolveMCPCommand(definition.Command)
		if executable != "" {
			asset.Binary = &model.BinaryInfo{Name: filepath.Base(executable), Path: executable}
			asset.Evidence = append(asset.Evidence, model.Evidence{
				Channel: model.EvidenceFilesystem, Source: "mcp",
				Path: executable, Proof: "launcher resolves to an executable",
				Confidence: model.ConfidenceConfirmed,
			})
		}
	}
	if definition.URL != "" {
		asset.Evidence = append(asset.Evidence, model.Evidence{
			Channel: model.EvidenceNetwork, Source: "mcp",
			Path: redactMCPURL(definition.URL), Proof: "remote MCP endpoint declaration",
			Confidence: model.ConfidenceConfirmed,
		})
	}
	var pinnedValue any
	if pinned != nil {
		pinnedValue = *pinned
	}
	asset.Metadata = map[string]any{
		"client": client, "config_scope": scope,
		"config_path": configPath, "transport": definition.Transport,
		"server_identity": mcpLaunchIdentity(definition),
		"capabilities":    append([]string(nil), definition.Capabilities...),
		"oauth":           definition.OAuth,
		"args_count":      len(definition.Args), "disabled": definition.Disabled,
		"pinned": pinnedValue, "launch_signature": mcpLaunchSignature(definition),
		"config_fingerprint": definition.ConfigFingerprint,
		"env_names":          append([]string(nil), definition.EnvNames...),
		"header_names":       append([]string(nil), definition.HeaderNames...),
		"runtime_endpoint":   definition.URL,
	}
	return asset
}

func inferMCPClient(configPath string) string {
	path := strings.ToLower(filepath.ToSlash(configPath))
	switch {
	case strings.Contains(path, "claude_desktop_config"):
		return "Claude Desktop"
	case strings.Contains(path, "/.claude"):
		return "Claude Code"
	case strings.Contains(path, "/.cursor/"):
		return "Cursor"
	case strings.Contains(path, "/.codex/"), strings.Contains(path, "/codex/"):
		return "Codex"
	case strings.Contains(path, "/.gemini/antigravity"):
		return "Antigravity"
	case strings.Contains(path, "/.gemini/"), strings.Contains(path, "/gemini/"):
		return "Gemini CLI"
	case strings.Contains(path, "/.qwen/"):
		return "Qwen Code"
	case strings.Contains(path, "/.qoder/"):
		return "Qoder"
	case strings.Contains(path, "/.pi/"):
		return "Pi"
	case strings.Contains(path, "/.omp/"):
		return "oh-my-pi"
	case strings.Contains(path, "/.config/opencode/"), strings.Contains(path, "/appdata/opencode/"):
		return "OpenCode"
	case strings.Contains(path, "/.cline/"), strings.Contains(path, "saoudrizwan.claude-dev"):
		return "Cline"
	case strings.Contains(path, "/.codeium/windsurf/"):
		return "Windsurf"
	case strings.Contains(path, "/.continue/"):
		return "Continue"
	case strings.Contains(path, "/.config/zed/"):
		return "Zed"
	case strings.Contains(path, "/.config/goose/"), strings.Contains(path, "/.goose/"),
		strings.Contains(path, "/block/goose/"):
		return "Goose"
	case strings.Contains(path, "/.factory/"):
		return "Droid"
	case strings.Contains(path, "/.trae/"):
		return "Trae"
	case strings.Contains(path, "/.juggler/"):
		return "Juggler"
	case strings.Contains(path, "/.config/crush/"):
		return "Crush"
	case strings.Contains(path, "/.codebuddy/"):
		return "CodeBuddy"
	case strings.Contains(path, "/.config/alma/"):
		return "Alma"
	case strings.Contains(path, "/.kimi-code/"):
		return "Kimi Code"
	case strings.Contains(path, "/.aws/amazonq/"):
		return "Amazon Q"
	case strings.Contains(path, "/.vscode/"),
		strings.Contains(path, "/library/application support/code/user/"),
		strings.Contains(path, "/appdata/roaming/code/user/"):
		return "VS Code"
	case strings.Contains(path, "/jetbrains/options/"):
		return "JetBrains"
	default:
		return ""
	}
}

func mcpDefinitionConfidence(definition mcpDefinition) model.Confidence {
	if definition.Disabled {
		return model.ConfidencePossible
	}
	return model.ConfidenceConfirmed
}

func mcpConfigScope(path string, config model.ScopeConfig) string {
	normalized := filepath.ToSlash(strings.ToLower(filepath.Clean(path)))
	if markerMatches(normalized, config.EnterpriseMarkers) {
		return "enterprise_managed"
	}
	if markerMatches(normalized, config.PluginPathMarkers) {
		return "plugin"
	}
	return filesystemConfigScope(path, config)
}

func mcpPinned(definition mcpDefinition, config model.MCPDiscoveryConfig) *bool {
	if definition.URL != "" {
		return nil
	}
	pinned := false
	command := strings.ToLower(filepath.Base(strings.TrimSpace(definition.Command)))
	for _, launcher := range config.PackageLaunchers {
		if !strings.EqualFold(strings.TrimSpace(launcher.Command), command) {
			continue
		}
		reference := launcherPackageArgument(definition.Args, launcher.Subcommands)
		pinned = referenceIsPinned(reference, config.MutableVersions)
		break
	}
	for _, launcher := range config.ContainerLaunchers {
		if !strings.EqualFold(strings.TrimSpace(launcher.Command), command) {
			continue
		}
		image := firstContainerImage(
			definition.Args,
			config.ContainerRunSubcommands,
			config.ContainerOptionsWithValue,
		)
		pinned = dockerImageIsPinned(image, config.MutableVersions)
		break
	}
	return &pinned
}

func launcherPackageArgument(args, subcommands []string) string {
	start := 0
	if len(subcommands) > 0 {
		start = -1
		for index, arg := range args {
			if containsFold(subcommands, arg) {
				start = index + 1
				break
			}
		}
		if start < 0 {
			return ""
		}
	}
	for _, arg := range args[start:] {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") {
			continue
		}
		return trimmed
	}
	return ""
}

func firstContainerImage(args, runSubcommands, optionsWithValue []string) string {
	for index := 0; index < len(args); index++ {
		arg := strings.TrimSpace(args[index])
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if containsFold(optionsWithValue, arg) && index+1 < len(args) {
				index++
			}
			continue
		}
		if containsFold(runSubcommands, arg) {
			continue
		}
		return arg
	}
	return ""
}

func referenceIsPinned(reference string, mutableVersions []string) bool {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return false
	}
	lastAt := strings.LastIndex(reference, "@")
	if lastAt <= 0 || lastAt == len(reference)-1 {
		return false
	}
	return stableVersionReference(reference[lastAt+1:], mutableVersions)
}

func dockerImageIsPinned(image string, mutableVersions []string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return false
	}
	if strings.Contains(image, "@sha256:") {
		return true
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon <= lastSlash || lastColon == len(image)-1 {
		return false
	}
	return stableVersionReference(image[lastColon+1:], mutableVersions)
}

func stableVersionReference(version string, mutableVersions []string) bool {
	version = strings.ToLower(strings.TrimSpace(version))
	if version == "" || containsFold(mutableVersions, version) {
		return false
	}
	for _, marker := range []string{"*", "x", "^", "~", ">", "<", "=", "|", " "} {
		if strings.Contains(version, marker) {
			return false
		}
	}
	return true
}

func mcpLaunchIdentity(definition mcpDefinition) string {
	launch := strings.TrimSpace(strings.ToLower(definition.Command)) + "\x00" +
		strings.Join(definition.Args, "\x00") + "\x00" + strings.TrimSpace(definition.URL)
	sum := sha256.Sum256([]byte(launch))
	return definition.Name + "|" + hex.EncodeToString(sum[:8])
}

func mcpLaunchSignature(definition mcpDefinition) string {
	sum := sha256.Sum256([]byte(mcpLaunchIdentity(definition)))
	return hex.EncodeToString(sum[:8])
}

func mergeMCPScopePrecedence(assets []model.DiscoveredAgent) []model.DiscoveredAgent {
	type group struct {
		indices []int
	}
	groups := make(map[string]*group)
	scopeRank := map[string]int{
		"user": 1, "plugin": 2, "project": 3, "enterprise_managed": 4,
	}
	for index := range assets {
		signature, _ := assets[index].Metadata["launch_signature"].(string)
		key := assets[index].DisplayName + "\x00" + signature
		if groups[key] == nil {
			groups[key] = &group{}
		}
		groups[key].indices = append(groups[key].indices, index)
	}
	removed := make(map[int]bool)
	for _, members := range groups {
		if len(members.indices) < 2 {
			continue
		}
		winner := members.indices[0]
		for _, index := range members.indices[1:] {
			winnerScope, _ := assets[winner].Metadata["config_scope"].(string)
			candidateScope, _ := assets[index].Metadata["config_scope"].(string)
			if scopeRank[candidateScope] > scopeRank[winnerScope] {
				winner = index
			}
		}
		winnerScope, _ := assets[winner].Metadata["config_scope"].(string)
		if scopeRank[winnerScope] <= scopeRank["project"] {
			continue
		}
		for _, index := range members.indices {
			if index == winner {
				continue
			}
			otherScope, _ := assets[index].Metadata["config_scope"].(string)
			if otherScope != winnerScope {
				assets[winner].Files = append(assets[winner].Files, assets[index].Files...)
				assets[winner].Evidence = append(assets[winner].Evidence, assets[index].Evidence...)
				removed[index] = true
			}
		}
	}
	result := make([]model.DiscoveredAgent, 0, len(assets)-len(removed))
	for index, asset := range assets {
		if !removed[index] {
			result = append(result, asset)
		}
	}
	return result
}

func (scanner *MCPScanner) resolveMCPCommand(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	if filepath.IsAbs(command) {
		if info, err := os.Stat(command); err == nil && !info.IsDir() {
			return command
		}
		return ""
	}
	policy := ExecutionPolicy{SearchPaths: scanner.searchPaths}
	path, ok := policy.LookupReadOnly(command)
	if !ok {
		return ""
	}
	return path
}

func redactMCPURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.User = nil
	return parsed.String()
}

func mcpAssetName(client, configPath, server string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(canonicalConfigPath(configPath))))
	return "mcp-server:" + slug(client) + ":" + slug(server) + ":" + hex.EncodeToString(sum[:6])
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func slug(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	lastDash := false
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char > 127 {
			builder.WriteRune(char)
			lastDash = false
			continue
		}
		if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	result := strings.Trim(builder.String(), "-")
	if result == "" {
		return "unnamed"
	}
	return result
}
