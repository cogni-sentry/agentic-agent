package connectors

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	codeMaxFiles        = 80000
	codeMaxFileBytes    = 2 << 20
	codeMaxNotebookSize = 20 << 20
	codeMaxHitsPerFact  = 6
	codeMaxImportsFile  = 3000
)

type taxonomyRule struct {
	ecosystem string
	pattern   string
	facts     []string
}

type nameRule struct {
	pattern string
	facts   []string
}

type configPathRule struct {
	pattern string
	fact    string
	check   string
}

type tfPattern struct {
	pattern string
	fact    string
}

type codeFact struct {
	key       string
	hits      []string
	tolerate  bool
	inventory bool
}

type codeEvidence struct {
	facts             map[string]*codeFact
	tolerated         map[string]*codeFact
	workspaces        []workspacePackage
	globalNodeModules []string
	productAgent      bool
	files             int
	truncated         bool
}

type workspacePackage struct {
	dir    string
	name   string
	locals []string
	facts  []string
}

var (
	compiledTaxonomy []struct {
		ecosystem string
		pattern   *regexp.Regexp
		facts     []string
	}
	compiledTextRules []struct {
		ecosystem string
		pattern   *regexp.Regexp
		facts     []string
	}
	compiledProviderNames []struct {
		pattern *regexp.Regexp
		facts   []string
	}
	compiledNames []struct {
		pattern *regexp.Regexp
		facts   []string
	}
	compiledConfigPaths []struct {
		pattern *regexp.Regexp
		fact    string
		check   string
	}
	compiledTF []struct {
		pattern *regexp.Regexp
		fact    string
	}
)

func init() {
	for _, rule := range taxonomyRules {
		pattern := regexp.MustCompile("^(?:" + rule.pattern + ")$")
		if rule.ecosystem == "host" || rule.ecosystem == "idiom" {
			pattern = regexp.MustCompile("(?i)" + rule.pattern)
			compiledTextRules = append(compiledTextRules, struct {
				ecosystem string
				pattern   *regexp.Regexp
				facts     []string
			}{rule.ecosystem, pattern, rule.facts})
			continue
		}
		compiledTaxonomy = append(compiledTaxonomy, struct {
			ecosystem string
			pattern   *regexp.Regexp
			facts     []string
		}{rule.ecosystem, pattern, rule.facts})
	}
	for _, rule := range taxonomyNameRules {
		item := struct {
			pattern *regexp.Regexp
			facts   []string
		}{regexp.MustCompile(rule.pattern), rule.facts}
		compiledNames = append(compiledNames, item)
		for _, fact := range rule.facts {
			if strings.HasPrefix(fact, "provider:") {
				compiledProviderNames = append(compiledProviderNames, item)
				break
			}
		}
	}
	for _, rule := range codeConfigPaths {
		compiledConfigPaths = append(compiledConfigPaths, struct {
			pattern *regexp.Regexp
			fact    string
			check   string
		}{regexp.MustCompile(rule.pattern), rule.fact, rule.check})
	}
	for _, rule := range codeTFPatterns {
		compiledTF = append(compiledTF, struct {
			pattern *regexp.Regexp
			fact    string
		}{regexp.MustCompile("(?i)" + rule.pattern), rule.fact})
	}
}

func scanCode(root string) (Result, error) {
	result := newResult()
	info, err := os.Stat(root)
	if err != nil {
		return result.finish(), err
	}
	if !info.IsDir() {
		return result.finish(), os.ErrInvalid
	}
	evidence := newCodeEvidence()
	evidence.productAgent = codeProductIsAgentic(root)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			result.issue("read %s: %v", path, walkErr)
			return nil
		}
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			if relative != "." {
				if codeGlobalNodeModulesRoot(relative, entry.Name()) {
					if len(evidence.globalNodeModules) < 16 {
						evidence.globalNodeModules = append(evidence.globalNodeModules, relative)
					}
					return filepath.SkipDir
				}
				if codeSkipDir(entry.Name()) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || evidence.files >= codeMaxFiles {
			if evidence.files >= codeMaxFiles {
				evidence.truncated = true
				return filepath.SkipAll
			}
			return nil
		}
		evidence.files++
		examineCodeFile(root, relative, entry, evidence)
		if strings.EqualFold(entry.Name(), "package.json") && len(evidence.workspaces) < 512 {
			collectWorkspacePackage(root, relative, entry, evidence)
		}
		return nil
	})
	if err != nil {
		result.issue("walk code checkout: %v", err)
	}
	result.ScannedFiles = []string{root}
	propagateWorkspaceEvidence(root, evidence)
	scanGlobalNodeModules(root, evidence)
	evidence.finish()
	keys := make([]string, 0, len(evidence.facts)+len(evidence.tolerated))
	for key := range evidence.facts {
		keys = append(keys, key)
	}
	for key := range evidence.tolerated {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fact := evidence.facts[key]
		confidence := "confirmed"
		if fact == nil {
			fact = evidence.tolerated[key]
			confidence = "possible"
		}
		if fact.inventory && confidence == "confirmed" {
			confidence = "possible"
		}
		result.add(Entity{
			Key: key, Kind: "fact", Label: codeFactLabel(key, evidence.facts, evidence.tolerated), Name: key, Platform: "code",
			Evidence: strings.Join(fact.hits, "; "), Details: map[string]string{
				"category": strings.SplitN(key, ":", 2)[0], "confidence": confidence,
				"liveness": "declared_only", "evidence_tier": codeEvidenceTier(key, evidence),
			},
		})
	}
	if evidence.truncated {
		result.issue("code checkout exceeded %d files; results are partial", codeMaxFiles)
		result.Truncated = true
	}
	if len(evidence.facts) == 0 && len(evidence.tolerated) == 0 {
		result.issue("code checkout produced no recognized AI facts; no-match is not proof for unread or binary content")
	}
	return result.finish(), nil
}

// propagateWorkspaceEvidence follows only locally declared npm workspace
// dependencies. It never resolves a registry package or executes a package
// manager; a fact is inherited only when a local package.json is reachable
// from a file: dependency or a workspace name.
func propagateWorkspaceEvidence(root string, evidence *codeEvidence) {
	packages := evidence.workspaces
	byName := make(map[string]*workspacePackage)
	for index := range packages {
		item := &packages[index]
		if item.name != "" {
			byName[item.name] = item
		}
	}
	for index := range packages {
		item := &packages[index]
		for _, dependency := range item.locals {
			local := byName[dependency]
			if local == nil || len(local.facts) == 0 {
				continue
			}
			relative, err := filepath.Rel(root, local.dir)
			if err != nil {
				continue
			}
			owner, _ := filepath.Rel(root, item.dir)
			for _, fact := range local.facts {
				evidence.add(fact, "workspace:"+filepath.ToSlash(owner)+" -> "+filepath.ToSlash(relative), false)
			}
		}
	}
}

// collectWorkspacePackage records just the local npm workspace metadata
// needed later. Scanning already visits every file, so a second full-tree
// walk would only add I/O and latency without improving recall.
func collectWorkspacePackage(root, relative string, entry fs.DirEntry, evidence *codeEvidence) {
	info, err := entry.Info()
	if err != nil || info.Size() > 1<<20 {
		return
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		return
	}
	var document struct {
		Name         string            `json:"name"`
		Dependencies map[string]string `json:"dependencies"`
	}
	if json.Unmarshal(data, &document) != nil {
		return
	}
	item := workspacePackage{dir: filepath.Dir(filepath.Join(root, filepath.FromSlash(relative))), name: strings.TrimSpace(document.Name)}
	for dependency, version := range document.Dependencies {
		if strings.HasPrefix(strings.TrimSpace(version), "file:") {
			item.locals = append(item.locals, dependency)
		}
		item.facts = append(item.facts, codeFactsFor("npm", dependency)...)
	}
	if item.name != "" || len(item.facts) > 0 {
		evidence.workspaces = append(evidence.workspaces, item)
	}
}

func newCodeEvidence() *codeEvidence {
	return &codeEvidence{facts: make(map[string]*codeFact), tolerated: make(map[string]*codeFact)}
}

// codeProductIsAgentic reads only the repository's root package identity. A
// product whose own package name resolves to an agent framework or MCP SDK
// implements orchestration plumbing; that is not a second, independent agent
// deployment merely because its internals contain tool schemas and loops.
func codeProductIsAgentic(root string) bool {
	for _, name := range []string{"pyproject.toml", "package.json"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || len(data) > 1<<20 {
			continue
		}
		product := ""
		if name == "package.json" {
			var document struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(data, &document) == nil {
				product = document.Name
			}
		} else {
			product = codePyProjectName(string(data))
		}
		ecosystem := "pypi"
		if name == "package.json" {
			ecosystem = "npm"
		}
		for _, fact := range codeFactsFor(ecosystem, product) {
			if codeFactLabel(fact, nil, nil) == LabelAgent {
				return true
			}
		}
	}
	return false
}

func codePyProjectName(text string) string {
	inProject := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inProject = strings.EqualFold(trimmed, "[project]")
			continue
		}
		if !inProject || !strings.HasPrefix(trimmed, "name") {
			continue
		}
		if index := strings.Index(trimmed, "="); index >= 0 {
			return strings.Trim(strings.TrimSpace(trimmed[index+1:]), `"'`)
		}
	}
	return ""
}

func (evidence *codeEvidence) add(key, hit string, tolerated bool) {
	if key == "" || hit == "" {
		return
	}
	bucket := evidence.facts
	if tolerated {
		bucket = evidence.tolerated
	}
	fact := bucket[key]
	if fact == nil {
		fact = &codeFact{key: key, tolerate: tolerated}
		bucket[key] = fact
	}
	if !tolerated {
		fact.inventory = false
	}
	if len(fact.hits) < codeMaxHitsPerFact {
		for _, existing := range fact.hits {
			if existing == hit {
				return
			}
		}
		fact.hits = append(fact.hits, hit)
	}
}

// addInventory records evidence that a product was installed or invoked in
// the past without proving it is active now. It is useful inventory, but it
// must not be presented with the same confidence as current source evidence.
func (evidence *codeEvidence) addInventory(key, hit string) {
	if key == "" || hit == "" {
		return
	}
	fact := evidence.facts[key]
	if fact == nil {
		fact = &codeFact{key: key, inventory: true}
		evidence.facts[key] = fact
	}
	if len(fact.hits) < codeMaxHitsPerFact {
		for _, existing := range fact.hits {
			if existing == hit {
				return
			}
		}
		fact.hits = append(fact.hits, hit)
	}
}

func (evidence *codeEvidence) finish() {
	// A required fact is never downgraded merely because a weaker hit also
	// exists in test data or a lock file.
	for key := range evidence.facts {
		delete(evidence.tolerated, key)
	}
}

func codeSkipDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", ".venv", "venv",
		"__pycache__", "site-packages", "third_party", "thirdparty", "target", ".next", ".turbo",
		".cache", "bower_components", ".tox", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".gradle":
		return true
	}
	return false
}

// codeGlobalNodeModulesRoot recognizes a package inventory root without
// traversing a repository dependency tree. The caller lists only package.json
// files below this directory, so a checkout with vendored dependencies stays
// bounded and does not pay a node_modules walk.
func codeGlobalNodeModulesRoot(relative, name string) bool {
	if !strings.EqualFold(name, "node_modules") {
		return false
	}
	lower := strings.ToLower(filepath.ToSlash(relative))
	for _, marker := range []string{"/.npm-global/", "/.npm-global", "npm-global/", "/lib/node_modules", "/nvm/versions/node/", "/pnpm/global/", "/yarn/global/"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func scanGlobalNodeModules(root string, evidence *codeEvidence) {
	for _, relative := range evidence.globalNodeModules {
		base := filepath.Join(root, filepath.FromSlash(relative))
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			scanGlobalPackage(filepath.Join(base, entry.Name()), filepath.ToSlash(filepath.Join(relative, entry.Name())), false, evidence)
			if !strings.HasPrefix(entry.Name(), "@") {
				continue
			}
			scoped, err := os.ReadDir(filepath.Join(base, entry.Name()))
			if err != nil {
				continue
			}
			for _, child := range scoped {
				if child.IsDir() && child.Type()&os.ModeSymlink == 0 {
					scanGlobalPackage(filepath.Join(base, entry.Name(), child.Name()),
						filepath.ToSlash(filepath.Join(relative, entry.Name(), child.Name())), true, evidence)
				}
			}
		}
	}
}

func scanGlobalPackage(dir, relative string, scoped bool, evidence *codeEvidence) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return
	}
	var document struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(data, &document) != nil || strings.TrimSpace(document.Name) == "" {
		return
	}
	name := strings.ToLower(strings.TrimSpace(document.Name))
	if scoped || strings.HasPrefix(name, "@") {
		if strings.HasPrefix(name, "@anthropic-ai/claude-code") {
			evidence.addInventory("agent-config:claude-dir", "npm-global:"+relative)
		}
		if strings.HasPrefix(name, "@anthropic-ai/claude-code") || strings.HasPrefix(name, "@anthropic-ai/claude-agent-sdk") {
			evidence.addInventory("framework:claude-agent-sdk", "npm-global:"+relative)
		}
		if strings.HasPrefix(name, "@modelcontextprotocol/server-") || strings.HasPrefix(name, "@modelcontextprotocol/sdk") {
			evidence.addInventory("mcp:sdk", "npm-global:"+relative)
		}
	}
	for _, fact := range codeFactsFor("npm", name) {
		evidence.addInventory(fact, "npm-global:"+relative)
	}
}

func examineCodeFile(root, relative string, entry fs.DirEntry, global *codeEvidence) {
	path := filepath.Join(root, filepath.FromSlash(relative))
	info, err := entry.Info()
	if err != nil {
		return
	}
	if codeBinarySuffix(relative) {
		return
	}
	limit := int64(codeMaxFileBytes)
	if strings.HasSuffix(strings.ToLower(relative), ".ipynb") || codeLockName(relative) {
		limit = codeMaxNotebookSize
	}
	if info.Size() > limit {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
		return
	}
	text := string(data)
	evidence := newCodeEvidence()
	evidence.productAgent = global.productAgent
	lowerName := strings.ToLower(filepath.Base(relative))
	for _, config := range compiledConfigPaths {
		if !config.pattern.MatchString(relative) {
			continue
		}
		if config.check == "" || codeConfigCheck(config.check, text) {
			evidence.add(config.fact, "config:"+relative, false)
		}
	}
	if codeLockName(relative) {
		for _, name := range codeLockNames(lowerName, text) {
			for _, fact := range codeFactsFor(lockEcosystem(lowerName), name) {
				evidence.add(fact, "lock:"+relative+":"+name, true)
			}
		}
	}
	for _, pair := range codeManifestPairs(relative, text) {
		for _, fact := range codeFactsFor(pair.ecosystem, pair.name) {
			evidence.add(fact, "manifest:"+relative+" ("+pair.name+")", pair.indirect)
		}
	}
	imports := codeImportPairs(relative, text)
	if strings.HasSuffix(strings.ToLower(relative), ".ipynb") {
		codeNotebook(text, relative, evidence)
	}
	for _, pair := range imports {
		for _, fact := range codeFactsFor(pair.ecosystem, pair.name) {
			evidence.add(fact, fmt.Sprintf("import:%s:%d (%s)", relative, pair.line, pair.name), codeToleratedPath(relative))
		}
	}
	codeMCP(relative, text, imports, evidence)
	codeRagPipeline(relative, text, evidence)
	if codeTextEvidenceFile(relative) {
		for _, ecosystem := range []string{"host", "idiom"} {
			for _, match := range codeTextMatches(ecosystem, text) {
				if ecosystem == "host" && codePolicyDocument(relative, text) {
					continue
				}
				if ecosystem == "idiom" && codeEnvironmentFile(relative) && strings.HasPrefix(match.fact, "provider:") {
					// Empty and placeholder assignments must not create a provider
					// from the variable name alone. codeEnvironmentProvider applies
					// the value-presence check for credential files.
					continue
				}
				evidence.add(match.fact, ecosystem+":"+relative+":"+fmt.Sprint(match.line)+" ("+match.text+")", codeToleratedPath(relative))
			}
		}
	}
	codeNativeAgent(relative, text, evidence)
	codeEndpointInventory(relative, text, evidence)
	codeEnvironmentProvider(relative, text, evidence)
	codeIaC(relative, text, evidence)
	codeLowcode(relative, text, evidence)
	if evidence.productAgent || codeExamplePath(relative) || codeHasExplicitAgentEvidence(evidence) {
		delete(evidence.facts, "agent:native-tool-loop")
		delete(evidence.facts, "agent:tool-interface")
	}
	for key, fact := range evidence.facts {
		for _, hit := range fact.hits {
			if fact.inventory {
				global.addInventory(key, hit)
			} else {
				global.add(key, hit, false)
			}
		}
	}
	for key, fact := range evidence.tolerated {
		for _, hit := range fact.hits {
			global.add(key, hit, true)
		}
	}
}

func codeEnvironmentFile(relative string) bool {
	base := strings.ToLower(filepath.Base(relative))
	return strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env") || base == "env" ||
		strings.HasSuffix(base, ".env.example") || strings.HasSuffix(base, ".env.template")
}

// codeExamplePath marks sample and skill bundles. They demonstrate an SDK and
// may legitimately yield framework or provider facts, but their internal tool
// schemas are not a separate production agent deployment.
func codeExamplePath(relative string) bool {
	lower := strings.ToLower(filepath.ToSlash(relative))
	for _, segment := range strings.Split(lower, "/") {
		switch segment {
		case "example", "examples", "sample", "samples", "demo", "demos", "quickstart", "quickstarts", "skills":
			return true
		}
	}
	return strings.Contains(lower, "/skill/")
}

// codeHasExplicitAgentEvidence means the same file already declares a named
// agent framework or an MCP server. A generic tool schema plus provider call
// then describes that framework's plumbing rather than a second asset.
func codeHasExplicitAgentEvidence(evidence *codeEvidence) bool {
	for key := range evidence.facts {
		if strings.HasPrefix(key, "framework:") || key == "mcp:server" {
			return true
		}
	}
	return false
}

type codeImport struct {
	ecosystem string
	name      string
	line      int
}

type codeManifestPair struct {
	ecosystem string
	name      string
	indirect  bool
}

func codeFactsFor(ecosystem, raw string) []string {
	lowerRaw := strings.ToLower(raw)
	name := codeNormalize(ecosystem, raw)
	if name == "" {
		return nil
	}
	seen := make(map[string]bool)
	var facts []string
	table := ecosystem
	if ecosystem == "jsimport" {
		table = "npm"
	} else if ecosystem == "goimport" {
		table = "golang"
	}
	for _, rule := range compiledTaxonomy {
		if rule.ecosystem != table || !rule.pattern.MatchString(name) {
			continue
		}
		if table == "npm" && strings.HasPrefix(name, "@langchain/langgraph") &&
			len(rule.facts) == 1 && rule.facts[0] == "framework:langchain" {
			continue
		}
		for _, fact := range rule.facts {
			if !seen[fact] {
				seen[fact] = true
				facts = append(facts, fact)
			}
		}
	}
	if ecosystem == "pypi" {
		for extra, extraFacts := range map[string][]string{
			"[bedrock]": {"provider:bedrock", "provider:anthropic"},
			"[vertex]":  {"provider:vertex-ai", "provider:anthropic"},
			"[aws]":     {"provider:bedrock"},
		} {
			if !strings.Contains(lowerRaw, extra) {
				continue
			}
			for _, fact := range extraFacts {
				if !seen[fact] {
					seen[fact] = true
					facts = append(facts, fact)
				}
			}
		}
	}
	return facts
}

func codeNormalize(ecosystem, raw string) string {
	text := strings.ToLower(strings.TrimSpace(raw))
	switch ecosystem {
	case "pypi", "cargo":
		if index := strings.IndexAny(text, "[;<>=!~ @"); index >= 0 {
			text = text[:index]
		}
		text = strings.ReplaceAll(text, "_", "-")
	case "rsimport":
		if index := strings.Index(text, "::"); index >= 0 {
			text = text[:index]
		}
		text = strings.ReplaceAll(text, "_", "-")
	case "golang", "goimport":
		text = strings.Trim(text, "\"")
	case "jsimport":
		parts := strings.Split(text, "/")
		if strings.HasPrefix(text, "@") && len(parts) > 1 {
			text = strings.Join(parts[:2], "/")
		} else {
			text = parts[0]
		}
	}
	return text
}

func codeTextMatches(ecosystem, text string) []struct {
	fact string
	line int
	text string
} {
	var matches []struct {
		fact string
		line int
		text string
	}
	for _, rule := range compiledTextRules {
		if rule.ecosystem != ecosystem {
			continue
		}
		for _, match := range rule.pattern.FindAllStringIndex(text, codeMaxHitsPerFact) {
			line := strings.Count(text[:match[0]], "\n") + 1
			matches = append(matches, struct {
				fact string
				line int
				text string
			}{rule.facts[0], line, text[match[0]:match[1]]})
		}
	}
	return matches
}

func codeToleratedPath(relative string) bool {
	lower := strings.ToLower(relative)
	if codeDocumentationPath(relative) {
		return true
	}
	if codeTestPath(relative) {
		return true
	}
	return strings.Contains(lower, "/docs/") || strings.HasPrefix(lower, "docs/") ||
		strings.Contains(lower, "/fixtures/") || strings.Contains(lower, "/testdata/")
}

func codeTestPath(relative string) bool {
	lower := strings.ToLower(filepath.ToSlash(relative))
	base := strings.ToLower(filepath.Base(relative))
	return strings.Contains(lower, "/test/") || strings.Contains(lower, "/tests/") ||
		strings.HasPrefix(lower, "test/") || strings.HasPrefix(lower, "tests/") ||
		strings.HasSuffix(base, "_test.py") || strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".test.js") || strings.HasSuffix(base, ".spec.js") ||
		strings.Contains(lower, "/__tests__/")
}

func codeTextEvidenceFile(relative string) bool {
	if codeDocumentationPath(relative) {
		return false
	}
	lower := strings.ToLower(filepath.Base(relative))
	switch strings.ToLower(filepath.Ext(relative)) {
	case ".py", ".pyi", ".ipynb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
		".vue", ".svelte", ".go", ".java", ".kt", ".kts", ".scala", ".groovy", ".cs", ".fs", ".rs",
		".rb", ".php", ".swift", ".dart", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".io", ".sh", ".bash", ".ps1", ".tf", ".bicep", ".json", ".yaml",
		".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".env", ".hcl", ".sql",
		".proto", ".graphql", ".rivet-project":
		return true
	}
	switch lower {
	case "dockerfile", "makefile", "justfile", "procfile", "modelfile", "pipfile", ".env", ".bash_history", ".zsh_history":
		return true
	}
	return strings.HasPrefix(lower, ".env") || strings.Contains(lower, "dockerfile") || strings.Contains(lower, "compose")
}

// codePolicyDocument recognizes security/egress inventories that name vendor
// domains without ever calling them. Domain references are not usage evidence
// in a blocklist, proxy rule set or deny-list; a code call or a provider
// credential remains sufficient in the same file.
func codePolicyDocument(relative, text string) bool {
	base := strings.ToLower(filepath.Base(relative))
	switch strings.ToLower(filepath.Ext(base)) {
	case ".yaml", ".yml", ".json", ".toml", ".conf", ".ini", ".cfg", ".txt", ".csv":
	default:
		return false
	}
	lower := strings.ToLower(text)
	policy := strings.Contains(lower, "blocklist") || strings.Contains(lower, "denylist") ||
		strings.Contains(lower, "deny-list") || strings.Contains(lower, "egress") ||
		strings.Contains(lower, "firewall") || strings.Contains(lower, "action: deny") ||
		strings.Contains(lower, "action:deny") || strings.Contains(lower, "proxy_rule") ||
		strings.Contains(lower, "proxy-rule")
	if !policy {
		return false
	}
	return !codeToolCallFor(text) && !codeProviderCredential(text)
}

var (
	codeProviderCall = regexp.MustCompile(`(?i)(\.chat\.completions|\.messages\.create|ChatCompletion|CreateChatCompletion|GenerativeModel|generateContent|responses\.create|embedding\.create|invoke_model|converse\(|completion\(|litellm\.completion|from_openai\(|new OpenAI\(|new Anthropic\()`)
	codeProviderKey  = regexp.MustCompile(`(?i)(OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|MISTRAL_API_KEY|COHERE_API_KEY|GROQ_API_KEY|DEEPSEEK_API_KEY|XAI_API_KEY|PERPLEXITY_API_KEY|TOGETHER_API_KEY|FIREWORKS_API_KEY|OPENROUTER_API_KEY)\s*[:=]\s*["']?[A-Za-z0-9_\-]{8,}`)
)

func codeToolCallFor(text string) bool { return codeProviderCall.MatchString(text) }
func codeProviderCredential(text string) bool {
	return codeProviderKey.MatchString(text) && !strings.Contains(strings.ToLower(text), "your-key") &&
		!strings.Contains(strings.ToLower(text), "changeme") && !strings.Contains(strings.ToLower(text), "placeholder")
}

func codeDocumentationPath(relative string) bool {
	lower := strings.ToLower(filepath.ToSlash(relative))
	base := strings.ToLower(filepath.Base(relative))
	if base == "devin.md" || base == "agents.md" || base == "claude.md" || base == "gemini.md" || base == "skill.md" {
		return false
	}
	switch strings.ToLower(filepath.Ext(lower)) {
	case ".md", ".mdx", ".rst", ".txt", ".html", ".htm", ".adoc", ".pdf", ".svg":
		return true
	}
	for _, segment := range strings.Split(lower, "/") {
		switch segment {
		case "docs", "doc", "website", "site", "_data", "_posts", "_includes", "blog", "changelogs", "changelog":
			return true
		}
	}
	return false
}

func codeConfigCheck(check, text string) bool {
	switch check {
	case "mcp_servers":
		return strings.Contains(text, "mcpServers")
	case "mcp_servers_or_servers":
		return strings.Contains(text, "mcpServers") || strings.Contains(text, `"servers"`)
	case "vscode_settings_mcp":
		return strings.Contains(text, "mcp") && strings.Contains(text, "servers")
	case "codex_mcp":
		return strings.Contains(text, "mcp_servers")
	case "continue_mcp":
		return strings.Contains(text, "mcpServers") || strings.Contains(text, "mcp:") ||
			(strings.Contains(text, "contextProviders") && strings.Contains(text, "models"))
	case "zed_context_servers":
		return strings.Contains(text, "context_servers")
	case "opencode_mcp":
		return strings.Contains(text, "mcp")
	case "opencode_agent_config":
		lower := strings.ToLower(text)
		return strings.Contains(lower, "opencode.ai/config") ||
			(strings.Contains(lower, `"provider"`) && strings.Contains(lower, `"model"`))
	case "a2a_card":
		lower := strings.ToLower(text)
		return strings.Contains(lower, `"name"`) && strings.Contains(lower, `"skills"`) &&
			(strings.Contains(lower, `"capabilities"`) || strings.Contains(lower, `"url"`) || strings.Contains(lower, `"defaultinputmodes"`))
	case "dify_app":
		head := text
		if len(head) > 4000 {
			head = head[:4000]
		}
		lower := strings.ToLower(head)
		hasApp := regexp.MustCompile(`(?m)^app:\s*$`).FindStringIndex(head) != nil
		hasMode := regexp.MustCompile(`(?mi)^\s+mode:\s*(workflow|advanced-chat|agent-chat|chat|completion)`).FindStringIndex(head) != nil
		return (strings.Contains(lower, "kind: app") && strings.Contains(lower, "mode:")) || (hasApp && hasMode)
	case "openclaw_config":
		return strings.Contains(strings.ToLower(text), "gateway") ||
			strings.Contains(strings.ToLower(text), "provider") ||
			strings.Contains(strings.ToLower(text), "[model]") ||
			strings.Contains(strings.ToLower(text), "[agent]")
	case "github_ai_action":
		lower := strings.ToLower(text)
		// Only official action references count. Generic workflow prose and
		// ordinary provider SDKs in CI are not an AI coding agent.
		for _, action := range []string{
			"anthropics/claude-code-action", "openai/codex-action", "google-gemini/gemini-cli-action",
			"github/copilot-action", "github/copilot-swe-agent", "qodo-ai/pr-agent", "sweepai/sweep",
		} {
			if strings.Contains(lower, "uses: "+action) || strings.Contains(lower, "uses: "+action+"@") {
				return true
			}
		}
		return false
	case "coderabbit_config":
		lower := strings.ToLower(text)
		return strings.Contains(lower, "coderabbit") &&
			(strings.Contains(lower, "reviews:") || strings.Contains(lower, "language:") || strings.Contains(lower, "profile:"))
	case "coderabbit_action":
		return strings.Contains(strings.ToLower(text), "uses:") && strings.Contains(strings.ToLower(text), "coderabbit")
	case "autogpt_config":
		return strings.Contains(text, `"ai_goals"`) || strings.Contains(text, "ai_goals:") ||
			strings.Contains(text, `"ai_role"`) || strings.Contains(text, "ai_role:")
	default:
		return false
	}
}

var (
	codeRequirementName   = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
	codeQuotedRequirement = regexp.MustCompile(`['"]([A-Za-z0-9][A-Za-z0-9._\[\]-]*)[^'"]*['"]`)
	codePythonImport      = regexp.MustCompile(`(?m)^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))`)
	codeJSImport          = regexp.MustCompile(`(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"\n]+)['"]`)
	codeGoImportBlock     = regexp.MustCompile(`(?ms)^import\s*\((.*?)^\)`)
	codeGoImportOne       = regexp.MustCompile(`(?m)^import\s+(?:\w+\s+)?"([^"]+)"`)
	codeGoQuoted          = regexp.MustCompile(`"([^"]+)"`)
	codeJavaImport        = regexp.MustCompile(`(?m)^\s*import\s+(?:static\s+)?([\w.]+)`)
	codeCSImport          = regexp.MustCompile(`(?m)^\s*(?:global\s+)?using\s+(?:static\s+)?([\w.]+)\s*;`)
	codeRSImport          = regexp.MustCompile(`(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([\w:]+)|^\s*extern\s+crate\s+(\w+)`)
	codePOMDep            = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
	codePOMGroup          = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
	codePOMArtifact       = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	codeGradleCoord       = regexp.MustCompile(`['"]([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::[^'"]*)?['"]`)
	codeNugetRef          = regexp.MustCompile(`<(?:PackageReference|PackageVersion)\s+[^>]*Include=["']([^"']+)["']`)
	codeNugetConfig       = regexp.MustCompile(`<package\s+id=["']([^"']+)["']`)
	codeSetupReq          = regexp.MustCompile(`(?s)(?:install_requires|extras_require)\s*=\s*([\[{].*?[\]}])`)
	codeNotebookPip       = regexp.MustCompile(`(?m)^\s*[!%]\s*(?:pip3?|uv pip)\s+install\s+(.+)$`)
	codeMCPServerPY       = regexp.MustCompile(`\bFastMCP\(|\bServer\(\s*["'\w]`)
	codeMCPServerJS       = regexp.MustCompile(`\bnew\s+(McpServer|Server)\s*\(`)
	codeMCPServerGO       = regexp.MustCompile(`\bserver\.NewMCPServer\(|\bmcp\.NewServer\(`)
	codeMCPServerJava     = regexp.MustCompile(`\bMcpServer\.(sync|async)\(`)
	codeMCPServerCS       = regexp.MustCompile(`\.AddMcpServer\(|\[McpServerTool`)
	codeMCPServerRS       = regexp.MustCompile(`\bServerHandler\b`)
	codeCognitiveType     = regexp.MustCompile(`(?i)Microsoft\.CognitiveServices/accounts`)
	codeAzureFoundryAgent = regexp.MustCompile(`(?i)Microsoft\.CognitiveServices/accounts/projects/agents`)
	codeCFNBedrock        = regexp.MustCompile(`AWS::Bedrock::`)
	codeCDKBedrock        = regexp.MustCompile(`aws_cdk\.aws_bedrock|aws-cdk-lib/aws-bedrock|@aws-cdk/aws-bedrock-alpha|@cdklabs/generative-ai-cdk-constructs|cdklabs\.generative_ai_cdk_constructs|pulumi_aws\.bedrock|@pulumi/aws/bedrock|aws\.bedrock\.Agent\(`)
)

func codeManifestPairs(relative, text string) []codeManifestPair {
	name := strings.ToLower(filepath.Base(relative))
	var pairs []codeManifestPair
	add := func(ecosystem, value string, indirect bool) {
		value = strings.TrimSpace(value)
		if value != "" {
			pairs = append(pairs, codeManifestPair{ecosystem: ecosystem, name: value, indirect: indirect})
		}
	}
	switch {
	case name == "requirements.txt" || (strings.HasSuffix(name, ".txt") && strings.HasSuffix(filepath.ToSlash(filepath.Dir(relative)), "/requirements")):
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "git+") {
				continue
			}
			if match := codeRequirementName.FindStringSubmatch(line); len(match) > 1 {
				add("pypi", line, codeTestPath(relative) || strings.Contains(strings.ToLower(name), "dev"))
			}
		}
	case name == "pyproject.toml":
		inDependencies := false
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "dependencies") && strings.Contains(trimmed, "[") {
				inDependencies = true
			}
			if inDependencies {
				for _, match := range codeQuotedRequirement.FindAllStringSubmatch(trimmed, -1) {
					add("pypi", match[1], false)
				}
				if strings.Contains(trimmed, "]") {
					inDependencies = false
				}
			}
		}
	case name == "package.json":
		var document struct {
			Dependencies     map[string]any `json:"dependencies"`
			DevDependencies  map[string]any `json:"devDependencies"`
			PeerDependencies map[string]any `json:"peerDependencies"`
		}
		if json.Unmarshal([]byte(text), &document) == nil {
			for _, group := range []map[string]any{document.Dependencies, document.DevDependencies, document.PeerDependencies} {
				for dependency := range group {
					add("npm", dependency, false)
				}
			}
		}
	case name == "go.mod":
		inRequire := false
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "require (") {
				inRequire = true
				continue
			}
			if inRequire && trimmed == ")" {
				inRequire = false
			}
			if strings.HasPrefix(trimmed, "require ") || inRequire {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 && strings.Contains(fields[1], "/") {
					add("golang", fields[1], false)
				} else if len(fields) >= 1 && strings.Contains(fields[0], "/") {
					add("golang", fields[0], false)
				}
			}
		}
	case name == "pom.xml":
		for _, block := range codePOMDep.FindAllStringSubmatch(text, -1) {
			group := codePOMGroup.FindStringSubmatch(block[1])
			artifact := codePOMArtifact.FindStringSubmatch(block[1])
			if len(group) > 1 && len(artifact) > 1 {
				add("maven", group[1]+":"+artifact[1], false)
			}
		}
	case strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") || strings.HasSuffix(name, ".props"):
		for _, match := range codeNugetRef.FindAllStringSubmatch(text, -1) {
			add("nuget", match[1], false)
		}
	case name == "cargo.toml":
		inDeps := false
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") {
				inDeps = strings.Contains(trimmed, "dependencies")
				continue
			}
			if inDeps {
				if index := strings.Index(trimmed, "="); index > 0 {
					add("cargo", strings.TrimSpace(trimmed[:index]), false)
				}
			}
		}
	case name == "setup.py":
		for _, match := range codeSetupReq.FindAllStringSubmatch(text, -1) {
			for _, quoted := range codeQuotedRequirement.FindAllStringSubmatch(match[1], -1) {
				add("pypi", quoted[1], false)
			}
		}
	case name == "gemfile":
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "gem ") {
				continue
			}
			for _, match := range codeQuotedRequirement.FindAllStringSubmatch(line, -1) {
				add("rubygem", match[1], false)
			}
		}
	}
	return pairs
}

func codeImportPairs(relative, text string) []codeImport {
	suffix := strings.ToLower(filepath.Ext(relative))
	var pairs []codeImport
	appendPair := func(ecosystem, name string, index int) {
		line := strings.Count(text[:index], "\n") + 1
		pairs = append(pairs, codeImport{ecosystem: ecosystem, name: name, line: line})
	}
	switch suffix {
	case ".py", ".pyi":
		for _, match := range codePythonImport.FindAllStringSubmatchIndex(text, -1) {
			value := ""
			if match[2] >= 0 {
				value = text[match[2]:match[3]]
			} else if match[4] >= 0 {
				value = text[match[4]:match[5]]
			}
			for _, name := range strings.Split(value, ",") {
				appendPair("pyimport", strings.TrimSpace(name), match[0])
			}
			if len(pairs) >= codeMaxImportsFile {
				return pairs
			}
		}
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte":
		for _, match := range codeJSImport.FindAllStringSubmatchIndex(text, -1) {
			appendPair("jsimport", text[match[2]:match[3]], match[0])
			if len(pairs) >= codeMaxImportsFile {
				return pairs
			}
		}
	case ".go":
		for _, match := range codeGoImportOne.FindAllStringSubmatchIndex(text, -1) {
			appendPair("goimport", text[match[2]:match[3]], match[0])
		}
		for _, block := range codeGoImportBlock.FindAllStringSubmatchIndex(text, -1) {
			for _, quoted := range codeGoQuoted.FindAllStringSubmatchIndex(text[block[2]:block[3]], -1) {
				appendPair("goimport", text[block[2]+quoted[2]:block[2]+quoted[3]], block[0])
			}
		}
	case ".java", ".kt", ".scala", ".groovy":
		for _, match := range codeJavaImport.FindAllStringSubmatchIndex(text, -1) {
			appendPair("javaimport", text[match[2]:match[3]], match[0])
		}
	case ".cs", ".fs", ".vb":
		for _, match := range codeCSImport.FindAllStringSubmatchIndex(text, -1) {
			appendPair("csimport", text[match[2]:match[3]], match[0])
		}
	case ".rs":
		for _, match := range codeRSImport.FindAllStringSubmatchIndex(text, -1) {
			value := ""
			if match[2] >= 0 {
				value = text[match[2]:match[3]]
			} else if match[4] >= 0 {
				value = text[match[4]:match[5]]
			}
			if value != "crate" && value != "self" && value != "super" && value != "std" {
				appendPair("rsimport", value, match[0])
			}
		}
	}
	return pairs
}

func codeNotebook(text, relative string, evidence *codeEvidence) {
	var document struct {
		Cells []struct {
			CellType string `json:"cell_type"`
			Source   any    `json:"source"`
		} `json:"cells"`
	}
	if json.Unmarshal([]byte(text), &document) != nil {
		return
	}
	var sources []string
	for _, cell := range document.Cells {
		if cell.CellType != "code" {
			continue
		}
		switch source := cell.Source.(type) {
		case string:
			sources = append(sources, source)
		case []any:
			for _, part := range source {
				if value, ok := part.(string); ok {
					sources = append(sources, value)
				}
			}
		}
	}
	code := strings.Join(sources, "\n")
	for _, match := range codeNotebookPip.FindAllStringSubmatch(code, -1) {
		for _, token := range strings.Fields(match[1]) {
			if strings.HasPrefix(token, "-") || strings.HasPrefix(token, "http") || strings.HasPrefix(token, "git+") {
				continue
			}
			for _, fact := range codeFactsFor("pypi", strings.Trim(token, "'\"")) {
				evidence.add(fact, "notebook:"+relative+" (pip install "+token+")", false)
			}
		}
	}
	for _, pair := range codeImportPairs(".py", code) {
		for _, fact := range codeFactsFor(pair.ecosystem, pair.name) {
			evidence.add(fact, "import:"+relative+":"+fmt.Sprint(pair.line)+" ("+pair.name+")", false)
		}
	}
}

// codeEvidenceTier reports what a fact proves. A tool schema is an interface,
// not a completed agent loop; only provider continuation, framework/runtime
// evidence or a managed agent declaration reaches the agent tier.
func codeEvidenceTier(key string, evidence *codeEvidence) string {
	if key == "agent:native-tool-loop" || key == "agent:rag-pipeline" || strings.HasPrefix(key, "framework:") ||
		key == "mcp:server" || strings.HasPrefix(key, "iac:") {
		return "loop_or_runtime"
	}
	if key == "agent:tool-interface" {
		return "tool_interface_no_continuation"
	}
	if strings.HasPrefix(key, "provider:") {
		if evidence != nil && evidence.facts["agent:tool-interface"] != nil {
			return "single_or_undeclared_call"
		}
		return "provider_dependency"
	}
	if evidence != nil && evidence.tolerated[key] != nil {
		return "inventory"
	}
	return "declared_config"
}

// codeFactLabel distinguishes an observed model dependency from evidence that
// an autonomous agent exists. A provider SDK, a supporting library (for
// example Instructor) and declarative IaC do not by themselves prove an agent
// loop. Configuration and framework usage remain agent-tier inventory when the
// rule names a product whose normal use is agentic; providers stay LLM-tier.
func codeFactLabel(key string, facts, tolerated map[string]*codeFact) string {
	category := strings.SplitN(key, ":", 2)[0]
	switch category {
	case "provider", "signature":
		return LabelLLM
	case "iac":
		switch strings.TrimPrefix(key, category+":") {
		case "bedrock", "bedrock-agents", "vertex-ai", "azure-ai-foundry-agents", "dialogflow":
			return LabelAgent
		}
		return LabelLLM
	case "agent":
		return LabelAgent
	case "framework":
		switch strings.TrimPrefix(key, category+":") {
		case "instructor", "portkey":
			return LabelLLM
		case "autogpt", "agency-swarm", "claude-agent-sdk", "composio":
			return LabelAgent
		case "litellm":
			// LiteLLM is an LLM gateway and may be used as a simple completion
			// client. Promote it only when a sibling framework or native
			// orchestration signal exists; otherwise it remains LLM-tier.
			for other := range facts {
				if strings.HasPrefix(other, "framework:") && other != key {
					return LabelAgent
				}
				if other == "agent:native-tool-loop" || other == "mcp:server" || other == "agent:rag-pipeline" {
					return LabelAgent
				}
			}
			return LabelLLM
		case "openai-agents", "langchain", "langgraph", "crewai", "autogen", "smolagents",
			"pydantic-ai", "google-adk", "semantic-kernel", "strands", "microsoft-agent-framework":
			return LabelAgent
		}
	}
	return LabelAgent
}

func codeMCP(relative, text string, imports []codeImport, evidence *codeEvidence) {
	has := func(prefix string) bool {
		for _, item := range imports {
			if item.name == prefix || strings.HasPrefix(item.name, prefix+".") || strings.HasPrefix(item.name, prefix+"/") {
				return true
			}
		}
		return false
	}
	suffix := strings.ToLower(filepath.Ext(relative))
	pattern := (*regexp.Regexp)(nil)
	switch {
	case (suffix == ".py" || suffix == ".ipynb") && (has("mcp.server") || has("mcp") || has("fastmcp")):
		pattern = codeMCPServerPY
	case (suffix == ".ts" || suffix == ".js" || suffix == ".mjs" || suffix == ".cjs" || suffix == ".tsx") && has("@modelcontextprotocol/sdk"):
		pattern = codeMCPServerJS
	case suffix == ".go" && (has("github.com/mark3labs/mcp-go") || has("github.com/modelcontextprotocol/go-sdk")):
		pattern = codeMCPServerGO
	case (suffix == ".java" || suffix == ".kt") && has("io.modelcontextprotocol"):
		pattern = codeMCPServerJava
	case suffix == ".cs" && has("modelcontextprotocol"):
		pattern = codeMCPServerCS
	case suffix == ".rs" && has("rmcp"):
		pattern = codeMCPServerRS
	}
	if pattern != nil && pattern.FindStringIndex(text) != nil {
		evidence.add("mcp:server", "code:"+relative, codeToleratedPath(relative))
	}
}

// codeEndpointInventory recognizes workstation-level evidence that is not a
// running process: IDE extension recommendations/manifests, JetBrains AI
// settings, shell history commands and globally installed npm packages. These
// are inventory, not proof of an active session.
func codeEndpointInventory(relative, text string, evidence *codeEvidence) {
	lowerPath := strings.ToLower(filepath.ToSlash(relative))
	lower := strings.ToLower(text)
	switch {
	case strings.HasSuffix(lowerPath, "/.vscode/extensions.json") || strings.HasSuffix(lowerPath, "extensions.json"):
		for marker, fact := range map[string]string{
			"github.copilot":         "agent-config:copilot-instructions",
			"saoudrizwan.claude-dev": "agent-config:clinerules",
			"codeium.codeium":        "agent-config:windsurf",
			"continue.continue":      "agent-config:continue",
			"sourcegraph.cody-ai":    "agent-config:cody",
		} {
			if strings.Contains(lower, marker) {
				evidence.add(fact, "endpoint:"+relative+":"+marker, false)
			}
		}
	case strings.Contains(lowerPath, "/options/ai-assistant") && strings.HasSuffix(lowerPath, ".xml"):
		if strings.Contains(lower, "aiassistantsettings") || strings.Contains(lower, "jetbrains ai") {
			evidence.add("agent-config:junie", "endpoint:"+relative, false)
		}
	case strings.HasSuffix(lowerPath, ".bash_history") || strings.HasSuffix(lowerPath, ".zsh_history"):
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) == 0 {
				continue
			}
			command := strings.ToLower(filepath.Base(fields[0]))
			switch command {
			case "claude":
				evidence.addInventory("agent-config:claude-md", "history:"+relative+":claude")
			case "aider":
				evidence.addInventory("agent-config:aider", "history:"+relative+":aider")
			case "cursor":
				evidence.addInventory("agent-config:cursor-rules", "history:"+relative+":cursor")
			case "gh":
				if len(fields) > 1 && strings.Contains(strings.ToLower(fields[1]), "copilot") {
					evidence.addInventory("agent-config:copilot-instructions", "history:"+relative+":gh-copilot")
				}
			}
		}
	}
}

var codeProviderEnv = regexp.MustCompile(`(?mi)^[ \t]*(?:export[ \t]+)?(OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|MISTRAL_API_KEY|COHERE_API_KEY|GROQ_API_KEY|DEEPSEEK_API_KEY|XAI_API_KEY|PERPLEXITY_API_KEY|TOGETHER_API_KEY|FIREWORKS_API_KEY|OPENROUTER_API_KEY|SAGEMAKER_[A-Z_]*|AWS_BEDROCK_[A-Z_]*)[ \t]*[:=][ \t]*(.*)$`)

// codeEnvironmentProvider maps an explicitly named provider credential to an
// LLM asset. The value must be present (non-empty and not a documented
// template), so a blocklist that merely names a vendor stays a policy file.
func codeEnvironmentProvider(relative, text string, evidence *codeEvidence) {
	base := strings.ToLower(filepath.Base(relative))
	if !strings.HasPrefix(base, ".env") && !strings.HasSuffix(base, ".env") && base != "env" &&
		!strings.HasSuffix(base, ".env.example") && !strings.HasSuffix(base, ".env.template") {
		return
	}
	lookup := map[string]string{
		"OPENAI_API_KEY": "provider:openai", "ANTHROPIC_API_KEY": "provider:anthropic",
		"AZURE_OPENAI_API_KEY": "provider:azure-openai", "GEMINI_API_KEY": "provider:google-gemini",
		"GOOGLE_API_KEY": "provider:google-gemini", "MISTRAL_API_KEY": "provider:mistral",
		"COHERE_API_KEY": "provider:cohere", "GROQ_API_KEY": "provider:groq",
		"DEEPSEEK_API_KEY": "provider:deepseek", "XAI_API_KEY": "provider:xai",
		"PERPLEXITY_API_KEY": "provider:perplexity", "TOGETHER_API_KEY": "provider:together",
		"FIREWORKS_API_KEY": "provider:fireworks", "OPENROUTER_API_KEY": "provider:openrouter",
	}
	for _, match := range codeProviderEnv.FindAllStringSubmatch(text, -1) {
		name := strings.ToUpper(match[1])
		rest := strings.TrimSpace(strings.Trim(strings.TrimSpace(match[2]), `"'`))
		if rest == "" || strings.HasPrefix(rest, "$") || strings.HasPrefix(rest, "${") ||
			strings.Contains(strings.ToLower(rest), "changeme") || strings.Contains(strings.ToLower(rest), "placeholder") ||
			strings.Contains(strings.ToLower(rest), "your-") || strings.Contains(strings.ToLower(rest), "example") {
			continue
		}
		key := lookup[name]
		if key == "" {
			switch {
			case strings.HasPrefix(name, "SAGEMAKER_"):
				key = "provider:sagemaker"
			case strings.HasPrefix(name, "AWS_BEDROCK_"):
				key = "provider:bedrock"
			}
		}
		if key != "" {
			evidence.add(key, "env:"+relative+":"+name, false)
		}
	}
}

var (
	codeToolSchema  = regexp.MustCompile(`(?i)(["']tools["']\s*:\s*[\[{\w]|\btools\s*=\s*\[|\btools:\s*\[|\binput_schema\b|\bspace\.tools\b|\btoolConfig\s*:|\buseToolCalling\b|\bfunctions\s*:\s*any\[\]|"type"\s*:\s*"function")`)
	codeToolLoop    = regexp.MustCompile(`(?i)(\btool_calls\b|\btoolCalls\b|\bfunction_call\b|\bfile_search_call\b|\bfinish_reason\b.{0,40}\btool|\bstop_reason\b.{0,40}\btool_use|\bmax_turns\b|\bmaxSteps\b|\bmax_steps\b|\bwhile\s*\(.+\).{0,400}\bchat\b)`)
	codeAzureSearch = regexp.MustCompile(`(?i)(azure\.search\.documents|azure/search/documents|\bSearchClient\b)`)
)

// codeNativeAgent recognizes a first-party provider tool loop without a
// framework dependency. Both a tool schema and a continuation/collection
// signal are required, so an ordinary completion client stays LLM-tier.
func codeNativeAgent(relative, text string, evidence *codeEvidence) {
	suffix := strings.ToLower(filepath.Ext(relative))
	switch suffix {
	case ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".go", ".java", ".kt", ".scala", ".cs", ".fs", ".rb", ".php", ".rs":
	default:
		return
	}
	if codeToleratedPath(relative) || !codeToolSchema.MatchString(text) || !codeProviderCall.MatchString(text) {
		return
	}
	if codeToolSchemaContinuation(text) {
		evidence.add("agent:native-tool-loop", "code:"+relative, false)
		return
	}
	evidence.add("agent:tool-interface", "code:"+relative, false)
}

// codeToolSchemaContinuation requires a response-side tool signal, not only a
// declared schema. A provider client may pass tools to one completion; proving
// an agent loop requires that the caller reads or continues on tool output.
func codeToolSchemaContinuation(text string) bool {
	lower := strings.ToLower(text)
	if codeToolLoop.MatchString(text) {
		return true
	}
	return strings.Contains(lower, "tool_result") || strings.Contains(lower, "tool_use") ||
		strings.Contains(lower, "execute_tool") || strings.Contains(lower, "tool_choice")
}

// codeRagPipeline recognizes a retrieval-augmented workflow only when one
// source file both queries Azure AI Search and calls a model provider. A
// repository-wide combination of unrelated dependencies does not prove an
// orchestration surface.
func codeRagPipeline(relative, text string, evidence *codeEvidence) {
	if codeToleratedPath(relative) || !codeProviderCall.MatchString(text) || !codeAzureSearch.MatchString(text) {
		return
	}
	evidence.add("agent:rag-pipeline", "code:"+relative, false)
}

func codeIaC(relative, text string, evidence *codeEvidence) {
	suffix := strings.ToLower(filepath.Ext(relative))
	if suffix == ".tf" {
		for _, rule := range compiledTF {
			if rule.pattern.FindStringIndex(text) != nil {
				evidence.add(rule.fact, "iac:"+relative, false)
			}
		}
		if codeCognitiveType.FindStringIndex(text) != nil && strings.Contains(strings.ToLower(text), "openai") {
			evidence.add("iac:azure-openai", "iac:"+relative, false)
		}
	}
	if suffix == ".bicep" || suffix == ".json" || suffix == ".yaml" || suffix == ".yml" || suffix == ".template" {
		if codeCognitiveType.FindStringIndex(text) != nil && strings.Contains(strings.ToLower(text), "openai") {
			evidence.add("iac:azure-openai", "iac:"+relative, false)
		}
		if codeCFNBedrock.FindStringIndex(text) != nil {
			evidence.add("iac:bedrock", "iac:"+relative, false)
		}
		if codeAzureFoundryAgent.FindStringIndex(text) != nil && strings.Contains(strings.ToLower(text), "projects/agents") {
			evidence.add("iac:azure-ai-foundry-agents", "iac:"+relative, false)
		}
	}
	if suffix == ".py" || suffix == ".ts" || suffix == ".js" || suffix == ".mjs" || suffix == ".go" || suffix == ".java" || suffix == ".cs" {
		if codeCDKBedrock.FindStringIndex(text) != nil {
			evidence.add("iac:bedrock", "iac:"+relative, false)
		}
	}
}

func codeLowcode(relative, text string, evidence *codeEvidence) {
	suffix := strings.ToLower(filepath.Ext(relative))
	if suffix == ".json" {
		var document map[string]any
		if json.Unmarshal([]byte(text), &document) != nil {
			return
		}
		if nodes, ok := document["nodes"].([]any); ok && len(nodes) > 0 {
			for _, node := range nodes {
				item, _ := node.(map[string]any)
				kind, _ := item["type"].(string)
				if strings.HasPrefix(kind, "@n8n/n8n-nodes-langchain") {
					evidence.add("lowcode:n8n", "lowcode:"+relative, false)
					break
				}
			}
		}
		if data, ok := document["data"].(map[string]any); ok {
			if nodes, ok := data["nodes"].([]any); ok && len(nodes) > 0 && data["edges"] != nil {
				first, _ := nodes[0].(map[string]any)
				if item, ok := first["data"].(map[string]any); ok && item["type"] != nil {
					evidence.add("lowcode:langflow", "lowcode:"+relative, false)
				}
			}
		}
		if nodes, ok := document["nodes"].([]any); ok && len(nodes) > 0 {
			langflow := false
			for _, node := range nodes {
				item, _ := node.(map[string]any)
				data, _ := item["data"].(map[string]any)
				if data == nil {
					continue
				}
				kind, _ := data["type"].(string)
				if strings.Contains(strings.ToLower(kind), "openaimodel") || strings.Contains(strings.ToLower(kind), "retrievalqa") {
					langflow = true
				}
			}
			if langflow {
				evidence.add("lowcode:langflow", "lowcode:"+relative, false)
			}
		}
		if document["name"] != nil && document["skills"] != nil &&
			(document["capabilities"] != nil || document["defaultInputModes"] != nil || document["url"] != nil) {
			if _, ok := document["skills"].([]any); ok {
				evidence.add("a2a:agent-card", "config:"+relative, false)
			}
		}
		if nodes, ok := document["nodes"].([]any); ok {
			flowise, rivet := false, false
			for _, node := range nodes {
				item, _ := node.(map[string]any)
				data, _ := item["data"].(map[string]any)
				category, _ := data["category"].(string)
				label, _ := data["label"].(string)
				if strings.Contains(strings.ToLower(category+" "+label), "agent") {
					flowise = true
				}
				kind, _ := item["type"].(string)
				if strings.EqualFold(kind, "loopController") || strings.EqualFold(kind, "chat") {
					rivet = true
				}
			}
			if flowise {
				evidence.add("lowcode:flowise", "lowcode:"+relative, false)
			}
			if rivet && strings.Contains(strings.ToLower(text), "usetoolcalling") {
				evidence.add("lowcode:rivet", "lowcode:"+relative, false)
			}
		}
		if strings.HasSuffix(strings.ToLower(relative), ".rivet-project") || strings.Contains(strings.ToLower(relative), "rivet-project/") {
			evidence.add("lowcode:rivet", "lowcode:"+relative, false)
		}
	}
	if strings.EqualFold(filepath.Ext(relative), ".rivet-project") {
		evidence.add("lowcode:rivet", "lowcode:"+relative, false)
	}
	if (suffix == ".yaml" || suffix == ".yml") && strings.Contains(text, "app:") {
		head := text
		if len(head) > 4000 {
			head = head[:4000]
		}
		if regexp.MustCompile(`(?m)^app:\s*$`).FindStringIndex(head) != nil &&
			regexp.MustCompile(`(?m)^\s+mode:\s*(workflow|advanced-chat|agent-chat|chat|completion)`).FindStringIndex(head) != nil {
			evidence.add("lowcode:dify", "lowcode:"+relative, false)
		}
	}
}

func codeBinarySuffix(relative string) bool {
	suffix := strings.ToLower(filepath.Ext(relative))
	switch suffix {
	case ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
		".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".jar", ".war", ".class", ".so", ".dylib", ".dll",
		".exe", ".bin", ".pyc", ".whl", ".parquet", ".npy", ".npz", ".pt", ".pth", ".onnx", ".gguf",
		".safetensors", ".mp3", ".mp4", ".wav", ".mov", ".avi", ".pdf":
		return true
	}
	return false
}

func codeLockName(relative string) bool {
	switch strings.ToLower(filepath.Base(relative)) {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum", "gradle.lockfile":
		return true
	}
	return false
}

func lockEcosystem(name string) string {
	switch name {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
		return "npm"
	case "poetry.lock", "pipfile.lock":
		return "pypi"
	case "cargo.lock":
		return "cargo"
	case "go.sum":
		return "golang"
	default:
		return "maven"
	}
}

func codeLockNames(name, text string) []string {
	var names []string
	switch name {
	case "go.sum":
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				names = append(names, fields[0])
			}
		}
	case "package-lock.json":
		var document struct {
			Packages map[string]struct {
				Name string `json:"name"`
			} `json:"packages"`
		}
		if json.Unmarshal([]byte(text), &document) == nil {
			for key, value := range document.Packages {
				if value.Name != "" {
					names = append(names, value.Name)
				} else if strings.HasPrefix(key, "node_modules/") {
					names = append(names, strings.TrimPrefix(key, "node_modules/"))
				}
			}
		}
	default:
		re := regexp.MustCompile(`(?m)^\s*(?:name\s*=\s*|"?)([A-Za-z0-9@_./-]+)`)
		for _, match := range re.FindAllStringSubmatch(text, -1) {
			names = append(names, match[1])
		}
	}
	return names
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
