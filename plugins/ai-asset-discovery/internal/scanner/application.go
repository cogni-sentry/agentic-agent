package scanner

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/ai-asset-discovery/internal/model"
)

const maxNativeApplications = 4000

var nativeApplicationsProvider = scanNativeApplications

// InstalledApplication is normalized installed-software evidence collected
// from the operating system. It intentionally contains metadata only: no
// application content, user documents, credentials or execution output.
type InstalledApplication struct {
	ID          string
	Name        string
	DisplayName string
	Version     string
	Publisher   string
	InstallPath string
	Executable  string
	Source      string
	Scope       string
	Description string
	Categories  []string
	Aliases     []string
}

// ApplicationScanner maps native installed-software inventory to AI assets.
// Exact IDs and names identify known products. A separate discover_all_ai rule
// may emit conservative metadata-based candidates for otherwise unknown apps.
type ApplicationScanner struct {
	homeDir  string
	homeOnly bool
}

func NewApplicationScanner() *ApplicationScanner {
	return &ApplicationScanner{}
}

func (scanner *ApplicationScanner) SetHomeDir(homeDir string) {
	if scanner != nil {
		scanner.homeDir = strings.TrimSpace(homeDir)
	}
}

func (scanner *ApplicationScanner) SetHomeOnly(enabled bool) {
	if scanner != nil {
		scanner.homeOnly = enabled
	}
}

func (scanner *ApplicationScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	return scanner.ScanContext(context.Background(), rules)
}

func (scanner *ApplicationScanner) ScanContext(
	ctx context.Context,
	rules []model.AgentRule,
) ([]model.DiscoveredAgent, []model.ScanIssue) {
	hasRule := false
	for i := range rules {
		if applicationRuleHasExactFingerprint(rules[i]) ||
			rules[i].Application != nil && rules[i].Application.DiscoverAllAI {
			hasRule = true
			break
		}
	}
	if !hasRule {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	home := ""
	homeOnly := false
	if scanner != nil {
		home = scanner.homeDir
		homeOnly = scanner.homeOnly
	}
	applications, issues := nativeApplicationsProvider(ctx, home, homeOnly)
	if len(applications) == 0 {
		return nil, issues
	}
	sort.Slice(applications, func(i, j int) bool {
		left := strings.ToLower(firstApplicationText(applications[i].ID, applications[i].InstallPath))
		right := strings.ToLower(firstApplicationText(applications[j].ID, applications[j].InstallPath))
		return left < right
	})

	claimed := make(map[string]bool)
	var results []model.DiscoveredAgent
	// Exact rules take priority over open-ended metadata classification so a
	// known asset never receives a second generic row.
	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}
		if !applicationRuleHasExactFingerprint(rule) {
			continue
		}
		for _, application := range applications {
			if !knownApplicationRuleMatches(rule, application) {
				continue
			}
			key := applicationClaimKey(application)
			if claimed[key] {
				continue
			}
			claimed[key] = true
			results = append(results, applicationAgent(rule, application, "installed software identity matched"))
		}
	}
	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}
		ar := rule.Application
		if ar == nil || !ar.DiscoverAllAI || len(ar.Keywords) == 0 {
			continue
		}
		for _, application := range applications {
			key := applicationClaimKey(application)
			if claimed[key] {
				continue
			}
			keyword := matchedApplicationKeyword(ar.Keywords, applicationMetadataText(application))
			if keyword == "" {
				continue
			}
			claimed[key] = true
			agent := applicationAgent(rule, application, "installed application metadata contains AI signal")
			agent.Name = genericApplicationName(application)
			agent.DisplayName = firstApplicationText(application.DisplayName, application.Name, agent.DisplayName)
			if agent.Metadata == nil {
				agent.Metadata = make(map[string]any)
			}
			agent.Metadata["classification_signal"] = keyword
			agent.Metadata["classification_reason"] = "installed application metadata contains AI signal"
			results = append(results, agent)
		}
	}
	return results, issues
}

func applicationRuleMatches(rule *model.ApplicationRule, application InstalledApplication) bool {
	if rule == nil {
		return false
	}
	id := normalizeApplicationID(application.ID)
	for _, candidate := range rule.IDs {
		if id != "" && id == normalizeApplicationID(candidate) {
			return true
		}
	}
	names := applicationIdentityNames(application)
	for _, candidate := range rule.Names {
		normalized := normalizeApplicationName(candidate)
		if normalized != "" && names[normalized] {
			return true
		}
	}
	return false
}

func applicationRuleHasExactFingerprint(rule model.AgentRule) bool {
	if rule.Application != nil &&
		(len(rule.Application.IDs) > 0 || len(rule.Application.Names) > 0) {
		return true
	}
	return len(derivedApplicationNames(rule)) > 0
}

func knownApplicationRuleMatches(rule model.AgentRule, application InstalledApplication) bool {
	if applicationRuleMatches(rule.Application, application) {
		return true
	}
	// Legacy desktop rules are matched only by the installed product identity.
	// Executable basenames are deliberately excluded here: Tor Browser also
	// ships an executable named "firefox" and must not become Mozilla Firefox.
	names := applicationPrimaryNames(application)
	for _, candidate := range derivedApplicationNames(rule) {
		if names[normalizeApplicationName(candidate)] {
			return true
		}
	}
	return false
}

func applicationPrimaryNames(application InstalledApplication) map[string]bool {
	result := make(map[string]bool)
	for _, value := range []string{
		application.ID,
		application.Name,
		application.DisplayName,
		filepath.Base(strings.TrimSpace(application.InstallPath)),
	} {
		if normalized := normalizeApplicationName(value); normalized != "" {
			result[normalized] = true
		}
	}
	return result
}

// Existing desktop rules already carry exact process fingerprints. Reusing
// those names for the native application inventory lets known assistants be
// found while stopped without duplicating every rule in a second key list.
func derivedApplicationNames(rule model.AgentRule) []string {
	switch strings.ToLower(strings.TrimSpace(rule.Category)) {
	case "desktop_app", "desktop_assistant", "browser", "browser_agent":
	default:
		return nil
	}
	if rule.Process == nil {
		return nil
	}
	var names []string
	for _, pattern := range rule.Process.NamePatterns {
		switch strings.ToLower(strings.TrimSpace(pattern.Type)) {
		case "exact", "word":
			if value := strings.TrimSpace(pattern.Value); value != "" {
				names = append(names, value)
			}
		}
	}
	return names
}

func applicationIdentityNames(application InstalledApplication) map[string]bool {
	result := make(map[string]bool)
	for _, value := range append([]string{
		application.ID,
		application.Name,
		application.DisplayName,
		application.Executable,
	}, application.Aliases...) {
		if normalized := normalizeApplicationName(value); normalized != "" {
			result[normalized] = true
			if executableBase := applicationExecutableBase(value); executableBase != "" {
				result[normalizeApplicationName(executableBase)] = true
			}
		}
	}
	return result
}

func normalizeApplicationID(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeApplicationName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	// Compare installed applications by their user-facing tokens. Punctuation
	// and spacing vary between bundle names, registry names and desktop files.
	result := strings.Map(func(character rune) rune {
		switch {
		case unicode.IsLetter(character) || unicode.IsDigit(character):
			return character
		case character == '+':
			return character
		default:
			return -1
		}
	}, value)
	return result
}

func applicationExecutableBase(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, `\`, "/")
	if slash := strings.LastIndex(value, "/"); slash >= 0 {
		value = value[slash+1:]
	}
	lower := strings.ToLower(value)
	if strings.HasSuffix(lower, ".app") {
		return value[:len(value)-4]
	}
	if strings.HasSuffix(lower, ".exe") {
		return value[:len(value)-4]
	}
	return value
}

func applicationClaimKey(application InstalledApplication) string {
	if id := normalizeApplicationID(application.ID); id != "" {
		return strings.ToLower(application.Source) + "\x00" + id
	}
	return strings.ToLower(application.Source) + "\x00" + strings.ToLower(strings.TrimSpace(application.InstallPath))
}

func applicationAgent(
	rule model.AgentRule,
	application InstalledApplication,
	reason string,
) model.DiscoveredAgent {
	confidence := model.Confidence(rule.MinConfidence)
	if confidence == "" {
		confidence = model.ConfidencePossible
	}
	identityID := firstApplicationText(application.ID, application.InstallPath)
	identity := "application:" + strings.ToLower(firstApplicationText(application.Source, "installed")) +
		"|" + normalizeApplicationID(identityID)
	info := &model.ApplicationInfo{
		ID:          application.ID,
		Name:        application.Name,
		DisplayName: application.DisplayName,
		Version:     application.Version,
		Publisher:   application.Publisher,
		InstallPath: application.InstallPath,
		Executable:  application.Executable,
		Source:      application.Source,
		Scope:       application.Scope,
		Description: application.Description,
		Categories:  append([]string(nil), application.Categories...),
		Aliases:     append([]string(nil), application.Aliases...),
	}
	metadata := map[string]any{
		"application_id":         application.ID,
		"software_source":        application.Source,
		"install_scope":          application.Scope,
		"application_executable": application.Executable,
		"publisher":              application.Publisher,
	}
	if strings.HasPrefix(strings.ToLower(application.Source), "macos") {
		metadata["bundle_id"] = application.ID
	}
	return model.DiscoveredAgent{
		Name:             rule.Name,
		DisplayName:      rule.DisplayName,
		Description:      firstApplicationText(rule.Description, application.Description),
		Version:          application.Version,
		Confidence:       confidence,
		ConfidenceReason: reason,
		AssetType:        model.AssetTypeApplication,
		Category:         rule.Category,
		Identity:         identity,
		Liveness:         "installed",
		InstallPath:      application.InstallPath,
		Application:      info,
		Metadata:         metadata,
	}
}

func applicationMetadataText(application InstalledApplication) string {
	parts := []string{
		application.ID,
		application.Name,
		application.DisplayName,
		application.Description,
		application.Publisher,
		strings.Join(application.Categories, " "),
		strings.Join(application.Aliases, " "),
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func matchedApplicationKeyword(keywords []string, metadata string) string {
	for _, keyword := range keywords {
		keyword = strings.ToLower(strings.TrimSpace(keyword))
		if keyword == "" {
			continue
		}
		asciiWord := true
		for _, character := range keyword {
			if character > unicode.MaxASCII || !(unicode.IsLetter(character) || unicode.IsDigit(character)) {
				asciiWord = false
				break
			}
		}
		if asciiWord {
			if containsApplicationTerm(metadata, keyword) {
				return keyword
			}
			continue
		}
		if strings.Contains(metadata, keyword) {
			return keyword
		}
	}
	return ""
}

func containsApplicationTerm(text, term string) bool {
	start := 0
	for {
		index := strings.Index(text[start:], term)
		if index < 0 {
			return false
		}
		index += start
		beforeOK := index == 0 || !isApplicationWordByte(text[index-1])
		after := index + len(term)
		afterOK := after == len(text) || !isApplicationWordByte(text[after])
		if beforeOK && afterOK {
			return true
		}
		start = index + 1
	}
}

func isApplicationWordByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '_'
}

func genericApplicationName(application InstalledApplication) string {
	id := firstApplicationText(application.ID, application.InstallPath, application.Name)
	var normalized strings.Builder
	for _, character := range strings.ToLower(strings.TrimSpace(id)) {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			normalized.WriteRune(character)
		} else {
			normalized.WriteByte('-')
		}
	}
	name := strings.Trim(normalized.String(), "-")
	if name == "" {
		name = "unknown"
	}
	return "application-" + name
}

func firstApplicationText(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
