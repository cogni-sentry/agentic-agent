package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

// BrowserScanner discovers Chromium-based browser extensions. Extensions are
// emitted separately from their browser host because multiple AI extensions can
// be installed in the same browser profile.
type BrowserScanner struct{}

func NewBrowserScanner() *BrowserScanner { return &BrowserScanner{} }

type browserExtension struct {
	ID          string
	Name        string
	Description string
	Version     string
	Path        string
	Browser     string
}

func (scanner *BrowserScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, error) {
	var results []model.DiscoveredAgent
	for _, rule := range rules {
		if rule.Browser == nil {
			continue
		}
		extensions := scanner.scanRule(rule.Browser)
		for _, extension := range extensions {
			matched, confidence := browserExtensionMatch(extension, rule.Browser)
			if !matched {
				continue
			}
			category := rule.Category
			if category == "" {
				category = "ai_browser_extension"
			}
			name := "browser-extension:" + slug(extension.Browser) + ":" + slug(rule.Name) + ":" + slug(extension.ID)
			displayName := extension.Name
			if displayName == "" || strings.HasPrefix(displayName, "__MSG_") {
				displayName = rule.DisplayName
			}
			results = append(results, model.DiscoveredAgent{
				Name:        name,
				DisplayName: displayName,
				Version:     extension.Version,
				Confidence:  confidence,
				AssetType:   model.AssetTypeBrowserExtension,
				Category:    category,
				Extension: &model.IDEExtension{
					ID: extension.ID, Name: displayName, Version: extension.Version,
					Description: extension.Description, IsAI: true,
					IDEPath: extension.Browser, ExtPath: extension.Path,
				},
				Files: []model.FileEvidence{{
					Path:       filepath.Join(extension.Path, "manifest.json"),
					RuleSource: rule.Name, MatchType: "browser_extension_manifest",
				}},
			})
		}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	return results, nil
}

func (scanner *BrowserScanner) scanRule(rule *model.BrowserRule) []browserExtension {
	byIdentity := make(map[string]browserExtension)
	for _, scanPath := range rule.ScanPaths {
		if !PlatformPathEligible(scanPath.OS, scanPath.Path) {
			continue
		}
		paths, err := expandConfigPaths(scanPath.Path)
		if err != nil {
			continue
		}
		for _, root := range paths {
			for _, extension := range scanBrowserRoot(root, scanPath.Label) {
				key := strings.ToLower(extension.Browser + "\x00" + extension.ID)
				if existing, ok := byIdentity[key]; !ok || extension.Version > existing.Version {
					byIdentity[key] = extension
				}
			}
		}
	}
	result := make([]browserExtension, 0, len(byIdentity))
	for _, extension := range byIdentity {
		result = append(result, extension)
	}
	return result
}

func scanBrowserRoot(root, browser string) []browserExtension {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var result []browserExtension
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), "_") {
			continue
		}
		extensionDir := filepath.Join(root, entry.Name())
		manifestPath := filepath.Join(extensionDir, "manifest.json")
		if _, err := os.Stat(manifestPath); err != nil {
			versionEntries, readErr := os.ReadDir(extensionDir)
			if readErr != nil {
				continue
			}
			manifestPath = ""
			for _, versionEntry := range versionEntries {
				if !versionEntry.IsDir() {
					continue
				}
				candidate := filepath.Join(extensionDir, versionEntry.Name(), "manifest.json")
				if _, err := os.Stat(candidate); err == nil {
					manifestPath = candidate
					extensionDir = filepath.Dir(candidate)
					break
				}
			}
		}
		if manifestPath == "" {
			continue
		}
		data, err := os.ReadFile(manifestPath)
		if err != nil || len(data) > 2<<20 {
			continue
		}
		var manifest map[string]any
		if err := json.Unmarshal(data, &manifest); err != nil {
			continue
		}
		name, _ := manifest["name"].(string)
		description, _ := manifest["description"].(string)
		version, _ := manifest["version"].(string)
		name = resolveBrowserManifestMessage(manifest, extensionDir, name)
		description = resolveBrowserManifestMessage(manifest, extensionDir, description)
		result = append(result, browserExtension{
			ID: entry.Name(), Name: name, Description: description,
			Version: version, Path: extensionDir, Browser: browser,
		})
	}
	return result
}

func resolveBrowserManifestMessage(manifest map[string]any, extensionDir, value string) string {
	value = strings.TrimSpace(value)
	if len(value) < 7 || !strings.HasPrefix(value, "__MSG_") || !strings.HasSuffix(value, "__") {
		return value
	}
	key := value[len("__MSG_") : len(value)-len("__")]
	defaultLocale, _ := manifest["default_locale"].(string)
	if strings.TrimSpace(defaultLocale) == "" {
		defaultLocale = "en"
	}
	for _, locale := range []string{defaultLocale, "en"} {
		path := filepath.Join(extensionDir, "_locales", locale, "messages.json")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var messages map[string]struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(data, &messages); err != nil {
			continue
		}
		for candidate, message := range messages {
			if strings.EqualFold(candidate, key) && strings.TrimSpace(message.Message) != "" {
				return strings.TrimSpace(message.Message)
			}
		}
	}
	return value
}

func browserExtensionMatch(extension browserExtension, rule *model.BrowserRule) (bool, model.Confidence) {
	for _, id := range rule.ExtIDs {
		if strings.EqualFold(id, extension.ID) || browserGlobMatch(extension.ID, id) {
			return true, model.ConfidenceConfirmed
		}
	}
	searchable := strings.ToLower(strings.Join([]string{
		extension.ID, extension.Name, extension.Description,
	}, " "))
	for _, keyword := range rule.Keywords {
		if keyword != "" && strings.Contains(searchable, strings.ToLower(keyword)) {
			return true, model.ConfidencePossible
		}
	}
	return false, ""
}

func browserGlobMatch(input, pattern string) bool {
	input = strings.ToLower(input)
	pattern = strings.ToLower(pattern)
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return input == pattern
	}
	remaining := input
	for index, part := range parts {
		if part == "" {
			if index == len(parts)-1 {
				return true
			}
			continue
		}
		position := strings.Index(remaining, part)
		if position < 0 {
			return false
		}
		remaining = remaining[position+len(part):]
	}
	return true
}
