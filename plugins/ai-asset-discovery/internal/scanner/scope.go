package scanner

import (
	"path/filepath"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

// filesystemConfigScope separates user state from checkout-local state. The
// home directory itself is not enough: an AGENTS.md under ~/.codex is user
// configuration, while one under ~/dev/repo is project configuration.
func filesystemConfigScope(path string, scopeConfig model.ScopeConfig) string {
	home, err := config.HomeDirectory()
	if err != nil || strings.TrimSpace(home) == "" {
		return "project"
	}
	home = filepath.Clean(home)
	path = filepath.Clean(path)
	relative, err := filepath.Rel(home, path)
	if err != nil || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "project"
	}
	if relative == "." {
		return "user"
	}
	parts := strings.Split(filepath.ToSlash(relative), "/")
	first := strings.ToLower(parts[0])
	for _, projectRoot := range scopeConfig.ProjectRoots {
		if first == strings.ToLower(strings.TrimSpace(projectRoot)) {
			return "project"
		}
	}
	base := filepath.Base(path)
	for _, projectFile := range scopeConfig.ProjectFiles {
		if strings.EqualFold(base, strings.TrimSpace(projectFile)) {
			return "project"
		}
	}
	for _, userRoot := range scopeConfig.UserRoots {
		if first == strings.ToLower(strings.TrimSpace(userRoot)) {
			return "user"
		}
	}
	return "user"
}

func containsFold(values []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), target) {
			return true
		}
	}
	return false
}

func markerMatches(path string, markers []string) bool {
	path = filepath.ToSlash(strings.ToLower(path))
	for _, marker := range markers {
		marker = filepath.ToSlash(strings.ToLower(strings.TrimSpace(marker)))
		if marker != "" && strings.Contains(path, marker) {
			return true
		}
	}
	return false
}
