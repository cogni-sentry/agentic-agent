package scanner

import (
	"path/filepath"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/platform"
)

// platformPathEligible decides whether a rule path should be probed on this
// host. An explicit OS tag is a hint, not a hard exclusion: a migrated home
// directory, a managed Windows profile on a Linux analysis host, or a test
// fixture can contain another platform's user configuration. We therefore
// probe a mismatched OS path only when it expands to a real path inside the
// scan home. The callers still require the path to exist before emitting an
// asset, so this widens portability without inventing evidence.
func PlatformPathEligible(osName, path string) bool {
	tag := strings.ToLower(strings.TrimSpace(osName))
	if tag == "" || tag == "all" || strings.EqualFold(tag, platform.CurrentOS()) {
		return true
	}
	expanded, err := config.ExpandPath(path)
	if err != nil || !filepath.IsAbs(expanded) || containsUnresolvedPathToken(expanded) {
		return false
	}
	home, err := config.HomeDirectory()
	if err != nil || strings.TrimSpace(home) == "" {
		return false
	}
	absoluteHome, err := filepath.Abs(home)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(absoluteHome, filepath.Clean(expanded))
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func containsUnresolvedPathToken(path string) bool {
	if strings.Contains(path, "{{") || strings.Contains(path, "}}") {
		return true
	}
	for offset := 0; offset < len(path); offset++ {
		if path[offset] != '%' {
			continue
		}
		rest := path[offset+1:]
		end := strings.IndexByte(rest, '%')
		if end >= 1 {
			return true
		}
	}
	return false
}
