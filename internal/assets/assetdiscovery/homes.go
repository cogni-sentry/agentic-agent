package assetdiscovery

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func discoverHomeDirectories(override string, configured []string) []string {
	if strings.TrimSpace(override) != "" {
		return normalizeHomeDirectories([]string{override})
	}
	if len(configured) > 0 {
		return normalizeHomeDirectories(configured)
	}
	if raw := strings.TrimSpace(os.Getenv("AGENTICGUARD_ASSET_HOMES")); raw != "" {
		return normalizeHomeDirectories(strings.Split(raw, string(os.PathListSeparator)))
	}
	return normalizeHomeDirectories(platformHomeDirectories())
}

func normalizeHomeDirectories(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" {
			continue
		}
		absolute, err := filepath.Abs(value)
		if err != nil {
			continue
		}
		absolute = filepath.Clean(absolute)
		key := strings.ToLower(absolute)
		if seen[key] {
			continue
		}
		info, err := os.Stat(absolute)
		if err != nil || !info.IsDir() {
			continue
		}
		seen[key] = true
		result = append(result, absolute)
	}
	return result
}

// scopedSearchPaths builds an explicit per-scan search directory list without
// mutating the process-global PATH environment variable. System directories
// from ambientPath are preserved, unconfigured user profiles are dropped, and
// existing user-space package binary directories under targetHomes are
// appended for read-only discovery (and unprivileged user-session probes).
func scopedSearchPaths(ambientPath string, targetHomes []string) []string {
	entries := pathEntriesWithinHomeScope(filepath.SplitList(ambientPath), targetHomes)
	seen := make(map[string]bool, len(entries))
	result := make([]string, 0, len(entries))
	addEntry := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		cleaned := filepath.Clean(dir)
		key := cleaned
		if runtime.GOOS == "windows" {
			key = strings.ToLower(cleaned)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		result = append(result, cleaned)
	}
	for _, entry := range entries {
		addEntry(entry)
	}
	for _, candidate := range standardPackageBinDirs() {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			addEntry(candidate)
		}
	}
	for _, home := range targetHomes {
		for _, candidate := range userPackageBinDirs(home) {
			if info, err := os.Stat(candidate); err == nil && info.IsDir() {
				addEntry(candidate)
			}
		}
	}
	return result
}

// scopedHomeSearchPaths confines isolated package/binary lookups to the
// configured user profiles. It never consults PATH or machine-wide package
// directories, so unit tests cannot touch the developer's installed tools.
func scopedHomeSearchPaths(targetHomes []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(targetHomes)*4)
	addEntry := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		cleaned := filepath.Clean(dir)
		key := cleaned
		if runtime.GOOS == "windows" {
			key = strings.ToLower(cleaned)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		result = append(result, cleaned)
	}
	for _, home := range targetHomes {
		addEntry(home)
		for _, candidate := range userPackageBinDirs(home) {
			if info, err := os.Stat(candidate); err == nil && info.IsDir() {
				addEntry(candidate)
			}
		}
	}
	return result
}

// Desktop applications launched by LaunchServices often receive a minimal
// PATH that omits Homebrew, MacPorts and Linux package-manager shims. Add only
// well-known read-only package directories so package/binary evidence does not
// depend on how the GUI happened to be launched.
func standardPackageBinDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"}
	case "linux":
		return []string{
			"/usr/local/bin", "/snap/bin", "/var/lib/flatpak/exports/bin",
			"/home/linuxbrew/.linuxbrew/bin",
		}
	default:
		return nil
	}
}

func userPackageBinDirs(home string) []string {
	relatives := []string{
		filepath.Join("AppData", "Roaming", "npm"),
		filepath.Join("AppData", "Local", "Microsoft", "WinGet", "Links"),
		filepath.Join("AppData", "Local", "pnpm"),
		filepath.Join("AppData", "Local", "Programs", "Python", "Scripts"),
		filepath.Join(".cargo", "bin"),
		filepath.Join(".local", "bin"),
		filepath.Join(".volta", "bin"),
		filepath.Join(".bun", "bin"),
		filepath.Join("miniconda3"),
		filepath.Join("miniconda3", "Scripts"),
		filepath.Join("scoop", "shims"),
	}
	dirs := make([]string, 0, len(relatives))
	for _, relative := range relatives {
		dirs = append(dirs, filepath.Join(home, relative))
	}
	return dirs
}

// pathEntriesWithinHomeScope removes binaries owned by an unconfigured user
// profile from the ambient root PATH. System-wide locations remain available,
// while a Guard configured for /home/alice must not probe /root/.local/bin or
// attribute another login's private CLI installation to alice.
func pathEntriesWithinHomeScope(entries, homes []string) []string {
	if len(homes) == 0 {
		return append([]string(nil), entries...)
	}
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		if !pathWithinConfiguredHome(entry, homes) {
			continue
		}
		result = append(result, entry)
	}
	return result
}

func pathWithinConfiguredHome(path string, homes []string) bool {
	if _, known := userHomeRoot(path); !known {
		return true
	}
	for _, home := range homes {
		if pathWithinDirectory(path, home) {
			return true
		}
	}
	return false
}

func userHomeRoot(path string) (string, bool) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "" || !filepath.IsAbs(path) {
		return "", false
	}
	volume := filepath.VolumeName(path)
	remainder := strings.TrimPrefix(path, volume)
	parts := strings.FieldsFunc(remainder, func(character rune) bool {
		return character == '/' || character == '\\'
	})
	if len(parts) == 0 {
		return "", false
	}
	if volume == "" && strings.EqualFold(parts[0], "root") {
		return string(filepath.Separator) + parts[0], true
	}
	if len(parts) < 2 ||
		!strings.EqualFold(parts[0], "home") && !strings.EqualFold(parts[0], "users") {
		return "", false
	}
	root := filepath.Join(string(filepath.Separator), parts[0], parts[1])
	if volume != "" {
		root = volume + root
	}
	return filepath.Clean(root), true
}

func pathWithinDirectory(path, root string) bool {
	path = filepath.Clean(strings.TrimSpace(path))
	root = filepath.Clean(strings.TrimSpace(root))
	if path == "" || root == "" {
		return false
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	relative = filepath.ToSlash(relative)
	return relative == "." || relative != ".." && !strings.HasPrefix(relative, "../")
}
