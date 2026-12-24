package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var homeOverride struct {
	sync.RWMutex
	path string
}

// SetHomeDirectory temporarily overrides home expansion for embedded scans.
func SetHomeDirectory(path string) func() {
	homeOverride.Lock()
	previous := homeOverride.path
	homeOverride.path = path
	homeOverride.Unlock()
	return func() {
		homeOverride.Lock()
		homeOverride.path = previous
		homeOverride.Unlock()
	}
}

func effectiveHomeDirectory() (string, error) {
	homeOverride.RLock()
	override := homeOverride.path
	homeOverride.RUnlock()
	if override != "" {
		return override, nil
	}
	return os.UserHomeDir()
}

// HomeDirectory returns the active home directory, including an embedded
// scan override. Callers that classify user vs project scope need the same
// view of the filesystem as path expansion uses.
func HomeDirectory() (string, error) {
	return effectiveHomeDirectory()
}

// ExpandPath expands path variables like ~/, %VAR%, and {{VAR}}.
func ExpandPath(path string) (string, error) {
	// Handle ~/
	if strings.HasPrefix(path, "~/") {
		home, err := effectiveHomeDirectory()
		if err != nil {
			return "", fmt.Errorf("get home dir: %w", err)
		}
		path = filepath.Join(home, path[2:])
	}

	// Expand {{VAR}} placeholders (used by platform ScanPath presets)
	path = expandDoubleBraces(path)

	// Handle %VAR% style (Windows-like) on all platforms
	if strings.Contains(path, "%") {
		path = expandEnvVars(path)
	}

	return filepath.Clean(path), nil
}

var doubleBraceResolvers = map[string]func() (string, error){
	"AppData": func() (string, error) {
		if home, ok := effectiveHomeOverride(); ok {
			return windowsUserPath(home, "Roaming"), nil
		}
		v := os.Getenv("APPDATA")
		if v == "" && runtime.GOOS == "windows" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			v = filepath.Join(home, "AppData", "Roaming")
		}
		return v, nil
	},
	"LocalAppData": func() (string, error) {
		if home, ok := effectiveHomeOverride(); ok {
			return windowsUserPath(home, "Local"), nil
		}
		v := os.Getenv("LOCALAPPDATA")
		if v == "" && runtime.GOOS == "windows" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			v = filepath.Join(home, "AppData", "Local")
		}
		return v, nil
	},
}

func expandDoubleBraces(s string) string {
	for k, f := range doubleBraceResolvers {
		pat := "{{" + k + "}}"
		if !strings.Contains(s, pat) {
			continue
		}
		v, err := f()
		if err != nil {
			continue
		}
		s = strings.ReplaceAll(s, pat, v)
	}
	return s
}

func expandEnvVars(path string) string {
	replacements := make(map[string]string)
	for _, env := range os.Environ() {
		parts := strings.SplitN(env, "=", 2)
		if len(parts) == 2 {
			replacements[parts[0]] = parts[1]
		}
	}
	if home, ok := effectiveHomeOverride(); ok {
		replacements["HOME"] = home
		replacements["USERPROFILE"] = home
		replacements["APPDATA"] = windowsUserPath(home, "Roaming")
		replacements["LOCALAPPDATA"] = windowsUserPath(home, "Local")
	}
	replacer := make([]string, 0, len(replacements)*2)
	for name, value := range replacements {
		replacer = append(replacer, "%"+name+"%", value)
	}
	r := strings.NewReplacer(replacer...)
	return r.Replace(path)
}

func effectiveHomeOverride() (string, bool) {
	homeOverride.RLock()
	override := homeOverride.path
	homeOverride.RUnlock()
	return override, override != ""
}

func windowsUserPath(home, leaf string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", leaf)
	}
	if leaf == "Local" {
		return filepath.Join(home, ".local", "share")
	}
	return filepath.Join(home, ".config")
}

// ResolveSkillPaths resolves skill scan paths, expanding variables.
func ResolveSkillPaths(paths []string) ([]string, error) {
	var resolved []string
	for _, p := range paths {
		expanded, err := ExpandPath(p)
		if err != nil {
			return nil, err
		}
		if !strings.ContainsAny(expanded, "*?[") {
			resolved = append(resolved, expanded)
			continue
		}
		matches, err := filepath.Glob(expanded)
		if err != nil {
			return nil, err
		}
		for _, match := range matches {
			if info, statErr := os.Stat(match); statErr == nil && info.IsDir() {
				resolved = append(resolved, match)
			}
		}
	}
	return resolved, nil
}

// GetUser returns current username.
func GetUser() string {
	u, err := user.Current()
	if err != nil {
		return "unknown"
	}
	return u.Username
}

// IsLinux returns true on Linux.
func IsLinux() bool { return runtime.GOOS == "linux" }

// IsDarwin returns true on macOS.
func IsDarwin() bool { return runtime.GOOS == "darwin" }

// IsWindows returns true on Windows.
func IsWindows() bool { return runtime.GOOS == "windows" }

// OSName returns the current OS name.
func OSName() string { return runtime.GOOS }

// FilterByOS filters a list of OS-specific strings to those matching the current OS or "all".
func FilterByOS(items []string, osMapper func(string) string) []string {
	var result []string
	currentOS := runtime.GOOS
	for _, item := range items {
		osTarget := osMapper(item)
		if osTarget == "all" || osTarget == currentOS {
			result = append(result, item)
		}
	}
	return result
}
