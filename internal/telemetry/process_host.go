package telemetry

import (
	"path"
	"path/filepath"
	"strings"
)

// IsAgenticGuardHostProcess reports whether a process belongs to AgenticGuard
// itself. These processes must never be sent through the local Guard ingress:
// doing so can create a proxy loop and can recursively audit the control plane.
func IsAgenticGuardHostProcess(process ProcessInfo) bool {
	executable := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(process.Executable), `\`, "/"))
	if executable != "" && (strings.Contains(executable, "/agenticguard/") ||
		strings.Contains(executable, "/agenticguard.app/") ||
		strings.HasSuffix(executable, "/agenticguard") ||
		strings.HasSuffix(executable, "/agenticguard.exe")) {
		return true
	}
	for _, name := range []string{filepath.Base(executable), process.Name} {
		if isAgenticGuardComponentName(name) {
			return true
		}
	}
	return false
}

func isAgenticGuardComponentName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "agenticguard", "agenticguard.exe",
		"agenticguard-desktop", "agenticguard-desktop.exe", "agenticguard-de",
		"agenticguard-service", "agenticguard-se",
		"agenticguard-control", "agenticguard-co",
		"agenticguard-network-watch", "agenticguard-ne",
		"agenticguard-cgroup-release", "agenticguard-cg":
		return true
	default:
		return false
	}
}

// ProcessTreeContainsAgenticGuard reports whether process itself or one of
// its recorded ancestors belongs to the terminal product. Runtime collectors
// use this to exclude Guard, ADR/Sysmon, Desktop, lifecycle scripts and upgrade
// helpers from both target selection and system-wide event streams.
func ProcessTreeContainsAgenticGuard(process ProcessInfo) bool {
	if IsAgenticGuardHostProcess(process) {
		return true
	}
	for _, ancestor := range process.Ancestors {
		if IsAgenticGuardHostProcess(ancestor) {
			return true
		}
	}
	return false
}

// IsAgenticGuardDesktopProcess reports whether a process is the terminal
// product's Desktop application itself. Generic executable names are not
// sufficient evidence: the binary must also live in a known Desktop location.
func IsAgenticGuardDesktopProcess(process ProcessInfo) bool {
	executable := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(process.Executable), `\`, "/"))
	if executable == "" {
		return false
	}
	base := path.Base(executable)
	switch base {
	case "agenticguard-desktop", "agenticguard-desktop.exe":
		return true
	case "agenticguard", "agenticguard.exe":
		return strings.Contains(executable, "/agenticguard.app/") ||
			strings.Contains(executable, "/desktop/agenticguard") ||
			strings.Contains(executable, "/desktop/src-tauri/")
	default:
		return false
	}
}

// ProcessTreeContainsAgenticGuardDesktop reports whether process itself or one
// of its recorded ancestors is the AgenticGuard Desktop application.
func ProcessTreeContainsAgenticGuardDesktop(process ProcessInfo) bool {
	if IsAgenticGuardDesktopProcess(process) {
		return true
	}
	for _, ancestor := range process.Ancestors {
		if IsAgenticGuardDesktopProcess(ancestor) {
			return true
		}
	}
	return false
}
