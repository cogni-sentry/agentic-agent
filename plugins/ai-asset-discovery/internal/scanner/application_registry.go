package scanner

import (
	"path/filepath"
	"strings"
)

// installedApplicationFromRegistryValues normalizes Windows uninstall registry
// values. It is kept platform-independent so the parser can be regression
// tested on every build host.
func installedApplicationFromRegistryValues(
	values map[string]string,
	fallbackID string,
	scope string,
) (InstalledApplication, bool) {
	lookup := func(names ...string) string {
		for _, name := range names {
			if value := strings.TrimSpace(values[strings.ToLower(name)]); value != "" {
				return value
			}
		}
		return ""
	}
	name := lookup("DisplayName")
	if name == "" || lookup("SystemComponent") == "1" {
		return InstalledApplication{}, false
	}
	if parent := lookup("ParentKeyName"); parent != "" {
		return InstalledApplication{}, false
	}
	releaseType := strings.ToLower(lookup("ReleaseType"))
	if strings.Contains(releaseType, "update") || strings.Contains(releaseType, "hotfix") ||
		strings.Contains(releaseType, "security") {
		return InstalledApplication{}, false
	}
	id := lookup("ProductCode")
	if id == "" {
		id = "windows-registry:" + strings.ToLower(strings.TrimSpace(fallbackID))
	}
	installPath := lookup("InstallLocation")
	executable := cleanWindowsDisplayIcon(lookup("DisplayIcon", "DisplayIconPath"))
	if executable == "" {
		executable = cleanWindowsLaunchTarget(lookup("UninstallString", "QuietUninstallString"))
	}
	if installPath == "" && executable != "" {
		installPath = filepath.Dir(executable)
	}
	aliases := []string{name}
	if executable != "" {
		aliases = append(aliases, filepath.Base(executable))
	}
	if installPrefix := lookup("InstallLocation"); installPrefix != "" {
		aliases = append(aliases, filepath.Base(strings.TrimRight(installPrefix, `\/`)))
	}
	return InstalledApplication{
		ID:          id,
		Name:        name,
		DisplayName: name,
		Version:     lookup("DisplayVersion", "Version"),
		Publisher:   lookup("Publisher"),
		InstallPath: installPath,
		Executable:  executable,
		Source:      "windows_registry",
		Scope:       scope,
		Aliases:     aliases,
	}, true
}

func cleanWindowsDisplayIcon(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, `"`) {
		if end := strings.Index(value[1:], `"`); end >= 0 {
			value = value[1 : end+1]
		}
	} else if comma := strings.LastIndex(value, ","); comma > 0 {
		if _, digits := numericSuffix(value[comma+1:]); digits {
			value = value[:comma]
		}
	}
	return strings.TrimSpace(strings.Trim(value, `"`))
}

func cleanWindowsLaunchTarget(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	for _, suffix := range []string{" /uninstall", " /remove", " -uninstall"} {
		if index := strings.Index(lower, suffix); index >= 0 {
			value = value[:index]
			break
		}
	}
	return cleanWindowsDisplayIcon(value)
}

func numericSuffix(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return "", false
		}
	}
	return value, true
}
