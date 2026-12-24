//go:build windows

package assetdiscovery

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func platformHomeDirectories() []string {
	var homes []string
	if current, err := os.UserHomeDir(); err == nil && !isSystemOrSharedProfile(current) {
		homes = append(homes, current)
	}
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`,
		registry.READ,
	)
	if err != nil {
		return homes
	}
	defer key.Close()
	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return homes
	}
	for _, name := range names {
		profileKey, err := registry.OpenKey(key, name, registry.READ)
		if err != nil {
			continue
		}
		value, _, valueErr := profileKey.GetStringValue("ProfileImagePath")
		profileKey.Close()
		if valueErr != nil || strings.TrimSpace(value) == "" {
			continue
		}
		if expanded, expandErr := registry.ExpandString(value); expandErr == nil {
			value = expanded
		}
		if !isSystemOrSharedProfile(value) {
			homes = append(homes, value)
		}
	}
	return homes
}

func isSystemOrSharedProfile(path string) bool {
	cleaned := filepath.Clean(path)
	base := strings.ToLower(filepath.Base(cleaned))
	switch base {
	case "default", "default user", "public", "all users", "systemprofile",
		"localservice", "networkservice", "ksnproxy":
		return true
	}
	if strings.Contains(strings.ToLower(cleaned), `\windows\serviceprofiles\`) {
		return true
	}
	return strings.HasPrefix(base, "defaultuser")
}
