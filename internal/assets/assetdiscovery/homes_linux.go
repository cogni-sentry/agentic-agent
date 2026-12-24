package assetdiscovery

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// platformHomeDirectories returns regular-user profiles for a root-run Guard.
// systemd services do not have a desktop session to inspect, so derive the
// inventory roots from /etc/passwd and keep only real, readable home folders.
func platformHomeDirectories() []string {
	if os.Geteuid() != 0 {
		home, _ := os.UserHomeDir()
		return normalizeHomeDirectories([]string{home})
	}
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		if home, homeErr := os.UserHomeDir(); homeErr == nil {
			return normalizeHomeDirectories([]string{home})
		}
		return nil
	}
	homes := parseLinuxUserHomes(string(data), func(path string) bool {
		info, statErr := os.Stat(path)
		return statErr == nil && info.IsDir()
	})
	if len(homes) == 0 {
		if home, homeErr := os.UserHomeDir(); homeErr == nil {
			homes = append(homes, home)
		}
	}
	return normalizeHomeDirectories(homes)
}

func parseLinuxUserHomes(passwd string, accessible func(string) bool) []string {
	seen := make(map[string]bool)
	homes := make([]string, 0)
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || uid < 1000 || uid == 65534 {
			continue
		}
		home := filepath.Clean(strings.TrimSpace(fields[5]))
		if home == "." || home == "/" || !filepath.IsAbs(home) {
			continue
		}
		if accessible != nil && !accessible(home) {
			continue
		}
		if seen[home] {
			continue
		}
		seen[home] = true
		homes = append(homes, home)
	}
	return homes
}
