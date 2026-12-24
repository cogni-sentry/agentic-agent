//go:build linux

package scanner

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

func scanNativeApplications(
	ctx context.Context,
	homeDir string,
	homeOnly bool,
) ([]InstalledApplication, []model.ScanIssue) {
	type root struct {
		path  string
		scope string
	}
	roots := []root{}
	if !homeOnly {
		roots = append(roots,
			root{path: "/usr/share/applications", scope: "machine"},
			root{path: "/usr/local/share/applications", scope: "machine"},
			root{path: "/var/lib/flatpak/exports/share/applications", scope: "machine"},
			root{path: "/var/lib/snapd/desktop/applications", scope: "machine"},
		)
	}
	if homeDir = strings.TrimSpace(homeDir); homeDir != "" {
		roots = append(roots,
			root{filepath.Join(homeDir, ".local", "share", "applications"), "user"},
			root{filepath.Join(homeDir, ".local", "share", "flatpak", "exports", "share", "applications"), "user"},
		)
	}
	var applications []InstalledApplication
	var issues []model.ScanIssue
	seen := make(map[string]bool)
	for _, candidateRoot := range roots {
		if ctx != nil && ctx.Err() != nil {
			issues = append(issues, model.ScanIssue{
				Surface: "installed_applications", Path: candidateRoot.path,
				Status: "truncated", Reason: ctx.Err().Error(),
			})
			break
		}
		entries, err := os.ReadDir(candidateRoot.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			issues = append(issues, model.ScanIssue{
				Surface: "installed_applications", Path: candidateRoot.path,
				Status: "unavailable", Reason: err.Error(),
			})
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".desktop") {
				continue
			}
			if len(applications) >= maxNativeApplications {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: candidateRoot.path,
					Status: "truncated", Reason: "native application inventory limit reached",
				})
				return applications, issues
			}
			path := filepath.Join(candidateRoot.path, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: path,
					Status: "degraded", Reason: err.Error(),
				})
				continue
			}
			if len(data) > maxApplicationPlistBytes {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: path,
					Status: "degraded", Reason: "desktop entry exceeds inventory size bound",
				})
				continue
			}
			application, ok := installedApplicationFromDesktopEntry(
				path, candidateRoot.scope, data,
			)
			if !ok {
				continue
			}
			key := strings.ToLower(application.ID)
			if seen[key] {
				continue
			}
			seen[key] = true
			applications = append(applications, application)
		}
	}
	sort.Slice(applications, func(i, j int) bool {
		return strings.ToLower(applications[i].ID) < strings.ToLower(applications[j].ID)
	})
	return applications, issues
}
