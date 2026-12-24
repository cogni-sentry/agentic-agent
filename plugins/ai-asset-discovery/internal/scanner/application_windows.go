//go:build windows

package scanner

import (
	"context"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
	"golang.org/x/sys/windows/registry"
)

type windowsUninstallRoot struct {
	root  registry.Key
	path  string
	scope string
}

func scanNativeApplications(
	ctx context.Context,
	_ string,
	homeOnly bool,
) ([]InstalledApplication, []model.ScanIssue) {
	roots := []windowsUninstallRoot{
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "user"},
	}
	if !homeOnly {
		roots = append([]windowsUninstallRoot{
			{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "machine"},
			{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "machine"},
		}, roots...)
	}
	var applications []InstalledApplication
	var issues []model.ScanIssue
	seen := make(map[string]bool)
	for _, root := range roots {
		if ctx != nil && ctx.Err() != nil {
			issues = append(issues, model.ScanIssue{
				Surface: "installed_applications", Path: root.path,
				Status: "truncated", Reason: ctx.Err().Error(),
			})
			break
		}
		key, err := registry.OpenKey(root.root, root.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			if root.scope == "user" {
				continue
			}
			issues = append(issues, model.ScanIssue{
				Surface: "installed_applications", Path: root.path,
				Status: "unavailable", Reason: err.Error(),
			})
			continue
		}
		names, err := key.ReadSubKeyNames(-1)
		if err != nil {
			issues = append(issues, model.ScanIssue{
				Surface: "installed_applications", Path: root.path,
				Status: "degraded", Reason: err.Error(),
			})
		}
		for _, name := range names {
			if len(applications) >= maxNativeApplications {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: root.path,
					Status: "truncated", Reason: "native application inventory limit reached",
				})
				_ = key.Close()
				return applications, issues
			}
			values, err := readWindowsUninstallValues(key, name)
			if err != nil {
				continue
			}
			application, ok := installedApplicationFromRegistryValues(
				values, root.scope+`\`+root.path+`\`+name, root.scope,
			)
			if !ok {
				continue
			}
			dedupe := strings.ToLower(application.ID) + "\x00" + strings.ToLower(application.Version)
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true
			applications = append(applications, application)
		}
		_ = key.Close()
	}
	sort.Slice(applications, func(i, j int) bool {
		left := strings.ToLower(applications[i].DisplayName)
		right := strings.ToLower(applications[j].DisplayName)
		if left != right {
			return left < right
		}
		return strings.ToLower(applications[i].Version) < strings.ToLower(applications[j].Version)
	})
	return applications, issues
}

func readWindowsUninstallValues(root registry.Key, subkey string) (map[string]string, error) {
	key, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	values := make(map[string]string)
	for _, name := range []string{
		"DisplayName", "DisplayVersion", "Version", "Publisher", "InstallLocation",
		"DisplayIcon", "DisplayIconPath", "UninstallString", "QuietUninstallString",
		"SystemComponent", "ParentKeyName", "ReleaseType", "ProductCode",
	} {
		if value, _, err := key.GetStringValue(name); err == nil && strings.TrimSpace(value) != "" {
			values[strings.ToLower(name)] = value
		}
	}
	if value, _, err := key.GetIntegerValue("SystemComponent"); err == nil {
		if value == 1 {
			values["systemcomponent"] = "1"
		}
	}
	return values, nil
}
