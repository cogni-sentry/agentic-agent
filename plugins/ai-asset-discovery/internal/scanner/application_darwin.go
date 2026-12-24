//go:build darwin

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
			root{path: "/Applications", scope: "machine"},
			root{path: "/Applications/Utilities", scope: "machine"},
			root{path: "/System/Applications", scope: "system"},
			root{path: "/System/Applications/Utilities", scope: "system"},
			root{path: "/System/Volumes/Preboot/Cryptexes/App/System/Applications", scope: "system"},
		)
	}
	if homeDir = strings.TrimSpace(homeDir); homeDir != "" {
		roots = append(roots, root{path: filepath.Join(homeDir, "Applications"), scope: "user"})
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
			if !entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".app") {
				continue
			}
			if len(applications) >= maxNativeApplications {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: candidateRoot.path,
					Status: "truncated", Reason: "native application inventory limit reached",
				})
				return applications, issues
			}
			outerPath := filepath.Join(candidateRoot.path, entry.Name())
			key := strings.ToLower(filepath.Clean(outerPath))
			if seen[key] {
				continue
			}
			seen[key] = true
			application, ok, err := readMacApplication(ctx, outerPath, candidateRoot.scope)
			if err != nil {
				issues = append(issues, model.ScanIssue{
					Surface: "installed_applications", Path: outerPath,
					Status: "degraded", Reason: err.Error(),
				})
				continue
			}
			if ok {
				applications = append(applications, application)
			}
		}
	}
	sort.Slice(applications, func(i, j int) bool {
		return strings.ToLower(applications[i].InstallPath) < strings.ToLower(applications[j].InstallPath)
	})
	return applications, issues
}

func readMacApplication(
	ctx context.Context,
	outerPath string,
	scope string,
) (InstalledApplication, bool, error) {
	plistPath, bundlePath := macApplicationPlist(outerPath)
	if plistPath == "" {
		return InstalledApplication{}, false, nil
	}
	values, err := readApplicationPlist(ctx, plistPath)
	if err != nil {
		return InstalledApplication{}, false, err
	}
	return installedApplicationFromPlist(outerPath, bundlePath, plistPath, scope, values), true, nil
}

func macApplicationPlist(outerPath string) (string, string) {
	direct := filepath.Join(outerPath, "Contents", "Info.plist")
	if info, err := os.Stat(direct); err == nil && !info.IsDir() {
		return direct, outerPath
	}
	// iOS applications distributed for Apple silicon keep their bundle under
	// Wrapper/<name>.app instead of the standard Contents layout.
	matches, _ := filepath.Glob(filepath.Join(outerPath, "Wrapper", "*.app", "Info.plist"))
	for _, candidate := range matches {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, filepath.Dir(candidate)
		}
	}
	return "", ""
}

func installedApplicationFromPlist(
	outerPath string,
	bundlePath string,
	plistPath string,
	scope string,
	values map[string]any,
) InstalledApplication {
	outerName := strings.TrimSuffix(filepath.Base(outerPath), filepath.Ext(outerPath))
	bundleName := plistText(values, "CFBundleName")
	displayName := firstApplicationText(plistText(values, "CFBundleDisplayName"), bundleName, outerName)
	id := plistText(values, "CFBundleIdentifier")
	if id == "" {
		id = "path:" + strings.ToLower(filepath.Clean(outerPath))
	}
	version := plistText(values, "CFBundleShortVersionString", "CFBundleVersion")
	executableName := plistText(values, "CFBundleExecutable")
	executable := ""
	if executableName != "" {
		for _, candidate := range []string{
			filepath.Join(bundlePath, "Contents", "MacOS", executableName),
			filepath.Join(bundlePath, executableName),
		} {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				executable = candidate
				break
			}
		}
	}
	categories := make([]string, 0, 2)
	for _, value := range []string{
		plistText(values, "LSApplicationCategoryType"),
		plistText(values, "LSApplicationSecondaryCategoryType"),
	} {
		if value != "" {
			categories = append(categories, value)
		}
	}
	aliases := []string{outerName, bundleName, displayName, executableName, plistPath}
	installPath := outerPath
	const prebootApplications = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/"
	if suffix, ok := strings.CutPrefix(outerPath, prebootApplications); ok {
		installPath = "/Applications/" + suffix
	}
	return InstalledApplication{
		ID:          id,
		Name:        firstApplicationText(bundleName, outerName),
		DisplayName: displayName,
		Version:     version,
		Publisher:   plistText(values, "CFBundleVendorName", "CFBundleProviderName"),
		InstallPath: installPath,
		Executable:  executable,
		Source:      "macos_application",
		Scope:       scope,
		Description: plistText(values, "NSHumanReadableDescription", "CFBundleGetInfoString"),
		Categories:  categories,
		Aliases:     aliases,
	}
}
