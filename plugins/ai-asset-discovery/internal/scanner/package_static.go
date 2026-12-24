package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ai-asset-discovery/internal/model"
)

const (
	maxStaticMetadataFileBytes = 256 << 10 // 256 KiB per package.json / METADATA
	maxStaticCargoIndexBytes   = 1 << 20   // 1 MiB for .crates.toml / .crates2.json
	maxStaticNPMItems          = 4096      // per-ecosystem npm package.json budget
	maxStaticPythonItems       = 4096      // per-ecosystem python dist-info/egg-info budget
	maxStaticDirEntriesPerRoot = 16384     // cap raw directory listing per root against entry bombs
	maxStaticGlobMatches       = 256       // cap expanded roots per ecosystem
)

type staticScanResult struct {
	packages map[string][]pkgInfo
	issues   []model.ScanIssue
}

type staticHomeBounds struct {
	raw      string
	resolved string
}

func newStaticHomeBounds(homeDir string) (staticHomeBounds, bool) {
	homeDir = strings.TrimSpace(homeDir)
	if homeDir == "" {
		return staticHomeBounds{}, false
	}
	abs, err := filepath.Abs(homeDir)
	if err != nil {
		return staticHomeBounds{}, false
	}
	abs = filepath.Clean(abs)
	resolved := abs
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = filepath.Clean(r)
	}
	return staticHomeBounds{raw: abs, resolved: resolved}, true
}

func (b staticHomeBounds) resolveInside(path string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", false
	}
	resolved = filepath.Clean(resolved)
	if pathWithinDirectory(resolved, b.raw) || pathWithinDirectory(resolved, b.resolved) {
		return resolved, true
	}
	return "", false
}

type staticScanBudget struct {
	ctx       context.Context
	remaining int
	truncated bool
}

func newStaticScanBudget(ctx context.Context, limit int) *staticScanBudget {
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = maxStaticNPMItems
	}
	return &staticScanBudget{ctx: ctx, remaining: limit}
}

func (b *staticScanBudget) take() bool {
	if b.ctx.Err() != nil {
		b.truncated = true
		return false
	}
	if b.remaining <= 0 {
		b.truncated = true
		return false
	}
	b.remaining--
	return true
}

func (b *staticScanBudget) markTruncated() {
	b.truncated = true
}

func (b *staticScanBudget) issue(ecosystem string) (model.ScanIssue, bool) {
	if !b.truncated {
		return model.ScanIssue{}, false
	}
	reason := "static user package metadata scan reached entry budget"
	if err := b.ctx.Err(); err != nil {
		reason = "static user package metadata scan cancelled: " + err.Error()
	}
	return model.ScanIssue{
		Surface: "package_metadata",
		Path:    ecosystem,
		Status:  "truncated",
		Reason:  reason,
	}, true
}

// scanStaticUserPackages inventories user-installed npm, Python, and Cargo
// packages strictly via read-only metadata files under homeDir without
// executing any user-space binaries or package managers. Each ecosystem uses
// an independent budget so large or adversarial directories in one ecosystem
// cannot starve another, and any truncation is surfaced via Coverage issues.
func scanStaticUserPackages(ctx context.Context, homeDir string) staticScanResult {
	bounds, ok := newStaticHomeBounds(homeDir)
	if !ok {
		return staticScanResult{}
	}
	res := staticScanResult{
		packages: make(map[string][]pkgInfo, 4),
	}

	npmBudget := newStaticScanBudget(ctx, maxStaticNPMItems)
	if npmPkgs := scanStaticNPMPackages(bounds, npmBudget); len(npmPkgs) > 0 {
		res.packages["npm"] = npmPkgs
	}
	if issue, ok := npmBudget.issue("npm"); ok {
		res.issues = append(res.issues, issue)
	}

	pyBudget := newStaticScanBudget(ctx, maxStaticPythonItems)
	if pyPkgs := scanStaticPythonPackages(bounds, pyBudget); len(pyPkgs) > 0 {
		res.packages["pip"] = pyPkgs
		// Independent copy so pip and pip3 never alias the same backing array.
		res.packages["pip3"] = append([]pkgInfo(nil), pyPkgs...)
	}
	if issue, ok := pyBudget.issue("pip"); ok {
		res.issues = append(res.issues, issue)
	}

	cargoBudget := newStaticScanBudget(ctx, 4)
	if cargoPkgs := scanStaticCargoPackages(bounds, cargoBudget); len(cargoPkgs) > 0 {
		res.packages["cargo"] = cargoPkgs
	}
	if issue, ok := cargoBudget.issue("cargo"); ok {
		res.issues = append(res.issues, issue)
	}

	return res
}

// scanStaticPackagesForManager scans only the requested ecosystem for single-manager
// fallback paths so uncached lookups do not walk unrelated package ecosystems.
func scanStaticPackagesForManager(ctx context.Context, homeDir, manager string) []pkgInfo {
	bounds, ok := newStaticHomeBounds(homeDir)
	if !ok {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm":
		return scanStaticNPMPackages(bounds, newStaticScanBudget(ctx, maxStaticNPMItems))
	case "pip", "pip3":
		return scanStaticPythonPackages(bounds, newStaticScanBudget(ctx, maxStaticPythonItems))
	case "cargo":
		return scanStaticCargoPackages(bounds, newStaticScanBudget(ctx, 4))
	default:
		return nil
	}
}

func scanStaticNPMPackages(bounds staticHomeBounds, budget *staticScanBudget) []pkgInfo {
	patterns := [][]string{
		{"AppData", "Roaming", "npm", "node_modules"},
		{"AppData", "Local", "pnpm", "global", "*", "node_modules"},
		{".npm-global", "lib", "node_modules"},
		{".npm", "lib", "node_modules"},
		{".local", "lib", "node_modules"},
		{".local", "share", "pnpm", "global", "*", "node_modules"},
		{"Library", "pnpm", "global", "*", "node_modules"},
		{".bun", "install", "global", "node_modules"},
		{".volta", "tools", "image", "packages", "*", "lib", "node_modules"},
		{".volta", "tools", "image", "packages", "*", "node_modules"},
		{".nvm", "versions", "node", "*", "lib", "node_modules"},
		{".fnm", "node-versions", "*", "installation", "lib", "node_modules"},
	}
	roots := expandRelativeDirPatterns(bounds, patterns, budget)
	var pkgs []pkgInfo
	seen := make(map[string]bool)
	for _, root := range roots {
		if budget.ctx.Err() != nil {
			budget.markTruncated()
			return pkgs
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		if len(entries) > maxStaticDirEntriesPerRoot {
			entries = entries[:maxStaticDirEntriesPerRoot]
			budget.markTruncated()
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(root, name)
			if strings.HasPrefix(name, "@") {
				resolvedScope, ok := bounds.resolveInside(full)
				if !ok {
					continue
				}
				scopedEntries, err := os.ReadDir(resolvedScope)
				if err != nil {
					continue
				}
				if len(scopedEntries) > maxStaticDirEntriesPerRoot {
					scopedEntries = scopedEntries[:maxStaticDirEntriesPerRoot]
					budget.markTruncated()
				}
				for _, scoped := range scopedEntries {
					if strings.HasPrefix(scoped.Name(), ".") {
						continue
					}
					if !budget.take() {
						return pkgs
					}
					if pkg, ok := readNPMPackageJSON(filepath.Join(resolvedScope, scoped.Name(), "package.json"), bounds); ok {
						pkgs = appendUniquePkg(pkgs, seen, pkg)
					}
				}
				continue
			}
			if !budget.take() {
				return pkgs
			}
			if pkg, ok := readNPMPackageJSON(filepath.Join(full, "package.json"), bounds); ok {
				pkgs = appendUniquePkg(pkgs, seen, pkg)
			}
		}
	}
	return pkgs
}

func readNPMPackageJSON(path string, bounds staticHomeBounds) (pkgInfo, bool) {
	data, err := readFileWithinHome(path, bounds, maxStaticMetadataFileBytes)
	if err != nil || len(data) == 0 {
		return pkgInfo{}, false
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return pkgInfo{}, false
	}
	manifest.Name = strings.TrimSpace(manifest.Name)
	manifest.Version = strings.TrimSpace(manifest.Version)
	if manifest.Name == "" {
		return pkgInfo{}, false
	}
	return pkgInfo{Name: manifest.Name, Version: manifest.Version}, true
}

func scanStaticPythonPackages(bounds staticHomeBounds, budget *staticScanBudget) []pkgInfo {
	patterns := [][]string{
		{".local", "lib", "python*", "site-packages"},
		{"Library", "Python", "*", "lib", "python", "site-packages"},
		{"AppData", "Roaming", "Python", "Python*", "site-packages"},
		{"AppData", "Local", "Programs", "Python", "Python*", "Lib", "site-packages"},
		{"AppData", "Roaming", "uv", "tools", "*", "Lib", "site-packages"},
		{"miniconda3", "lib", "python*", "site-packages"},
		{"miniconda3", "Lib", "site-packages"},
		{"miniconda3", "envs", "*", "lib", "python*", "site-packages"},
		{"miniconda3", "envs", "*", "Lib", "site-packages"},
		{"anaconda3", "lib", "python*", "site-packages"},
		{"anaconda3", "Lib", "site-packages"},
		{"anaconda3", "envs", "*", "lib", "python*", "site-packages"},
		{"anaconda3", "envs", "*", "Lib", "site-packages"},
		{".local", "share", "uv", "tools", "*", "lib", "python*", "site-packages"},
		{".local", "pipx", "venvs", "*", "lib", "python*", "site-packages"},
		{".pyenv", "versions", "*", "lib", "python*", "site-packages"},
	}
	roots := expandRelativeDirPatterns(bounds, patterns, budget)
	var pkgs []pkgInfo
	seen := make(map[string]bool)
	for _, root := range roots {
		if budget.ctx.Err() != nil {
			budget.markTruncated()
			return pkgs
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		if len(entries) > maxStaticDirEntriesPerRoot {
			entries = entries[:maxStaticDirEntriesPerRoot]
			budget.markTruncated()
		}
		for _, entry := range entries {
			name := entry.Name()
			isDistInfo := strings.HasSuffix(name, ".dist-info")
			isEggInfo := strings.HasSuffix(name, ".egg-info")
			if !isDistInfo && !isEggInfo {
				continue
			}
			if !budget.take() {
				return pkgs
			}
			// Resolve entry within homeDir and Stat the target so symlinked
			// .dist-info/.egg-info directories are handled accurately without
			// escaping the user's home boundary.
			resolvedEntry, ok := bounds.resolveInside(filepath.Join(root, name))
			if !ok {
				continue
			}
			info, err := os.Stat(resolvedEntry)
			if err != nil {
				continue
			}
			var metaPath string
			switch {
			case isDistInfo && info.IsDir():
				metaPath = filepath.Join(resolvedEntry, "METADATA")
			case isEggInfo && info.IsDir():
				metaPath = filepath.Join(resolvedEntry, "PKG-INFO")
			case isEggInfo && info.Mode().IsRegular():
				metaPath = resolvedEntry
			default:
				continue
			}
			if pkg, ok := readPythonMetadata(metaPath, bounds); ok {
				pkgs = appendUniquePkg(pkgs, seen, pkg)
			}
		}
	}
	return pkgs
}

func readPythonMetadata(path string, bounds staticHomeBounds) (pkgInfo, bool) {
	data, err := readFileWithinHome(path, bounds, maxStaticMetadataFileBytes)
	if err != nil || len(data) == 0 {
		return pkgInfo{}, false
	}
	var name, version string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 0, 64<<10), maxStaticMetadataFileBytes)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			// RFC822 metadata headers end at the first blank line.
			break
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "name":
			if name == "" {
				name = strings.TrimSpace(val)
			}
		case "version":
			if version == "" {
				version = strings.TrimSpace(val)
			}
		}
		if name != "" && version != "" {
			break
		}
	}
	if name == "" {
		return pkgInfo{}, false
	}
	return pkgInfo{Name: name, Version: version}, true
}

func scanStaticCargoPackages(bounds staticHomeBounds, budget *staticScanBudget) []pkgInfo {
	if !budget.take() {
		return nil
	}
	homeDir := bounds.raw
	var pkgs []pkgInfo
	seen := make(map[string]bool)

	cratesJSON := filepath.Join(homeDir, ".cargo", ".crates2.json")
	if data, err := readFileWithinHome(cratesJSON, bounds, maxStaticCargoIndexBytes); err == nil && len(data) > 0 {
		var parsed struct {
			Installs map[string]json.RawMessage `json:"installs"`
		}
		if json.Unmarshal(data, &parsed) == nil {
			for key := range parsed.Installs {
				if pkg, ok := parseCargoCrateKey(key); ok {
					pkgs = appendUniquePkg(pkgs, seen, pkg)
				}
			}
		}
	}

	if !budget.take() {
		return pkgs
	}
	cratesTOML := filepath.Join(homeDir, ".cargo", ".crates.toml")
	if data, err := readFileWithinHome(cratesTOML, bounds, maxStaticCargoIndexBytes); err == nil && len(data) > 0 {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		scanner.Buffer(make([]byte, 0, 64<<10), maxStaticCargoIndexBytes)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(line, `"`) {
				continue
			}
			endQuote := strings.Index(line[1:], `"`)
			if endQuote <= 0 {
				continue
			}
			key := line[1 : 1+endQuote]
			if pkg, ok := parseCargoCrateKey(key); ok {
				pkgs = appendUniquePkg(pkgs, seen, pkg)
			}
		}
	}
	return pkgs
}

func parseCargoCrateKey(key string) (pkgInfo, bool) {
	// Format: "<name> <version> (<source>)"
	fields := strings.Fields(strings.TrimSpace(key))
	if len(fields) < 2 {
		return pkgInfo{}, false
	}
	return pkgInfo{Name: fields[0], Version: fields[1]}, true
}

// expandRelativeDirPatterns walks segment-by-segment from bounds.raw without
// passing homeDir into filepath.Glob (preventing glob metacharacters in homeDir
// from breaking resolution) and enforces match caps and home containment at
// every intermediate segment so user symlinks cannot induce out-of-home reads.
func expandRelativeDirPatterns(bounds staticHomeBounds, patterns [][]string, budget *staticScanBudget) []string {
	seen := make(map[string]bool)
	var dirs []string
	for _, segments := range patterns {
		if budget.ctx.Err() != nil {
			budget.markTruncated()
			break
		}
		current := []string{bounds.resolved}
		for _, seg := range segments {
			if budget.ctx.Err() != nil {
				budget.markTruncated()
				return dirs
			}
			current = expandPatternSegment(bounds, current, seg, budget)
			if len(current) == 0 {
				break
			}
		}
		for _, resolved := range current {
			if len(dirs) >= maxStaticGlobMatches {
				budget.markTruncated()
				return dirs
			}
			if seen[resolved] {
				continue
			}
			seen[resolved] = true
			dirs = append(dirs, resolved)
		}
	}
	return dirs
}

func expandPatternSegment(bounds staticHomeBounds, current []string, seg string, budget *staticScanBudget) []string {
	var next []string
	seenNext := make(map[string]bool)
	hasWildcard := strings.ContainsAny(seg, "*?[")
	appendIfDirInside := func(candidate string) bool {
		resolved, ok := bounds.resolveInside(candidate)
		if !ok || seenNext[resolved] {
			return false
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return false
		}
		seenNext[resolved] = true
		next = append(next, resolved)
		if len(next) >= maxStaticGlobMatches {
			budget.markTruncated()
			return true
		}
		return false
	}

	for _, base := range current {
		if !hasWildcard {
			if appendIfDirInside(filepath.Join(base, seg)) {
				return next
			}
			continue
		}
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		if len(entries) > maxStaticDirEntriesPerRoot {
			entries = entries[:maxStaticDirEntriesPerRoot]
			budget.markTruncated()
		}
		for _, entry := range entries {
			if budget.ctx.Err() != nil {
				budget.markTruncated()
				return next
			}
			matched, matchErr := filepath.Match(seg, entry.Name())
			if matchErr != nil || !matched {
				continue
			}
			if appendIfDirInside(filepath.Join(base, entry.Name())) {
				return next
			}
		}
	}
	return next
}

func readFileWithinHome(path string, bounds staticHomeBounds, maxBytes int64) ([]byte, error) {
	resolved, ok := bounds.resolveInside(path)
	if !ok {
		return nil, os.ErrPermission
	}
	f, err := openRegularFileNonBlocking(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func appendUniquePkg(pkgs []pkgInfo, seen map[string]bool, pkg pkgInfo) []pkgInfo {
	key := strings.ToLower(pkg.Name) + "@" + pkg.Version
	if seen[key] {
		return pkgs
	}
	seen[key] = true
	return append(pkgs, pkg)
}

func mergePackageLists(primary, secondary []pkgInfo) []pkgInfo {
	if len(secondary) == 0 {
		return primary
	}
	if len(primary) == 0 {
		return append([]pkgInfo(nil), secondary...)
	}
	seen := make(map[string]bool, len(primary)+len(secondary))
	out := make([]pkgInfo, 0, len(primary)+len(secondary))
	for _, pkg := range primary {
		out = appendUniquePkg(out, seen, pkg)
	}
	for _, pkg := range secondary {
		out = appendUniquePkg(out, seen, pkg)
	}
	return out
}
