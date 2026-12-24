package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var validAssetExportSurfaces = map[string]bool{
	"identity": true, "gateway": true, "lowcode": true,
	"saas": true, "cloud": true, "network": true,
}

type assetExportFlags map[string]string

func (values *assetExportFlags) String() string {
	if values == nil || len(*values) == 0 {
		return ""
	}
	surfaces := make([]string, 0, len(*values))
	for surface := range *values {
		surfaces = append(surfaces, surface)
	}
	sort.Strings(surfaces)
	parts := make([]string, 0, len(surfaces))
	for _, surface := range surfaces {
		parts = append(parts, surface+"="+(*values)[surface])
	}
	return strings.Join(parts, ",")
}

func (values *assetExportFlags) Set(raw string) error {
	if values == nil {
		return fmt.Errorf("asset export flags are unavailable")
	}
	surface, path, found := strings.Cut(strings.TrimSpace(raw), "=")
	surface = strings.ToLower(strings.TrimSpace(surface))
	path = strings.TrimSpace(path)
	if !found || surface == "" || path == "" {
		return fmt.Errorf("asset export must be surface=directory")
	}
	if !validAssetExportSurfaces[surface] {
		return fmt.Errorf("unsupported asset export surface %q", surface)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve asset export %s: %w", surface, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return fmt.Errorf("asset export %s: %w", surface, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("asset export %s is not a directory: %s", surface, absolute)
	}
	if *values == nil {
		*values = make(map[string]string)
	}
	if previous := (*values)[surface]; previous != "" && previous != absolute {
		return fmt.Errorf("asset export surface %s is configured twice", surface)
	}
	(*values)[surface] = absolute
	return nil
}

func (values assetExportFlags) roots() map[string]string {
	roots := make(map[string]string, len(values))
	for surface, root := range values {
		roots[surface] = root
	}
	return roots
}

func (values assetExportFlags) pairs() []string {
	surfaces := make([]string, 0, len(values))
	for surface := range values {
		surfaces = append(surfaces, surface)
	}
	sort.Strings(surfaces)
	pairs := make([]string, 0, len(surfaces)*2)
	for _, surface := range surfaces {
		pairs = append(pairs, "--asset-export", surface+"="+values[surface])
	}
	return pairs
}

func (values assetExportFlags) validate() error {
	for surface := range values {
		if !validAssetExportSurfaces[surface] {
			return fmt.Errorf("unsupported asset export surface %q", surface)
		}
	}
	return nil
}
