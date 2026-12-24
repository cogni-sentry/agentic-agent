package ui

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"agentic-agent/internal/telemetry"
)

const (
	maxSkillPreviewFileBytes = 512 << 10
)

// hydrateLocalSkillPreview reads a previously discovered Skill from disk only
// when an operator explicitly opens its preview. Inventory synchronization
// remains metadata-only, and the request can never supply a path of its own.
func hydrateLocalSkillPreview(skill telemetry.SkillSummary, requestedFile string) (telemetry.SkillSummary, string) {
	rootPath := filepath.Dir(strings.TrimSpace(skill.FilePath))
	if rootPath == "." || rootPath == "" {
		return skill, ""
	}
	root, err := filepath.EvalSymlinks(rootPath)
	if err != nil || !filepath.IsAbs(root) {
		return skill, ""
	}
	mainName := filepath.Base(skill.FilePath)
	discovered := listLocalSkillFiles(root)
	if len(discovered) == 0 {
		discovered = append([]telemetry.AssetSkillFile(nil), skill.Files...)
	}
	selected := strings.TrimSpace(filepath.ToSlash(requestedFile))
	if selected == "" {
		selected = filepath.ToSlash(mainName)
	}
	if !containsSkillFile(discovered, selected) {
		selected = filepath.ToSlash(mainName)
		if !containsSkillFile(discovered, selected) && len(discovered) > 0 {
			selected = discovered[0].Path
		}
	}
	remaining := int64(maxSkillPreviewFileBytes)
	for index := range discovered {
		if discovered[index].Path != selected {
			continue
		}
		file, ok := readLocalSkillFile(root, selected, &remaining)
		if !ok {
			file = discovered[index]
			file.ContentLoaded = false
			file.UnavailableReason = "文件路径不在 Skill 目录内或已不可访问"
		}
		discovered[index] = file
		if file.ContentLoaded {
			skill.Content = file.Content
		}
		break
	}
	skill.Files = discovered
	return skill, selected
}

func listLocalSkillFiles(root string) []telemetry.AssetSkillFile {
	files := make([]telemetry.AssetSkillFile, 0, 16)
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil
		}
		info, infoErr := entry.Info()
		size := int64(0)
		if infoErr == nil {
			size = info.Size()
		}
		files = append(files, telemetry.AssetSkillFile{
			Path: filepath.ToSlash(relative),
			Size: size,
		})
		return nil
	})
	sort.SliceStable(files, func(left, right int) bool {
		leftMain := strings.EqualFold(filepath.Base(files[left].Path), "SKILL.md")
		rightMain := strings.EqualFold(filepath.Base(files[right].Path), "SKILL.md")
		if leftMain != rightMain {
			return leftMain
		}
		return strings.ToLower(files[left].Path) < strings.ToLower(files[right].Path)
	})
	return files
}

func containsSkillFile(files []telemetry.AssetSkillFile, selected string) bool {
	for _, file := range files {
		if file.Path == selected {
			return true
		}
	}
	return false
}

func readLocalSkillFile(root, relative string, remaining *int64) (telemetry.AssetSkillFile, bool) {
	relative = filepath.Clean(filepath.FromSlash(strings.TrimSpace(relative)))
	if relative == "." || relative == ".." || filepath.IsAbs(relative) ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return telemetry.AssetSkillFile{Path: filepath.ToSlash(relative)}, false
	}
	candidate := filepath.Join(root, relative)
	info, err := os.Lstat(candidate)
	if err != nil {
		return telemetry.AssetSkillFile{Path: filepath.ToSlash(relative)}, false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return telemetry.AssetSkillFile{Path: filepath.ToSlash(relative), Size: info.Size()}, false
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return telemetry.AssetSkillFile{Path: filepath.ToSlash(relative), Size: info.Size()}, false
	}
	inside, err := filepath.Rel(root, resolved)
	if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) ||
		!info.Mode().IsRegular() {
		return telemetry.AssetSkillFile{Path: filepath.ToSlash(relative), Size: info.Size()}, false
	}
	file := telemetry.AssetSkillFile{Path: filepath.ToSlash(relative), Size: info.Size()}
	if info.Size() > maxSkillPreviewFileBytes {
		file.Truncated = true
		file.UnavailableReason = "文件超过 512 KiB 预览上限"
		return file, true
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		file.UnavailableReason = "文件读取失败"
		return file, true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		file.UnavailableReason = "二进制文件不提供文本预览"
		return file, true
	}
	if int64(len(data)) > *remaining {
		data = data[:*remaining]
		file.Truncated = true
		file.UnavailableReason = "内容超过预览总额度"
	}
	*remaining -= int64(len(data))
	file.Content = string(data)
	file.ContentLoaded = true
	return file, true
}
