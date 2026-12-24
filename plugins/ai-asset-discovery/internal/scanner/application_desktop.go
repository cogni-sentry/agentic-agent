package scanner

import (
	"bufio"
	"bytes"
	"path/filepath"
	"strings"
)

// installedApplicationFromDesktopEntry parses one Freedesktop desktop file.
// The parser is platform-independent so Linux metadata handling is tested on
// every build host.
func installedApplicationFromDesktopEntry(
	path string,
	scope string,
	data []byte,
) (InstalledApplication, bool) {
	values := make(map[string]string)
	aliases := make([]string, 0, 4)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 256<<10)
	inEntry := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inEntry = line == "[Desktop Entry]"
			continue
		}
		if !inEntry {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(key, "Name[") {
			if value != "" {
				aliases = append(aliases, value)
			}
			continue
		}
		values[key] = value
	}
	if values["Type"] != "" && values["Type"] != "Application" {
		return InstalledApplication{}, false
	}
	if strings.EqualFold(values["Hidden"], "true") || strings.EqualFold(values["NoDisplay"], "true") {
		return InstalledApplication{}, false
	}
	name := firstApplicationText(values["Name"], values["StartupWMClass"])
	if name == "" {
		return InstalledApplication{}, false
	}
	executable := desktopEntryExecutable(values["Exec"])
	installPath := ""
	if filepath.IsAbs(executable) {
		installPath = executable
	}
	id := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	aliases = append(aliases, name, values["GenericName"], values["StartupWMClass"])
	if executable != "" {
		aliases = append(aliases, filepath.Base(executable))
	}
	categories := make([]string, 0)
	for _, category := range strings.Split(values["Categories"], ";") {
		if category = strings.TrimSpace(category); category != "" {
			categories = append(categories, category)
		}
	}
	return InstalledApplication{
		ID:          id,
		Name:        name,
		DisplayName: name,
		Version:     firstApplicationText(values["X-Flatpak-Version"], values["X-AppImage-Version"]),
		InstallPath: installPath,
		Executable:  executable,
		Source:      "linux_desktop_entry",
		Scope:       scope,
		Description: values["Comment"],
		Categories:  categories,
		Aliases:     aliases,
	}, true
}

func desktopEntryExecutable(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	var token strings.Builder
	quoted := byte(0)
	for i := 0; i < len(command); i++ {
		character := command[i]
		if quoted != 0 {
			if character == quoted {
				quoted = 0
				continue
			}
			if character == '\\' && i+1 < len(command) {
				i++
				token.WriteByte(command[i])
				continue
			}
			token.WriteByte(character)
			continue
		}
		if character == '"' || character == '\'' {
			quoted = character
			continue
		}
		if character == ' ' || character == '\t' {
			break
		}
		token.WriteByte(character)
	}
	return strings.TrimSpace(token.String())
}
