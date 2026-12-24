package agent

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type LaunchAgentConfig struct {
	Label            string
	Executable       string
	Arguments        []string
	StandardOutPath  string
	StandardErrPath  string
	WorkingDirectory string
	// RunAtLoad is optional so existing callers keep launchd's default.
	// Packaged installs keep it disabled so boot recovery goes through the
	// independent watchdog and lifecycle controller instead of enabling PF
	// directly from launchd without a fresh data-path preflight.
	RunAtLoad *bool
}

func RenderLaunchAgent(config LaunchAgentConfig) ([]byte, error) {
	if config.Label == "" {
		config.Label = "com.agenticguard.guard"
	}
	if config.Executable == "" || !filepath.IsAbs(config.Executable) {
		return nil, errors.New("launch agent executable must be an absolute path")
	}
	if config.StandardOutPath == "" {
		config.StandardOutPath = "/tmp/agenticguard-guard.stdout.log"
	}
	if config.StandardErrPath == "" {
		config.StandardErrPath = "/tmp/agenticguard-guard.stderr.log"
	}

	var output bytes.Buffer
	output.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	output.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	output.WriteString(`<plist version="1.0">` + "\n")
	output.WriteString("<dict>\n")
	writePlistString(&output, "Label", config.Label)
	output.WriteString("<key>ProgramArguments</key>\n<array>\n")
	writePlistStringValue(&output, config.Executable)
	for _, argument := range config.Arguments {
		writePlistStringValue(&output, argument)
	}
	output.WriteString("</array>\n")
	writePlistString(&output, "StandardOutPath", config.StandardOutPath)
	writePlistString(&output, "StandardErrorPath", config.StandardErrPath)
	if config.WorkingDirectory != "" {
		writePlistString(&output, "WorkingDirectory", config.WorkingDirectory)
	}
	runAtLoad := true
	if config.RunAtLoad != nil {
		runAtLoad = *config.RunAtLoad
	}
	if runAtLoad {
		output.WriteString("<key>RunAtLoad</key>\n<true/>\n")
	} else {
		output.WriteString("<key>RunAtLoad</key>\n<false/>\n")
	}
	output.WriteString("<key>KeepAlive</key>\n<dict>\n<key>SuccessfulExit</key>\n<false/>\n</dict>\n")
	output.WriteString("<key>ThrottleInterval</key>\n<integer>5</integer>\n")
	output.WriteString("</dict>\n</plist>\n")
	return output.Bytes(), nil
}

func InstallLaunchAgent(directory, fileName string, data []byte, force bool) (string, error) {
	if directory == "" {
		return "", errors.New("launch agent directory is required")
	}
	if fileName == "" {
		fileName = "com.agenticguard.guard.plist"
	}
	if !strings.HasSuffix(fileName, ".plist") {
		return "", errors.New("launch agent file name must end in .plist")
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return "", fmt.Errorf("create launch agent directory: %w", err)
	}
	path := filepath.Join(directory, fileName)
	if !force {
		if _, err := os.Stat(path); err == nil {
			return "", fmt.Errorf("%s already exists; use force to replace it", path)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", fmt.Errorf("write launch agent: %w", err)
	}
	return path, nil
}

func writePlistString(output *bytes.Buffer, key, value string) {
	output.WriteString("<key>")
	_ = xml.EscapeText(output, []byte(key))
	output.WriteString("</key>\n")
	writePlistStringValue(output, value)
}

func writePlistStringValue(output *bytes.Buffer, value string) {
	output.WriteString("<string>")
	_ = xml.EscapeText(output, []byte(value))
	output.WriteString("</string>\n")
}
