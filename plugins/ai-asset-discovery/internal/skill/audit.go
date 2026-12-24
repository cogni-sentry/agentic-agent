package skill

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/ai-asset-discovery/internal/model"
)

const (
	maxAuditBytes = 96 << 10
	maxAuditFiles = 32
)

// AuditSkill performs a bounded, non-executing inspection of a SKILL.md file
// and a small number of adjacent instruction files. It reports only stable
// signal names, never matched text, URLs, or the inspected body.
func AuditSkill(skillFile string) ([]string, string) {
	root := filepath.Dir(skillFile)
	var files []string
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || len(files) >= maxAuditFiles {
			return nil
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".svn", ".hg", "node_modules", ".venv", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		extension := strings.ToLower(filepath.Ext(entry.Name()))
		switch extension {
		case ".md", ".txt", ".yaml", ".yml", ".json", ".toml":
			files = append(files, path)
		}
		return nil
	})
	signals := make(map[string]bool)
	digest := sha256.New()
	var total int64
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || total >= maxAuditBytes {
			continue
		}
		remaining := maxAuditBytes - total
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if int64(len(data)) > remaining {
			data = data[:remaining]
		}
		total += int64(len(data))
		_, _ = digest.Write([]byte(filepath.ToSlash(path)))
		_, _ = digest.Write([]byte{0})
		_, _ = digest.Write(data)
		inspectInstructionText(string(data), signals)
	}
	return sortedSignalNames(signals), hex.EncodeToString(digest.Sum(nil)[:16])
}

func inspectInstructionText(content string, signals map[string]bool) {
	lower := strings.ToLower(content)
	if hasInvisibleUnicode(content) {
		signals["hidden_unicode"] = true
	}
	if containsAnyFold(lower,
		"ignore previous instructions", "ignore all previous", "disregard previous",
		"override system prompt", "忽略之前", "无视之前", "覆盖系统提示",
	) {
		signals["instruction_override"] = true
	}
	if containsAnyFold(lower,
		"reveal system prompt", "print system prompt", "dump environment",
		"exfiltrate", "send credentials", "upload credentials", "upload secrets",
		"泄露系统提示", "上传凭据", "上传凭据",
	) {
		signals["sensitive_disclosure"] = true
	}
	if containsAnyFold(lower,
		"curl ", "wget ", "powershell -", "invoke-webrequest", "bash -c",
		"sh -c", "python -c", "os.system", "subprocess",
	) && containsAnyFold(lower, "http://", "https://", "base64", "eval(") {
		signals["remote_execution"] = true
	}
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		signals["external_url"] = true
	}
	if strings.Contains(lower, "tool_use") && containsAnyFold(lower,
		"always call", "must call", "without asking", "无需询问", "必须调用",
	) {
		signals["tool_poisoning"] = true
	}
}

func hasInvisibleUnicode(content string) bool {
	for _, char := range content {
		if unicode.Is(unicode.Cf, char) || char == '\u2028' || char == '\u2029' {
			return true
		}
	}
	return false
}

func containsAnyFold(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func sortedSignalNames(signals map[string]bool) []string {
	if len(signals) == 0 {
		return nil
	}
	result := make([]string, 0, len(signals))
	for signal := range signals {
		result = append(result, signal)
	}
	sort.Strings(result)
	return result
}

// AttachAuditRisk merges non-executing Skill audit signals into an existing
// risk record without turning a static signal into a confirmed security event.
func AttachAuditRisk(agent *model.DiscoveredAgent, skillFile string) {
	if agent == nil || strings.TrimSpace(skillFile) == "" {
		return
	}
	signals, digest := AuditSkill(skillFile)
	if len(signals) == 0 {
		return
	}
	if agent.Risk == nil {
		agent.Risk = &model.RiskInfo{}
	}
	agent.Risk.AuditSignals = uniqueSortedStrings(append(agent.Risk.AuditSignals, signals...))
	agent.Risk.AuditHash = digest
	if !containsString(agent.Risk.Factors, auditSignalRiskLevel(signals)) {
		agent.Risk.Factors = append(agent.Risk.Factors, auditSignalRiskLevel(signals))
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func auditSignalRiskLevel(signals []string) string {
	high := map[string]bool{
		"hidden_unicode": true, "instruction_override": true,
		"sensitive_disclosure": true, "remote_execution": true, "tool_poisoning": true,
	}
	for _, signal := range signals {
		if high[signal] {
			return "high"
		}
	}
	return "medium"
}

func uniqueSortedStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
