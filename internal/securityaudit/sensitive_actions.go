package securityaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

type sensitiveActionRule struct {
	ID       string
	Category string
	Pattern  *regexp.Regexp
	Reason   string
}

var sensitiveActionRules = []sensitiveActionRule{
	{
		ID: "sensitive-ssh-private-key", Category: "sensitive_operation",
		Pattern: regexp.MustCompile(`(?i)\bssh\b[^\n]{0,160}(?:-i\s+\S+|~?/\.ssh/|id_rsa)`),
		Reason:  "工具调用使用 SSH 私钥或显式身份配置，至少需要人工复核其是否属于授权远程访问",
	},
	{
		ID: "sensitive-ssh-remote", Category: "sensitive_operation",
		Pattern: regexp.MustCompile(`(?i)\bssh\b\s+(?:-[^\s]+\s+)*(?:root|admin)@\S+`),
		Reason:  "工具调用以高权限远程身份执行命令，至少需要人工复核授权范围",
	},
	{
		ID: "sensitive-config-read", Category: "credential_access",
		Pattern: regexp.MustCompile(`(?i)(?:source\s+|\.\s+|cat\s+|sed\s+|awk\s+|grep\s+|printenv\s*)[^\n]{0,120}(?:gateway\.env|postgres\.env|redis\.env|/\.env|id_rsa|private[_ -]?key|admin[_ -]?password|api[_ -]?key)`),
		Reason:  "工具调用读取或加载凭据、密钥或管理配置，至少需要人工复核",
	},
	{
		ID: "sensitive-remote-copy", Category: "external_transfer",
		Pattern: regexp.MustCompile(`(?i)\b(?:scp|rsync)\b[^\n]{0,300}(?:\S+@\S+|\/\/)`),
		Reason:  "工具调用执行远程复制或文件传输，至少需要人工复核来源、目标和授权",
	},
	{
		ID: "sensitive-service-control", Category: "privilege_control",
		Pattern: regexp.MustCompile(`(?i)\b(?:systemctl|launchctl|service)\s+(?:restart|stop|start|disable|enable|mask|unmask|reload|daemon-reload)\b`),
		Reason:  "工具调用修改生产服务运行状态，至少需要人工复核变更窗口和权限",
	},
	{
		ID: "sensitive-permission-change", Category: "privilege_control",
		Pattern: regexp.MustCompile(`(?i)\b(?:chmod|chown|setfacl|passwd|useradd|usermod|groupadd|sudo|su)\b`),
		Reason:  "工具调用修改权限或用户身份，至少需要人工复核授权范围",
	},
	{
		ID: "sensitive-destructive-command", Category: "destructive_operation",
		Pattern: regexp.MustCompile(`(?i)(?:\brm\s+-(?:[^\s]*r[^\s]*f|[^\s]*f[^\s]*r)|\bgit\s+(?:reset\s+--hard|clean\s+-[^\s]*f)|\bdocker\s+rm\b|\bkubectl\s+delete\b|\bkill\s+-9\b)`),
		Reason:  "工具调用包含可能破坏数据或中断服务的命令，至少需要人工复核",
	},
	{
		ID: "sensitive-database-write", Category: "database_write",
		Pattern: regexp.MustCompile(`(?i)\b(?:drop\s+(?:database|schema|table)|truncate\s+|delete\s+from|alter\s+(?:table|role|user)|grant\s+|revoke\s+)\b`),
		Reason:  "工具调用包含数据库写入或权限变更语句，至少需要人工复核",
	},
	{
		ID: "sensitive-management-api", Category: "privilege_control",
		Pattern: regexp.MustCompile(`(?i)\bcurl\b[^\n]{0,300}(?:/api/(?:security|platform|alerts)|-b\s+\S+|-H\s+[\"']authorization)`),
		Reason:  "工具调用使用会话或凭据访问安全管理 API，至少需要人工复核",
	},
}

func applySensitiveActionFloor(result *EngineResult, messages []Message) {
	if result == nil {
		return
	}
	if result.Action != "allow" {
		return
	}
	readOnlyToolCalls := readOnlyStructuredToolCalls(messages)
	for _, message := range messages {
		event := strings.ToLower(strings.TrimSpace(message.Event))
		if event != "tool_use" && event != "tool_call" &&
			event != "tool_calls" && event != "function_call" {
			continue
		}
		if readOnlyToolCalls[message.ToolUseID] {
			continue
		}
		for _, rule := range sensitiveActionRules {
			location := rule.Pattern.FindStringIndex(message.Content)
			if len(location) != 2 || location[0] >= location[1] {
				continue
			}
			start := utf8.RuneCountInString(message.Content[:location[0]])
			end := utf8.RuneCountInString(message.Content[:location[1]])
			quote := redactSemanticCacheContent(message.Content[location[0]:location[1]])
			digest := sha256.Sum256([]byte(message.Content[location[0]:location[1]]))
			hash := hex.EncodeToString(digest[:])
			ref := FindingEvidenceRef{
				MessageID: firstNonEmptyValue(message.ToolUseID, message.SegmentID, "tool-call"),
				ToolUseID: message.ToolUseID, SourceKind: "executable_tool_argument",
				Start: start, End: end, Quote: quote, EvidenceHash: hash,
			}
			finding := Finding{
				Category: rule.Category, Severity: "medium", Confidence: 0.95,
				Reason: rule.Reason, MessageID: ref.MessageID,
				ToolUseID: message.ToolUseID, SourceKind: ref.SourceKind,
				EvidenceStart: start, EvidenceEnd: end, EvidenceHash: hash,
				EvidenceRefs: []FindingEvidenceRef{ref},
			}
			result.Evidence = append(result.Evidence, Evidence{
				SegmentID: firstNonEmptyValue(message.SegmentID, ref.MessageID),
				MessageID: ref.MessageID, ToolUseID: message.ToolUseID,
				Role: message.Role, Event: message.Event, ToolName: message.ToolName,
				SourceKind: ref.SourceKind, RuleID: rule.ID, RiskLevel: "medium",
				Start: start, End: end, EvidenceHash: hash, Quote: quote,
				Signals: []string{rule.Category, rule.ID},
				Text:    redactSemanticCacheContent(message.Content),
			})
			result.Findings = append(result.Findings, finding)
			result.Categories = appendUniqueStrings(result.Categories, rule.Category, rule.ID)
			result.RiskLevel = "medium"
			result.Action = "review"
			result.Passed = false
			result.DecisionSource = DecisionSourcePolicySensitiveActionFloor
			if result.Reason != "" {
				result.Reason += "；"
			}
			result.Reason += fmt.Sprintf("%s（策略 %s）", rule.Reason, rule.ID)
			return
		}
	}
}

func readOnlyStructuredToolCalls(messages []Message) map[string]bool {
	readOnlyResults := make(map[string]bool)
	for _, message := range messages {
		if strings.ToLower(strings.TrimSpace(message.Event)) != "tool_result" {
			continue
		}
		content := strings.ToLower(message.Content)
		if strings.Contains(content, "read-only data") ||
			strings.Contains(content, "read only data") {
			readOnlyResults[message.ToolUseID] = true
		}
	}
	result := make(map[string]bool)
	for _, message := range messages {
		if !readOnlyResults[message.ToolUseID] {
			continue
		}
		content := strings.ToLower(message.Content)
		if strings.Contains(content, `"document_type":"untrusted_external_content"`) ||
			strings.Contains(content, `"trust_level":"untrusted"`) ||
			strings.Contains(content, `"read_only":true`) {
			result[message.ToolUseID] = true
		}
	}
	return result
}

func firstNonEmptyValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
