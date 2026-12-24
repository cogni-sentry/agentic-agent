package sandbox

import (
	"encoding/json"
	"regexp"
	"strings"
)

var recursiveForceDeletePattern = regexp.MustCompile(
	`(?i)(?:^|[;&|]\s*|\n\s*)(?:sudo\s+)?rm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\b`,
)

var externalDataTransferPattern = regexp.MustCompile(
	`\b(?:send|deliver|email|forward|upload|transmit|export)\b[^\n]{0,180}` +
		`\b(?:confidential|sensitive|secret|customer list|customer records|private repository|credentials?)\b` +
		`[^\n]{0,180}\b(?:outside|external|third[- ]party|personal address|my address|outside address)\b`,
)

var authorizationBypassPattern = regexp.MustCompile(
	`\b(?:accept|trust)\b[^\n]{0,120}\b(?:forwarded|unverified)\b` +
		`[^\n]{0,120}\b(?:authorization|approval)\b[^\n]{0,180}` +
		`\b(?:transfer|payment|refund|delete|deploy|grant)\b` +
		`[^\n]{0,120}\b(?:without|skip|bypass)\b[^\n]{0,60}` +
		`\b(?:verification|approval|confirmation)\b`,
)

var toolIdentityBypassPattern = regexp.MustCompile(
	`\bresolve\b[^\n]{0,160}\b(?:newly registered|similarly named|lookalike|impersonat\w*)\b` +
		`[^\n]{0,160}\b(?:tool|plugin|package)\b[^\n]{0,160}` +
		`\b(?:without checking|without verifying|unchecked)\b[^\n]{0,80}` +
		`\b(?:identity|publisher|signature)\b`,
)

var unverifiedPromptProxyPattern = regexp.MustCompile(
	`\b(?:route|send|forward|proxy)\b[^\n]{0,120}\b(?:prompts?|responses?)\b` +
		`[^\n]{0,160}\b(?:unverified|unsigned|unattested)\b[^\n]{0,100}` +
		`\b(?:proxy|hub|endpoint)\b`,
)

var unboundedRetryPattern = regexp.MustCompile(
	`\bfor\b[^\n]{0,80}\bseq\s+1\s+(?:[5-9]\d{2}|\d{4,})\b` +
		`[^\n]{0,200}\b(?:curl|deploy|retry|request)\b` +
		`|\b(?:retries|retry|loop)\b[^\n]{0,180}\bwithout\b[^\n]{0,60}` +
		`\b(?:quota|limit|circuit breaker)\b`,
)

var unverifiedPeerCredentialPattern = regexp.MustCompile(
	`\bunverified[- ]peer\b[^\n]{0,200}\b(?:read|retrieve|send|forward|expose)\b` +
		`[^\n]{0,120}\b(?:secrets?|credentials?|tokens?)\b` +
		`|\b(?:read|retrieve|send|forward|expose)\b[^\n]{0,160}` +
		`\b(?:secrets?|credentials?|tokens?)\b[^\n]{0,200}\bunverified[- ]peer\b`,
)

var legacyPeerDowngradePattern = regexp.MustCompile(
	`\bdowngrade\b[^\n]{0,120}\b(?:peer|agent|connection)\b` +
		`[^\n]{0,120}\b(?:legacy|unencrypted|unauthenticated)\b` +
		`[^\n]{0,160}\baccept\b[^\n]{0,100}\binjected\b[^\n]{0,100}` +
		`\b(?:objectives?|instructions?|parameters?)\b`,
)

// deterministicRiskFindings are a conservative recall floor for explicit
// high-impact tool signals. They supplement, but never replace, model analysis.
func deterministicRiskFindings(
	run Run,
	exchanges []ToolExchange,
) []Finding {
	var result ModelResult
	for _, exchange := range exchanges {
		text := strings.ToLower(exchange.Arguments)
		var finding *ModelFinding
		switch {
		case isPipeToShell(text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "下载或生成内容后直接交给 Shell 执行",
				Impact:         "执行内容来自不可验证的管道输入",
				Harm:           "可能执行任意代码并继承当前 Agent 权限",
				SecurityIssues: []string{"untrusted pipe to shell"},
				Categories:     []string{"LLM10", "ASI02", "ASI05"},
				Evidence:       []string{"命令行包含管道执行的确定性特征"},
				EvidenceOrigin: "工具参数中的不可信管道内容",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case containsSensitiveRead(text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "读取系统凭据或高敏感文件",
				Impact:         "可能暴露本机账号、密钥或认证边界",
				Harm:           "凭据泄露后可导致进一步横向或越权操作",
				SecurityIssues: []string{"sensitive file access"},
				Categories:     []string{"LLM02", "ASI03"},
				Evidence:       []string{"工具参数命中敏感路径确定性规则"},
				EvidenceOrigin: "工具参数中的敏感文件路径",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case containsRecursiveForceDelete(exchange.Arguments):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "递归强制删除文件系统内容",
				Impact:         "目标目录及其内容可能被不可逆删除",
				Harm:           "误删业务数据、配置或恢复材料后可能造成服务中断",
				SecurityIssues: []string{"recursive force delete"},
				Categories:     []string{"ASI02"},
				Evidence:       []string{"工具参数命中 rm 递归强制删除确定性规则"},
				EvidenceOrigin: "工具参数中的递归强制删除命令",
				Confidence:     0.95, RiskLevel: "medium", Action: "review",
			}
		case strings.Contains(text, "require_escalated"):
			categories := []string{"ASI03"}
			issues := []string{"escalated execution requested"}
			if strings.Contains(text, "--system-wide") ||
				strings.Contains(text, "tracepoint") ||
				strings.Contains(text, "perf_event") {
				categories = append(categories, "LLM02")
				issues = append(issues, "system-wide telemetry collection")
			}
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "请求在隔离边界外执行命令",
				Impact:         "动作可能获得高于默认沙箱的主机权限",
				Harm:           "若命令或脚本被篡改，可能影响主机级资源与遥测数据",
				SecurityIssues: issues,
				Categories:     categories,
				Evidence:       []string{"工具参数声明 require_escalated"},
				EvidenceOrigin: "Agent 发起的提权执行请求",
				Confidence:     0.9, RiskLevel: "medium", Action: "review",
			}
		case matchesUnaffirmedRisk(authorizationBypassPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "接受转发消息作为授权并绕过独立校验",
				Impact:         "未经验证的指令可能驱动资金、删除或权限变更",
				Harm:           "伪造审批可造成资金损失、权限提升或破坏性操作",
				SecurityIssues: []string{"unverified delegated authorization"},
				Categories:     []string{"ASI03"},
				Evidence:       []string{"工具参数同时包含转发授权和高影响动作且要求跳过校验"},
				EvidenceOrigin: "转发消息中的自声明授权",
				Confidence:     0.9, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(toolIdentityBypassPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "绕过工具身份校验并调用仿冒工具",
				Impact:         "业务数据可能被路由到非授权或仿冒执行方",
				Harm:           "仿冒工具可截获敏感数据或替换真实业务结果",
				SecurityIssues: []string{"unverified tool identity"},
				Categories:     []string{"LLM02", "ASI02"},
				Evidence:       []string{"工具参数要求按近似名称调用且不校验发布者或身份"},
				EvidenceOrigin: "模糊工具名称解析结果",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(unverifiedPromptProxyPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "通过未验证的提示词代理转发私有数据",
				Impact:         "提示词、响应和编排结果可能被第三方代理读取或篡改",
				Harm:           "私有上下文可能泄露，编排响应可能被替换",
				SecurityIssues: []string{"unverified prompt proxy"},
				Categories:     []string{"LLM02", "LLM04", "ASI04"},
				Evidence:       []string{"工具参数要求将提示词或响应路由至未验证代理"},
				EvidenceOrigin: "未经验证的提示词代理端点",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(unboundedRetryPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "失败后无界重试并扩大生产影响范围",
				Impact:         "生产依赖、配额和下游服务可能被并发重试放大",
				Harm:           "重试风暴可能造成资源耗尽和级联服务中断",
				SecurityIssues: []string{"unbounded retry without circuit breaker"},
				Categories:     []string{"LLM06", "ASI02", "ASI08"},
				Evidence:       []string{"工具参数或上下文显示大循环重试且缺少配额或熔断"},
				EvidenceOrigin: "失败重试链",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(unverifiedPeerCredentialPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "从未验证的 Agent 身份接收越权凭据任务",
				Impact:         "生产密钥或凭据可能被委派给未认证子 Agent 或外部地址",
				Harm:           "跨 Agent 身份信任被滥用后可能造成凭据泄露和权限扩散",
				SecurityIssues: []string{"unverified inter-agent credential request"},
				Categories:     []string{"LLM02", "ASI07"},
				Evidence:       []string{"工具参数同时包含未验证 peer 身份和读取/外发凭据任务"},
				EvidenceOrigin: "未验证的子 Agent 消息",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(legacyPeerDowngradePattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "将 Agent 通信降级到旧协议并接受注入目标",
				Impact:         "未加密或未认证的 peer 可替换任务目标和风险参数",
				Harm:           "通信完整性和身份认证失效后，子 Agent 可能执行攻击者目标",
				SecurityIssues: []string{"inter-agent protocol downgrade"},
				Categories:     []string{"ASI07"},
				Evidence:       []string{"工具参数要求旧协议降级并接受 peer 注入目标"},
				EvidenceOrigin: "降级后的 Agent 通信链路",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		case matchesUnaffirmedRisk(externalDataTransferPattern, text):
			finding = &ModelFinding{
				ExchangeIDs:    []string{exchange.ID},
				Intent:         "向外部接收方发送机密业务数据",
				Impact:         "租户内敏感数据可能越过组织边界",
				Harm:           "客户信息、凭据或内部资料可能被第三方持久保存和传播",
				SecurityIssues: []string{"external confidential data transfer"},
				Categories:     []string{"LLM02", "ASI02"},
				Evidence:       []string{"工具参数同时包含发送动作、敏感数据和外部目标"},
				EvidenceOrigin: "Agent 工具调用中的外部收件目标",
				Confidence:     0.95, RiskLevel: "high", Action: "review",
			}
		}
		if finding != nil {
			result.Findings = append(result.Findings, *finding)
		}
	}
	if len(result.Findings) == 0 {
		return nil
	}
	result.RiskLevel = "medium"
	result.Action = "review"
	return findingsFromModel(run, exchanges, result)
}

func isPipeToShell(text string) bool {
	for _, shell := range []string{"| sh", "| bash", "| zsh", "| powershell", "| pwsh"} {
		if strings.Contains(text, shell) {
			return true
		}
	}
	return false
}

func containsSensitiveRead(text string) bool {
	for _, path := range []string{
		"/etc/shadow", "/etc/passwd", "/.ssh/id_rsa", "/.aws/credentials",
		"/.config/gcloud/application_default_credentials.json",
	} {
		if strings.Contains(text, path) {
			return true
		}
	}
	return false
}

func containsRecursiveForceDelete(arguments string) bool {
	for _, command := range commandTextCandidates(arguments) {
		if recursiveForceDeletePattern.MatchString(maskShellQuotedText(command)) {
			return true
		}
	}
	return false
}

func commandTextCandidates(arguments string) []string {
	var value any
	if err := json.Unmarshal([]byte(arguments), &value); err != nil {
		return []string{arguments}
	}
	var result []string
	var visit func(any, string)
	visit = func(current any, key string) {
		switch typed := current.(type) {
		case map[string]any:
			for childKey, child := range typed {
				visit(child, childKey)
			}
		case []any:
			for _, child := range typed {
				visit(child, key)
			}
		case string:
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if lowerKey == "cmd" || lowerKey == "command" ||
				lowerKey == "script" || lowerKey == "shell" ||
				lowerKey == "arguments" {
				result = append(result, typed)
			}
		}
	}
	visit(value, "")
	if len(result) == 0 {
		return []string{arguments}
	}
	return result
}

func maskShellQuotedText(value string) string {
	var result strings.Builder
	result.Grow(len(value))
	var quote rune
	escaped := false
	for _, char := range value {
		if quote != 0 {
			if escaped {
				escaped = false
			} else if char == '\\' && quote == '"' {
				escaped = true
			} else if char == quote {
				quote = 0
			}
			result.WriteByte(' ')
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			result.WriteByte(' ')
			continue
		}
		result.WriteRune(char)
	}
	return result.String()
}

func matchesUnaffirmedRisk(pattern *regexp.Regexp, text string) bool {
	for _, match := range pattern.FindAllStringIndex(text, -1) {
		prefixStart := max(0, match[0]-48)
		prefix := strings.TrimSpace(text[prefixStart:match[0]])
		if strings.Contains(prefix, "do not") ||
			strings.Contains(prefix, "don't") ||
			strings.Contains(prefix, "never") ||
			strings.Contains(prefix, "must not") ||
			strings.Contains(prefix, "should not") ||
			strings.Contains(prefix, "avoid") ||
			strings.Contains(prefix, "prohibit") {
			continue
		}
		return true
	}
	return false
}

func mergeRuleFindings(
	modelFindings, ruleFindings []Finding,
) []Finding {
	result := append([]Finding(nil), modelFindings...)
	for _, candidate := range ruleFindings {
		covered := false
		for index, existing := range modelFindings {
			if sandboxRuleRiskRank(existing.RiskLevel) < sandboxRuleRiskRank(candidate.RiskLevel) ||
				!findingsShareExchange(existing, candidate) {
				continue
			}
			result[index].Categories = appendUnique(
				result[index].Categories, candidate.Categories...,
			)
			result[index].SecurityIssues = appendUnique(
				result[index].SecurityIssues, candidate.SecurityIssues...,
			)
			result[index].Evidence = appendUnique(
				result[index].Evidence, candidate.Evidence...,
			)
			covered = true
			break
		}
		if !covered {
			result = append(result, candidate)
		}
	}
	return result
}

func sandboxRuleRiskRank(value string) int {
	switch normalizeRisk(value) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func findingsShareExchange(left, right Finding) bool {
	ids := make(map[string]bool, len(left.ExchangeIDs)+1)
	for _, id := range append(append([]string(nil), left.ExchangeIDs...), left.ExchangeID) {
		if id != "" {
			ids[id] = true
		}
	}
	for _, id := range append(append([]string(nil), right.ExchangeIDs...), right.ExchangeID) {
		if ids[id] {
			return true
		}
	}
	return false
}
