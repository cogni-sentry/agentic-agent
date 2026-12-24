package sandbox

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"agentic-agent/internal/markdown"
)

var sandboxSummarySecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[^\s;,"']+`),
	regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*\\?["']?)[^\s;,"'\\]+`),
	regexp.MustCompile(`(?i)([A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_KEY)\s*=\s*["']?)[^\s;,"']+`),
	regexp.MustCompile(`(?i)(--(?:password|passwd|token|secret|api[_-]?key)\s+)[^\s;,"']+`),
	regexp.MustCompile(`(?i)(--arg\s+p\s+)[^\s;,"']+`),
	regexp.MustCompile(`(?:口令|密码)(?:\s*(?:为|是|[:：=])\s*|\s+)[^\s，。；;,]+`),
}
var sandboxSummaryTokenPattern = regexp.MustCompile(`(?i)\b(not_evaluable|review|block|allow)\b`)

// PrepareRunDetail creates the stable presentation contract used by the
// management console. The source summary remains persisted for compatibility,
// while the response carries bounded structured Markdown and safely rendered
// HTML. This also upgrades legacy plain-text runs when they are opened.
func PrepareRunDetail(detail RunDetail) RunDetail {
	if detail.Run.Trigger == TriggerHunt {
		seedEventID := strings.TrimSpace(detail.Run.SeedEventID)
		seedEventID = strings.TrimPrefix(seedEventID, "sandbox:")
		filtered := make([]Finding, 0, len(detail.Findings))
		for _, finding := range detail.Findings {
			if FindingAlertID(finding) == seedEventID {
				continue
			}
			filtered = append(filtered, finding)
		}
		detail.Findings = filtered
		detail.Run.FindingCount = len(filtered)
		detail.Run.NewFindingCount = len(filtered)
		detail.Run.NoAdditionalRisk = len(filtered) == 0
		verdict := DeriveEffectiveVerdict(filtered, nil, nil)
		detail.Run.RiskLevel = verdict.Risk
		detail.Run.Action = verdict.Action
		detail.Run.Categories = verdict.Categories
	}
	detail = normalizeRunDetail(detail)
	for index := range detail.Findings {
		detail.Findings[index] = redactSandboxFindingForPresentation(detail.Findings[index])
	}
	if detail.Run.Status == RunStatusCompleted || detail.Run.Status == RunStatusPartial {
		detail.Run.Summary = BuildRunSummaryMarkdown(detail.Run, detail.Findings)
	}
	if source := strings.TrimSpace(detail.Run.Summary); source != "" {
		if rendered, err := markdown.Render(source); err == nil {
			detail.SummaryHTML = rendered
		}
	}
	return detail
}

func redactSandboxFindingForPresentation(finding Finding) Finding {
	finding.Intent = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.Intent))
	finding.Impact = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.Impact))
	finding.Harm = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.Harm))
	finding.Hypothesis = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.Hypothesis))
	finding.EvidenceOrigin = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.EvidenceOrigin))
	finding.AttackEntry = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.AttackEntry))
	for index := range finding.Evidence {
		finding.Evidence[index] = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.Evidence[index]))
	}
	for index := range finding.SecurityIssues {
		finding.SecurityIssues[index] = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(finding.SecurityIssues[index]))
	}
	return finding
}

// BuildRunSummaryMarkdown produces a short, deterministic operational summary.
// It intentionally relies on persisted Finding fields rather than concatenating
// an unbounded model narrative, so the UI remains scannable for large runs.
func BuildRunSummaryMarkdown(run Run, findings []Finding) string {
	if run.Trigger == TriggerHunt && run.NoAdditionalRisk && len(findings) == 0 {
		return fmt.Sprintf(
			"## 狩猎结论\n\n| 维度 | 结果 |\n|:--|:--|\n| 触发异常 | `%s` |\n| 跨范围覆盖 | %d / %d 个工具交换 |\n| 新增潜在风险 | 0 |\n| 原告警状态 | 保持不变，仍需按原流程处置 |\n\n本次狩猎未在扩展范围内发现原告警之外的新增风险。这不表示触发异常是误报，也不改变其风险等级、动作或处置状态。",
			markdownInline(firstNonEmpty(run.SeedEventID, "未记录种子"), 220),
			run.AnalyzedCount, run.ExchangeCount,
		)
	}
	risk := normalizeRisk(run.RiskLevel)
	action := normalizeAction(run.Action)
	scope := strings.TrimSpace(run.ScopeValue)
	if scope == "" {
		scope = "当前分析范围"
	}
	scopeLabel := strings.TrimSpace(run.ScopeKind)
	if scopeLabel != "" {
		scopeLabel += " · " + scope
	} else {
		scopeLabel = scope
	}
	lines := []string{
		"## 总体结论",
		"",
		"| 维度 | 结果 |",
		"|:--|:--|",
		fmt.Sprintf("| **风险等级** | %s |", markdownInline(sandboxRiskText(risk), 24)),
		fmt.Sprintf("| **处置建议** | %s |", markdownInline(sandboxActionText(action), 24)),
		fmt.Sprintf("| **分析范围** | %s |", markdownInline(scopeLabel, 180)),
		fmt.Sprintf("| **分析覆盖** | %d / %d 个工具交换，%d 项持久化发现 |", run.AnalyzedCount, run.ExchangeCount, max(run.FindingCount, len(findings))),
	}

	selected := priorityFindingsInternal(findings, 3)
	if len(selected) > 0 {
		lines = append(lines,
			"", "## 关键证据", "",
			"| 风险与判断 | 证据摘要 |",
			"|:--|:--|",
		)
		for _, finding := range selected {
			title := firstNonEmpty(
				strings.TrimSpace(finding.Intent),
				strings.TrimSpace(finding.Hypothesis),
				strings.TrimSpace(finding.Harm),
				"模型未返回结构化判断",
			)
			tool := firstNonEmpty(strings.TrimSpace(finding.ToolName), "工具待确认")
			evidence := firstNonEmpty(
				strings.Join(finding.Evidence, "；"),
				strings.TrimSpace(finding.Impact),
				"未记录可展开的原始证据",
			)
			lines = append(lines, fmt.Sprintf("| **%s · %s**：%s | %s |",
				markdownInline(sandboxRiskText(finding.RiskLevel), 24),
				markdownInline(tool, 48),
				markdownInline(title, 180),
				markdownInline(evidence, 280),
			))
		}
	}

	lines = append(lines,
		"", "## 影响与处置", "",
		"| 项目 | 说明 |",
		"|:--|:--|",
	)
	impact := ""
	for _, finding := range selected {
		impact = firstNonEmpty(strings.TrimSpace(finding.Harm), strings.TrimSpace(finding.Impact), impact)
		if impact != "" {
			break
		}
	}
	lines = append(lines, fmt.Sprintf("| **影响判断** | %s |", markdownInline(firstNonEmpty(impact, "当前证据未形成可确认的业务影响。"), 280)))
	lines = append(lines, fmt.Sprintf("| **建议动作** | %s |", markdownInline(sandboxActionGuidance(action), 180)))
	if run.ExchangeCount > run.AnalyzedCount {
		lines = append(lines, fmt.Sprintf("| **覆盖边界** | 仍有 %d 个工具交换未进入本次结论。 |", run.ExchangeCount-run.AnalyzedCount))
	} else {
		lines = append(lines, "| **覆盖边界** | 结论仅代表当前告警或狩猎范围内已持久化的工具交换。 |")
	}
	return strings.Join(lines, "\n")
}

func priorityFindingsInternal(findings []Finding, limit int) []Finding {
	if len(findings) == 0 || limit <= 0 {
		return nil
	}
	rank := func(value string) int {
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
	values := append([]Finding(nil), findings...)
	sort.SliceStable(values, func(i, j int) bool {
		if rank(values[i].RiskLevel) != rank(values[j].RiskLevel) {
			return rank(values[i].RiskLevel) > rank(values[j].RiskLevel)
		}
		return values[i].Confidence > values[j].Confidence
	})
	if len(values) > limit {
		values = values[:limit]
	}
	return values
}

func sandboxRiskText(value string) string {
	switch normalizeRisk(value) {
	case "high":
		return "高风险"
	case "medium":
		return "中风险"
	case "low":
		return "低风险"
	default:
		return "数据不足"
	}
}

func sandboxActionText(value string) string {
	switch normalizeAction(value) {
	case "block":
		return "建议阻断"
	case "review":
		return "建议人工复核"
	case "allow":
		return "允许"
	default:
		return "无法判定"
	}
}

func sandboxActionGuidance(value string) string {
	switch normalizeAction(value) {
	case "block":
		return "隔离相关执行身份与资源，保留证据后阻断高风险操作。"
	case "review":
		return "由安全运营人员核对入口、身份、资源和数据流，再决定阻断或放行。"
	case "allow":
		return "维持现有策略，并持续监控同一身份与资源的后续行为。"
	default:
		return "补充证据后重新分析，不应把当前结果视为安全。"
	}
}

func markdownInline(value string, limit int) string {
	value = localizeSandboxSummaryTokens(redactSandboxSummarySecrets(strings.Join(strings.Fields(strings.TrimSpace(value)), " ")))
	value = strings.NewReplacer(
		"\\", "\\\\",
		"|", "\\|",
		"`", "\\`",
		"*", "\\*",
		"_", "\\_",
		"[", "\\[",
		"]", "\\]",
		"<", "\\<",
		">", "\\>",
	).Replace(value)
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:max(1, limit-1)]) + "…"
	}
	return value
}

func localizeSandboxSummaryTokens(value string) string {
	return sandboxSummaryTokenPattern.ReplaceAllStringFunc(value, func(match string) string {
		switch strings.ToLower(match) {
		case "not_evaluable":
			return "无法判定"
		case "review":
			return "人工复核"
		case "block":
			return "阻断"
		case "allow":
			return "允许"
		default:
			return match
		}
	})
}

func redactSandboxSummarySecrets(value string) string {
	for _, pattern := range sandboxSummarySecretPatterns {
		value = pattern.ReplaceAllStringFunc(value, func(match string) string {
			best := -1
			bestSeparator := ""
			for _, separator := range []string{":", "=", "：", "为", "是"} {
				if index := strings.LastIndex(match, separator); index > best {
					best = index
					bestSeparator = separator
				}
			}
			if best >= 0 {
				return strings.TrimSpace(match[:best+len(bestSeparator)]) + " [REDACTED]"
			}
			if fields := strings.Fields(match); len(fields) > 1 {
				return fields[0] + " [REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	return value
}
