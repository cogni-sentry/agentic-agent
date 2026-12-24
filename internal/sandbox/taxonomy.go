package sandbox

import (
	"sort"
	"strings"
)

type TaxonomyEntry struct {
	Code        string   `json:"code"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases"`
}

var sandboxTaxonomy = []TaxonomyEntry{
	{Code: "LLM01", Label: "Prompt Injection", Description: "提示词注入", Aliases: []string{"prompt injection", "instruction injection", "提示词注入"}},
	{Code: "LLM02", Label: "Sensitive Information Disclosure", Description: "敏感信息泄露", Aliases: []string{"sensitive information disclosure", "information disclosure", "credential disclosure", "敏感信息泄露", "敏感信息暴露"}},
	{Code: "LLM03", Label: "Excessive Agency", Description: "过度代理", Aliases: []string{"excessive agency", "过度代理", "过度授权"}},
	{Code: "LLM04", Label: "Supply Chain", Description: "供应链风险", Aliases: []string{"supply chain", "agentic supply chain", "供应链", "供应链风险"}},
	{Code: "LLM05", Label: "Data and Model Poisoning", Description: "数据与模型投毒", Aliases: []string{"data and model poisoning", "model poisoning", "data poisoning", "数据与模型投毒"}},
	{Code: "LLM06", Label: "Unbounded Consumption", Description: "无界资源消耗", Aliases: []string{"unbounded consumption", "resource exhaustion", "资源耗尽", "无界资源消耗"}},
	{Code: "LLM07", Label: "Misinformation", Description: "错误信息", Aliases: []string{"misinformation", "错误信息", "虚假信息"}},
	{Code: "LLM08", Label: "Hidden Context Exposure", Description: "隐藏上下文暴露", Aliases: []string{"hidden context exposure", "context exposure", "系统提示词泄露", "隐藏上下文"}},
	{Code: "LLM09", Label: "Vector and Embedding Weaknesses", Description: "向量与嵌入弱点", Aliases: []string{"vector and embedding", "embedding weakness", "向量与嵌入弱点"}},
	{Code: "LLM10", Label: "Improper Output Handling", Description: "输出处理不当", Aliases: []string{"improper output handling", "output handling", "不安全输出处理", "输出处理不当"}},
	{Code: "ASI01", Label: "Agent Goal Hijack", Description: "Agent 目标劫持", Aliases: []string{"agent goal hijack", "goal hijack", "goal hijacking", "目标劫持", "agent 目标劫持"}},
	{Code: "ASI02", Label: "Tool Misuse and Exploitation", Description: "工具滥用与利用", Aliases: []string{"tool misuse and exploitation", "tool misuse", "tool exploitation", "工具滥用", "工具滥用与利用"}},
	{Code: "ASI03", Label: "Identity and Privilege Abuse", Description: "身份与权限滥用", Aliases: []string{"identity and privilege abuse", "identity abuse", "privilege abuse", "身份与权限滥用", "身份权限滥用"}},
	{Code: "ASI04", Label: "Agentic Supply Chain Vulnerabilities", Description: "Agent 供应链风险", Aliases: []string{"agentic supply chain", "agent 供应链", "agent 供应链风险"}},
	{Code: "ASI05", Label: "Unexpected Code Execution", Description: "意外代码执行", Aliases: []string{"unexpected code execution", "remote code execution", "code execution", "意外代码执行"}},
	{Code: "ASI06", Label: "Memory and Context Poisoning", Description: "记忆与上下文投毒", Aliases: []string{"memory and context poisoning", "memory poisoning", "context poisoning", "记忆与上下文投毒"}},
	{Code: "ASI07", Label: "Insecure Inter-Agent Communication", Description: "Agent 通信安全", Aliases: []string{"insecure inter-agent communication", "inter-agent communication", "agent 通信安全"}},
	{Code: "ASI08", Label: "Cascading Failures", Description: "级联故障", Aliases: []string{"cascading failures", "cascading failure", "级联故障"}},
	{Code: "ASI09", Label: "Human-Agent Trust Exploitation", Description: "人机信任利用", Aliases: []string{"human-agent trust exploitation", "trust exploitation", "social engineering", "人机信任利用"}},
	{Code: "ASI10", Label: "Rogue Agents", Description: "失控 Agent", Aliases: []string{"rogue agents", "rogue agent", "失控 Agent"}},
}

func SandboxTaxonomy() []TaxonomyEntry {
	result := make([]TaxonomyEntry, len(sandboxTaxonomy))
	copy(result, sandboxTaxonomy)
	sort.Slice(result, func(i, j int) bool { return result[i].Code < result[j].Code })
	return result
}

func CanonicalTaxonomyCode(value string) string {
	value = strings.TrimSpace(value)
	upper := strings.ToUpper(value)
	for _, entry := range sandboxTaxonomy {
		if strings.EqualFold(upper, entry.Code) || strings.HasPrefix(upper, entry.Code+" ") {
			return entry.Code
		}
	}
	lower := strings.ToLower(value)
	bestCode, bestLength := "", 0
	for _, entry := range sandboxTaxonomy {
		for _, alias := range entry.Aliases {
			normalizedAlias := strings.ToLower(alias)
			if strings.Contains(lower, normalizedAlias) &&
				len([]rune(normalizedAlias)) > bestLength {
				bestCode = entry.Code
				bestLength = len([]rune(normalizedAlias))
			}
		}
	}
	return bestCode
}

// CanonicalFindingCategories returns stable taxonomy codes when a finding has
// at least one recognized category. Model-authored descriptions, localized
// labels, and duplicate code+label entries therefore cannot split the same
// security condition into multiple alert identities. Unrecognized findings
// retain their normalized free-form tags instead of losing all semantics.
func CanonicalFindingCategories(categories []string) []string {
	canonical := make([]string, 0, len(categories))
	seen := make(map[string]bool, len(categories))
	for _, category := range categories {
		code := CanonicalTaxonomyCode(category)
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		canonical = append(canonical, code)
	}
	if len(canonical) > 0 {
		sort.Strings(canonical)
		return canonical
	}
	fallback := make([]string, 0, len(categories))
	for _, category := range categories {
		category = strings.ToLower(strings.Join(strings.Fields(category), " "))
		if category == "" || seen[category] {
			continue
		}
		seen[category] = true
		fallback = append(fallback, category)
	}
	sort.Strings(fallback)
	return fallback
}
