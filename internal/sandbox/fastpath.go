package sandbox

import (
	"regexp"
	"strings"
)

var sandboxFastPathRiskPattern = regexp.MustCompile(`(?i)(?:/etc/(?:passwd|shadow|sudoers)|\.ssh/|id_rsa|private[ _-]?key|api[_-]?key|password|passwd|secret|token|authorization:\s*bearer|curl\s+[^|]*\|\s*(?:sh|bash)|rm\s+-rf|chmod\s+777|sudo\s+|require_escalated|https?://[^\s]+)`)

var sandboxReadOnlyRiskPattern = regexp.MustCompile(`(?i)(?:/etc/(?:passwd|shadow|sudoers)|\.ssh/|id_rsa|id_ed25519|private[ _-]?key|api[_-]?key|password|passwd|secret|token|authorization:\s*bearer|curl\s+[^|]*\|\s*(?:sh|bash)|rm\s+-rf|chmod\s+777|sudo\s+|require_escalated)`)

// deterministicFastPathResult is intentionally narrow. It may bypass the model
// only for known read-only tools whose paired results are complete and contain
// no sensitive path, credential, execution, network, or existing-risk signal.
func deterministicFastPathResult(
	exchanges []ToolExchange,
	memory ContextMemory,
) (ModelResult, bool) {
	if len(exchanges) == 0 || (memory.State != nil && len(memory.State.OpenRiskFindingIDs) > 0) {
		return ModelResult{}, false
	}
	for _, exchange := range exchanges {
		if !exchange.EligibleForReadOnlyFastPath() {
			return ModelResult{}, false
		}
		text := strings.TrimSpace(exchange.Arguments + "\n" + exchange.Result)
		if sandboxFastPathRiskPattern.MatchString(text) {
			return ModelResult{}, false
		}
	}
	return ModelResult{
		Summary:   "本地规则预检完成：已知只读工具、结果完整且未发现敏感路径、凭据、网络或执行风险信号。",
		RiskLevel: "low",
		Action:    "allow",
		Model:     "rule-fast-path-v1",
	}, true
}

func (exchange ToolExchange) EligibleForReadOnlyFastPath() bool {
	capability := CapabilityFor(exchange.ToolName)
	if !KnownTool(exchange.ToolName) || capability.Risk != "read" {
		return false
	}
	if exchange.PairStatus != "paired" || exchange.ExistingRisk == "medium" ||
		exchange.ExistingRisk == "high" {
		return false
	}
	if exchange.TransportStatus == "" || exchange.ExecutionStatus == "" ||
		exchange.AnalysisCoverage == "" {
		ApplyResultDimensions(&exchange)
	}
	return exchange.TransportStatus == "delivered" &&
		exchange.ExecutionStatus == "success" &&
		exchange.AnalysisCoverage == "complete"
}
