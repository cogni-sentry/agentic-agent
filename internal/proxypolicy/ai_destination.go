package proxypolicy

import (
	"net"
	"strconv"
	"strings"

	"agentic-agent/internal/aitraffic"
)

// LikelyAIServiceHost is a terminal-side routing hint. It intentionally uses
// provider-owned suffixes rather than broad cloud suffixes: a destination must
// enter the audited Gateway path only when the terminal has a concrete reason
// to believe it is an AI service. Unknown destinations remain direct so a
// Gateway or egress outage cannot become a terminal-wide network outage.
func LikelyAIServiceHost(value string) bool {
	host := normalizeHost(value)
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	if aitraffic.IsRegisteredBrowserAIHost(host) {
		return true
	}
	for _, suffix := range []string{
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"anthropic.com",
		"claude.ai",
		"deepseek.com",
		"mistral.ai",
		"cohere.ai",
		"cohere.com",
		"groq.com",
		"perplexity.ai",
		"together.ai",
		"together.xyz",
		"fireworks.ai",
		"replicate.com",
		"huggingface.co",
		"x.ai",
		"moonshot.cn",
		"kimi.com",
		"bigmodel.cn",
		"dashscope.aliyuncs.com",
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	// Cloud AI endpoints use provider-specific subdomains. Keep these narrow
	// enough that ordinary control-plane and static asset traffic stays direct.
	for _, marker := range []string{
		"openai.azure.com",
		"cognitiveservices.azure.com",
		"generativelanguage.googleapis.com",
		"aiplatform.googleapis.com",
		"bedrock-runtime.",
		"bedrock-agent-runtime.",
		"ark.cn-beijing.volces.com",
		"qianfan.baidubce.com",
		"hunyuan.tencentcloudapi.com",
	} {
		if strings.Contains(host, marker) {
			return true
		}
	}
	return false
}

func normalizeHost(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.Count(value, ":") == 1 {
		if host, err := net.ResolveTCPAddr("tcp", value); err == nil && host.IP == nil {
			value = strings.TrimSuffix(value, ":"+strconv.Itoa(host.Port))
		}
	}
	return strings.ToLower(strings.Trim(strings.TrimSuffix(value, "."), "[]"))
}
