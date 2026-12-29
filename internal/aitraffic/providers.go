package aitraffic

import (
	"net"
	"path"
	"strings"
	"unicode"
)

type browserAIProvider struct {
	ID    string
	Hosts []string
}

// browserAIProviders lists first-party conversational web origins and their
// model-transport hosts. API domains are intentionally not folded into a broad
// provider suffix: a malformed request to an API host must still pass the
// content-schema classifier.
var browserAIProviders = []browserAIProvider{
	{ID: "openai", Hosts: []string{"chatgpt.com", "chat.openai.com"}},
	{ID: "anthropic", Hosts: []string{"claude.ai"}},
	{ID: "deepseek", Hosts: []string{"chat.deepseek.com"}},
	{ID: "doubao", Hosts: []string{"www.doubao.com"}},
	{ID: "qwen", Hosts: []string{"*.qianwen.com", "qwen.ai"}},
	{ID: "moonshot", Hosts: []string{"*.moonshot.cn", "kimi.com", "*.kimi.com"}},
	{ID: "zhipu", Hosts: []string{"chatglm.cn", "*.chatglm.cn"}},
	{ID: "mistral", Hosts: []string{"chat.mistral.ai"}},
	{ID: "cohere", Hosts: []string{"coral.cohere.com"}},
	{ID: "groq", Hosts: []string{"chat.groq.com"}},
	{ID: "perplexity", Hosts: []string{"www.perplexity.ai"}},
	{ID: "together", Hosts: []string{"chat.together.ai"}},
	{ID: "huggingface", Hosts: []string{"huggingface.co", "*.huggingface.co"}},
	{ID: "xai", Hosts: []string{"grok.com"}},
}

var workBuddyAIHosts = map[string]struct{}{
	"www.workbuddy.cn":    {},
	"wb.tencentbuddy.com": {},
	"copilot.tencent.com": {},
}

var doubaoModelAPIHosts = map[string]struct{}{
	"api3-pc-lq.doubao.com":     {},
	"api5-pc-lq.doubao.com":     {},
	"api5-normal-lq.doubao.com": {},
	"api5-normal.doubao.com":    {},
}

// classifyDoubaoAIRequest recognizes the desktop client's exact first-party
// model transport while keeping controls, IM state, telemetry, and other APIs
// on the provider-owned hosts visible as non-AI traffic.
func classifyDoubaoAIRequest(request Request) aiBodyMatch {
	if strings.ToUpper(strings.TrimSpace(request.Method)) != "POST" {
		return aiBodyMatch{}
	}
	host := normalizeHost(request.Host)
	if _, ok := doubaoModelAPIHosts[host]; !ok {
		return aiBodyMatch{}
	}
	if strings.TrimRight(strings.TrimSpace(request.Path), "/") != "/chat/completion" {
		return aiBodyMatch{}
	}
	if len(strings.TrimSpace(string(request.Body))) == 0 {
		return aiBodyMatch{}
	}
	return aiMessageMatch(
		"Doubao desktop model generation endpoint",
		"host="+host+" operation=chat.completion",
		"llm_http",
	)
}

// classifyWorkBuddyAIRequest recognizes WorkBuddy's first-party model
// transport. The desktop client sends gzip-compressed, OpenAI-compatible JSON
// to an exact versioned endpoint and may first issue an empty-message prewarm
// on the same HTTP/2 connection. local MITM decodes Content-Encoding before
// calling Classify; the endpoint constraint keeps auth, config, telemetry and
// generic chat-shell operations outside this rule.
func classifyWorkBuddyAIRequest(request Request) aiBodyMatch {
	if strings.ToUpper(strings.TrimSpace(request.Method)) != "POST" {
		return aiBodyMatch{}
	}
	host := normalizeHost(request.Host)
	if _, ok := workBuddyAIHosts[host]; !ok {
		return aiBodyMatch{}
	}
	requestPath := strings.TrimRight(strings.TrimSpace(request.Path), "/")
	if requestPath != "/v2/chat/completions" {
		return aiBodyMatch{}
	}
	body := strings.TrimSpace(string(request.Body))
	if body == "" || body[0] != '{' {
		return aiBodyMatch{}
	}
	return aiMessageMatch(
		"WorkBuddy model generation endpoint",
		"host="+host+" operation=chat.completions",
		"llm_http",
	)
}

func browserAIProviderForHost(value string) (browserAIProvider, bool) {
	host := normalizeHost(value)
	if host == "" || net.ParseIP(host) != nil {
		return browserAIProvider{}, false
	}
	for _, provider := range browserAIProviders {
		for _, pattern := range provider.Hosts {
			if matched, _ := path.Match(pattern, host); matched {
				return provider, true
			}
		}
	}
	return browserAIProvider{}, false
}

// IsRegisteredBrowserAIHost reports whether a host belongs to the first-party
// browser AI registry. Routing can use this hint to avoid learning a provider
// conversation endpoint as direct traffic before its decrypted request arrives.
func IsRegisteredBrowserAIHost(value string) bool {
	_, ok := browserAIProviderForHost(value)
	return ok
}

// classifyBrowserAIRequest recognizes browser-delivered conversations whose
// request body is proprietary, compressed, encrypted, or split over a model
// WebSocket. A provider-owned host is not sufficient on its own: the decrypted
// request must also be a non-empty, state-changing generation operation.
func classifyBrowserAIRequest(request Request) aiBodyMatch {
	provider, ok := browserAIProviderForHost(request.Host)
	if !ok || isStaticAsset(request.Path) {
		return aiBodyMatch{}
	}
	if request.WebSocket {
		if browserAIWebSocketPath(request.Path) {
			return aiMessageMatch(
				"registered AI provider browser WebSocket",
				"provider="+provider.ID+" operation=conversation-websocket",
				"llm_http",
			)
		}
		return aiBodyMatch{}
	}
	method := strings.ToUpper(strings.TrimSpace(request.Method))
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return aiBodyMatch{}
	}
	if len(strings.TrimSpace(string(request.Body))) == 0 ||
		!browserAIGenerationPath(request.Path) {
		return aiBodyMatch{}
	}
	return aiMessageMatch(
		"registered AI provider browser conversation endpoint",
		"provider="+provider.ID+" operation=generation",
		"llm_http",
	)
}

func browserAIGenerationPath(value string) bool {
	tokens := pathTokens(value)
	if len(tokens) == 0 {
		return false
	}
	for index, token := range tokens {
		switch token {
		case "completion", "completions", "inference", "generate", "generation":
			return true
		case "responses":
			return true
		case "chat":
			if index == len(tokens)-1 {
				return true
			}
			switch tokens[index+1] {
			case "completion", "completions", "message", "messages", "stream", "responses":
				return true
			}
		}
	}
	return false
}

func browserAIWebSocketPath(value string) bool {
	tokens := pathTokens(value)
	for _, token := range tokens {
		switch token {
		case "chat", "message", "messages", "stream", "socket", "ws":
			return true
		}
	}
	return false
}

func pathTokens(value string) []string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.FieldsFunc(value, func(character rune) bool {
		return !unicode.IsLetter(character) && !unicode.IsDigit(character)
	})
}
