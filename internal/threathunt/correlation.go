package threathunt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"agentic-agent/internal/sandbox"
)

const maxEntitiesPerExchange = 48

var (
	urlPattern      = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	ipv4Endpoint    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	domainPattern   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|cn|test|example|invalid|internal|local)(?::\d{1,5})?\b`)
	unixPathPattern = regexp.MustCompile(`(?:^|[\s"'=(@])((?:~|\.{1,2})?/[A-Za-z0-9._@%+~/-]{2,})`)
	winPathPattern  = regexp.MustCompile(`(?i)\b[A-Z]:\\(?:[^\\\s"'<>|]+\\)*[^\\\s"'<>|]+`)
	commandPattern  = regexp.MustCompile(`(?m)(?:^|[;&|]\s*|\bsudo\s+)([a-zA-Z0-9_./-]{2,}(?:\s+[^\n]{0,180})?)`)
	fileHashPattern = regexp.MustCompile(`(?i)\b[a-f0-9]{40,64}\b`)
)

func ExtractEntities(exchange sandbox.ToolExchange) []EntityRef {
	var result []EntityRef
	text := exchange.Arguments + "\n" + exchange.Result + "\n" + exchange.Context
	add := func(entity EntityRef) {
		entity.Key = cleanEntityText(entity.Key)
		entity.Label = cleanEntityText(entity.Label)
		entity.Role = cleanEntityText(entity.Role)
		entity.Evidence = cleanEntityText(entity.Evidence)
		if entity.Key == "" || entity.Kind == "" {
			return
		}
		if entity.Confidence <= 0 {
			entity.Confidence = 0.6
		}
		for index := range result {
			if result[index].Kind == entity.Kind && result[index].Key == entity.Key {
				if entity.Confidence > result[index].Confidence {
					result[index].Confidence = entity.Confidence
				}
				return
			}
		}
		if len(result) < maxEntitiesPerExchange {
			result = append(result, entity)
		}
	}

	if terminal := strings.TrimSpace(exchange.TerminalID); terminal != "" {
		add(EntityRef{
			Kind: "asset", Key: "asset:terminal:" + terminal, Label: terminal,
			Role: "execution_asset", Evidence: "tool exchange terminal_id",
			Confidence: 1,
		})
	}
	if agent := strings.TrimSpace(exchange.AgentType); agent != "" {
		add(EntityRef{
			Kind: "identity", Key: "identity:agent:" + canonicalToken(agent), Label: agent,
			Role: "actor", Evidence: "tool exchange agent_type", Confidence: 0.95,
		})
	}
	if app := strings.TrimSpace(exchange.AppID); app != "" {
		add(EntityRef{
			Kind: "identity", Key: "identity:app:" + canonicalToken(app), Label: app,
			Role: "application", Evidence: "tool exchange app_id", Confidence: 0.9,
		})
	}
	if domain := normalizeHost(exchange.Domain); domain != "" {
		add(EntityRef{
			Kind: "network", Key: "network:endpoint:" + domain, Label: domain,
			Role: "observed_domain", Evidence: "tool exchange domain", Confidence: 0.85,
		})
	}

	for _, match := range urlPattern.FindAllString(text, 16) {
		parsed, err := url.Parse(strings.TrimRight(match, ".,);"))
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		endpoint := normalizeHost(parsed.Host)
		add(EntityRef{
			Kind: "network", Key: "network:endpoint:" + endpoint, Label: endpoint,
			Role: "url_endpoint", Evidence: match, Confidence: 0.9,
		})
	}
	for _, match := range domainPattern.FindAllString(text, 20) {
		endpoint := normalizeHost(match)
		add(EntityRef{
			Kind: "network", Key: "network:endpoint:" + endpoint, Label: endpoint,
			Role: "host", Evidence: match, Confidence: 0.72,
		})
	}
	for _, match := range ipv4Endpoint.FindAllString(text, 20) {
		add(EntityRef{
			Kind: "network", Key: "network:endpoint:" + normalizeHost(match), Label: match,
			Role: "ip_endpoint", Evidence: match, Confidence: 0.82,
		})
	}

	for _, match := range unixPathPattern.FindAllStringSubmatch(text, 24) {
		if len(match) < 2 {
			continue
		}
		addFileEntity(add, match[1], match[1], 0.85)
	}
	for _, match := range winPathPattern.FindAllString(text, 20) {
		addFileEntity(add, match, match, 0.82)
	}
	for _, match := range fileHashPattern.FindAllString(text, 12) {
		add(EntityRef{
			Kind: "file", Key: "file:sha256:" + strings.ToLower(match), Label: "sha256:" + match[:minInt(12, len(match))],
			Role: "content_hash", Evidence: match, Confidence: 0.95,
		})
	}

	command := extractCommand(exchange.Arguments)
	if command != "" {
		processKey := "process:cmdsha256:" + shortHash(strings.Join(strings.Fields(command), " "))
		add(EntityRef{
			Kind: "process", Key: processKey, Label: compact(command, 120),
			Role: "executed_command", Evidence: compact(command, 300), Confidence: 0.9,
		})
	}
	sessionKey := strings.TrimSpace(exchange.SessionID)
	if sessionKey != "" {
		add(EntityRef{
			Kind: "process", Key: "process:session:" + canonicalToken(sessionKey), Label: sessionKey,
			Role: "agent_session", Evidence: "tool exchange session_id", Confidence: 0.8,
		})
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		return result[i].Key < result[j].Key
	})
	return result
}

func cleanEntityText(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	return strings.ToValidUTF8(value, "\uFFFD")
}

func addFileEntity(
	add func(EntityRef),
	value, evidence string,
	confidence float64,
) {
	value = strings.TrimSpace(strings.TrimRight(value, ".,);"))
	if value == "" || len(value) > 512 {
		return
	}
	clean := filepath.ToSlash(filepath.Clean(value))
	if clean == "." || clean == "/" {
		return
	}
	add(EntityRef{
		Kind: "file", Key: "file:path:" + clean, Label: clean,
		Role: "filesystem_path", Evidence: compact(evidence, 300), Confidence: confidence,
	})
}

func extractCommand(arguments string) string {
	var payload map[string]any
	if err := json.Unmarshal([]byte(arguments), &payload); err == nil {
		for _, key := range []string{"cmd", "command", "script", "request"} {
			if value, ok := payload[key].(string); ok && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
	}
	match := commandPattern.FindStringSubmatch(arguments)
	if len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}

func canonicalToken(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func normalizeHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	value = strings.TrimRight(value, "/.,);")
	if strings.Contains(value, "/") {
		value = strings.SplitN(value, "/", 2)[0]
	}
	return value
}

func compact(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	if limit <= 1 {
		return string(runes[:limit])
	}
	return string(runes[:limit-1]) + "…"
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}
