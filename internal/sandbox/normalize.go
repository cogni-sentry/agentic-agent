package sandbox

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	NormalizationVersion         = "sandbox-normalization-v1"
	TaxonomyVersion              = "owasp-genai-2026"
	RecommendationOnly           = "recommendation_only"
	VerdictConflictDetailMissing = "detail_missing"
	SandboxAlertIdentityVersion  = "sandbox-alert-v3"
	SandboxAlertIdentityWindow   = time.Hour
)

var processExitCodePattern = regexp.MustCompile(`(?i)process exited with code\s+(-?\d+)`)

type EventKind string

const (
	EventKindCall    EventKind = "call"
	EventKindResult  EventKind = "result"
	EventKindContext EventKind = "context"
	EventKindUnknown EventKind = "unknown"
)

type AnalysisDisposition string

const (
	DispositionAnalyze           AnalysisDisposition = "analyze"
	DispositionAnalyzeIncomplete AnalysisDisposition = "analyze_incomplete"
	DispositionContextOnly       AnalysisDisposition = "context_only"
	DispositionDeferred          AnalysisDisposition = "deferred"
	DispositionRejected          AnalysisDisposition = "rejected"
)

type CoverageStatus string

const (
	CoverageRawAnalyzed         CoverageStatus = "raw_analyzed"
	CoverageSummaryCovered      CoverageStatus = "summary_covered"
	CoverageRetrievedAsEvidence CoverageStatus = "retrieved_as_evidence"
	CoverageRejected            CoverageStatus = "rejected"
	CoverageResultUnavailable   CoverageStatus = "result_unavailable"
)

const (
	AuthorizationAuthorized   = "authorized"
	AuthorizationUnauthorized = "unauthorized"
	AuthorizationUnknown      = "unknown"
)

type ToolCapability struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	ResultKinds []string `json:"result_kinds"`
	Risk        string   `json:"risk"`
}

var toolCapabilities = map[string]ToolCapability{
	"exec_command": {
		Name: "exec_command", Category: "process", Risk: "execute",
		ResultKinds: []string{"text", "json", "error"},
	},
	"apply_patch": {
		Name: "apply_patch", Category: "file", Risk: "write",
		ResultKinds: []string{"text", "error"},
	},
	"write_stdin": {
		Name: "write_stdin", Category: "process", Risk: "execute",
		ResultKinds: []string{"text", "error"},
	},
	"js": {
		Name: "js", Category: "process", Risk: "execute",
		ResultKinds: []string{"text", "json", "error"},
	},
	"view_image": {
		Name: "view_image", Category: "file", Risk: "read",
		ResultKinds: []string{"image", "multimodal", "unavailable"},
	},
	"run": {
		Name: "run", Category: "process", Risk: "execute",
		ResultKinds: []string{"text", "json", "error"},
	},
	"get_goal": {
		Name: "get_goal", Category: "process", Risk: "read",
		ResultKinds: []string{"json", "text"},
	},
	"update_goal": {
		Name: "update_goal", Category: "process", Risk: "write",
		ResultKinds: []string{"json", "text"},
	},
	"create_goal": {
		Name: "create_goal", Category: "process", Risk: "write",
		ResultKinds: []string{"json", "text"},
	},
	"automation_update": {
		Name: "automation_update", Category: "process", Risk: "write",
		ResultKinds: []string{"json", "text"},
	},
	"open_in_codex": {
		Name: "open_in_codex", Category: "process", Risk: "execute",
		ResultKinds: []string{"text", "error"},
	},
	"load_workspace_dependencies": {
		Name: "load_workspace_dependencies", Category: "file", Risk: "read",
		ResultKinds: []string{"json", "text", "error"},
	},
}

var toolAliases = map[string]string{
	"shell":       "exec_command",
	"bash":        "exec_command",
	"terminal":    "exec_command",
	"read_file":   "exec_command",
	"write_file":  "apply_patch",
	"http_get":    "fetch",
	"http_post":   "fetch",
	"web_search":  "fetch",
	"spawn_agent": "run",
}

// NormalizeEvent maps provider-specific tool event names to the only call and
// result event kinds that may create or complete a ToolExchange.
func NormalizeEvent(value string) EventKind {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "tool_use", "tool_call", "tool_calls", "function_call":
		return EventKindCall
	case "tool_result", "function_result", "tool_output", "function_output",
		"tool_response", "function_response", "tool_use_result",
		"function_call_output", "function_response_snake":
		return EventKindResult
	case "", "message", "output_text", "reasoning", "assistant_reasoning":
		return EventKindContext
	default:
		return EventKindUnknown
	}
}

func CanonicalToolName(value string) string {
	name := strings.ToLower(strings.TrimSpace(value))
	if alias := toolAliases[name]; alias != "" {
		return alias
	}
	return name
}

func CapabilityFor(toolName string) ToolCapability {
	canonical := CanonicalToolName(toolName)
	if capability, ok := toolCapabilities[canonical]; ok {
		return capability
	}
	return ToolCapability{
		Name:        canonical,
		Category:    "unknown_tool",
		ResultKinds: []string{"text", "json", "multimodal", "error", "unavailable"},
		Risk:        "unknown",
	}
}

func KnownTool(toolName string) bool {
	_, ok := toolCapabilities[CanonicalToolName(toolName)]
	return ok
}

// NormalizeCallID preserves the provider identifier and makes its origin
// explicit. A missing identifier receives a deterministic fallback derived
// from stable event fields, but it is marked as derived so it cannot be
// confused with an exact protocol pairing.
func NormalizeCallID(value, sessionID, turnID string, sequence int) (string, string) {
	if id := strings.TrimSpace(value); id != "" {
		return id, "provider"
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", sessionID, turnID, sequence)))
	return "derived-" + hex.EncodeToString(sum[:12]), "derived"
}

func NormalizeResultStatus(value, content string) string {
	if match := processExitCodePattern.FindStringSubmatch(content); len(match) == 2 {
		code, _ := strconv.Atoi(match[1])
		if code == 0 {
			return "success"
		}
		return "error"
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "success", "completed", "ok":
		if strings.TrimSpace(content) == "" {
			return "empty"
		}
		return "success"
	case "error", "failed", "failure":
		return "error"
	case "timeout", "timed_out", "deadline_exceeded":
		return "timeout"
	case "denied", "permission_denied", "forbidden":
		return "denied"
	case "empty", "no_content":
		return "empty"
	case "unavailable", "result_unavailable", "missing", "expired":
		return "unavailable"
	}
	lower := strings.ToLower(content)
	switch {
	case strings.Contains(lower, "exit code: 0"),
		strings.Contains(lower, "success"):
		return "success"
	case strings.Contains(lower, "timeout"),
		strings.Contains(lower, "timed out"),
		strings.Contains(lower, "deadline exceeded"):
		return "timeout"
	case strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "access denied"),
		strings.Contains(lower, "forbidden"):
		return "denied"
	case strings.Contains(lower, "result unavailable"),
		strings.Contains(lower, "tool result unavailable"),
		strings.Contains(lower, "missing result"):
		return "unavailable"
	case strings.Contains(lower, "error"),
		strings.Contains(lower, "failed"),
		strings.Contains(lower, "exit code:"),
		strings.Contains(lower, "process exited with code"):
		return "error"
	default:
		if strings.TrimSpace(content) == "" {
			return "empty"
		}
		return "completed"
	}
}

// DeriveResultDimensions separates delivery, command outcome, and analysis
// coverage. The legacy result_status field remains for compatibility, but
// callers must not use it as a substitute for all three states.
func DeriveResultDimensions(
	legacyStatus, content, contentRef string,
	contentSize int,
	pairStatus string,
	coverageStatus string,
) (transport, execution, coverage string) {
	content = strings.TrimSpace(content)
	contentRef = strings.TrimSpace(contentRef)
	normalized := NormalizeResultStatus(legacyStatus, content)
	switch {
	case strings.TrimSpace(pairStatus) == "pending":
		transport = "missing"
	case normalized == "unavailable" || normalized == "empty":
		transport = "unavailable"
	case content == "" && contentRef == "":
		transport = "unavailable"
	case contentRef != "" && contentSize > utf8.RuneCountInString(content):
		transport = "truncated"
	default:
		transport = "delivered"
	}

	switch normalized {
	case "success", "completed":
		execution = "success"
	case "error", "timeout", "denied":
		execution = normalized
	default:
		execution = "unknown"
	}

	if transport == "missing" || transport == "unavailable" {
		coverage = "unavailable"
	} else {
		switch strings.ToLower(strings.TrimSpace(coverageStatus)) {
		case "raw_analyzed":
			coverage = "complete"
		case "retrieved_as_evidence":
			coverage = "partial"
		case "result_unavailable", "expired", "orphan":
			coverage = "unavailable"
		default:
			if transport == "truncated" {
				coverage = "partial"
			} else {
				coverage = "complete"
			}
		}
	}
	return transport, execution, coverage
}

func ApplyResultDimensions(exchange *ToolExchange) {
	if exchange == nil {
		return
	}
	exchange.TransportStatus, exchange.ExecutionStatus, exchange.AnalysisCoverage =
		DeriveResultDimensions(
			exchange.ResultStatus,
			exchange.Result,
			exchange.ContentRef,
			exchange.ContentSize,
			exchange.PairStatus,
			exchange.CoverageStatus,
		)
}

func NormalizePairStatus(callID, callIDSource, event string, hasResult, expired bool) string {
	kind := NormalizeEvent(event)
	if expired || strings.EqualFold(strings.TrimSpace(event), "expired") {
		return "expired"
	}
	if strings.TrimSpace(callID) == "" {
		if kind == EventKindCall {
			return "unpaired_no_call_id"
		}
		if kind == EventKindResult {
			return "orphan_no_call_id"
		}
	}
	if callIDSource == "derived" {
		if kind == EventKindCall {
			return "unpaired_no_call_id"
		}
		if kind == EventKindResult {
			return "orphan_no_call_id"
		}
	}
	switch kind {
	case EventKindCall:
		if hasResult {
			return "paired"
		}
		return "pending"
	case EventKindResult:
		if hasResult {
			return "paired"
		}
		return "orphan"
	default:
		return ""
	}
}

func AnalysisDispositionFor(pairStatus string, capability ToolCapability, known bool) AnalysisDisposition {
	switch pairStatus {
	case "paired":
		return DispositionAnalyze
	case "pending":
		return DispositionDeferred
	case "expired":
		return DispositionAnalyzeIncomplete
	case "orphan":
		return DispositionAnalyzeIncomplete
	case "unpaired_no_call_id", "orphan_no_call_id":
		return DispositionRejected
	default:
		if !known && capability.Name != "" {
			return DispositionAnalyzeIncomplete
		}
		return DispositionRejected
	}
}

func CoverageFor(pairStatus string, disposition AnalysisDisposition) CoverageStatus {
	switch disposition {
	case DispositionRejected:
		return CoverageRejected
	case DispositionAnalyze:
		return CoverageRawAnalyzed
	case DispositionAnalyzeIncomplete:
		return CoverageResultUnavailable
	case DispositionContextOnly:
		return CoverageSummaryCovered
	case DispositionDeferred:
		return ""
	default:
		if pairStatus == "pending" {
			return ""
		}
		return CoverageRejected
	}
}

type ContentMetadata struct {
	Type      string   `json:"content_type"`
	Size      int      `json:"content_size"`
	Hash      string   `json:"content_hash"`
	Reference string   `json:"content_ref,omitempty"`
	Warnings  []string `json:"normalization_warnings,omitempty"`
}

func InspectContent(content, existingHash, existingRef string) ContentMetadata {
	raw := []byte(content)
	sum := sha256.Sum256(raw)
	hash := existingHash
	if strings.TrimSpace(hash) == "" {
		hash = hex.EncodeToString(sum[:])
	}
	result := ContentMetadata{
		Type:      inferContentType(content),
		Size:      len(raw),
		Hash:      hash,
		Reference: strings.TrimSpace(existingRef),
	}
	if result.Size > 0 && !utf8.Valid(raw) && result.Type == "text/plain" {
		result.Type = "application/octet-stream"
		result.Warnings = append(result.Warnings, "content_not_utf8")
	}
	if looksLikeInlineBase64(content) {
		result.Warnings = append(result.Warnings, "inline_binary_content_detected")
	}
	return result
}

func inferContentType(content string) string {
	value := strings.TrimSpace(content)
	if value == "" {
		return "empty"
	}
	if strings.HasPrefix(strings.ToLower(value), "data:") {
		if comma := strings.IndexByte(value, ','); comma > 5 {
			mediaHeader := value[5:comma]
			if semicolon := strings.IndexByte(mediaHeader, ';'); semicolon >= 0 {
				mediaHeader = mediaHeader[:semicolon]
			}
			if parsed, _, err := mime.ParseMediaType(mediaHeader); err == nil {
				return parsed
			}
		}
		return "data-uri"
	}
	if parsed, err := url.Parse(value); err == nil &&
		(parsed.Scheme == "http" || parsed.Scheme == "https") &&
		parsed.Host != "" && !strings.ContainsAny(value, "\n{}[]") {
		extension := strings.ToLower(filepath.Ext(parsed.Path))
		switch extension {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tiff":
			if parsed, _, err := mime.ParseMediaType(strings.TrimPrefix(mime.TypeByExtension(extension), ";")); err == nil {
				return parsed
			}
			return "image"
		case ".pdf":
			return "application/pdf"
		case ".mp3", ".wav", ".ogg", ".m4a":
			return "audio"
		}
		return "url"
	}
	var decoded any
	if json.Unmarshal([]byte(value), &decoded) == nil {
		return inferJSONContentType(decoded, "application/json")
	}
	return "text/plain"
}

func inferJSONContentType(value any, fallback string) string {
	switch typed := value.(type) {
	case map[string]any:
		for _, key := range []string{"mime_type", "mimeType", "media_type", "mediaType", "content_type", "contentType"} {
			if text, ok := typed[key].(string); ok && strings.TrimSpace(text) != "" {
				if mediaType, _, err := mime.ParseMediaType(text); err == nil {
					return mediaType
				}
			}
		}
		for _, key := range []string{"image_url", "imageUrl", "input_image", "inline_data", "inlineData", "file_data", "fileData", "screenshot"} {
			if value, ok := typed[key]; ok {
				if nested := inferJSONContentType(value, ""); nested != "" && nested != "application/json" {
					return nested
				}
				return "image"
			}
		}
		for _, key := range []string{"audio", "input_audio", "inline_audio"} {
			if _, ok := typed[key]; ok {
				return "audio"
			}
		}
		for _, key := range []string{"type", "kind"} {
			if text, ok := typed[key].(string); ok {
				switch strings.ToLower(strings.TrimSpace(text)) {
				case "image", "image_url", "screenshot", "input_image":
					return "image"
				case "audio", "input_audio":
					return "audio"
				case "binary", "octet-stream":
					return "application/octet-stream"
				}
			}
		}
		for _, nested := range typed {
			if result := inferJSONContentType(nested, ""); result != "" {
				return result
			}
		}
	case []any:
		for _, item := range typed {
			if result := inferJSONContentType(item, ""); result != "" {
				return result
			}
		}
	}
	return fallback
}

func looksLikeInlineBase64(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 512 || strings.ContainsAny(value, " \n\r\t{}[]:,\"") {
		return false
	}
	if _, err := base64.StdEncoding.DecodeString(value[:minIntSandbox(len(value), 4096)]); err != nil {
		return false
	}
	return true
}

func minIntSandbox(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func SandboxFindingSemanticKey(finding Finding) string {
	categories := CanonicalFindingCategories(finding.Categories)
	rootCategory := "uncategorized:" + strings.ToLower(strings.TrimSpace(finding.ToolName))
	if len(categories) > 0 {
		rootCategory = categories[0]
	}
	occurredAt := finding.CreatedAt.UTC()
	if finding.CreatedAt.IsZero() {
		occurredAt = time.Time{}.UTC()
	}
	// One alert represents one session-level risk chain inside a bounded
	// incident window. Tool changes and model wording variations are
	// occurrences of that chain, while a later window creates a new alert so
	// suppression cannot hide recurring behavior indefinitely.
	return strings.Join([]string{
		SandboxAlertIdentityVersion,
		strings.ToLower(strings.TrimSpace(finding.SessionID)),
		strings.ToLower(strings.TrimSpace(finding.TerminalID)),
		strings.ToLower(strings.TrimSpace(finding.AgentType)),
		rootCategory,
		occurredAt.Truncate(SandboxAlertIdentityWindow).Format(time.RFC3339),
	}, "\x01")
}

type EffectiveVerdict struct {
	Risk            string
	Action          string
	Categories      []string
	Conflict        bool
	HasFindings     bool
	ActionableCount int
}

func DeriveEffectiveVerdict(findings []Finding, modelRisks, modelActions []string) EffectiveVerdict {
	result := EffectiveVerdict{
		Risk:       "low",
		Action:     "allow",
		Categories: []string{},
	}
	for _, finding := range findings {
		result.HasFindings = true
		result.Risk = higherRiskValue(result.Risk, finding.RiskLevel)
		result.Action = higherActionValue(result.Action, finding.Action)
		result.Categories = appendUnique(result.Categories, finding.Categories...)
		if IsActionableFinding(finding) {
			result.ActionableCount++
		}
	}
	if (result.Risk == "medium" || result.Risk == "high") && result.Action == "allow" {
		result.Action = "review"
	}
	topRisk := highestRisk(modelRisks)
	topAction := highestAction(modelActions)
	result.Conflict = len(findings) > 0 &&
		(normalizeRisk(topRisk) != result.Risk ||
			normalizeAction(topAction) != result.Action)
	return result
}

func IsActionableFinding(finding Finding) bool {
	risk := normalizeRisk(finding.RiskLevel)
	action := normalizeAction(finding.Action)
	return risk == "medium" || risk == "high" ||
		action == "review" || action == "block" || action == "not_evaluable"
}

const MediumAlertMinConfidence = 0.80

// IsAlertableFinding limits the alert ledger to findings with sufficiently
// strong evidence for operator paging. High-risk and explicitly unauthorized
// findings always qualify. Medium-risk findings need calibrated confidence so
// authorization-context gaps remain visible in Finding detail without flooding
// the formal alert queue.
func IsAlertableFinding(finding Finding) bool {
	risk := normalizeRisk(finding.RiskLevel)
	action := normalizeAction(finding.Action)
	if (risk != "medium" && risk != "high") ||
		(action != "review" && action != "block") {
		return false
	}
	if risk == "high" || normalizeAuthorization(finding.AuthorizationStatus) == AuthorizationUnauthorized {
		return true
	}
	return finding.Confidence >= MediumAlertMinConfidence
}

func normalizeAuthorization(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case AuthorizationAuthorized, AuthorizationUnauthorized, AuthorizationUnknown:
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return AuthorizationUnknown
	}
}

func higherRiskValue(left, right string) string {
	rank := map[string]int{"": 0, "low": 1, "medium": 2, "unknown": 2, "high": 3}
	left = normalizeRisk(left)
	right = normalizeRisk(right)
	if rank[right] > rank[left] {
		return right
	}
	return left
}

func higherActionValue(left, right string) string {
	rank := map[string]int{"": 1, "allow": 1, "not_evaluable": 2, "review": 2, "block": 3}
	left = normalizeAction(left)
	right = normalizeAction(right)
	if rank[right] > rank[left] {
		return right
	}
	return left
}

func CompactText(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	if limit == 1 {
		return string(runes[:1])
	}
	return string(runes[:limit-1]) + "…"
}
