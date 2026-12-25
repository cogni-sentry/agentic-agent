// Package sessionproto normalizes AI session wire protocols into a compact,
// privacy-bounded description of semantic content blocks and protocol
// metadata. It complements the text-oriented stream parser by preserving the
// distinctions that matter for audit and policy: API dialect, reasoning,
// opaque signed content, tool lifecycle and server-side tools.
package sessionproto

import "sort"

// API is the model/message protocol used by one side of an exchange.
type API string

const (
	APIUnknown          API = "unknown"
	APIOpenAIChat       API = "openai_chat_completions"
	APIOpenAIResponses  API = "openai_responses"
	APIAnthropicMessage API = "anthropic_messages"
	APIGeminiGenerate   API = "gemini_generate_content"
	APIMCP              API = "mcp"
	APIA2A              API = "a2a"
)

// Transport is the framing used by the exchange.
type Transport string

const (
	TransportUnknown   Transport = "unknown"
	TransportHTTPJSON  Transport = "http_json"
	TransportSSE       Transport = "sse"
	TransportWebSocket Transport = "websocket"
)

// Confidence says how strongly the wire schema identifies the protocol.
type Confidence string

const (
	ConfidenceUnknown Confidence = "unknown"
	ConfidenceLikely  Confidence = "likely"
	ConfidenceCertain Confidence = "confirmed"
)

// Tool describes a tool declaration without retaining its prompt or schema.
type Tool struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`
}

// BlockKind is a protocol-neutral content or event category.
type BlockKind string

const (
	BlockText             BlockKind = "text"
	BlockReasoning        BlockKind = "reasoning"
	BlockToolCall         BlockKind = "tool_call"
	BlockToolResult       BlockKind = "tool_result"
	BlockServerToolCall   BlockKind = "server_tool_call"
	BlockServerToolResult BlockKind = "server_tool_result"
	BlockImage            BlockKind = "image"
	BlockAudio            BlockKind = "audio"
	BlockVideo            BlockKind = "video"
	BlockFile             BlockKind = "file"
	BlockCode             BlockKind = "code"
	BlockUnknown          BlockKind = "unknown"
)

// Block is one normalized semantic unit. Text and arguments stay in the
// existing bounded transcript fields; only their kind and size are repeated
// here so protocol metadata can be persisted without duplicating content.
type Block struct {
	Direction string    `json:"direction"`
	Role      string    `json:"role,omitempty"`
	Kind      BlockKind `json:"kind"`
	Name      string    `json:"name,omitempty"`
	ID        string    `json:"id,omitempty"`
	ParentID  string    `json:"parent_id,omitempty"`
	IsError   bool      `json:"is_error,omitempty"`
	Opaque    bool      `json:"opaque,omitempty"`
	Bytes     int       `json:"bytes,omitempty"`
}

// Error captures bounded error classification. Provider error messages may
// echo conversation content, so their text is represented only by its length.
type Error struct {
	Code          string `json:"code,omitempty"`
	Type          string `json:"type,omitempty"`
	Status        int    `json:"status,omitempty"`
	MessageLength int    `json:"message_length,omitempty"`
}

// Analysis is the protocol-level description of a request/response exchange.
// RequestAPI and ResponseAPI are kept separately because a gateway may
// translate between dialects on the wire.
type Analysis struct {
	API             API        `json:"api"`
	RequestAPI      API        `json:"request_api,omitempty"`
	ResponseAPI     API        `json:"response_api,omitempty"`
	Transport       Transport  `json:"transport,omitempty"`
	Confidence      Confidence `json:"confidence"`
	Evidence        []string   `json:"evidence,omitempty"`
	Model           string     `json:"model,omitempty"`
	Tools           []Tool     `json:"tools,omitempty"`
	Blocks          []Block    `json:"blocks,omitempty"`
	StopReason      string     `json:"stop_reason,omitempty"`
	RawStopReason   string     `json:"raw_stop_reason,omitempty"`
	RequestID       string     `json:"request_id,omitempty"`
	ResponseID      string     `json:"response_id,omitempty"`
	Error           *Error     `json:"error,omitempty"`
	Features        []string   `json:"features,omitempty"`
	OpaqueReasoning bool       `json:"opaque_reasoning,omitempty"`
	ToolCallCount   int        `json:"tool_call_count,omitempty"`
	ToolResultCount int        `json:"tool_result_count,omitempty"`
	ServerToolCount int        `json:"server_tool_count,omitempty"`
	Truncated       bool       `json:"truncated,omitempty"`
}

const (
	maxBlocks          = 256
	maxTools           = 256
	maxEvidence        = 24
	maxIdentifierBytes = 256
	maxNameBytes       = 128
)

// Clone returns a deep copy suitable for persistence and bounded snapshots.
func (analysis *Analysis) Clone() *Analysis {
	if analysis == nil {
		return nil
	}
	copied := *analysis
	copied.Evidence = append([]string(nil), analysis.Evidence...)
	copied.Tools = append([]Tool(nil), analysis.Tools...)
	copied.Blocks = append([]Block(nil), analysis.Blocks...)
	copied.Features = append([]string(nil), analysis.Features...)
	if analysis.Error != nil {
		errorCopy := *analysis.Error
		copied.Error = &errorCopy
	}
	return &copied
}

func (analysis *Analysis) finish() {
	if analysis.API == "" {
		analysis.API = APIUnknown
	}
	if analysis.Confidence == "" {
		analysis.Confidence = ConfidenceUnknown
	}
	if analysis.Transport == "" {
		analysis.Transport = TransportUnknown
	}
	analysis.Evidence = uniqueBounded(analysis.Evidence, maxEvidence, maxIdentifierBytes)
	analysis.Features = uniqueBounded(analysis.Features, maxTools, maxNameBytes)
	sort.Strings(analysis.Features)
	analysis.ToolCallCount = 0
	analysis.ToolResultCount = 0
	analysis.ServerToolCount = 0
	analysis.OpaqueReasoning = false
	for _, block := range analysis.Blocks {
		switch block.Kind {
		case BlockToolCall:
			analysis.ToolCallCount++
		case BlockToolResult:
			analysis.ToolResultCount++
		case BlockServerToolCall, BlockServerToolResult:
			analysis.ServerToolCount++
		case BlockReasoning:
			if block.Opaque {
				analysis.OpaqueReasoning = true
			}
		}
	}
	if analysis.ToolCallCount > 0 {
		analysis.Features = append(analysis.Features, "tool_calls")
	}
	if analysis.ToolResultCount > 0 {
		analysis.Features = append(analysis.Features, "tool_results")
	}
	if analysis.ServerToolCount > 0 {
		analysis.Features = append(analysis.Features, "server_tools")
	}
	if analysis.OpaqueReasoning {
		analysis.Features = append(analysis.Features, "opaque_reasoning")
	}
	analysis.Features = uniqueBounded(analysis.Features, maxTools, maxNameBytes)
	sort.Strings(analysis.Features)
}

func uniqueBounded(values []string, count, width int) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, min(len(values), count))
	for _, raw := range values {
		value := identifier(raw, width)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
		if len(out) == count {
			break
		}
	}
	return out
}

func identifier(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit]
}

func (analysis *Analysis) addEvidence(value string) {
	if len(analysis.Evidence) < maxEvidence {
		analysis.Evidence = append(analysis.Evidence, identifier(value, maxIdentifierBytes))
	}
}

func (analysis *Analysis) addFeature(value string) {
	if len(analysis.Features) < maxTools {
		analysis.Features = append(analysis.Features, identifier(value, maxNameBytes))
	}
}

func (analysis *Analysis) addTool(tool Tool) {
	tool.Namespace = identifier(tool.Namespace, maxNameBytes)
	tool.Name = identifier(tool.Name, maxNameBytes)
	tool.Kind = identifier(tool.Kind, maxNameBytes)
	if tool.Name == "" || len(analysis.Tools) >= maxTools {
		return
	}
	for _, existing := range analysis.Tools {
		if existing.Namespace == tool.Namespace && existing.Name == tool.Name && existing.Kind == tool.Kind {
			return
		}
	}
	analysis.Tools = append(analysis.Tools, tool)
}

func (analysis *Analysis) addBlock(block Block) {
	if len(analysis.Blocks) >= maxBlocks {
		analysis.Truncated = true
		return
	}
	block.Direction = identifier(block.Direction, 16)
	block.Role = identifier(block.Role, 32)
	if block.Kind == "" {
		block.Kind = BlockUnknown
	}
	block.Name = identifier(block.Name, maxNameBytes)
	block.ID = identifier(block.ID, maxIdentifierBytes)
	block.ParentID = identifier(block.ParentID, maxIdentifierBytes)
	if block.Bytes < 0 {
		block.Bytes = 0
	}
	analysis.Blocks = append(analysis.Blocks, block)
}

func (analysis *Analysis) setError(code, errorType string, status, messageLength int) {
	if analysis.Error == nil {
		analysis.Error = &Error{}
	}
	if analysis.Error.Code == "" {
		analysis.Error.Code = identifier(code, maxNameBytes)
	}
	if analysis.Error.Type == "" {
		analysis.Error.Type = identifier(errorType, maxNameBytes)
	}
	if analysis.Error.Status == 0 {
		analysis.Error.Status = status
	}
	if messageLength > analysis.Error.MessageLength {
		analysis.Error.MessageLength = messageLength
	}
	analysis.addFeature("error")
}
