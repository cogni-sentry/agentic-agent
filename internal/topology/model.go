package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agentic-agent/internal/securityaudit"
)

const (
	topologySchemaVersion = 4
	maxTopologyNodes      = 2000
	maxTopologyEdges      = 8000
	maxTopologyPreview    = 1200
	maxTopologyDetail     = 4 << 20
	maxTopologySummaries  = 200
	maxSummaryValues      = 12
	maxSummaryValueRunes  = 600
	maxSummaryGroupIDs    = 256
)

// CurrentSchemaVersion is persisted with every snapshot so the read path can
// rebuild graphs produced by older classification or layout rules.
func CurrentSchemaVersion() int { return topologySchemaVersion }

// AssetKind classifies the object touched by an agent tool call. The UI uses
// this value for icons, filters and the global tool-call index.
type AssetKind string

const (
	AssetKindAgent    AssetKind = "agent"
	AssetKindSubagent AssetKind = "subagent"
	AssetKindMCP      AssetKind = "mcp"
	AssetKindRAG      AssetKind = "rag"
	AssetKindFile     AssetKind = "file"
	AssetKindNetwork  AssetKind = "network"
	AssetKindProcess  AssetKind = "process"
	AssetKindTool     AssetKind = "tool"
)

// TopologyNode is one observable invocation or asset in a session topology.
// Business fields are stored explicitly so global searches avoid parsing the
// full JSON snapshot.
type TopologyNode struct {
	ID             string            `json:"id"`
	TopologyID     string            `json:"topology_id"`
	SessionID      string            `json:"chat_session_id"`
	FlowID         string            `json:"flow_id,omitempty"`
	ParentID       string            `json:"parent_id,omitempty"`
	CallID         string            `json:"call_id,omitempty"`
	PairID         string            `json:"pair_id,omitempty"`
	PairStatus     string            `json:"pair_status,omitempty"`
	Kind           AssetKind         `json:"kind"`
	ToolName       string            `json:"tool_name,omitempty"`
	Label          string            `json:"label"`
	Status         string            `json:"status"`
	StartedAt      time.Time         `json:"started_at,omitempty"`
	FinishedAt     time.Time         `json:"finished_at,omitempty"`
	DurationMS     int64             `json:"duration_ms,omitempty"`
	Sequence       int               `json:"sequence"`
	Arguments      string            `json:"arguments,omitempty"`
	Result         string            `json:"result,omitempty"`
	IsError        bool              `json:"is_error,omitempty"`
	RiskLevel      string            `json:"risk_level,omitempty"`
	RiskAction     string            `json:"risk_action,omitempty"`
	RiskReason     string            `json:"risk_reason,omitempty"`
	RiskCategories []string          `json:"risk_categories,omitempty"`
	RiskEvidence   []string          `json:"risk_evidence,omitempty"`
	RiskAuditIDs   []string          `json:"risk_audit_ids,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	// ArgumentsFull and ResultFull retain the complete call payload while the
	// session graph only exposes a short preview. SaveSessionTopology copies
	// these into the per-call index, and the detail endpoint loads them on
	// demand so opening a topology never transfers every tool result at once.
	ArgumentsFull   string `json:"-"`
	ResultFull      string `json:"-"`
	DetailAvailable bool   `json:"detail_available,omitempty"`
}

type TopologyEdge struct {
	ID         string `json:"id"`
	From       string `json:"from"`
	To         string `json:"to"`
	Kind       string `json:"kind"`
	Label      string `json:"label,omitempty"`
	Concurrent bool   `json:"concurrent,omitempty"`
}

type TopologySummary struct {
	SchemaVersion int    `json:"schema_version,omitempty"`
	TopologyID    string `json:"topology_id"`
	SessionID     string `json:"chat_session_id"`
	// ExecutionKey scopes a persisted graph to one independent agent execution.
	// An empty value is the whole raw transport session. Persisting the scoped
	// key keeps merged sessions from overwriting each other's graphs.
	ExecutionKey string         `json:"ai_agent_execution_key,omitempty"`
	FlowIDs      []string       `json:"flow_ids,omitempty"`
	NodeCount    int            `json:"node_count"`
	EdgeCount    int            `json:"edge_count"`
	ToolCount    int            `json:"tool_count"`
	AssetCounts  map[string]int `json:"asset_counts,omitempty"`
	RiskLevel    string         `json:"risk_level,omitempty"`
	RiskCount    int            `json:"risk_count,omitempty"`
	Status       string         `json:"status"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

type SessionTopology struct {
	TopologySummary
	Nodes  []TopologyNode `json:"nodes"`
	Edges  []TopologyEdge `json:"edges"`
	Legend []string       `json:"legend,omitempty"`
	// DiagnosticCode distinguishes a valid empty graph from a server failure.
	// The UI uses this to explain why no calls are available and whether the
	// evidence is still being indexed.
	DiagnosticCode    string `json:"diagnostic_code,omitempty"`
	DiagnosticMessage string `json:"diagnostic_message,omitempty"`
	// HistorySummaries is the LLM Guard incremental compression chain for the
	// whole session. It is stored once per graph instead of copied onto every
	// tool node so the topology read path stays compact and fast.
	HistorySummaries []securityaudit.HistorySummary `json:"history_summaries,omitempty"`
	// UnattributedRisk keeps a session-level risk that LLM Guard observed but
	// could not be mapped to one specific tool call.
	UnattributedRiskLevel      string   `json:"unattributed_risk_level,omitempty"`
	UnattributedRiskReason     string   `json:"unattributed_risk_reason,omitempty"`
	UnattributedRiskCategories []string `json:"unattributed_risk_categories,omitempty"`
	UnattributedRiskAuditIDs   []string `json:"unattributed_risk_audit_ids,omitempty"`
}

// ToolCallSearchItem is the lightweight result used by global search. It links
// a call back to its session and topology without loading the whole snapshot.
type ToolCallSearchItem struct {
	ID         string    `json:"id"`
	TopologyID string    `json:"topology_id"`
	SessionID  string    `json:"chat_session_id"`
	FlowID     string    `json:"flow_id,omitempty"`
	CallID     string    `json:"call_id,omitempty"`
	PairID     string    `json:"pair_id,omitempty"`
	PairStatus string    `json:"pair_status,omitempty"`
	Kind       AssetKind `json:"kind"`
	ToolName   string    `json:"tool_name,omitempty"`
	Label      string    `json:"label"`
	Status     string    `json:"status"`
	RiskLevel  string    `json:"risk_level,omitempty"`
	RiskCount  int       `json:"risk_count,omitempty"`
	Sequence   int       `json:"sequence"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ToolCallKindCount struct {
	Kind  AssetKind `json:"kind"`
	Count int       `json:"count"`
}

// ToolCallSearchSummary covers the full filtered result set rather than only
// the visible page. The global explorer needs stable totals while rows remain
// server-paginated.
type ToolCallSearchSummary struct {
	Total    int                 `json:"total"`
	Paired   int                 `json:"paired"`
	Unpaired int                 `json:"unpaired"`
	Risky    int                 `json:"risky"`
	Kinds    []ToolCallKindCount `json:"kinds"`
}

func topologyIDForSession(sessionID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(sessionID)))
	return "topo-" + hex.EncodeToString(sum[:12])
}

func nodeIDForCall(sessionID, callID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(sessionID) + "\x00" + strings.TrimSpace(callID)))
	return "node-" + hex.EncodeToString(sum[:12])
}

func topologySessionCallScope(sessionID, executionKey string) string {
	if strings.TrimSpace(executionKey) == "" {
		return sessionID
	}
	return sessionID + "\x00" + executionKey
}

func edgeID(from, to, kind string) string {
	sum := sha256.Sum256([]byte(from + "\x00" + to + "\x00" + kind))
	return "edge-" + hex.EncodeToString(sum[:10])
}

func boundedTopologyText(value string) string {
	return boundedTopologyString(strings.TrimSpace(value), maxTopologyPreview)
}

func boundedTopologyDetail(value string) string {
	return boundedTopologyString(strings.TrimSpace(value), maxTopologyDetail)
}

func boundedTopologyString(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	cut := value[:limit]
	for cut != "" && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n…（内容已截断）"
}

func normalizeRiskLevel(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high", "medium", "low", "unknown", "error":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
}

func higherTopologyRisk(current, candidate string) string {
	rank := map[string]int{"": 0, "low": 1, "unknown": 2, "medium": 3, "high": 4, "error": 4}
	if rank[normalizeRiskLevel(candidate)] > rank[normalizeRiskLevel(current)] {
		return normalizeRiskLevel(candidate)
	}
	return current
}

func topologyStatus(hasCall, hasResult, isError bool) string {
	switch {
	case isError:
		return "error"
	case hasResult:
		return "completed"
	case hasCall:
		return "running"
	default:
		return "pending"
	}
}

func assetKindForTool(name, arguments string) AssetKind {
	if kind, ok := assetKindForToolName(name); ok {
		return kind
	}
	// Arguments are only consulted when the tool name itself is unknown. Raw
	// command lines and patches contain words such as "agenticguard",
	// "storage" or "rewrite" that must not reclassify an exec or patch call.
	return assetKindForArguments(arguments)
}

func assetKindForToolName(name string) (AssetKind, bool) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return "", false
	}
	tokens := toolNameTokens(normalized)
	hasToken := func(values ...string) bool {
		for _, value := range values {
			if tokens[value] {
				return true
			}
		}
		return false
	}
	hasText := func(values ...string) bool {
		for _, value := range values {
			if strings.Contains(normalized, value) {
				return true
			}
		}
		return false
	}
	switch {
	case hasToken("subagent", "delegate") && (hasToken("agent") || hasToken("subagent")) ||
		hasText("spawn_agent", "agent_task", "delegate_agent") ||
		normalized == "task":
		return AssetKindSubagent, true
	case hasToken("mcp") || hasText("mcp__", "mcp.", "mcp:", "mcp_server", "mcp tool"):
		return AssetKindMCP, true
	case hasToken("knowledgebase", "embedding", "embeddings", "chroma", "milvus", "pinecone", "weaviate", "qdrant") ||
		hasToken("rag") || hasText("knowledge_base", "retriev", "vector_store"):
		return AssetKindRAG, true
	case hasToken("agent", "assistant", "llm") || hasToken("delegate") || hasText("chat_completion"):
		return AssetKindAgent, true
	case hasToken("http", "https", "fetch", "curl", "wget", "browser", "web", "websearch", "url", "uri", "request"):
		return AssetKindNetwork, true
	case hasToken("shell", "bash", "exec", "terminal", "command", "process", "spawn", "kill", "ps", "stdin", "pty"):
		return AssetKindProcess, true
	case hasToken("read", "write", "edit", "file", "files", "glob", "grep", "patch", "path", "directory", "image", "screenshot", "attachment") ||
		hasText("apply_patch", "view_image", "list_dir", "search_files"):
		return AssetKindFile, true
	case normalized == "js" || normalized == "cua" || normalized == "computer" || normalized == "computer_use":
		return AssetKindTool, true
	default:
		return "", false
	}
}

func toolNameTokens(value string) map[string]bool {
	tokens := make(map[string]bool)
	for _, token := range strings.FieldsFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		tokens[token] = true
	}
	return tokens
}

func assetKindForArguments(arguments string) AssetKind {
	values := parseArgumentObject(arguments)
	if len(values) == 0 {
		return AssetKindTool
	}
	stringValue := func(keys ...string) string {
		for _, key := range keys {
			if value, ok := values[key]; ok {
				if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
					return strings.TrimSpace(text)
				}
			}
		}
		return ""
	}
	if server := stringValue("mcp_server", "server_name", "server"); strings.Contains(strings.ToLower(server), "mcp") {
		return AssetKindMCP
	}
	if stringValue("server", "server_name") != "" && stringValue("tool", "tool_name") != "" {
		return AssetKindMCP
	}
	if tool := stringValue("tool", "tool_name"); strings.HasPrefix(strings.ToLower(tool), "mcp") {
		return AssetKindMCP
	}
	if stringValue("knowledge_base", "vector_store", "collection") != "" {
		return AssetKindRAG
	}
	if stringValue("url", "uri", "endpoint", "href") != "" {
		return AssetKindNetwork
	}
	if stringValue("cmd", "command", "argv") != "" {
		return AssetKindProcess
	}
	if stringValue("file_path", "filepath", "path", "filename", "glob") != "" {
		return AssetKindFile
	}
	if stringValue("agent_id", "agent_type", "subagent") != "" {
		return AssetKindAgent
	}
	return AssetKindTool
}

func parseArgumentObject(arguments string) map[string]any {
	value := strings.TrimSpace(arguments)
	var decoded any
	for depth := 0; depth < 5 && value != ""; depth++ {
		if err := json.Unmarshal([]byte(value), &decoded); err != nil {
			return nil
		}
		next, ok := decoded.(string)
		if !ok {
			break
		}
		value = strings.TrimSpace(next)
		decoded = nil
	}
	object, _ := decoded.(map[string]any)
	return object
}

func assetKindLabel(kind AssetKind) string {
	return map[AssetKind]string{
		AssetKindAgent: "Agent", AssetKindSubagent: "Subagent",
		AssetKindMCP: "MCP", AssetKindRAG: "RAG",
		AssetKindFile: "文件", AssetKindNetwork: "网络",
		AssetKindProcess: "进程", AssetKindTool: "工具",
	}[kind]
}

// sessionTopologyBuilder folds transport messages and security audits into a
// stable graph. Repeated streaming snapshots update nodes in place.
type sessionTopologyBuilder struct {
	graph           SessionTopology
	nodes           map[string]*TopologyNode
	edges           map[string]*TopologyEdge
	riskAttachments []string
}

func newSessionTopologyBuilder(sessionID string) *sessionTopologyBuilder {
	return newTopologyBuilder(sessionID, "")
}

func newTopologyBuilder(sessionID, executionKey string) *sessionTopologyBuilder {
	topologyID := topologyIDForSession(sessionID)
	return newTopologyBuilderWithID(sessionID, executionKey, topologyID)
}

func newTopologyBuilderWithID(sessionID, executionKey, topologyID string) *sessionTopologyBuilder {
	now := time.Now().UTC()
	return &sessionTopologyBuilder{
		graph: SessionTopology{
			TopologySummary: TopologySummary{
				SchemaVersion: topologySchemaVersion,
				TopologyID:    topologyID, SessionID: sessionID, ExecutionKey: executionKey,
				AssetCounts: make(map[string]int), Status: "new",
				CreatedAt: now, UpdatedAt: now,
			},
			Legend: []string{"agent", "subagent", "mcp", "rag", "file", "network", "process", "tool"},
		},
		nodes: make(map[string]*TopologyNode),
		edges: make(map[string]*TopologyEdge),
	}
}

// UpgradeSessionTopology reclassifies persisted tool calls with the current
// rules and refreshes summary counters. It allows old snapshots to be repaired
// even when the original transcript is no longer available.
func UpgradeSessionTopology(graph SessionTopology) (SessionTopology, bool) {
	if graph.SchemaVersion >= topologySchemaVersion {
		return graph, false
	}
	legacyKinds := make(map[string]AssetKind, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if node.CallID != "" && node.Kind != "" {
			legacyKinds[node.ID] = node.Kind
		}
	}
	for index := range graph.Nodes {
		node := &graph.Nodes[index]
		if node.CallID == "" && node.Kind == AssetKindAgent {
			continue
		}
		name := strings.TrimSpace(node.ToolName)
		if name == "" {
			name = strings.TrimSpace(node.Label)
		}
		node.Kind = assetKindForTool(name, node.Arguments)
		if node.Kind == AssetKindTool && legacyKinds[node.ID] != "" {
			node.Kind = legacyKinds[node.ID]
		}
		if _, known := assetKindForToolName(name); !known && node.Kind == AssetKindAgent {
			if legacy := legacyKinds[node.ID]; legacy != "" && legacy != AssetKindAgent {
				node.Kind = legacy
			}
		}
	}
	graph.AssetCounts = make(map[string]int)
	graph.ToolCount = 0
	for _, node := range graph.Nodes {
		graph.AssetCounts[string(node.Kind)]++
		if node.Kind != AssetKindAgent {
			graph.ToolCount++
		}
	}
	graph.SchemaVersion = topologySchemaVersion
	graph.UpdatedAt = time.Now().UTC()
	return graph, true
}

func (b *sessionTopologyBuilder) addNode(node TopologyNode) *TopologyNode {
	if existing := b.nodes[node.ID]; existing != nil {
		return existing
	}
	if len(b.nodes) >= maxTopologyNodes {
		return nil
	}
	node.TopologyID = b.graph.TopologyID
	node.SessionID = b.graph.SessionID
	b.nodes[node.ID] = &node
	return b.nodes[node.ID]
}

func (b *sessionTopologyBuilder) addEdge(from, to, kind, label string, concurrent bool) {
	if from == "" || to == "" || from == to || len(b.edges) >= maxTopologyEdges {
		return
	}
	id := edgeID(from, to, kind)
	if _, ok := b.edges[id]; ok {
		return
	}
	b.edges[id] = &TopologyEdge{ID: id, From: from, To: to, Kind: kind, Label: label, Concurrent: concurrent}
}

func (b *sessionTopologyBuilder) rootNode(label string) string {
	node := b.addNode(TopologyNode{
		ID: "root-" + b.graph.TopologyID, Kind: AssetKindAgent,
		Label: label, Status: "completed", StartedAt: b.graph.CreatedAt,
	})
	if node == nil {
		return ""
	}
	return node.ID
}

func (b *sessionTopologyBuilder) finish(flowIDs []string) SessionTopology {
	b.graph.FlowIDs = appendUniqueString(b.graph.FlowIDs, flowIDs...)
	sort.Strings(b.graph.FlowIDs)
	nodes := make([]TopologyNode, 0, len(b.nodes))
	for _, node := range b.nodes {
		nodes = append(nodes, *node)
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Sequence != nodes[j].Sequence {
			return nodes[i].Sequence < nodes[j].Sequence
		}
		if nodes[i].StartedAt.Equal(nodes[j].StartedAt) {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].StartedAt.Before(nodes[j].StartedAt)
	})
	b.graph.Nodes = nodes
	b.graph.Edges = make([]TopologyEdge, 0, len(b.edges))
	for _, edge := range b.edges {
		b.graph.Edges = append(b.graph.Edges, *edge)
	}
	sort.SliceStable(b.graph.Edges, func(i, j int) bool {
		if b.graph.Edges[i].From == b.graph.Edges[j].From {
			return b.graph.Edges[i].To < b.graph.Edges[j].To
		}
		return b.graph.Edges[i].From < b.graph.Edges[j].From
	})
	b.graph.NodeCount = len(b.graph.Nodes)
	b.graph.EdgeCount = len(b.graph.Edges)
	b.graph.AssetCounts = make(map[string]int)
	b.graph.RiskLevel = ""
	b.graph.RiskCount = 0
	b.graph.ToolCount = 0
	for _, node := range b.graph.Nodes {
		b.graph.AssetCounts[string(node.Kind)]++
		if node.Kind != AssetKindAgent {
			b.graph.ToolCount++
		}
		if node.RiskLevel != "" && node.RiskLevel != "low" {
			b.graph.RiskCount++
			b.graph.RiskLevel = higherTopologyRisk(b.graph.RiskLevel, node.RiskLevel)
		}
	}
	if b.graph.RiskLevel == "" {
		b.graph.RiskLevel = "low"
	}
	if b.graph.UnattributedRiskLevel != "" {
		b.graph.RiskLevel = higherTopologyRisk(b.graph.RiskLevel, b.graph.UnattributedRiskLevel)
		if b.graph.UnattributedRiskLevel != "low" {
			b.graph.RiskCount++
		}
	}
	if b.graph.NodeCount == 0 {
		b.graph.Status = "empty"
	} else if b.graph.RiskCount > 0 {
		b.graph.Status = "at_risk"
	} else {
		b.graph.Status = "completed"
	}
	b.graph.UpdatedAt = time.Now().UTC()
	return b.graph
}

func marshalTopology(graph SessionTopology) ([]byte, error) {
	return json.Marshal(graph)
}

// CallID returns the stable identifier used to correlate a tool_use with its
// tool_result. Messages without protocol IDs get a deterministic fallback.
func CallID(message ConversationItem) string {
	if callID := strings.TrimSpace(message.ToolUseID); callID != "" {
		return callID
	}
	sum := sha256.Sum256([]byte(message.FlowID + "\x00" + message.Event + "\x00" + message.Content))
	return "derived-" + hex.EncodeToString(sum[:6])
}

func topologyCallID(message ConversationItem, index int) string {
	return CallID(message)
}

// BuildSessionTopology derives a graph from the normalized conversation and
// LLM Guard audit evidence. The caller persists the result as one snapshot.
type ConversationItem struct {
	Role           string    `json:"role"`
	Content        string    `json:"content"`
	Direction      string    `json:"direction,omitempty"`
	Protocol       string    `json:"protocol"`
	Event          string    `json:"event,omitempty"`
	ToolName       string    `json:"tool_name,omitempty"`
	ToolUseID      string    `json:"tool_use_id,omitempty"`
	PairID         string    `json:"pair_id,omitempty"`
	PairStatus     string    `json:"pair_status,omitempty"`
	ExchangeID     string    `json:"exchange_id,omitempty"`
	ExchangeStatus string    `json:"exchange_status,omitempty"`
	ExchangeNumber int       `json:"exchange_number,omitempty"`
	IsError        bool      `json:"is_error,omitempty"`
	Source         string    `json:"source,omitempty"`
	SegmentID      string    `json:"segment_id,omitempty"`
	Sequence       int       `json:"sequence,omitempty"`
	FlowID         string    `json:"flow_id"`
	Time           time.Time `json:"time"`
}

func BuildSessionTopology(
	sessionID string,
	flowIDs []string,
	items []ConversationItem,
	results []securityaudit.AuditResult,
) SessionTopology {
	return BuildExecutionTopology(sessionID, "", flowIDs, items, results)
}

// BuildExecutionTopology builds and identifies the graph for one agent
// execution. The execution key is part of the stable topology ID so opening a
// merged session does not overwrite another execution's persisted graph.
func BuildExecutionTopology(
	sessionID, executionKey string,
	flowIDs []string,
	items []ConversationItem,
	results []securityaudit.AuditResult,
) SessionTopology {
	executionKey = strings.TrimSpace(executionKey)
	topologyID := topologyIDForSession(sessionID)
	if executionKey != "" {
		topologyID = topologyIDForSession(sessionID + "\x00" + executionKey)
	}
	builder := newTopologyBuilderWithID(sessionID, executionKey, topologyID)
	if len(items) == 0 && len(results) == 0 {
		return builder.finish(flowIDs)
	}
	rootLabel := "Agent 会话"
	if len(results) > 0 && results[0].AgentType != "" {
		rootLabel = results[0].AgentType
	}
	rootID := builder.rootNode(rootLabel)
	callNodes := make(map[string]*TopologyNode)
	callOrder := make([]string, 0)
	callLookup := make(map[string]string)
	lastCallID := ""
	turnIndex := 0
	usedSequences := make(map[int]bool)
	messageTime := func(item ConversationItem) time.Time {
		if !item.Time.IsZero() {
			return item.Time.UTC()
		}
		return time.Now().UTC()
	}
	exactPairStatus := make(map[string]string)
	expiredPairs := make(map[string]bool)
	for _, item := range items {
		id := strings.TrimSpace(item.ToolUseID)
		if id == "" || strings.TrimSpace(item.PairStatus) == "" {
			continue
		}
		exactPairStatus[id] = item.PairStatus
		if strings.EqualFold(strings.TrimSpace(item.PairStatus), "expired") {
			expiredPairs[id] = true
		}
	}
	pairedCalls, pairedResults := make(map[string]bool), make(map[string]bool)
	for _, item := range items {
		id := strings.TrimSpace(item.ToolUseID)
		if id == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Event)) {
		case "tool_use", "function_call":
			pairedCalls[id] = true
		case "tool_result", "function_result":
			pairedResults[id] = true
		}
	}
	pairState := func(item ConversationItem) (string, string) {
		id := strings.TrimSpace(item.ToolUseID)
		if id == "" {
			return "", ""
		}
		if expiredPairs[id] {
			return id, "expired"
		}
		event := strings.ToLower(strings.TrimSpace(item.Event))
		switch event {
		case "tool_use", "function_call":
			if pairedResults[id] {
				return id, "paired"
			}
			return id, "pending"
		case "tool_result", "function_result":
			if pairedCalls[id] {
				return id, "paired"
			}
			return id, "orphan"
		default:
			return exactPairStatus[id], exactPairStatus[id]
		}
	}
	for index, item := range items {
		event := strings.ToLower(strings.TrimSpace(item.Event))
		if event != "tool_use" && event != "function_call" &&
			event != "tool_result" && event != "function_result" {
			if event == "message" && item.Role == "user" {
				turnIndex++
			}
			continue
		}
		callID := topologyCallID(item, index)
		pairID, pairStatus := pairState(item)
		exactCallID := strings.TrimSpace(item.ToolUseID)
		nodeID := nodeIDForCall(topologySessionCallScope(sessionID, executionKey), callID)
		node := callNodes[callID]
		if node == nil {
			sequence := item.Sequence
			for sequence <= 0 || usedSequences[sequence] {
				sequence++
			}
			usedSequences[sequence] = true
			finalName := strings.TrimSpace(item.ToolName)
			kind := assetKindForTool(finalName, item.Content)
			if finalName == "" {
				finalName = assetKindLabel(kind)
			}
			node = &TopologyNode{
				ID: nodeID, FlowID: item.FlowID, CallID: exactCallID,
				PairID: pairID, PairStatus: pairStatus,
				Kind: kind, ToolName: finalName, Label: finalName,
				Status: "running", StartedAt: messageTime(item),
				Sequence: sequence, Arguments: boundedTopologyText(item.Content),
				ArgumentsFull: boundedTopologyDetail(item.Content),
				Attributes:    map[string]string{"direction": item.Direction, "protocol": item.Protocol},
			}
			builder.addNode(*node)
			callNodes[callID] = builder.nodes[nodeID]
			callOrder = append(callOrder, callID)
			callLookup[callID] = nodeID
			builder.addEdge(rootID, nodeID, "invokes", "调用", false)
			if lastCallID != "" {
				builder.addEdge(callLookup[lastCallID], nodeID, "sequence", "随后", false)
			}
			lastCallID = callID
		}
		node = callNodes[callID]
		if node == nil {
			continue
		}
		switch event {
		case "tool_use", "function_call":
			if pairStatus != "" {
				node.PairStatus = pairStatus
			}
			if pairID != "" {
				node.PairID = pairID
			}
			if strings.TrimSpace(item.ToolName) != "" {
				node.ToolName = strings.TrimSpace(item.ToolName)
				node.Label = node.ToolName
			}
			if item.Content != "" {
				node.Arguments = boundedTopologyText(item.Content)
				node.ArgumentsFull = boundedTopologyDetail(item.Content)
			}
			if node.Kind == "" {
				node.Kind = assetKindForTool(node.ToolName, node.Arguments)
			}
		case "tool_result", "function_result":
			if pairStatus != "" {
				node.PairStatus = pairStatus
			}
			if pairID != "" {
				node.PairID = pairID
			}
			node.Result = boundedTopologyText(item.Content)
			node.ResultFull = boundedTopologyDetail(item.Content)
			node.IsError = item.IsError
			node.FinishedAt = messageTime(item)
			node.Status = topologyStatus(true, true, item.IsError)
		}
		if item.IsError {
			node.IsError = true
			node.Status = "error"
		}
		if node.FinishedAt.IsZero() && item.Direction == "response" && node.Status == "running" {
			node.FinishedAt = messageTime(item)
		}
		if node.ArgumentsFull != "" || node.ResultFull != "" {
			node.DetailAvailable = true
		}
	}
	builder.applyRisks(results, callLookup)
	builder.graph.HistorySummaries = collectHistorySummaries(results)
	// A tool_result normally closes a call, but long-running tools may keep
	// executing after the transcript snapshot ends. Persist a finish time only
	// when the transcript provides one; concurrency inference applies the same
	// bounded window to calls that remain open.
	// Concurrency is inferred from overlapping execution, not from identical
	// import timestamps. A call is concurrent with another only when it starts
	// before the earlier call has produced its result. Sequential tool_use /
	// tool_result pairs therefore stay sequential even if a transcript import
	// assigned every message the same wall-clock timestamp.
	batches := concurrentBatches(items, callNodes)
	for index, callID := range callOrder {
		node := callNodes[callID]
		if node == nil {
			continue
		}
		if node.Attributes == nil {
			node.Attributes = make(map[string]string)
		}
		node.Attributes["call_order"] = strconv.Itoa(index + 1)
		node.Attributes["concurrency_batch"] = strconv.Itoa(batches[callID])
	}
	for callID, batch := range batches {
		node := callNodes[callID]
		if node == nil || batch == 0 {
			continue
		}
		for otherID, otherBatch := range batches {
			if otherID == callID || otherBatch != batch {
				continue
			}
			other := callNodes[otherID]
			if other == nil || other.Sequence <= node.Sequence {
				continue
			}
			builder.addEdge(node.ID, other.ID, "concurrent", "并发", true)
		}
	}
	return builder.finish(flowIDs)
}

// concurrentBatches keeps the set of calls still awaiting a result in
// transcript order. Each new call joins the current open batch; once its result
// arrives the call is removed. A batch identifier of 0 means the call ran alone
// and has no concurrency edge.
func concurrentBatches(items []ConversationItem, nodes map[string]*TopologyNode) map[string]int {
	result := make(map[string]int, len(nodes))
	open := make([]string, 0)
	started := make(map[string]bool, len(nodes))
	closed := make(map[string]bool, len(nodes))
	lastStart := make(map[string]time.Time, len(nodes))
	batchSize := make(map[int]int)
	nextBatch := 0
	// A concurrent branch should stay readable. Large imports can leave dozens
	// of calls with an identical timestamp; cap a batch at eight calls so the
	// topology never degrades into an all-to-all mesh.
	const maxConcurrencyBatch = 8
	// Only calls that begin within this window of an already-open call are
	// considered concurrent. A transcript import can collapse a long session
	// onto one timestamp; without a window, thousands of calls would appear to
	// overlap and the graph would become an unreadable mesh.
	const concurrencyWindow = 2 * time.Second
	for _, item := range items {
		event := strings.ToLower(strings.TrimSpace(item.Event))
		if event != "tool_use" && event != "function_call" &&
			event != "tool_result" && event != "function_result" {
			continue
		}
		callID := CallID(item)
		node := nodes[callID]
		if node == nil {
			continue
		}
		switch event {
		case "tool_use", "function_call":
			if started[callID] {
				continue
			}
			started[callID] = true
			startTime := node.StartedAt
			if lastStart[callID].IsZero() && node.StartedAt.IsZero() {
				startTime = time.Now().UTC()
			}
			lastStart[callID] = startTime
			// Drop calls that have been pending longer than the concurrency
			// window. Unfinished calls (for example a long image inspection)
			// must not keep the batch open for the rest of the session.
			if len(open) > maxConcurrencyBatch-1 {
				open = open[len(open)-(maxConcurrencyBatch-1):]
			}
			recent := make([]string, 0, len(open)+1)
			overlaps := make([]string, 0, len(open))
			for _, pending := range open {
				pendingStart := lastStart[pending]
				if pendingStart.IsZero() || startTime.Sub(pendingStart) <= concurrencyWindow {
					recent = append(recent, pending)
					overlaps = append(overlaps, pending)
				}
			}
			open = append(recent, callID)
			if len(overlaps) == 0 {
				continue
			}
			if len(overlaps) > maxConcurrencyBatch-1 {
				overlaps = overlaps[len(overlaps)-(maxConcurrencyBatch-1):]
			}
			batch := 0
			for _, pending := range overlaps {
				if candidate := result[pending]; candidate != 0 && batchSize[candidate] < maxConcurrencyBatch {
					batch = candidate
					break
				}
			}
			if batch == 0 {
				nextBatch++
				batch = nextBatch
			}
			if batchSize[batch] >= maxConcurrencyBatch {
				continue
			}
			if result[callID] == 0 {
				result[callID] = batch
				batchSize[batch]++
			}
			for _, pending := range overlaps {
				if result[pending] == 0 {
					result[pending] = batch
					batchSize[batch]++
				}
			}
		case "tool_result", "function_result":
			if !started[callID] || closed[callID] {
				continue
			}
			closed[callID] = true
			remaining := open[:0]
			for _, pending := range open {
				if pending != callID {
					remaining = append(remaining, pending)
				}
			}
			open = remaining
		}
	}
	return result
}

// collectHistorySummaries keeps the newest version of each incremental LLM
// Guard summary. Audit results may repeat the full chain, so summaries are
// deduplicated by ID before being ordered from the oldest checkpoint to the
// newest. The limit prevents a long-lived session from bloating every snapshot.
func collectHistorySummaries(results []securityaudit.AuditResult) []securityaudit.HistorySummary {
	if len(results) == 0 {
		return nil
	}
	type summaryEntry struct {
		summary  securityaudit.HistorySummary
		audited  time.Time
		position int
	}
	byID := make(map[string]summaryEntry)
	position := 0
	for _, result := range results {
		for _, summary := range result.HistorySummaries {
			position++
			id := strings.TrimSpace(summary.ID)
			if id == "" {
				continue
			}
			candidate := summaryEntry{
				summary: boundedHistorySummary(summary), audited: result.AuditedAt,
				position: position,
			}
			current, exists := byID[id]
			if !exists || candidate.audited.After(current.audited) ||
				(candidate.audited.Equal(current.audited) && candidate.position < current.position) {
				byID[id] = candidate
			}
		}
	}
	summaries := make([]securityaudit.HistorySummary, 0, len(byID))
	for _, entry := range byID {
		summaries = append(summaries, entry.summary)
	}
	summaries = securityaudit.OrderHistorySummaries(summaries)
	if len(summaries) > maxTopologySummaries {
		summaries = summaries[len(summaries)-maxTopologySummaries:]
	}
	return summaries
}

func boundedHistorySummary(summary securityaudit.HistorySummary) securityaudit.HistorySummary {
	summary.ID = strings.TrimSpace(summary.ID)
	summary.PreviousSummaryID = strings.TrimSpace(summary.PreviousSummaryID)
	summary.Facts = boundedSummaryValues(summary.Facts)
	summary.Instructions = boundedSummaryValues(summary.Instructions)
	summary.Signals = boundedSummaryValues(summary.Signals)
	summary.Uncertainties = boundedSummaryValues(summary.Uncertainties)
	summary.DeltaSourceGroupIDs = boundedSummaryGroupIDs(summary.DeltaSourceGroupIDs)
	summary.CoveredSourceGroupIDs = boundedSummaryGroupIDs(summary.CoveredSourceGroupIDs)
	summary.SourceGroupIDs = boundedSummaryGroupIDs(summary.SourceGroupIDs)
	return summary
}

func boundedSummaryGroupIDs(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	capacity := len(values)
	if capacity > maxSummaryGroupIDs {
		capacity = maxSummaryGroupIDs
	}
	result := make([]string, 0, capacity)
	for _, value := range values {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		result = append(result, value)
		if len(result) >= maxSummaryGroupIDs {
			break
		}
	}
	return result
}

func boundedSummaryValues(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	capacity := len(values)
	if capacity > maxSummaryValues {
		capacity = maxSummaryValues
	}
	result := make([]string, 0, capacity)
	for _, value := range values {
		value = previewRunes(value, maxSummaryValueRunes)
		if value == "" {
			continue
		}
		result = append(result, value)
		if len(result) >= maxSummaryValues {
			break
		}
	}
	return result
}

func naturalSummaryOrder(left, right string) bool {
	leftNumber, leftSuffix := splitNumericSuffix(left)
	rightNumber, rightSuffix := splitNumericSuffix(right)
	if leftNumber != rightNumber {
		return leftNumber < rightNumber
	}
	return leftSuffix < rightSuffix
}

func splitNumericSuffix(value string) (int, string) {
	value = strings.TrimSpace(value)
	end := len(value)
	for end > 0 && value[end-1] >= '0' && value[end-1] <= '9' {
		end--
	}
	if end == len(value) {
		return 0, value
	}
	number := 0
	for _, digit := range value[end:] {
		number = number*10 + int(digit-'0')
	}
	return number, value[:end]
}

// applyRisks maps LLM Guard audit results to tool nodes. Exact call IDs and
// segment IDs are authoritative; evidence text is only a fallback. A risk that
// cannot be attributed remains in the session summary rather than being
// silently attached to an arbitrary call.
func (b *sessionTopologyBuilder) applyRisks(
	results []securityaudit.AuditResult,
	callLookup map[string]string,
) {
	if b == nil || len(results) == 0 {
		return
	}
	bySegment := make(map[string]string)
	byCall := make(map[string]string)
	for callID, nodeID := range callLookup {
		byCall[strings.TrimSpace(callID)] = nodeID
	}
	evidenceIndex := make([]struct {
		nodeID string
		text   string
	}, 0)
	for _, result := range results {
		if normalizeRiskLevel(result.RiskLevel) == "" || result.RiskLevel == "low" {
			continue
		}
		before := len(b.riskAttachments)
		categories := append([]string(nil), result.Categories...)
		for _, finding := range result.Findings {
			categories = appendUniqueString(categories, finding.Category)
		}
		evidence := make([]string, 0, len(result.Evidence)+1)
		for _, item := range result.Evidence {
			if text := strings.TrimSpace(item.Text); text != "" {
				evidence = append(evidence, previewRunes(text, 500))
			}
			if item.SegmentID != "" {
				nodeID := bySegment[item.SegmentID]
				if nodeID == "" {
					nodeID = byCall[item.SegmentID]
				}
				if nodeID != "" {
					b.attachRisk(nodeID, result, categories, evidence)
				}
			}
		}
		if strings.TrimSpace(result.Reason) != "" {
			evidence = append(evidence, previewRunes(result.Reason, 500))
		}
		// Transport-level messages often carry the tool call ID directly in the
		// audit conversation; use that before text matching.
		for _, message := range result.Conversation {
			if message.ToolUseID == "" {
				continue
			}
			nodeID := byCall[strings.TrimSpace(message.ToolUseID)]
			if nodeID == "" {
				continue
			}
			bySegment[message.SegmentID] = nodeID
			b.attachRisk(nodeID, result, categories, evidence)
		}
		for _, item := range result.Evidence {
			for _, message := range result.Conversation {
				if message.ToolUseID != "" && item.Text != "" &&
					strings.Contains(item.Text, message.ToolUseID) {
					if nodeID := byCall[message.ToolUseID]; nodeID != "" {
						b.attachRisk(nodeID, result, categories, evidence)
					}
				}
			}
		}
		// Keep bounded evidence for a final substring pass over tool arguments
		// and results. This catches audits that omit segment IDs.
		text := strings.Join(evidence, " ")
		for _, resultMessage := range result.Conversation {
			if resultMessage.ToolUseID == "" {
				continue
			}
			nodeID := byCall[resultMessage.ToolUseID]
			if nodeID == "" {
				continue
			}
			if text != "" && (strings.Contains(text, resultMessage.Content) ||
				strings.Contains(resultMessage.Content, text)) {
				b.attachRisk(nodeID, result, categories, evidence)
			}
		}
		for nodeID, node := range b.nodes {
			if node.CallID == "" {
				continue
			}
			if evidenceIndexHas(evidenceIndex, nodeID) {
				continue
			}
			if toolRiskMatches(text, node) {
				b.attachRisk(nodeID, result, categories, evidence)
			}
		}
		if len(b.riskAttachments) == before {
			b.graph.UnattributedRiskLevel = higherTopologyRisk(b.graph.UnattributedRiskLevel, result.RiskLevel)
			if result.Reason != "" && b.graph.UnattributedRiskReason == "" {
				b.graph.UnattributedRiskReason = previewRunes(result.Reason, 500)
			}
			for _, category := range categories {
				b.graph.UnattributedRiskCategories = appendUniqueString(b.graph.UnattributedRiskCategories, category)
			}
			if result.ID != "" {
				b.graph.UnattributedRiskAuditIDs = appendUniqueString(b.graph.UnattributedRiskAuditIDs, result.ID)
			}
		}
	}
}

func evidenceIndexHas(index []struct {
	nodeID string
	text   string
}, nodeID string) bool {
	for _, entry := range index {
		if entry.nodeID == nodeID {
			return true
		}
	}
	return false
}

func toolRiskMatches(evidence string, node *TopologyNode) bool {
	if node == nil || strings.TrimSpace(evidence) == "" {
		return false
	}
	haystack := strings.ToLower(evidence)
	for _, needle := range []string{node.CallID, node.ToolName, node.Label, node.Arguments, node.Result} {
		needle = strings.ToLower(strings.TrimSpace(needle))
		if len(needle) >= 4 && strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

func (b *sessionTopologyBuilder) attachRisk(
	nodeID string,
	result securityaudit.AuditResult,
	categories, evidence []string,
) {
	node := b.nodes[nodeID]
	if node == nil {
		return
	}
	b.riskAttachments = appendUniqueString(b.riskAttachments, nodeID+"\x00"+result.ID)
	node.RiskLevel = higherTopologyRisk(node.RiskLevel, result.RiskLevel)
	if result.Action != "" {
		if node.RiskAction == "" || actionRank(result.Action) > actionRank(node.RiskAction) {
			node.RiskAction = result.Action
		}
	}
	if result.Reason != "" && node.RiskReason == "" {
		node.RiskReason = previewRunes(result.Reason, 500)
	}
	for _, category := range categories {
		if category = strings.TrimSpace(category); category != "" {
			node.RiskCategories = appendUniqueString(node.RiskCategories, category)
		}
	}
	// Keep only a bounded, non-duplicated evidence set per tool.
	for _, text := range evidence {
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		if len(node.RiskEvidence) >= 8 {
			break
		}
		node.RiskEvidence = appendUniqueString(node.RiskEvidence, previewRunes(text, 500))
	}
	if result.ID != "" {
		node.RiskAuditIDs = appendUniqueString(node.RiskAuditIDs, result.ID)
	}
}

func topologiesToSearchItems(graph SessionTopology) []ToolCallSearchItem {
	items := make([]ToolCallSearchItem, 0, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if node.Kind == AssetKindAgent {
			continue
		}
		items = append(items, ToolCallSearchItem{
			ID: node.ID, TopologyID: node.TopologyID, SessionID: node.SessionID,
			FlowID: node.FlowID, CallID: node.CallID, PairID: node.PairID,
			PairStatus: node.PairStatus, Kind: node.Kind,
			ToolName: node.ToolName, Label: node.Label, Status: node.Status,
			RiskLevel: node.RiskLevel, RiskCount: len(node.RiskAuditIDs),
			Sequence: node.Sequence, UpdatedAt: graph.UpdatedAt,
		})
	}
	return items
}

func appendUniqueString(values []string, additions ...string) []string {
	for _, value := range additions {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		found := false
		for _, current := range values {
			if current == value {
				found = true
				break
			}
		}
		if !found {
			values = append(values, value)
		}
	}
	return values
}

func previewRunes(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 || len([]rune(value)) <= limit {
		return value
	}
	return string([]rune(value)[:limit]) + "…"
}

func actionRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "block":
		return 3
	case "review":
		return 2
	case "allow":
		return 1
	default:
		return 0
	}
}
