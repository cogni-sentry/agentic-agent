package networktopology

import "time"

const MaxExchangeBodyBytes int64 = 4 << 20

type Protocol string

const (
	ProtocolA2A Protocol = "a2a"
	ProtocolMCP Protocol = "mcp"
)

type Confidence string

const (
	ConfidenceConfirmed   Confidence = "confirmed"
	ConfidenceInferred    Confidence = "inferred"
	ConfidenceAmbiguous   Confidence = "ambiguous"
	ConfidenceUnsupported Confidence = "unsupported"
)

type NodeType string

const (
	NodeTerminal       NodeType = "terminal"
	NodeAsset          NodeType = "asset"
	NodeAgentExecution NodeType = "agent_execution"
	NodeSession        NodeType = "session"
	NodeNetworkSession NodeType = "network_session"
	NodeA2AAgent       NodeType = "a2a_agent"
	NodeA2ATask        NodeType = "a2a_task"
	NodeMCPClient      NodeType = "mcp_client"
	NodeMCPServer      NodeType = "mcp_server"
	NodeMCPTool        NodeType = "mcp_tool"
	NodeModelProvider  NodeType = "model_provider"
	NodeEndpoint       NodeType = "endpoint"
	NodeFinding        NodeType = "finding"
)

type RelationKind string

const (
	RelationContains       RelationKind = "contains"
	RelationStarts         RelationKind = "starts"
	RelationNetworkAccess  RelationKind = "network_access"
	RelationA2ACall        RelationKind = "a2a_call"
	RelationA2AResult      RelationKind = "a2a_result"
	RelationMCPCall        RelationKind = "mcp_call"
	RelationMCPResult      RelationKind = "mcp_result"
	RelationLLMCall        RelationKind = "llm_call"
	RelationDelegate       RelationKind = "delegate"
	RelationSessionLink    RelationKind = "session_link"
	RelationSharedEndpoint RelationKind = "shared_endpoint"
	RelationDataFlow       RelationKind = "data_flow"
	RelationRiskEvidence   RelationKind = "risk_evidence"
)

type Exchange struct {
	ExchangeID       string
	FlowID           string
	NetworkSessionID string
	TerminalID       string
	AppID            string
	TeamID           string
	ProcessPath      string
	ChatSessionID    string
	Method           string
	Host             string
	Path             string
	StatusCode       int
	ObservedAt       time.Time
	Decision         string
	RequestHeaders   map[string][]string
	ResponseHeaders  map[string][]string
	RequestBody      []byte
	ResponseBody     []byte
}

// TrafficObservation is the frozen gateway-to-decoder event contract.
type TrafficObservation = Exchange

type ProtocolCall struct {
	ID               string
	Protocol         Protocol
	Operation        string
	ActualCall       bool
	ExchangeID       string
	FlowID           string
	NetworkSessionID string
	TerminalID       string
	AppID            string
	TeamID           string
	ProcessPath      string
	ChatSessionID    string
	SessionInferred  bool
	Method           string
	Host             string
	Path             string
	JSONRPCID        string
	ContextID        string
	TaskID           string
	MessageID        string
	MCPSessionID     string
	ServerName       string
	ToolName         string
	Status           string
	Error            string
	Decision         string
	RequestObserved  bool
	ResponseObserved bool
	StartedAt        time.Time
	FinishedAt       time.Time
	Confidence       Confidence
	Evidence         []string
}

type Node struct {
	ID               string            `json:"id"`
	Type             NodeType          `json:"type"`
	Label            string            `json:"label"`
	SubLabel         string            `json:"sub_label,omitempty"`
	TerminalID       string            `json:"terminal_id,omitempty"`
	AssetID          string            `json:"asset_id,omitempty"`
	AgentExecutionID string            `json:"agent_execution_id,omitempty"`
	SessionID        string            `json:"session_id,omitempty"`
	Host             string            `json:"host,omitempty"`
	Path             string            `json:"path,omitempty"`
	Status           string            `json:"status,omitempty"`
	FirstSeen        time.Time         `json:"first_seen,omitempty"`
	LastSeen         time.Time         `json:"last_seen,omitempty"`
	Attributes       map[string]string `json:"attributes,omitempty"`
}

type Relation struct {
	ID               string       `json:"id"`
	SourceNodeID     string       `json:"source_node_id"`
	TargetNodeID     string       `json:"target_node_id"`
	Kind             RelationKind `json:"kind"`
	Protocol         Protocol     `json:"protocol,omitempty"`
	Operation        string       `json:"operation,omitempty"`
	Direction        string       `json:"direction"`
	Confidence       Confidence   `json:"confidence"`
	FlowID           string       `json:"flow_id,omitempty"`
	NetworkSessionID string       `json:"network_session_id,omitempty"`
	AgentExecutionID string       `json:"agent_execution_id,omitempty"`
	SourceSessionID  string       `json:"source_session_id,omitempty"`
	TargetSessionID  string       `json:"target_session_id,omitempty"`
	A2AContextID     string       `json:"a2a_context_id,omitempty"`
	A2ATaskID        string       `json:"a2a_task_id,omitempty"`
	MCPSessionID     string       `json:"mcp_session_id,omitempty"`
	MCPRequestID     string       `json:"mcp_request_id,omitempty"`
	Status           string       `json:"status,omitempty"`
	FirstSeen        time.Time    `json:"first_seen"`
	LastSeen         time.Time    `json:"last_seen"`
	CallCount        int64        `json:"call_count"`
	Evidence         []string     `json:"evidence,omitempty"`
}

type NeighborGroup struct {
	Direction    string       `json:"direction"`
	NodeType     NodeType     `json:"node_type"`
	RelationKind RelationKind `json:"relation_kind"`
	Count        int          `json:"count"`
	RiskCount    int          `json:"risk_count,omitempty"`
}

type Subgraph struct {
	RootID    string          `json:"root_id"`
	Revision  string          `json:"revision"`
	Depth     int             `json:"depth"`
	Nodes     []Node          `json:"nodes"`
	Relations []Relation      `json:"relations"`
	Groups    []NeighborGroup `json:"groups"`
	Truncated bool            `json:"truncated"`
}

type CoverageSummary struct {
	ProtocolCalls        int     `json:"protocol_calls"`
	ConfirmedCalls       int     `json:"confirmed_calls"`
	AmbiguousRelations   int     `json:"ambiguous_relations"`
	UnsupportedRelations int     `json:"unsupported_relations"`
	UnresolvedTargets    int     `json:"unresolved_targets"`
	UnpairedCalls        int     `json:"unpaired_calls"`
	CoverageGaps         int     `json:"coverage_gaps"`
	DroppedEvents        int64   `json:"dropped_events"`
	CoverageRate         float64 `json:"coverage_rate"`
}

type CoverageGap struct {
	ID         string `json:"id"`
	Protocol   Protocol
	Code       string
	Reason     string
	ExchangeID string
	FlowID     string
	TerminalID string
	ObservedAt time.Time
}

type Analysis struct {
	Calls []ProtocolCall
	Gaps  []CoverageGap
}

func (a Analysis) Empty() bool {
	return len(a.Calls) == 0 && len(a.Gaps) == 0
}
