package assets

import (
	"context"
	"errors"
	"time"

	"agentic-agent/internal/telemetry"
)

var ErrLocalConversationRefreshBusy = errors.New("local conversation refresh is busy")

// LocalConversationSnapshot is the unredacted, in-memory view of one
// application-owned local conversation. Asset inventory adapters produce it
// from validated transcript records; it is never written to the asset table or
// included in the management inventory payload.
//
// The snapshot intentionally carries the same role-bearing messages that an
// AI transport adapter would produce. Guard's security pipeline converts it to
// synthetic request/response payloads so local transcripts and intercepted
// network traffic use one classification, regex, audit and reporting path.
type LocalConversationSnapshot struct {
	Home          string                       `json:"home"`
	Source        string                       `json:"source"`
	CaptureSource string                       `json:"capture_source"`
	AppID         string                       `json:"app_id"`
	AppName       string                       `json:"app_name"`
	Provider      string                       `json:"provider"`
	TargetHost    string                       `json:"target_host"`
	Protocol      string                       `json:"protocol"`
	SessionID     string                       `json:"session_id"`
	Model         string                       `json:"model,omitempty"`
	Title         string                       `json:"title,omitempty"`
	Workspace     string                       `json:"workspace,omitempty"`
	UpdatedAt     time.Time                    `json:"updated_at"`
	Messages      []telemetry.AIMessagePreview `json:"messages"`
	Truncated     bool                         `json:"truncated,omitempty"`
}

// LocalConversationProvider is implemented by asset scanners that maintain
// normalized application history. Manager asks for the latest bounded
// snapshots after every successful inventory refresh.
type LocalConversationProvider interface {
	LocalConversationSnapshots() []LocalConversationSnapshot
}

// LocalConversationConsumer accepts snapshots produced by asset discovery.
// Implementations must return promptly; expensive matching and uploads belong
// on their own bounded worker path.
type LocalConversationConsumer interface {
	ConsumeLocalConversations(context.Context, []LocalConversationSnapshot)
}
