package flows

import (
	"sync"
	"testing"
	"time"
)

type recordingPersistence struct {
	mu      sync.Mutex
	saves   []FlowView
	deletes [][]string
}

func (p *recordingPersistence) SaveFlow(flow FlowView) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.saves = append(p.saves, flow)
	return nil
}

func (p *recordingPersistence) DeleteFlows(flowIDs []string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deletes = append(p.deletes, append([]string(nil), flowIDs...))
	return int64(len(flowIDs)), nil
}

func (p *recordingPersistence) DeleteChatSessions(string, []string) (int64, error) {
	return 0, nil
}

func (p *recordingPersistence) snapshot() (saves []FlowView, deletes [][]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]FlowView(nil), p.saves...), append([][]string(nil), p.deletes...)
}

func TestManagerCoalescesPersistenceOutsideRequestPath(t *testing.T) {
	manager := NewManager()
	t.Cleanup(func() { _ = manager.Close() })
	persistence := &recordingPersistence{}
	manager.SetPersistence(persistence)
	metadata := FlowMetadata{FlowID: "flow-coalesced", TerminalID: "terminal-1"}
	for index := 0; index < 40; index++ {
		manager.BeginRequest(metadata, "session-1")
		manager.RecordOutcome(metadata.FlowID, "session-1", RequestOutcome{
			StatusCode: 200, RequestBytes: 10, ResponseBytes: 20, ElapsedMS: 2,
		})
		manager.EndRequest(metadata.FlowID, "session-1")
	}
	if saves, _ := persistence.snapshot(); len(saves) != 0 {
		t.Fatalf("request path performed %d synchronous saves", len(saves))
	}
	if err := manager.FlushPersistence(); err != nil {
		t.Fatal(err)
	}
	saves, _ := persistence.snapshot()
	if len(saves) != 1 {
		t.Fatalf("coalesced saves = %d, want 1", len(saves))
	}
	if saves[0].RequestCount != 40 {
		t.Fatalf("persisted request count = %d, want 40", saves[0].RequestCount)
	}

	if deleted, err := manager.DeleteFlows([]string{metadata.FlowID}); err != nil || deleted != 1 {
		t.Fatalf("DeleteFlows() = %d, %v", deleted, err)
	}
	time.Sleep(2 * persistenceDebounce)
	if err := manager.FlushPersistence(); err != nil {
		t.Fatal(err)
	}
	saves, deletes := persistence.snapshot()
	if len(deletes) != 1 || len(saves) != 1 {
		t.Fatalf("deletion was overwritten: saves=%d deletes=%d", len(saves), len(deletes))
	}
}

func TestManagerPersistsOnlyAIMessageSessions(t *testing.T) {
	manager := NewManager()
	t.Cleanup(func() { _ = manager.Close() })
	persistence := &recordingPersistence{}
	manager.SetPersistence(persistence)

	networkMetadata := FlowMetadata{FlowID: "network-only", TerminalID: "terminal"}
	manager.BeginNetwork(NetworkObservation{
		NetworkSessionID: "network-session", Target: "example.com:443",
		Protocol: "CONNECT", Metadata: networkMetadata,
	})
	manager.BeginNetworkRequest(networkMetadata)
	manager.EndRequest(networkMetadata.FlowID, "")
	manager.EndNetwork(networkMetadata.FlowID, "network-session")

	websocketMetadata := FlowMetadata{FlowID: "empty-websocket", TerminalID: "terminal"}
	manager.BeginRequest(websocketMetadata, "ws-empty")
	manager.EndRequest(websocketMetadata.FlowID, "ws-empty")

	if err := manager.FlushPersistence(); err != nil {
		t.Fatal(err)
	}
	if saves, _ := persistence.snapshot(); len(saves) != 0 {
		t.Fatalf("transport-only flows were persisted: %#v", saves)
	}

	manager.SetSessionStream(
		websocketMetadata.FlowID, "ws-empty", "WebSocket", "hello", "reply", 2,
	)
	if err := manager.FlushPersistence(); err != nil {
		t.Fatal(err)
	}
	saves, _ := persistence.snapshot()
	if len(saves) != 1 || saves[0].FlowID != websocketMetadata.FlowID ||
		saves[0].Sessions[0].StreamMessages != 2 {
		t.Fatalf("AI WebSocket message session was not persisted: %#v", saves)
	}
}
