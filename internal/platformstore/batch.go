package platformstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"agentic-agent/internal/flows"
	"agentic-agent/internal/observability"
)

const (
	writeBatchWindow = 250 * time.Millisecond
	writeBatchSize   = 256
)

// WriteQueue coalesces high-frequency flow, network and terminal snapshots.
// Each entity contributes only its newest value to a flush: request counters
// arrive hundreds of times per second, but persisting intermediate values has
// no operational value. A failed flush re-queues the newest values and is
// retried on the next tick.
type WriteQueue struct {
	store *Store

	mu        sync.Mutex
	writeMu   sync.Mutex
	flows     map[string]flows.FlowView
	networks  map[string]observability.NetworkSession
	terminals map[string]observability.Terminal
	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	once      sync.Once
	lastError string
}

func NewWriteQueue(store *Store) *WriteQueue {
	queue := &WriteQueue{
		store:     store,
		flows:     make(map[string]flows.FlowView),
		networks:  make(map[string]observability.NetworkSession),
		terminals: make(map[string]observability.Terminal),
		wake:      make(chan struct{}, 1),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	go queue.run()
	return queue
}

func (q *WriteQueue) SaveFlow(flow flows.FlowView) error {
	if q == nil {
		return errors.New("platform write queue is closed")
	}
	q.mu.Lock()
	q.flows[flow.FlowID] = flow
	count := len(q.flows) + len(q.networks) + len(q.terminals)
	q.mu.Unlock()
	if count >= writeBatchSize {
		q.signal()
	}
	return nil
}

func (q *WriteQueue) SaveNetworkSession(session observability.NetworkSession) error {
	if q == nil {
		return errors.New("platform write queue is closed")
	}
	q.mu.Lock()
	q.networks[session.NetworkSessionID] = session
	count := len(q.flows) + len(q.networks) + len(q.terminals)
	q.mu.Unlock()
	if count >= writeBatchSize {
		q.signal()
	}
	return nil
}

func (q *WriteQueue) SaveTerminal(terminal observability.Terminal) error {
	if q == nil {
		return errors.New("platform write queue is closed")
	}
	q.mu.Lock()
	q.terminals[terminal.TerminalID] = terminal
	count := len(q.flows) + len(q.networks) + len(q.terminals)
	q.mu.Unlock()
	if count >= writeBatchSize {
		q.signal()
	}
	return nil
}

func (q *WriteQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *WriteQueue) run() {
	defer close(q.done)
	ticker := time.NewTicker(writeBatchWindow)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			q.Flush()
		case <-q.wake:
			q.Flush()
		case <-q.stop:
			q.Flush()
			return
		}
	}
}

func (q *WriteQueue) Flush() {
	if q == nil || q.store == nil {
		return
	}
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	q.mu.Lock()
	if len(q.flows) == 0 && len(q.networks) == 0 && len(q.terminals) == 0 {
		q.mu.Unlock()
		return
	}
	flowsBatch := q.flows
	networksBatch := q.networks
	terminalsBatch := q.terminals
	q.flows = make(map[string]flows.FlowView)
	q.networks = make(map[string]observability.NetworkSession)
	q.terminals = make(map[string]observability.Terminal)
	q.mu.Unlock()

	err := q.store.saveBatch(flowsBatch, networksBatch, terminalsBatch)
	if err != nil {
		log.Printf("persist platform write batch: %v", err)
		q.mu.Lock()
		for id, flow := range flowsBatch {
			if _, exists := q.flows[id]; !exists {
				q.flows[id] = flow
			}
		}
		for id, session := range networksBatch {
			if _, exists := q.networks[id]; !exists {
				q.networks[id] = session
			}
		}
		for id, terminal := range terminalsBatch {
			if _, exists := q.terminals[id]; !exists {
				q.terminals[id] = terminal
			}
		}
		q.lastError = err.Error()
		q.mu.Unlock()
		return
	}
	q.mu.Lock()
	q.lastError = ""
	q.mu.Unlock()
}

func (q *WriteQueue) LastError() error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.lastError == "" {
		return nil
	}
	return fmt.Errorf("%s", q.lastError)
}

func (q *WriteQueue) Close() error {
	if q == nil {
		return nil
	}
	q.once.Do(func() {
		close(q.stop)
		<-q.done
	})
	return q.LastError()
}

func (s *Store) saveBatch(
	flowsBatch map[string]flows.FlowView,
	networksBatch map[string]observability.NetworkSession,
	terminalsBatch map[string]observability.Terminal,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	transaction, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	for _, terminal := range terminalsBatch {
		payload, err := json.Marshal(terminal)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_terminals(terminal_id, payload, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(terminal_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`,
			terminal.TerminalID, payload,
			terminal.LastHeartbeat.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	for _, session := range networksBatch {
		payload, err := json.Marshal(session)
		if err != nil {
			return err
		}
		if _, err := transaction.Exec(
			`INSERT INTO gateway_network_sessions(
				network_session_id, payload, state, updated_at
			 ) VALUES(?, ?, ?, ?)
			 ON CONFLICT(network_session_id) DO UPDATE SET
				payload=excluded.payload, state=excluded.state,
				updated_at=excluded.updated_at`,
			session.NetworkSessionID, payload, string(session.State),
			session.LastActivity.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	for _, flow := range flowsBatch {
		if err := saveFlowTx(transaction, flow); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (q *WriteQueue) DeleteFlows(flowIDs []string) (int64, error) {
	q.removeQueuedFlows(flowIDs)
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	return q.store.DeleteFlows(flowIDs)
}

func (q *WriteQueue) DeleteChatSessions(flowID string, chatSessionIDs []string) (int64, error) {
	q.removeQueuedFlows([]string{flowID})
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	return q.store.DeleteChatSessions(flowID, chatSessionIDs)
}

func (q *WriteQueue) DeleteTerminals(ids []string) (int64, error) {
	q.mu.Lock()
	for _, id := range ids {
		delete(q.terminals, id)
	}
	q.mu.Unlock()
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	return q.store.DeleteTerminals(ids)
}

func (q *WriteQueue) DeleteNetworkSessions(ids []string) (int64, error) {
	q.mu.Lock()
	for _, id := range ids {
		delete(q.networks, id)
	}
	q.mu.Unlock()
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	return q.store.DeleteNetworkSessions(ids)
}

// removeQueuedFlows discards queued snapshots for deleted flows. The write
// lock is acquired after removal and before the SQL delete: an in-flight older
// batch finishes first, while a later flush observes the removal and cannot
// resurrect deleted rows.
func (q *WriteQueue) removeQueuedFlows(flowIDs []string) {
	if q == nil {
		return
	}
	q.mu.Lock()
	for _, id := range flowIDs {
		delete(q.flows, id)
	}
	q.mu.Unlock()
}
