package telemetry

import (
	"sort"
	"sync"
	"time"

	"agentic-agent/internal/aimatch"
)

const defaultSessionPersistenceInterval = 5 * time.Second

// sessionPersistenceQueue coalesces the many state transitions produced by one
// connection. A short HTTP request can otherwise save the same row for begin,
// classification, request content, response content, latency and end. Those
// updates are immediately visible in memory; the latest state is persisted at
// once per five seconds and concurrent sessions still share one writer.
type sessionPersistenceQueue struct {
	save      func(*Session) error
	saveBatch func([]*Session) error
	report    func(error)
	interval  time.Duration

	mu        sync.Mutex
	pending   map[string]*Session
	closed    bool
	lastFlush time.Time

	wake chan struct{}
	stop chan struct{}
	done chan struct{}

	flushMu   sync.Mutex
	closeOnce sync.Once
}

func newSessionPersistenceQueue(
	save func(*Session) error,
	report func(error),
	interval time.Duration,
	saveBatch ...func([]*Session) error,
) *sessionPersistenceQueue {
	if interval <= 0 {
		interval = defaultSessionPersistenceInterval
	}
	queue := &sessionPersistenceQueue{
		save:     save,
		report:   report,
		interval: interval,
		pending:  make(map[string]*Session),
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	if len(saveBatch) > 0 {
		queue.saveBatch = saveBatch[0]
	}
	go queue.run()
	return queue
}

func (queue *sessionPersistenceQueue) enqueue(session *Session) bool {
	if queue == nil || session == nil || session.ID == "" {
		return true
	}
	copied := cloneSessionForPersistence(session)
	queue.mu.Lock()
	if queue.closed {
		queue.mu.Unlock()
		return false
	}
	if previous := queue.pending[copied.ID]; previous != nil {
		copied.AIContent = mergePendingAIContent(previous.AIContent, copied.AIContent)
	}
	queue.pending[copied.ID] = copied
	queue.mu.Unlock()
	select {
	case queue.wake <- struct{}{}:
	default:
	}
	return true
}

func mergePendingAIContent(previous, current *AIContent) *AIContent {
	if previous == nil || current == nil {
		// A nil current content is an explicit classification reset and must
		// clear previously queued plaintext.
		return current
	}
	merged := *current
	if merged.RequestStructure == nil {
		merged.RequestStructure = previous.RequestStructure
	}
	if merged.ResponseStructure == nil {
		merged.ResponseStructure = previous.ResponseStructure
	}
	if merged.RequestMatch == nil {
		merged.RequestMatch = previous.RequestMatch
	}
	if merged.ResponseMatch == nil {
		merged.ResponseMatch = previous.ResponseMatch
	}
	if merged.RequestPreview == "" {
		merged.RequestPreview = previous.RequestPreview
	}
	if merged.ResponsePreview == "" {
		merged.ResponsePreview = previous.ResponsePreview
	}
	if merged.Model == "" {
		merged.Model = previous.Model
	}
	if merged.CapturedAt.IsZero() {
		merged.CapturedAt = previous.CapturedAt
	}
	merged.Truncated = merged.Truncated || previous.Truncated
	return &merged
}

func (queue *sessionPersistenceQueue) run() {
	defer close(queue.done)
	timer := time.NewTimer(queue.interval)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	var timerChannel <-chan time.Time
	for {
		select {
		case <-queue.wake:
			if timerChannel == nil {
				timer.Reset(queue.interval)
				timerChannel = timer.C
			}
		case <-timerChannel:
			timerChannel = nil
			queue.flushOnce()
		case <-queue.stop:
			if timerChannel != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
			// Enqueue is closed before stop is signaled, so repeated drains
			// cannot race with new work during shutdown.
			for queue.flushOnce() {
			}
			return
		}
	}
}

func (queue *sessionPersistenceQueue) flushOnce() bool {
	if queue == nil {
		return false
	}
	queue.flushMu.Lock()
	defer queue.flushMu.Unlock()
	return queue.flushOnceLocked()
}

func (queue *sessionPersistenceQueue) flushOnceLocked() bool {
	queue.mu.Lock()
	if len(queue.pending) == 0 {
		queue.mu.Unlock()
		return false
	}
	batch := queue.pending
	queue.pending = make(map[string]*Session)
	queue.lastFlush = time.Now()
	queue.mu.Unlock()

	ids := make([]string, 0, len(batch))
	for id := range batch {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if queue.saveBatch != nil {
		sessions := make([]*Session, 0, len(ids))
		for _, id := range ids {
			sessions = append(sessions, batch[id])
		}
		if err := queue.saveBatch(sessions); err != nil && queue.report != nil {
			queue.report(err)
		}
		return true
	}
	for _, id := range ids {
		if err := queue.save(batch[id]); err != nil && queue.report != nil {
			queue.report(err)
		}
	}
	return true
}

func (queue *sessionPersistenceQueue) Flush() {
	if queue == nil {
		return
	}
	queue.flushMu.Lock()
	defer queue.flushMu.Unlock()
	queue.mu.Lock()
	due := queue.lastFlush.IsZero() || time.Since(queue.lastFlush) >= queue.interval
	queue.mu.Unlock()
	if due {
		queue.flushOnceLocked()
	}
}

// FlushNow makes the latest in-memory session state visible to read APIs even
// when a snapshot read flushed the queue moments earlier. The snapshot loop
// uses the interval-aware Flush to avoid forcing writes on every poll; explicit
// session list/detail reads must not return stale rows.
func (queue *sessionPersistenceQueue) FlushNow() {
	if queue == nil {
		return
	}
	queue.flushMu.Lock()
	defer queue.flushMu.Unlock()
	queue.flushOnceLocked()
}

// TryFlush and TryFlushNow preserve read-your-writes when no writer is active.
// A dashboard/session request must not stall behind a multi-second persistence
// batch; in that case WAL contains the last committed snapshot and a later
// request will observe the active batch once it commits.
func (queue *sessionPersistenceQueue) TryFlush() {
	if queue == nil || !queue.flushMu.TryLock() {
		return
	}
	defer queue.flushMu.Unlock()
	queue.mu.Lock()
	due := queue.lastFlush.IsZero() ||
		time.Since(queue.lastFlush) >= queue.interval
	queue.mu.Unlock()
	if due {
		queue.flushOnceLocked()
	}
}

func (queue *sessionPersistenceQueue) TryFlushNow() {
	if queue == nil || !queue.flushMu.TryLock() {
		return
	}
	defer queue.flushMu.Unlock()
	queue.flushOnceLocked()
}

// DropSessions cancels queued states for records that have been superseded or
// deleted. Taking flushMu first ensures an already-running batch cannot
// re-create the row after the caller removes it.
func (queue *sessionPersistenceQueue) DropSessions(ids []string) {
	if queue == nil || len(ids) == 0 {
		return
	}
	queue.flushMu.Lock()
	defer queue.flushMu.Unlock()
	queue.mu.Lock()
	for _, id := range ids {
		delete(queue.pending, id)
	}
	queue.mu.Unlock()
}

func (queue *sessionPersistenceQueue) Close() {
	if queue == nil {
		return
	}
	queue.closeOnce.Do(func() {
		queue.mu.Lock()
		queue.closed = true
		close(queue.stop)
		queue.mu.Unlock()
		<-queue.done
	})
}

func cloneSessionForPersistence(session *Session) *Session {
	if session == nil {
		return nil
	}
	copied := *session
	copied.ClassificationEvidence = append([]string(nil), session.ClassificationEvidence...)
	copied.Process.Ancestors = cloneProcesses(session.Process.Ancestors)
	copied.AIContent = cloneAIContent(session.AIContent)
	return &copied
}

func cloneProcesses(processes []ProcessInfo) []ProcessInfo {
	if len(processes) == 0 {
		return nil
	}
	result := make([]ProcessInfo, len(processes))
	for index, process := range processes {
		result[index] = process
		result[index].Ancestors = cloneProcesses(process.Ancestors)
	}
	return result
}

func cloneAIContent(content *AIContent) *AIContent {
	if content == nil {
		return nil
	}
	copied := *content
	copied.RequestStructure = cloneAIStructure(content.RequestStructure)
	copied.ResponseStructure = cloneAIStructure(content.ResponseStructure)
	copied.RequestMatch = cloneAIMatch(content.RequestMatch)
	copied.ResponseMatch = cloneAIMatch(content.ResponseMatch)
	return &copied
}

func cloneAIStructure(structure *AIContentStructure) *AIContentStructure {
	if structure == nil {
		return nil
	}
	copied := *structure
	copied.Tools = append([]string(nil), structure.Tools...)
	copied.Protocol = structure.Protocol.Clone()
	copied.Messages = make([]AIMessagePreview, len(structure.Messages))
	for index, message := range structure.Messages {
		copied.Messages[index] = message
		copied.Messages[index].ToolCalls = append([]string(nil), message.ToolCalls...)
		copied.Messages[index].ToolCallDetails = append(
			[]AIToolCallDetail(nil), message.ToolCallDetails...,
		)
	}
	return &copied
}

func cloneAIMatch(result *aimatch.Result) *aimatch.Result {
	if result == nil {
		return nil
	}
	copied := *result
	copied.Matches = make([]aimatch.Match, len(result.Matches))
	for index, match := range result.Matches {
		copied.Matches[index] = match
		copied.Matches[index].OWASPLMM = append([]string(nil), match.OWASPLMM...)
		copied.Matches[index].OWASPASI = append([]string(nil), match.OWASPASI...)
	}
	return &copied
}
