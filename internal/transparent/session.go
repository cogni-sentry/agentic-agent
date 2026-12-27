package transparent

import (
	"net"
	"sync"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	DefaultSessionTTL = 30 * time.Minute

	bridgeRouteGateway = "gateway"
	bridgeRouteDirect  = "direct"
	bridgeRouteBlocked = "blocked"
)

// bridgeSession owns every socket used by one accepted PF connection. The
// route remains stable for the lifetime of the session, or until a policy
// change or TTL expiry closes the sockets and forces the client to reconnect.
type bridgeSession struct {
	id          string
	policyKey   string
	route       string
	process     telemetry.ProcessInfo
	host        string
	target      string
	expiresAt   time.Time
	expired     bool
	retained    bool
	timer       *time.Timer
	connections map[net.Conn]struct{}
}

type bridgeSessionSnapshot struct {
	id        string
	policyKey string
	route     string
	process   telemetry.ProcessInfo
	host      string
	target    string
}

type bridgeSessionTracker struct {
	mu          sync.Mutex
	ttl         time.Duration
	sessions    map[string]*bridgeSession
	lastExpired int64
}

func newBridgeSessionTracker(ttl time.Duration) *bridgeSessionTracker {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &bridgeSessionTracker{
		ttl:      ttl,
		sessions: make(map[string]*bridgeSession),
	}
}

func (tracker *bridgeSessionTracker) start(id string) {
	now := time.Now()
	tracker.mu.Lock()
	session := &bridgeSession{
		id:          id,
		expiresAt:   now.Add(tracker.ttl),
		connections: make(map[net.Conn]struct{}),
	}
	tracker.sessions[id] = session
	ttl := tracker.ttl
	session.timer = time.AfterFunc(ttl, func() {
		tracker.expire(id)
	})
	tracker.mu.Unlock()
}

func (tracker *bridgeSessionTracker) expire(id string) {
	tracker.mu.Lock()
	session := tracker.sessions[id]
	if session == nil || session.expired || session.retained {
		tracker.mu.Unlock()
		return
	}
	session.expired = true
	tracker.lastExpired++
	connections := sessionConnectionsLocked(session)
	tracker.mu.Unlock()
	closeConnections(connections)
}

// retain disables the ordinary MITM revalidation TTL for a durable
// certificate-bypass session. Keeping the evidence does not help if the
// associated raw mTLS control connection is closed at the same boundary.
func (tracker *bridgeSessionTracker) retain(id string) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	session := tracker.sessions[id]
	if session == nil || session.expired {
		return
	}
	session.retained = true
	session.expiresAt = time.Time{}
	if session.timer != nil {
		session.timer.Stop()
		session.timer = nil
	}
}

// setScope records the process policy and route selected when the session was
// established. Established sessions retain that route until they finish, the
// session TTL expires, or the operator explicitly pauses protection. Route
// learning and policy refreshes apply to new connections without interrupting
// long-lived business sessions.
func (tracker *bridgeSessionTracker) setScope(id, policyKey, route string) {
	tracker.mu.Lock()
	session := tracker.sessions[id]
	if session == nil {
		tracker.mu.Unlock()
		return
	}
	session.policyKey = policyKey
	session.route = route
	tracker.mu.Unlock()
}

func (tracker *bridgeSessionTracker) setContext(
	id string,
	process telemetry.ProcessInfo,
	host string,
	target string,
) {
	tracker.mu.Lock()
	if session := tracker.sessions[id]; session != nil {
		session.process = process
		session.host = host
		session.target = target
	}
	tracker.mu.Unlock()
}

func (tracker *bridgeSessionTracker) revalidationSnapshot() []bridgeSessionSnapshot {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	result := make([]bridgeSessionSnapshot, 0, len(tracker.sessions))
	for _, session := range tracker.sessions {
		if session.expired || session.process.Executable == "" {
			continue
		}
		result = append(result, bridgeSessionSnapshot{
			id:        session.id,
			policyKey: session.policyKey,
			route:     session.route,
			process:   session.process,
			host:      session.host,
			target:    session.target,
		})
	}
	return result
}

func (tracker *bridgeSessionTracker) close(id string) bool {
	tracker.mu.Lock()
	session := tracker.sessions[id]
	if session == nil || session.expired {
		tracker.mu.Unlock()
		return false
	}
	session.expired = true
	if session.timer != nil {
		session.timer.Stop()
	}
	connections := sessionConnectionsLocked(session)
	tracker.mu.Unlock()
	closeConnections(connections)
	return true
}

func (tracker *bridgeSessionTracker) add(id string, connection net.Conn) {
	if id == "" || connection == nil {
		return
	}
	closeNow := false
	tracker.mu.Lock()
	session := tracker.sessions[id]
	if session == nil || session.expired {
		closeNow = true
	} else {
		session.connections[connection] = struct{}{}
	}
	tracker.mu.Unlock()
	if closeNow {
		_ = connection.Close()
	}
}

func (tracker *bridgeSessionTracker) finish(id string) {
	tracker.mu.Lock()
	session := tracker.sessions[id]
	if session == nil {
		tracker.mu.Unlock()
		return
	}
	if session.timer != nil {
		session.timer.Stop()
	}
	delete(tracker.sessions, id)
	connections := sessionConnectionsLocked(session)
	tracker.mu.Unlock()
	closeConnections(connections)
}

func (tracker *bridgeSessionTracker) expiredCount() int64 {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	return tracker.lastExpired
}

func sessionConnectionsLocked(session *bridgeSession) []net.Conn {
	connections := make([]net.Conn, 0, len(session.connections))
	for connection := range session.connections {
		connections = append(connections, connection)
		delete(session.connections, connection)
	}
	return connections
}

func closeConnections(connections []net.Conn) {
	for _, connection := range connections {
		_ = connection.Close()
	}
}
