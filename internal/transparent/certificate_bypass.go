package transparent

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

// CertificateBypass remembers TLS incompatibilities observed at either side of
// terminal-local MITM: a client may reject the local certificate, or Guard may
// be unable to validate the origin certificate. The failed connection cannot
// be replayed because its TLS state already consumed the local certificate.
// Bypassing later connections to the same host for the same application
// prevents a retry loop from taking the application or terminal offline.
// Evidence is scoped to a TLS target host, never the process as a whole:
// application+domain or application+IP. Ports, HTTP paths, and queries are
// intentionally excluded because a protocol control plane can move between
// ports of the same origin. For a canonical application identity it persists
// for the lifetime of the active local MITM authority. Only the unidentified
// process fallback uses a short in-memory TTL.
type CertificateBypass struct {
	ttl                  time.Duration
	authorityFingerprint string
	mu                   sync.Mutex
	persistMu            sync.Mutex
	persistentEntries    map[string]time.Time
	dynamicEntries       map[string]time.Time
	hostEntries          map[string]time.Time
	pending              map[string]*certificateBypassPending
	persistencePath      string
	now                  func() time.Time
}

type certificateBypassPending struct {
	done    chan struct{}
	started time.Time
}

type certificateBypassState struct {
	AuthorityFingerprint string               `json:"authority_fingerprint,omitempty"`
	PersistentEntries    map[string]time.Time `json:"persistent_entries,omitempty"`
	// Entries is the pre-persistent state format. Scoped entries are migrated
	// as authority-scoped evidence because their old bounded expiry caused
	// synchronized reconnect failures with the transparent session TTL.
	Entries map[string]time.Time `json:"entries,omitempty"`
}

const (
	unknownIdentityBypassTTL = 2 * time.Minute
	unknownApplicationKey    = "unknown-application\x00"
)

func NewCertificateBypass(ttl time.Duration) *CertificateBypass {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	return &CertificateBypass{
		ttl:               ttl,
		persistentEntries: make(map[string]time.Time),
		dynamicEntries:    make(map[string]time.Time),
		hostEntries:       make(map[string]time.Time),
		pending:           make(map[string]*certificateBypassPending),
		now:               time.Now,
	}
}

// LoadCertificateBypass restores evidence learned from real client TLS
// rejections across Guard restarts. A missing or corrupt state file falls back
// to an empty cache; it never introduces a static domain bypass.
func LoadCertificateBypass(ttl time.Duration, path string) *CertificateBypass {
	return loadCertificateBypass(ttl, path, "")
}

// LoadCertificateBypassForAuthority restores only process-scoped rejection
// evidence produced for the active local MITM authority. Rotation of that
// authority invalidates the cache. Host-only fallbacks stay in memory and are
// never restored after restart: they are useful for one reconnect storm but
// must not turn one unidentified TLS rejection into a day-long domain bypass.
func LoadCertificateBypassForAuthority(
	ttl time.Duration,
	path string,
	authorityFingerprint string,
) *CertificateBypass {
	return loadCertificateBypass(ttl, path, authorityFingerprint)
}

func loadCertificateBypass(
	ttl time.Duration,
	path string,
	authorityFingerprint string,
) *CertificateBypass {
	bypass := NewCertificateBypass(ttl)
	bypass.authorityFingerprint = strings.ToLower(strings.TrimSpace(authorityFingerprint))
	path = strings.TrimSpace(path)
	if path == "" {
		return bypass
	}
	bypass.persistencePath = path
	raw, err := os.ReadFile(path)
	if err != nil {
		return bypass
	}
	var state certificateBypassState
	if json.Unmarshal(raw, &state) != nil {
		return bypass
	}
	storedAuthority := strings.ToLower(strings.TrimSpace(state.AuthorityFingerprint))
	if bypass.authorityFingerprint != "" && storedAuthority != bypass.authorityFingerprint {
		return bypass
	}
	dirty := false
	now := bypass.now()
	for key, expires := range state.PersistentEntries {
		// Network-wide capture used to replace every process AppID with its
		// synthetic capture identity. Those old entries were therefore shared,
		// although their keys looked application-scoped.
		if strings.HasPrefix(key, unknownApplicationKey) ||
			strings.HasPrefix(key, protocol.NetworkWideAppID+"\x00") {
			dirty = true
			continue
		}
		if strings.TrimSpace(key) == "" {
			dirty = true
			continue
		}
		// A zero timestamp is the durable format, including older state files
		// that stored an empty time value. Non-zero expiries came from the
		// former bounded cache and remain valid only while unexpired.
		if !expires.IsZero() && !expires.After(now) {
			dirty = true
			continue
		}
		bypass.persistentEntries[key] = expires
	}
	for key := range state.Entries {
		if strings.HasPrefix(key, unknownApplicationKey) ||
			strings.HasPrefix(key, protocol.NetworkWideAppID+"\x00") {
			dirty = true
			continue
		}
		if strings.TrimSpace(key) == "" {
			dirty = true
			continue
		}
		// The legacy format scoped these entries even when it also attached a
		// short expiry. Once the authority matches, migrate them as durable.
		bypass.persistentEntries[key] = time.Time{}
		dirty = true
	}
	if dirty {
		bypass.persist()
	}
	return bypass
}

func (bypass *CertificateBypass) Record(process telemetry.ProcessInfo, host string) {
	if bypass == nil {
		return
	}
	key := certificateBypassKey(process, host)
	host = normalizeCertificateBypassHost(host)
	if host == "" {
		return
	}
	bypass.persistMu.Lock()
	defer bypass.persistMu.Unlock()
	bypass.mu.Lock()
	now := bypass.now()
	if key != "" {
		bypass.persistentEntries[key] = time.Time{}
		delete(bypass.dynamicEntries, key)
		delete(bypass.hostEntries, host)
	} else {
		bypass.hostEntries[host] = now.Add(min(bypass.ttl, unknownIdentityBypassTTL))
	}
	released := bypass.detachPendingHostLocked(host)
	bypass.mu.Unlock()
	closeCertificateBypassPending(released)
	bypass.persist()
}

// RecordDynamic adds a runtime-only, scoped transport fallback after Guard
// observes a proxied transport failure. A zero TTL means the fallback remains
// active for this Guard process lifetime; positive TTLs remain available to
// focused callers and tests. Dynamic evidence is never persisted, so a Guard
// restart performs a fresh compatibility attempt.
func (bypass *CertificateBypass) RecordDynamic(
	process telemetry.ProcessInfo,
	host string,
	ttl time.Duration,
) {
	if bypass == nil || ttl < 0 {
		return
	}
	key := certificateBypassKey(process, host)
	host = normalizeCertificateBypassHost(host)
	if key == "" || host == "" {
		return
	}
	expires := time.Time{}
	if ttl > 0 {
		expires = bypass.now().Add(ttl)
	}
	bypass.mu.Lock()
	bypass.dynamicEntries[key] = expires
	released := bypass.detachPendingHostLocked(host)
	bypass.mu.Unlock()
	closeCertificateBypassPending(released)
}

// InspectionSucceeded releases concurrent connections waiting on a normal
// MITM handshake. It does not create a bypass entry.
func (bypass *CertificateBypass) InspectionSucceeded(host string) {
	if bypass == nil {
		return
	}
	host = normalizeCertificateBypassHost(host)
	if host == "" {
		return
	}
	bypass.mu.Lock()
	released := bypass.detachPendingHostLocked(host)
	bypass.mu.Unlock()
	closeCertificateBypassPending(released)
}

func (bypass *CertificateBypass) ShouldBypass(process telemetry.ProcessInfo, host string) bool {
	if bypass == nil {
		return false
	}
	host = normalizeCertificateBypassHost(host)
	if host == "" {
		return false
	}
	bypass.mu.Lock()
	defer bypass.mu.Unlock()
	return bypass.shouldBypassLocked(process, host, bypass.now())
}

// ShouldRetainSession reports whether this connection matched durable,
// identity-scoped rejection evidence. Such raw transport-only connections must
// not be force-closed by the ordinary MITM session TTL.
func (bypass *CertificateBypass) ShouldRetainSession(
	process telemetry.ProcessInfo,
	host string,
) bool {
	if bypass == nil {
		return false
	}
	key := certificateBypassKey(process, normalizeCertificateBypassHost(host))
	if key == "" {
		return false
	}
	bypass.mu.Lock()
	defer bypass.mu.Unlock()
	now := bypass.now()
	if expires, ok := bypass.persistentEntries[key]; ok &&
		(expires.IsZero() || now.Before(expires)) {
		return true
	}
	expires, ok := bypass.dynamicEntries[key]
	if !ok {
		return false
	}
	if expires.IsZero() || now.Before(expires) {
		return true
	}
	delete(bypass.dynamicEntries, key)
	return false
}

// BypassBeforeInspection returns true when Guard already has rejection
// evidence for this client/target. The first connection claims an inspection
// lease; concurrent connections for the same host wait briefly while it
// negotiates. A real certificate rejection then releases all waiters directly
// instead of making every simultaneous SDK connection fail its first TLS
// handshake.
func (bypass *CertificateBypass) BypassBeforeInspection(
	process telemetry.ProcessInfo,
	host string,
	wait time.Duration,
) bool {
	if bypass == nil {
		return false
	}
	host = normalizeCertificateBypassHost(host)
	if host == "" {
		return false
	}
	if wait <= 0 {
		wait = 2 * time.Second
	}
	bypass.mu.Lock()
	now := bypass.now()
	if bypass.shouldBypassLocked(process, host, now) {
		released := bypass.detachPendingHostLocked(host)
		bypass.mu.Unlock()
		closeCertificateBypassPending(released)
		return true
	}
	pendingKey := certificateBypassPendingKey(process, host)
	if pending := bypass.pending[pendingKey]; pending != nil {
		if remaining := wait - now.Sub(pending.started); remaining > 0 {
			done := pending.done
			bypass.mu.Unlock()
			timer := time.NewTimer(remaining)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
				bypass.mu.Lock()
				if bypass.pending[pendingKey] == pending {
					delete(bypass.pending, pendingKey)
					close(pending.done)
				}
				bypass.mu.Unlock()
			}
			return bypass.ShouldBypass(process, host)
		}
		delete(bypass.pending, pendingKey)
	}
	bypass.pending[pendingKey] = &certificateBypassPending{
		done: make(chan struct{}), started: now,
	}
	bypass.mu.Unlock()
	return false
}

func certificateBypassPendingKey(process telemetry.ProcessInfo, host string) string {
	if key := certificateBypassKey(process, host); key != "" {
		return key
	}
	return unknownApplicationKey + host
}

func (bypass *CertificateBypass) detachPendingHostLocked(
	host string,
) []*certificateBypassPending {
	if bypass == nil || len(bypass.pending) == 0 {
		return nil
	}
	suffix := "\x00" + host
	var released []*certificateBypassPending
	for key, pending := range bypass.pending {
		if !strings.HasSuffix(key, suffix) {
			continue
		}
		delete(bypass.pending, key)
		released = append(released, pending)
	}
	return released
}

func closeCertificateBypassPending(released []*certificateBypassPending) {
	for _, pending := range released {
		if pending != nil {
			close(pending.done)
		}
	}
}

func (bypass *CertificateBypass) shouldBypassLocked(
	process telemetry.ProcessInfo,
	host string,
	now time.Time,
) bool {
	key := certificateBypassKey(process, host)
	if key != "" {
		if expires, ok := bypass.persistentEntries[key]; ok {
			if expires.IsZero() || now.Before(expires) {
				return true
			}
			delete(bypass.persistentEntries, key)
		}
		if expires, ok := bypass.dynamicEntries[key]; ok {
			if expires.IsZero() || now.Before(expires) {
				return true
			}
			delete(bypass.dynamicEntries, key)
		}
	}
	// A process whose identity could not be resolved must not bypass through
	// the wrong application key. If this host has produced real rejection
	// evidence, use the host fallback only for that unidentified case.
	if !certificateBypassHasIdentity(process) {
		if expires, ok := bypass.hostEntries[host]; ok {
			if now.Before(expires) {
				return true
			}
			delete(bypass.hostEntries, host)
		}
	}
	return false
}

func (bypass *CertificateBypass) persist() {
	if bypass == nil || bypass.persistencePath == "" {
		return
	}
	bypass.mu.Lock()
	state := certificateBypassState{
		AuthorityFingerprint: bypass.authorityFingerprint,
		PersistentEntries:    make(map[string]time.Time, len(bypass.persistentEntries)),
	}
	now := bypass.now()
	for key, expires := range bypass.persistentEntries {
		if expires.IsZero() || now.Before(expires) {
			state.PersistentEntries[key] = expires
		}
	}
	bypass.mu.Unlock()
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(bypass.persistencePath), 0o700); err != nil {
		return
	}
	temporary := bypass.persistencePath + ".tmp"
	if os.WriteFile(temporary, raw, 0o600) != nil {
		return
	}
	_ = os.Rename(temporary, bypass.persistencePath)
}

func certificateBypassKey(process telemetry.ProcessInfo, host string) string {
	host = normalizeCertificateBypassHost(host)
	if host == "" {
		return ""
	}
	identity := certificateBypassApplicationIdentity(process)
	if identity == "" {
		return ""
	}
	return identity + "\x00" + host
}

func certificateBypassApplicationIdentity(process telemetry.ProcessInfo) string {
	appID := strings.TrimSpace(process.AppID)
	if appID != "" && !strings.EqualFold(appID, protocol.NetworkWideAppID) {
		if teamID := strings.TrimSpace(process.TeamID); teamID != "" {
			return appID + "\x00" + teamID
		}
		return appID
	}
	if executable := strings.TrimSpace(process.Executable); executable != "" {
		executable = filepath.Clean(executable)
		if runtime.GOOS == "windows" {
			executable = strings.ToLower(executable)
		}
		return executable
	}
	return strings.TrimSpace(process.Name)
}

func normalizeCertificateBypassHost(host string) string {
	value := strings.ToLower(strings.TrimSpace(host))
	if index := strings.Index(value, "://"); index >= 0 {
		value = value[index+3:]
	}
	if index := strings.IndexAny(value, "/?#"); index >= 0 {
		value = value[:index]
	}
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if value == "" {
		return ""
	}
	if hostname, port, err := net.SplitHostPort(value); err == nil {
		hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
		if hostname == "" || strings.TrimSpace(port) == "" {
			return ""
		}
		return hostname
	}
	// A bracketed IPv6 address without a port is still a host.
	return strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
}

func certificateBypassHasIdentity(process telemetry.ProcessInfo) bool {
	appID := strings.TrimSpace(process.AppID)
	return (appID != "" && !strings.EqualFold(appID, protocol.NetworkWideAppID)) ||
		strings.TrimSpace(process.Executable) != "" ||
		strings.TrimSpace(process.Name) != ""
}
