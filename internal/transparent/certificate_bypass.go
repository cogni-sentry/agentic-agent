package transparent

import (
	"encoding/json"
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
type CertificateBypass struct {
	ttl                  time.Duration
	authorityFingerprint string
	mu                   sync.Mutex
	persistMu            sync.Mutex
	entries              map[string]time.Time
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
	Entries              map[string]time.Time `json:"entries"`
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
		ttl:         ttl,
		entries:     make(map[string]time.Time),
		hostEntries: make(map[string]time.Time),
		pending:     make(map[string]*certificateBypassPending),
		now:         time.Now,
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
	now := bypass.now()
	dirty := false
	for key, expires := range state.Entries {
		// Ignore unscoped legacy entries and entries written by older builds
		// with a much longer lifetime than this cache is allowed to retain.
		// Network-wide capture used to replace every process AppID with its
		// synthetic capture identity. Those old entries were therefore shared,
		// although their keys looked application-scoped.
		if strings.HasPrefix(key, unknownApplicationKey) ||
			strings.HasPrefix(key, protocol.NetworkWideAppID+"\x00") {
			dirty = true
			continue
		}
		if expires.After(now) && !expires.After(now.Add(bypass.ttl)) {
			bypass.entries[key] = expires
		} else {
			dirty = true
		}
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
	expires := now.Add(bypass.ttl)
	if key != "" {
		bypass.entries[key] = expires
		delete(bypass.hostEntries, host)
	} else {
		bypass.hostEntries[host] = now.Add(min(bypass.ttl, unknownIdentityBypassTTL))
	}
	pending := bypass.pending[host]
	delete(bypass.pending, host)
	bypass.mu.Unlock()
	if pending != nil {
		close(pending.done)
	}
	bypass.persist()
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
	pending := bypass.pending[host]
	delete(bypass.pending, host)
	bypass.mu.Unlock()
	if pending != nil {
		close(pending.done)
	}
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
		bypass.mu.Unlock()
		return true
	}
	if pending := bypass.pending[host]; pending != nil {
		if time.Since(pending.started) < wait {
			done := pending.done
			bypass.mu.Unlock()
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			}
			return bypass.ShouldBypass(process, host)
		}
		delete(bypass.pending, host)
	}
	bypass.pending[host] = &certificateBypassPending{
		done: make(chan struct{}), started: time.Now(),
	}
	bypass.mu.Unlock()
	return false
}

func (bypass *CertificateBypass) shouldBypassLocked(
	process telemetry.ProcessInfo,
	host string,
	now time.Time,
) bool {
	key := certificateBypassKey(process, host)
	if key != "" {
		if expires, ok := bypass.entries[key]; ok {
			if now.Before(expires) {
				return true
			}
			delete(bypass.entries, key)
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
		Entries:              make(map[string]time.Time, len(bypass.entries)),
	}
	for key, expires := range bypass.entries {
		state.Entries[key] = expires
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
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func certificateBypassHasIdentity(process telemetry.ProcessInfo) bool {
	appID := strings.TrimSpace(process.AppID)
	return (appID != "" && !strings.EqualFold(appID, protocol.NetworkWideAppID)) ||
		strings.TrimSpace(process.Executable) != "" ||
		strings.TrimSpace(process.Name) != ""
}
