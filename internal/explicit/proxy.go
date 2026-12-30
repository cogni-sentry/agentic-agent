package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agentic-agent/internal/aicapture"
	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/flowid"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/processproof"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/reproxy"
	"agentic-agent/internal/runtimeplugin"
	"agentic-agent/internal/streamio"
	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/upgrade"
)

type processEvidence struct {
	start  string
	bootID string
	at     time.Time
}

type executableHashEvidence struct {
	hash    string
	size    int64
	modTime int64
	at      time.Time
}

var processEvidenceCache sync.Map
var executableHashCache sync.Map

type Config struct {
	GatewayAddress    string
	GatewayServerName string
	// GatewayOptional allows the terminal to run in local-only mode when no
	// management credentials or address were configured. Local MITM,
	// classification, inventory, telemetry and fail-open routing remain usable.
	GatewayOptional     bool
	ManagementEndpoints []string
	// GatewayFailureMode controls behavior when audited traffic loses its
	// gateway transport. fail-open preserves connectivity and records a direct
	// fallback; fail-closed blocks the connection.
	GatewayFailureMode string
	GatewayCAs         *x509.CertPool
	// LocalOriginCAs adds trust anchors for terminal-local upstream TLS.
	// GatewayCAs remain dedicated to management-plane authentication.
	LocalOriginCAs          *x509.CertPool
	ClientCertificate       tls.Certificate
	AppID                   string
	TeamID                  string
	Environment             string
	ProcessPath             string
	Telemetry               *telemetry.Store
	TerminalID              string
	SoftwareVersion         string
	UpgradeStatePath        string
	UpgradeInstallDir       string
	UpgradeControlPath      string
	UpgradeCAFile           string
	UpgradeClientCert       string
	UpgradeClientKey        string
	RuntimeCollectorManager *runtimeplugin.Manager
	ProcessResolver         telemetry.ProcessResolver
	// ReapplyExistingConnections is the platform adapter that reconciles
	// established OS sockets after routing-policy changes. Production wiring
	// injects the real implementation; leaving it unset keeps tests and
	// embedded callers from inspecting or resetting unrelated host sockets.
	ReapplyExistingConnections      func(context.Context, reproxy.Config) (reproxy.Result, error)
	PFUIDPrefixes                   []string
	PFUIDProcessNames               []string
	PFUIDBypass                     bool
	NetworkInterceptBypassProcesses []string
	GatewayConnectRetries           int
	OriginRelayEnabled              bool
	OriginRelayDomains              []string
	OriginRelayEgressProxy          string
	// LocalProxyRoute reports whether the operating system's original network
	// path uses OriginRelayEgressProxy for this host. False restores the
	// proxy-free path for system proxy bypasses and when the system proxy is
	// disabled; Guard still intercepts and classifies the connection.
	LocalProxyRoute func(string, string) bool
	// LocalProxyFallbackAllowed reports whether a proxy-free route may still
	// fall back to OriginRelayEgressProxy after a direct failure. A bypassed
	// target may use an enabled proxy as a failover, but a disabled proxy must
	// never be revived from stale startup configuration. A nil callback
	// preserves the historical failover behavior for embedded callers and
	// tests that provide only LocalProxyRoute.
	LocalProxyFallbackAllowed  func() bool
	OriginRelayEgressLocalAddr string
	// OriginRelayEgressLocalAddrFunc takes precedence over the static address
	// so long-running terminals follow DHCP/VPN interface changes.
	OriginRelayEgressLocalAddrFunc func() string
	// GuardDirectSourcePortMin/Max reserve a bounded internal source-port pool
	// for terminal-originated origin connections while network capture is
	// active. Keeping these sockets below the OS ephemeral range prevents
	// ordinary applications from being exempted accidentally by PF.
	GuardDirectSourcePortMin int
	GuardDirectSourcePortMax int
	// OriginRelayPorts restricts relay targets to explicit destination ports.
	// When empty, only HTTPS (443) is permitted.
	OriginRelayPorts []int
	// OriginRelayAllPorts permits arbitrary TCP destination ports. Raw TCP
	// relays also require this option because their CONNECT authority is an IP
	// address rather than a hostname from the origin-relay allowlist.
	OriginRelayAllPorts bool
	// OriginRelayCIDRs optionally restricts resolved relay destinations to the
	// listed networks. An explicit match may authorize otherwise special-use
	// addresses, which is intended only for controlled test or lab deployments.
	OriginRelayCIDRs []string
	// OriginRelayLookupIP is injectable for tests and controlled private DNS.
	OriginRelayLookupIP func(context.Context, string) ([]netip.Addr, error)
	// OriginRelayDial is an optional terminal-aware dialer for relayed origin
	// connections. Platform integrations use it when the native VPN admits only
	// a specific signed client such as the system netcat binary.
	OriginRelayDial func(context.Context, string, string) (net.Conn, error)
	// DisableExplicitClientIdentity turns off socket-owner identification for
	// requests that did not arrive on the trusted bridge. When false (default),
	// the per-application policy also governs system-proxy traffic.
	DisableExplicitClientIdentity bool
	// HookToken authenticates the identity headers that the Windows hook adds to
	// its CONNECT request. It is empty on platforms without the hook.
	HookToken string
	// CertificateRejectedHandler is called when a client rejects the
	// terminal-local MITM certificate. The transparent bridge uses this signal
	// to protect later connections from certificate-pinning retry loops.
	CertificateRejectedHandler func(target string, process telemetry.ProcessInfo)
	// OriginTLSIncompatibleHandler is called when Guard cannot validate the
	// origin certificate while forwarding a terminal-local MITM request. The
	// original TLS connection cannot be replayed after termination, so Guard
	// learns to preserve raw TLS for later connections from the same process.
	OriginTLSIncompatibleHandler func(target string, process telemetry.ProcessInfo)
	// OriginTransportIncompatibleHandler is called when a client retries the
	// exact same request after Guard observed a protocol or response-integrity
	// failure. Successful repeated requests are not incompatibility evidence.
	// Guard adds a short runtime-only fallback for the same application and
	// target, then resumes proxy inspection after the lease.
	OriginTransportIncompatibleHandler func(target string, process telemetry.ProcessInfo, trafficClass string)
	// CertificateAcceptedHandler releases concurrent connections waiting for
	// the first MITM handshake to prove whether a client accepts the local CA.
	CertificateAcceptedHandler func(target string, process telemetry.ProcessInfo)
	// CertificateBypass coordinates adaptive TLS passthrough across the
	// transparent bridge and the explicit proxy. Rejections are scoped to the
	// proven client application and target, with a host fallback only when the
	// client identity is unavailable.
	CertificateBypass CertificateInspectionBypass
	// PolicyChanged is invoked after process, domain, or global policy changes
	// so runtime capture can re-synchronise with the current gateway policy.
	PolicyChanged func(reason string)
	// NetworkFailureHandler is invoked when network-wide capture repeatedly
	// loses client traffic before routing. Guard uses it to remove the capture
	// profile and preserve direct connectivity.
	NetworkFailureHandler func(reason string)
	// NetworkWideIntercept marks the PF all-user bridge. Unknown destinations
	// are sent to the gateway until a policy explicitly marks them non-AI.
	NetworkWideIntercept bool
	// PassThroughTCPPorts lists destination ports that are conventionally
	// unrelated to LLM APIs. An explicit asset policy still takes precedence.
	PassThroughTCPPorts []int
	// LocalMITMCertificate and LocalMITMKey enable terminal-side TLS
	// termination. The private key is terminal-specific and must never be the
	// shared platform MITM root key.
	LocalMITMCertificate *x509.Certificate
	LocalMITMKey         *ecdsa.PrivateKey
}

// CertificateInspectionBypass is the shared adaptive certificate-bypass
// decision used by network-wide capture and explicit system-proxy requests.
type CertificateInspectionBypass interface {
	BypassBeforeInspection(process telemetry.ProcessInfo, host string, wait time.Duration) bool
	ShouldBypass(process telemetry.ProcessInfo, host string) bool
	InspectionSucceeded(host string)
}

// clientLookupTimeout bounds the socket-owner lookup so a slow process table
// cannot stall request routing.
const clientLookupTimeout = time.Second

const localMITMCertificateInspectionWait = 2 * time.Second

const (
	DefaultHeartbeatInterval         = 2 * time.Second
	DefaultHeartbeatTimeout          = 10 * time.Second
	DefaultHeartbeatFailureThreshold = 3

	GatewayFailureModeFailOpen   = "fail-open"
	GatewayFailureModeFailClosed = "fail-closed"
)

const (
	networkWidePeekTimeout = 150 * time.Millisecond
	relayCapsTerminalV1    = "terminal-egress-v1"
)

const (
	networkFailureWindow       = 5 * time.Second
	networkFailureThreshold    = 3
	networkFailureTriggerSpace = 30 * time.Second
	degradedTargetTTL          = 30 * time.Second
)

type Proxy struct {
	config                         Config
	tls                            *tls.Config
	gatewayFailureMode             string
	healthClient                   *http.Client
	healthURL                      string
	ready                          atomic.Bool
	enabled                        atomic.Bool
	quicDowngradeEnabled           atomic.Bool
	healthMu                       sync.Mutex
	healthState                    gatewayHealthState
	recoveryProbeActive            bool
	recoveryHeartbeats             int
	activeConnections              sync.Map
	gatewayConnections             sync.Map
	fallbackConnections            sync.Map
	sessionConnections             sync.Map
	policyMu                       sync.RWMutex
	policyRevision                 string
	policyInitialized              bool
	policyInterval                 time.Duration
	lastPolicySync                 time.Time
	gatewayHTTP2                   *gatewayHTTP2
	reproxyMu                      sync.Mutex
	originRelayPorts               map[int]struct{}
	originRelayAllPorts            bool
	originRelayNetworks            []netip.Prefix
	originRelayLookupIP            func(context.Context, string) ([]netip.Addr, error)
	originRelayDial                func(context.Context, string) (net.Conn, error)
	originRelayProxyTimeout        time.Duration
	originRelayReady               atomic.Bool
	aiAuditWait                    atomic.Bool
	aiAuditOutboxRunning           atomic.Bool
	aiAuditOutboxTriggered         atomic.Int64
	aiRulesRefreshRunning          atomic.Bool
	aiRulesRefreshAt               atomic.Int64
	aiRulesBundleDigest            atomic.Value
	aiAuditSlots                   chan struct{}
	aiAuditDeltaMu                 sync.Mutex
	aiAuditDeltaStates             map[string]aiAuditDeltaState
	aiAuditOrderMu                 sync.Mutex
	aiAuditOrderTail               map[string]chan struct{}
	localConversationMu            sync.Mutex
	localConversationSeen          map[string]localConversationSeenState
	aiCaptureStoreMu               sync.Mutex
	aiCaptureStore                 *aicapture.Store
	passThroughTCPPorts            map[int]struct{}
	networkFailureMu               sync.Mutex
	networkFailureProcesses        map[string]time.Time
	networkFailureAt               time.Time
	degradedTargets                sync.Map
	learnedDirectCooldowns         sync.Map
	learnedDirectHits              atomic.Uint64
	networkReportMu                sync.Mutex
	networkReportCursor            uint64
	externalAccessLastReport       string
	externalAccessPolicyLastReport string
	networkReportRunning           bool
	networkReportLastAttempt       time.Time
	processProofSigner             *processproof.Signer
	processProofMu                 sync.RWMutex
	processProofRules              []proxypolicy.ProcessProofRule
	processProofRevision           string
	upgradeManager                 *upgrade.Manager
	runtimeCollectorManager        *runtimeplugin.Manager
	localMITMIssuer                terminalCertificateIssuer
	directHTTPTransport            *http.Transport
	directOriginFallback           *http.Transport
	localMITMOriginRetries         *localMITMOriginRetryTracker
	directHTTPTransportNoReuse     *http.Transport
	originalProxyTransports        sync.Map
	directOriginDestinations       sync.Map
	directOriginBypassFailed       sync.Map
	gatewayForwardTransport        http.RoundTripper
}

type gatewayHealthState uint8

const (
	// The zero value is fully healthy so Proxy values constructed by tests and
	// callers that explicitly set ready remain compatible.
	gatewayHealthClosed gatewayHealthState = iota
	gatewayHealthStarting
	gatewayHealthOpen
	gatewayHealthHalfOpen

	halfOpenHeartbeatSuccesses = 3
)

type gatewayAttemptOutcome uint8

const (
	gatewayAttemptAbandoned gatewayAttemptOutcome = iota
	gatewayAttemptSucceeded
	gatewayAttemptFailed
)

func NewProxy(config Config) (*Proxy, error) {
	gatewayConfigured := strings.TrimSpace(config.GatewayAddress) != "" &&
		config.GatewayCAs != nil &&
		len(config.ClientCertificate.Certificate) > 0
	if !gatewayConfigured && !config.GatewayOptional {
		if config.GatewayAddress == "" {
			return nil, errors.New("gateway address is required")
		}
		if config.GatewayCAs == nil {
			return nil, errors.New("gateway transport CA is required")
		}
		return nil, errors.New("guard client certificate is required")
	}
	if !gatewayConfigured {
		config.GatewayAddress = ""
		config.GatewayServerName = ""
		config.GatewayCAs = nil
		config.ClientCertificate = tls.Certificate{}
		config.OriginRelayEnabled = false
	}
	var processProofSigner *processproof.Signer
	if gatewayConfigured {
		proofKey, ok := config.ClientCertificate.PrivateKey.(crypto.Signer)
		if !ok {
			return nil, errors.New("guard client certificate private key cannot sign process proof")
		}
		var err error
		processProofSigner, err = processproof.NewSigner(proofKey)
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(config.TerminalID) == "" {
		hostname, err := os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			hostname = "unknown-host"
		}
		config.TerminalID = hostname + ":" + config.AppID
	}
	if config.GatewayConnectRetries < 0 {
		config.GatewayConnectRetries = 0
	}
	config.GatewayFailureMode = strings.ToLower(strings.TrimSpace(config.GatewayFailureMode))
	if config.GatewayFailureMode == "" {
		config.GatewayFailureMode = GatewayFailureModeFailOpen
	}
	if config.GatewayFailureMode != GatewayFailureModeFailOpen &&
		config.GatewayFailureMode != GatewayFailureModeFailClosed {
		return nil, fmt.Errorf("invalid gateway failure mode %q", config.GatewayFailureMode)
	}
	originRelayPorts := make(map[int]struct{})
	if config.OriginRelayEnabled {
		if len(config.OriginRelayDomains) == 0 {
			config.OriginRelayDomains = []string{"*"}
		}
		if len(config.OriginRelayPorts) == 0 && !config.OriginRelayAllPorts {
			config.OriginRelayPorts = []int{443}
		}
		for _, port := range config.OriginRelayPorts {
			if port <= 0 || port > 65535 {
				return nil, fmt.Errorf("invalid origin relay port %d", port)
			}
			originRelayPorts[port] = struct{}{}
		}
	}
	originRelayNetworks := make([]netip.Prefix, 0, len(config.OriginRelayCIDRs))
	for _, value := range config.OriginRelayCIDRs {
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(value))
		if parseErr != nil {
			return nil, fmt.Errorf("parse origin relay CIDR %q: %w", value, parseErr)
		}
		originRelayNetworks = append(originRelayNetworks, prefix.Masked())
	}
	originRelayLookupIP := config.OriginRelayLookupIP
	if originRelayLookupIP == nil {
		originRelayLookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	var serverName, healthURL string
	var tlsConfig *tls.Config
	var healthClient *http.Client
	if gatewayConfigured {
		serverName = config.GatewayServerName
		if serverName == "" {
			host, _, err := net.SplitHostPort(config.GatewayAddress)
			if err != nil {
				return nil, fmt.Errorf("parse gateway address: %w", err)
			}
			serverName = host
		}
		_, gatewayPort, err := net.SplitHostPort(config.GatewayAddress)
		if err != nil {
			return nil, fmt.Errorf("parse gateway port: %w", err)
		}
		tlsConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			ServerName:         serverName,
			RootCAs:            config.GatewayCAs,
			Certificates:       []tls.Certificate{config.ClientCertificate},
			ClientSessionCache: tls.NewLRUClientSessionCache(64),
		}
		healthTransport := &http.Transport{
			Proxy:             nil,
			ForceAttemptHTTP2: false,
			// Gateway health probes must not reuse a connection that may be
			// stuck behind a packet-loss burst. A fresh connection lets the
			// retry below recover as soon as the path becomes usable again.
			DisableKeepAlives:   true,
			MaxIdleConns:        2,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig:     tlsConfig.Clone(),
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialGatewayTLS(ctx, config.GatewayAddress, tlsConfig)
			},
		}
		healthClient = &http.Client{Transport: healthTransport}
		healthURL = "https://" + net.JoinHostPort(serverName, gatewayPort) + "/healthz"
	}
	proxy := &Proxy{
		config:              config,
		tls:                 tlsConfig,
		gatewayFailureMode:  config.GatewayFailureMode,
		healthClient:        healthClient,
		healthURL:           healthURL,
		healthState:         gatewayHealthStarting,
		originRelayPorts:    originRelayPorts,
		originRelayAllPorts: config.OriginRelayAllPorts,
		originRelayNetworks: originRelayNetworks,
		originRelayLookupIP: originRelayLookupIP,
		// Bound asynchronous report concurrency. Sixty-four simultaneous
		// decisions saturated the management auditor's durable job queue and
		// converted normal queueing latency into client timeouts and retries.
		aiAuditSlots:        make(chan struct{}, 8),
		passThroughTCPPorts: tcpPortSet(config.PassThroughTCPPorts),
		processProofSigner:  processProofSigner,
	}
	// Local interception is enabled until an explicitly configured management
	// policy pauses it. Starting with platform connectivity as a prerequisite
	// would leave the terminal with no MITM or autonomous routing when it boots
	// while the management plane is already unreachable.
	proxy.enabled.Store(true)
	targetExecutable, _ := os.Executable()
	upgradeManager, err := upgrade.NewManager(upgrade.Options{
		Enabled: gatewayConfigured && strings.TrimSpace(config.UpgradeStatePath) != "" &&
			strings.TrimSpace(config.UpgradeControlPath) != "",
		Version: config.SoftwareVersion, TerminalID: config.TerminalID,
		StatePath:  config.UpgradeStatePath,
		InstallDir: config.UpgradeInstallDir, TargetExecutable: targetExecutable,
		ControlPath:       config.UpgradeControlPath,
		GatewayAddress:    config.GatewayAddress,
		GatewayServerName: serverName,
		CAFile:            config.UpgradeCAFile, ClientCert: config.UpgradeClientCert,
		ClientKey: config.UpgradeClientKey,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize software upgrade manager: %w", err)
	}
	proxy.upgradeManager = upgradeManager
	proxy.runtimeCollectorManager = config.RuntimeCollectorManager
	if gatewayConfigured {
		proxy.gatewayHTTP2, err = newGatewayHTTP2(config.GatewayAddress, tlsConfig)
		if err != nil {
			return nil, err
		}
	}
	if config.LocalMITMCertificate != nil || config.LocalMITMKey != nil {
		if config.LocalMITMCertificate == nil || config.LocalMITMKey == nil {
			return nil, errors.New("local MITM certificate and key must be configured together")
		}
		localIssuer, issuerErr := pki.NewIssuer(
			config.LocalMITMCertificate,
			config.LocalMITMKey,
		)
		if issuerErr != nil {
			return nil, fmt.Errorf("initialize local MITM issuer: %w", issuerErr)
		}
		proxy.localMITMIssuer = localIssuer
	}
	if proxy.localMITMIssuer != nil {
		proxy.directHTTPTransport = newLocalOriginTransport()
		proxy.localMITMOriginRetries = newLocalMITMOriginRetryTracker()
		configureLocalOriginRootCAs(proxy.directHTTPTransport, config.LocalOriginCAs)
		usesLocalProxy := configureLocalOriginTransportProxy(
			proxy.directHTTPTransport,
			config.OriginRelayEgressProxy,
		)
		if usesLocalProxy {
			// The configured local proxy is the preferred VPN/enterprise
			// egress. Keep a proxy-free transport for safe GET/HEAD retries
			// when that local route cannot reach a directly reachable origin.
			proxy.directOriginFallback = newLocalOriginTransport()
			configureLocalOriginRootCAs(proxy.directOriginFallback, config.LocalOriginCAs)
		}
		if !usesLocalProxy {
			configureLocalOriginDirectPorts(
				proxy.directHTTPTransport,
				config.GuardDirectSourcePortMin,
				config.GuardDirectSourcePortMax,
			)
		}
		configureLocalOriginDirectPorts(
			proxy.directOriginFallback,
			config.GuardDirectSourcePortMin,
			config.GuardDirectSourcePortMax,
		)
		proxy.directHTTPTransportNoReuse = proxy.directHTTPTransport.Clone()
		proxy.directHTTPTransportNoReuse.DisableKeepAlives = true
		if gatewayConfigured {
			gatewayTransport, err := newGatewayAIAuditTransport(
				config.GatewayAddress,
				tlsConfig,
			)
			if err != nil {
				return nil, err
			}
			proxy.gatewayForwardTransport = gatewayTransport
		}
	}
	proxy.enabled.Store(true)
	proxy.quicDowngradeEnabled.Store(true)
	if config.Telemetry != nil {
		proxy.quicDowngradeEnabled.Store(
			config.Telemetry.QUICDowngradeEnabled(),
		)
		config.Telemetry.ConfigureProcessPolicy(
			config.PFUIDPrefixes,
			config.PFUIDProcessNames,
			config.PFUIDBypass,
		)
	}
	// Local AI regex matching is a built-in, default-on terminal capability.
	// Always start from the canonical platform-identical bundle; an explicitly
	// synchronized management bundle may replace it below, including while the
	// terminal is offline.
	if err := aimatch.ResetToBuiltinRuleBundle(); err != nil {
		return nil, fmt.Errorf("enable built-in AI regex rules: %w", err)
	}
	proxy.loadPersistedAIRules()
	return proxy, nil
}

func (p *Proxy) Ready() bool {
	return p.ready.Load()
}

// ManagementConfigured reports whether this proxy can talk to an AgenticGuard
// management gateway. A terminal without credentials still has a complete
// local MITM and direct-routing data plane.
func (p *Proxy) ManagementConfigured() bool {
	return p != nil && p.tls != nil && p.healthClient != nil &&
		p.gatewayHTTP2 != nil
}

// FullyReady reports that recovery has completed and all gateway traffic may
// use the audited path. Ready can be true while a single half-open probe is in
// flight; status and route revalidation use FullyReady to avoid closing
// fail-open sessions before that probe succeeds.
func (p *Proxy) FullyReady() bool {
	if p == nil || !p.ready.Load() {
		return false
	}
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	return p.healthState == gatewayHealthClosed
}

func (p *Proxy) SetReady(ready bool) {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	p.recoveryProbeActive = false
	p.recoveryHeartbeats = 0
	if ready {
		p.healthState = gatewayHealthClosed
	} else {
		p.healthState = gatewayHealthOpen
	}
	p.applyGatewayHealthLocked(ready, ready, ready)
	if ready {
		go p.recoverAIAuditOutbox()
		if p.config.Telemetry != nil && p.config.Telemetry.StoragePath() != "" {
			p.requestAIRulesRefresh(true)
		}
	}
}

func (p *Proxy) beginHealthMonitoring() {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	p.healthState = gatewayHealthStarting
	p.recoveryProbeActive = false
	p.recoveryHeartbeats = 0
	p.applyGatewayHealthLocked(false, false, false)
}

func (p *Proxy) onHeartbeatSuccess() {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	state := p.healthState
	becameReady := false
	fullyReady := false
	recovered := false
	switch state {
	case gatewayHealthStarting:
		p.healthState = gatewayHealthClosed
		p.recoveryHeartbeats = 0
		becameReady = true
		fullyReady = true
		recovered = true
	case gatewayHealthOpen:
		// Recovery is a half-open state. One real request may probe the gateway;
		// other new traffic remains on the fail-open path.
		p.healthState = gatewayHealthHalfOpen
		p.recoveryHeartbeats = 0
		becameReady = true
	case gatewayHealthHalfOpen:
		p.recoveryHeartbeats++
		if p.recoveryHeartbeats >= halfOpenHeartbeatSuccesses && !p.recoveryProbeActive {
			p.healthState = gatewayHealthClosed
			p.recoveryHeartbeats = 0
			fullyReady = true
			recovered = true
		}
	case gatewayHealthClosed:
		fullyReady = true
	}
	p.applyGatewayHealthLocked(becameReady || fullyReady, fullyReady, recovered)
	if becameReady || fullyReady {
		p.scheduleAIAuditOutboxRecovery(15 * time.Second)
		p.requestAIRulesRefresh(becameReady || recovered)
	}
}

func (p *Proxy) scheduleAIAuditOutboxRecovery(minInterval time.Duration) {
	if p == nil {
		return
	}
	now := time.Now().UnixNano()
	for {
		previous := p.aiAuditOutboxTriggered.Load()
		if minInterval > 0 && previous > 0 &&
			now-previous < int64(minInterval) {
			return
		}
		if p.aiAuditOutboxTriggered.CompareAndSwap(previous, now) {
			go p.recoverAIAuditOutbox()
			return
		}
	}
}

func (p *Proxy) acquireGatewayAttempt() (recoveryProbe, allowed bool) {
	if p == nil {
		return false, false
	}
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if !p.ready.Load() {
		return false, false
	}
	switch p.healthState {
	case gatewayHealthClosed:
		return false, true
	case gatewayHealthHalfOpen:
		if p.recoveryProbeActive {
			return false, false
		}
		p.recoveryProbeActive = true
		return true, true
	default:
		return false, false
	}
}

func (p *Proxy) finishGatewayAttempt(recoveryProbe bool, outcome gatewayAttemptOutcome) {
	if !recoveryProbe {
		if outcome == gatewayAttemptFailed {
			p.SetReady(false)
		}
		return
	}
	p.healthMu.Lock()
	if !p.recoveryProbeActive || p.healthState != gatewayHealthHalfOpen {
		p.healthMu.Unlock()
		return
	}
	p.recoveryProbeActive = false
	switch outcome {
	case gatewayAttemptSucceeded:
		p.healthState = gatewayHealthClosed
		p.recoveryHeartbeats = 0
	case gatewayAttemptFailed:
		p.healthState = gatewayHealthOpen
	}
	fullyReady := outcome == gatewayAttemptSucceeded
	if outcome == gatewayAttemptFailed {
		p.applyGatewayHealthLocked(false, false, false)
		p.healthMu.Unlock()
		return
	}
	if fullyReady {
		p.applyGatewayHealthLocked(true, true, true)
	}
	p.healthMu.Unlock()
}

func (p *Proxy) applyGatewayHealthLocked(ready, fullyReady, recovered bool) {
	// p.ready gates only the optional Gateway audit path. Guard's local
	// readiness is owned by telemetry and is set once the local proxy/MITM
	// data plane is initialized, so a platform outage must not clear it.
	wasReady := p.ready.Swap(ready)
	// Management reachability must not flip the terminal's local ready state.
	// Guard readiness is established once its local proxy/MITM components are
	// initialized; platform status is reported separately through heartbeat.
	if !ready {
		// Incremental audit watermarks are only valid while the management path
		// is reachable. Clear them idempotently on every failed health result;
		// the next AI request then sends a complete baseline. Local readiness
		// remains independent so platform outages never disable interception.
		if wasReady {
			p.resetIncrementalAIAuditStates()
		}
		// Reassert the open state idempotently. A request can register a
		// gateway connection concurrently with the first failure notification.
		p.closeGatewayConnections()
		if p.gatewayHTTP2 != nil {
			p.gatewayHTTP2.closeSessions()
		}
		return
	}
	if !fullyReady || !recovered {
		return
	}
	// Fail-open connections established while the circuit was open cannot be
	// transparently migrated into the gateway tunnel. Close them after recovery
	// so long-lived WebSockets reconnect through the audited path.
	p.closeFallbackConnections()
	p.notifyPolicyChanged("gateway recovered")
	p.reapplyExistingConnectionsAsync("gateway recovered")
}

func (p *Proxy) TrafficEnabled() bool {
	return p.enabled.Load()
}

// LocalActivationReady reports whether the terminal-owned interception path is
// fully initialized and may receive transparently redirected traffic. It does
// not require the management platform: origin connections are always handled
// locally, but PF must not engage before the local proxy and MITM components
// exist.
func (p *Proxy) LocalActivationReady() bool {
	return p != nil && p.enabled.Load() &&
		p.localMITMIssuer != nil && p.directHTTPTransport != nil
}

func (p *Proxy) SetTrafficEnabled(enabled bool) {
	p.enabled.Store(enabled)
	if p.config.Telemetry != nil {
		p.config.Telemetry.SetProxyEnabled(enabled)
	}
	if !enabled {
		p.closeActiveConnections()
		p.gatewayHTTP2.closeSessions()
		p.notifyPolicyChanged("traffic paused")
		return
	}
	p.reapplyExistingConnectionsAsync("traffic enabled")
	p.notifyPolicyChanged("traffic enabled")
}

func (p *Proxy) QUICDowngradeEnabled() bool {
	return p == nil || p.quicDowngradeEnabled.Load()
}

func (p *Proxy) SetQUICDowngradeEnabled(enabled bool) {
	if p == nil {
		return
	}
	previous := p.quicDowngradeEnabled.Swap(enabled)
	if p.config.Telemetry != nil {
		p.config.Telemetry.SetQUICDowngradeEnabled(enabled)
	}
	if previous != enabled {
		p.notifyPolicyChanged("QUIC downgrade setting changed")
	}
}

// SetProcessProxy changes the gateway routing policy for one observed
// application. It affects new PF connections; established sessions continue
// until they finish or are explicitly disconnected.
func (p *Proxy) SetProcessProxy(policyID string, enabled bool) error {
	if p.config.Telemetry == nil {
		return errors.New("process policy store is unavailable")
	}
	if err := p.config.Telemetry.SetProcessProxy(policyID, enabled); err != nil {
		return err
	}
	p.notifyPolicyChanged("process policy changed")
	if enabled {
		p.reapplyExistingConnectionsAsync("process policy enabled")
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		assets := p.config.Telemetry.Assets()
		if len(assets) == 0 {
			return
		}
		if err := p.PublishAssetInventory(ctx, assets, p.config.Telemetry.AssetScanTime()); err != nil {
			p.config.Telemetry.RecordAssetSyncError(err)
			return
		}
		p.config.Telemetry.RecordAssetSyncError(nil)
	}()
	return nil
}

func (p *Proxy) SetDomainProxy(pattern string, enabled bool) (telemetry.DomainSummary, error) {
	if p.config.Telemetry == nil {
		return telemetry.DomainSummary{}, errors.New("domain policy store is unavailable")
	}
	domain, err := p.config.Telemetry.SetDomainProxy(pattern, enabled)
	if err == nil {
		p.notifyPolicyChanged("domain policy changed")
	}
	return domain, err
}

func (p *Proxy) notifyPolicyChanged(reason string) {
	if p != nil && p.config.PolicyChanged != nil {
		go p.config.PolicyChanged(reason)
	}
}

// ReapplyExistingConnections resets established TCP 80/443 sockets belonging to
// currently selected applications on platforms that support per-socket reset.
func (p *Proxy) ReapplyExistingConnections(ctx context.Context, policyID string) (reproxy.Result, error) {
	return p.reapplyExistingConnections(ctx, policyID, false, false)
}

// ReapplyEstablishedConnections resets every established non-loopback TCP
// socket belonging to a currently selected application.
func (p *Proxy) ReapplyEstablishedConnections(ctx context.Context, policyID string) (reproxy.Result, error) {
	return p.reapplyExistingConnections(ctx, policyID, true, false)
}

// ReconcileEstablishedConnections resets established TCP connections that
// started before local interception became active and for which Guard has no
// confirmed pass-through or direct-route decision. PF only redirects new
// flows, so without this step browsers can reuse a pre-existing direct
// connection indefinitely and bypass local MITM.
func (p *Proxy) ReconcileEstablishedConnections(ctx context.Context) (reproxy.Result, error) {
	return p.reapplyExistingConnections(ctx, "", true, true)
}

func (p *Proxy) reapplyExistingConnections(
	ctx context.Context,
	policyID string,
	allPorts bool,
	reconcileAll bool,
) (reproxy.Result, error) {
	reapply := p.config.ReapplyExistingConnections
	if reapply == nil {
		return reproxy.Result{}, errors.New("existing connection reconciliation is not configured")
	}
	if p.config.Telemetry == nil {
		return reproxy.Result{}, errors.New("process policy store is unavailable")
	}
	if p.config.ProcessResolver == nil {
		return reproxy.Result{}, errors.New("process resolver is unavailable")
	}
	if !p.TrafficEnabled() {
		return reproxy.Result{}, errors.New("guard traffic is paused")
	}
	if !p.LocalActivationReady() {
		return reproxy.Result{}, errors.New("local MITM data plane is not ready")
	}
	p.reproxyMu.Lock()
	defer p.reproxyMu.Unlock()
	policyID = strings.TrimSpace(policyID)
	config := reproxy.Config{
		Resolver: p.config.ProcessResolver,
		Match: func(process telemetry.ProcessInfo) bool {
			if policyID != "" && !telemetry.ProcessMatchesPolicyID(policyID, process) {
				return false
			}
			if reconcileAll {
				return p.existingConnectionRequiresInspection(process)
			}
			return p.processProxyEnabled(process)
		},
		Ports:               []int{80, 443},
		ExcludePorts:        p.passThroughPortNumbers(),
		AllPorts:            allPorts,
		IncludeUnidentified: reconcileAll,
	}
	if reconcileAll {
		config.MatchConnection = func(connection reproxy.Connection) bool {
			if connection.PID == os.Getpid() {
				return false
			}
			if p.isGuardInternalConnection(connection.Local) {
				return false
			}
			return !p.isManagementEndpoint(connection.Remote)
		}
	}
	return reapply(ctx, config)
}

func (p *Proxy) existingConnectionRequiresInspection(process telemetry.ProcessInfo) bool {
	if telemetry.ProcessTreeContainsAgenticGuard(process) {
		return false
	}
	if p.networkInterceptBypassProcess(process) {
		return false
	}
	return true
}

func (p *Proxy) passThroughPortNumbers() []int {
	if p == nil || len(p.passThroughTCPPorts) == 0 {
		return nil
	}
	ports := make([]int, 0, len(p.passThroughTCPPorts))
	for port := range p.passThroughTCPPorts {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

func (p *Proxy) isGuardInternalConnection(local string) bool {
	if p == nil ||
		(p.config.GuardDirectSourcePortMin <= 0 && p.config.GuardDirectSourcePortMax <= 0) {
		return false
	}
	_, value, err := net.SplitHostPort(strings.TrimSpace(local))
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(value)
	if err != nil {
		return false
	}
	minimum := p.config.GuardDirectSourcePortMin
	maximum := p.config.GuardDirectSourcePortMax
	if minimum > 0 && port < minimum {
		return false
	}
	if maximum > 0 && port > maximum {
		return false
	}
	return true
}

func (p *Proxy) reapplyExistingConnectionsAsync(reason string) {
	if p == nil || p.config.ReapplyExistingConnections == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		result, err := p.ReapplyExistingConnections(ctx, "")
		if err != nil {
			log.Printf("reproxy existing connections after %s: %v", reason, err)
			return
		}
		log.Printf(
			"reproxy existing connections after %s: inspected=%d matched=%d reset=%d unsupported=%d network_services=%d",
			reason,
			result.Inspected,
			result.Matched,
			result.Reset,
			result.Unsupported,
			result.NetworkServices,
		)
	}()
}

func (p *Proxy) RemoveDomainProxy(pattern string) error {
	if p.config.Telemetry == nil {
		return errors.New("domain policy store is unavailable")
	}
	if err := p.config.Telemetry.RemoveDomainPolicy(pattern); err != nil {
		return err
	}
	p.notifyPolicyChanged("domain policy removed")
	return nil
}

func (p *Proxy) CloseSession(id string) bool {
	value, ok := p.sessionConnections.Load(id)
	if !ok {
		return false
	}
	connections := value.(*sessionConnectionSet)
	connections.mu.Lock()
	defer connections.mu.Unlock()
	for connection := range connections.connections {
		_ = connection.Close()
	}
	return true
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	defer p.recoverInternalFailure("HTTP proxy handler")
	if request.URL.Path == "/internal/pf/status" {
		p.handlePFBridgeStatus(w, request)
		return
	}
	if request.URL.Path == "/internal/pf/process/decision" {
		p.handlePFProcessDecision(w, request)
		return
	}
	if request.URL.Path == "/internal/pf/fence/programs" {
		p.handleFencePrograms(w, request)
		return
	}
	if request.Method == http.MethodGet && request.URL.Path == "/livez" && request.URL.Host == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		payload := map[string]any{"status": "alive"}
		if version := strings.TrimSpace(p.config.SoftwareVersion); version != "" {
			payload["version"] = version
		}
		_ = json.NewEncoder(w).Encode(payload)
		return
	}
	if request.Method == http.MethodGet && request.URL.Path == "/healthz" && request.URL.Host == "" {
		w.Header().Set("Content-Type", "application/json")
		if !p.TrafficEnabled() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"status":"paused","local_ready":false}`+"\n")
			return
		}
		w.WriteHeader(http.StatusOK)
		payload := map[string]any{
			"status":             "local_ready",
			"local_ready":        true,
			"platform_available": p.Ready(),
			"platform_ready":     p.FullyReady(),
		}
		if version := strings.TrimSpace(p.config.SoftwareVersion); version != "" {
			payload["version"] = version
		}
		_ = json.NewEncoder(w).Encode(payload)
		return
	}
	if request.Method == http.MethodGet && request.URL.Path == "/readyz" && request.URL.Host == "" {
		w.Header().Set("Content-Type", "application/json")
		if !p.FullyReady() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"status":"platform_unavailable"}`+"\n")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"platform_ready"}`+"\n")
		return
	}
	if !p.TrafficEnabled() && !p.isManagementRequest(request) {
		http.Error(w, "AgenticGuard proxy is paused", http.StatusServiceUnavailable)
		return
	}
	if request.Method == http.MethodConnect {
		p.handleConnect(w, request)
		return
	}
	p.handleForward(w, request)
}

func (p *Proxy) recoverInternalFailure(scope string) {
	if recovered := recover(); recovered != nil {
		p.reportInternalFailure(fmt.Sprintf("%s panic: %v", scope, recovered))
	}
}

func (p *Proxy) reportInternalFailure(reason string) {
	if p == nil {
		return
	}
	log.Printf("terminal proxy internal failure: %s", reason)
	if p.config.NetworkFailureHandler != nil {
		p.config.NetworkFailureHandler(reason)
	}
}

func (p *Proxy) handlePFBridgeStatus(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !p.isTrustedBridgeRequest(request) {
		http.Error(w, "trusted Unix bridge is required", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	response := map[string]any{
		"ready":               p.FullyReady(),
		"gateway_available":   p.Ready(),
		"traffic_enabled":     p.TrafficEnabled(),
		"policy_revision":     p.currentPolicyRevision(),
		"learned_direct_hits": p.learnedDirectHits.Load(),
	}
	if p.config.Telemetry != nil {
		response["private_networks"] = p.config.Telemetry.GatewayPrivateNetworks()
		response["learned_flows"] = p.config.Telemetry.LearnedFlowSnapshot()
	}
	_ = json.NewEncoder(w).Encode(response)
}

// handleFencePrograms reports the programs whose policy currently routes them
// through the gateway. The Windows fence supervisor polls this over the trusted
// bridge socket, so a dashboard toggle changes the enforcement set without a
// guard restart. It deliberately reuses the trusted-bridge contract instead of
// exposing a second control channel.
func (p *Proxy) handleFencePrograms(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !p.isTrustedBridgeRequest(request) {
		http.Error(w, "trusted Unix bridge is required", http.StatusForbidden)
		return
	}
	programs := make([]string, 0, 8)
	observed := make([]string, 0, 16)
	if p.config.Telemetry != nil {
		for _, process := range p.config.Telemetry.ProxiedPrograms() {
			programs = append(programs, process.Executable)
		}
		for _, process := range p.config.Telemetry.ObservedPrograms() {
			observed = append(observed, process.Executable)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"programs": programs,
		"observed": observed,
		"bypass":   p.config.PFUIDBypass,
		"enabled":  p.TrafficEnabled(),
	})
}

func (p *Proxy) handlePFProcessDecision(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !p.isTrustedBridgeRequest(request) {
		http.Error(w, "trusted Unix bridge is required", http.StatusForbidden)
		return
	}
	process := processFromBridgeHeaders(request)
	telemetry.EnrichProcessAncestors(request.Context(), &process)
	if p.config.Telemetry != nil {
		p.config.Telemetry.ObserveProcess(process)
	}
	host := strings.TrimSpace(request.Header.Get(protocol.HeaderTargetHost))
	if host == "" {
		host = request.Header.Get(protocol.HeaderDestination)
	}
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	enabled := p.processProxyEnabledForTarget(process, host, target)
	managed := p.processManaged(process)
	blocked := false
	managementPlane := p.isManagementEndpoint(host)
	if managementPlane {
		enabled = false
		managed = false
	}
	if p.config.NetworkWideIntercept && p.config.Telemetry != nil {
		if !managementPlane {
			// Full-TCP capture is independent from an application's protection or
			// asset-routing decision. Every non-exempt socket must reach the
			// bounded protocol probe and MITM attempt first. Direct, audit and
			// block policy are applied only after classification.
			enabled = true
			managed = true
		}
	}
	if p.config.Telemetry != nil {
		_, source := p.config.Telemetry.ProxyEnabledFor(process, host)
		managed = managed || source == "agent"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{
		"proxy_enabled":    enabled,
		"bypass":           p.config.PFUIDBypass,
		"managed":          managed,
		"block":            blocked,
		"management_plane": managementPlane,
	})
}

func (p *Proxy) handleConnect(w http.ResponseWriter, request *http.Request) {
	target, err := normalizeConnectTarget(request)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.hydrateTrustedBridgeMetadata(request)
	bridgeClaimedCertificateInspection := p.isTrustedBridgeRequest(request)
	preflightRoute, preflightProcess := p.pfuRoute(request)
	if preflightRoute == pfuRouteReject {
		http.Error(w, "network policy rejected the connection", http.StatusForbidden)
		return
	}
	certificateIncompatible := false
	nonAIWhitelisted := false
	if preflightRoute != pfuRouteBypass &&
		p.config.Telemetry != nil {
		host, portText, splitErr := net.SplitHostPort(target)
		host = normalizeLocalMITMHost(host)
		process := telemetry.ApplicationIdentity(preflightProcess)
		port, portErr := strconv.Atoi(portText)
		if splitErr == nil && portErr == nil && host != "" {
			nonAIWhitelisted = p.config.Telemetry.NonAIBypassAllowed(
				process,
				host,
				port,
			)
		}
	}
	if preflightRoute != pfuRouteBypass &&
		p.localMITMEnabled(target) &&
		p.config.CertificateBypass != nil {
		host, _, splitErr := net.SplitHostPort(target)
		host = normalizeLocalMITMHost(host)
		process := telemetry.ApplicationIdentity(preflightProcess)
		if splitErr == nil && host != "" && p.config.CertificateBypass.ShouldBypass(process, host) {
			certificateIncompatible = p.bypassLocalMITM(
				target,
				process,
				bridgeClaimedCertificateInspection,
			)
		}
	}
	flowID := p.flowIDForRequest(request)
	requestBytes := int64(0)
	responseBytes := int64(0)
	state := "error"
	statusCode := 0
	errorText := ""

	// Every non-exempt CONNECT tunnel receives one bounded protocol probe before
	// routing, regardless of its destination port. TLS and HTTP proceed to the
	// local MITM classifier; opaque protocols replay the consumed bytes and
	// continue on their original path.
	networkWide := p.networkWideIntercept(processFromBridgeHeaders(request))
	peekTimeout := sniPeekTimeout
	if networkWide {
		// A network-wide route sees system services and short-lived sockets that
		// may never send an HTTP request or TLS ClientHello. Holding each socket
		// for the normal three-second SNI window would turn capture into a
		// machine-wide outage, so only wait for an immediately available name.
		peekTimeout = networkWidePeekTimeout
	}
	var clientConn net.Conn
	var readWriter *bufio.ReadWriter
	protocolName := ""
	if preflightRoute != pfuRouteBypass &&
		p.localMITMEnabled(target) &&
		p.TrafficEnabled() &&
		!certificateIncompatible &&
		!nonAIWhitelisted {
		conn, rw, hijackErr := p.hijackOnce(w, request)
		if hijackErr != nil {
			errorText = hijackErr.Error()
			return
		}
		// Hijacking cancels the request context, but the rest of the CONNECT path
		// (gateway dial, direct fallback) still needs a live context for its
		// timeouts. Detach it from the client request here.
		request = request.WithContext(context.WithoutCancel(request.Context()))
		request = withHijackedClient(request, conn, rw)
		clientConn, readWriter = conn, rw
		if _, writeErr := io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n"); writeErr != nil {
			_ = conn.Close()
			errorText = writeErr.Error()
			return
		}
		if flushErr := rw.Flush(); flushErr != nil {
			_ = conn.Close()
			errorText = flushErr.Error()
			return
		}
		markResponded(request)
		var name string
		var peekErr error
		protocolName, name, peekErr = peekCONNECTProtocol(conn, rw, peekTimeout)
		if peekErr != nil {
			log.Printf(
				"connect probe failed: client=%s target=%s err=%v",
				request.RemoteAddr,
				target,
				peekErr,
			)
		}
		port := connectPort(target)
		usableHost := name
		if usableHost == "" {
			if host, _, splitErr := net.SplitHostPort(target); splitErr == nil && !ipOnlyHost(target) {
				usableHost = normalizeLocalMITMHost(host)
			}
		}
		if protocolName != "" && usableHost != "" {
			target = net.JoinHostPort(usableHost, port)
			request.Host = target
			request.URL.Host = target
			request.Header.Set(protocol.HeaderTargetHost, target)
		}
	}
	route, process := p.pfuRoute(request)
	process = telemetry.ApplicationIdentity(process)
	request = request.WithContext(withResolvedProcessIdentity(request.Context(), process))
	if p.config.Telemetry != nil && p.config.Telemetry.ExternalAccessConnectionBlocked(process, request.Host) {
		_ = p.config.Telemetry.ObserveExternalAccessDomain(process, request.Host)
		if clientConn != nil {
			_ = clientConn.Close()
			return
		}
		http.Error(w, "network policy rejected the domain", http.StatusForbidden)
		return
	}
	if route != pfuRouteBypass && route != pfuRouteReject &&
		p.localMITMEnabled(target) &&
		!nonAIWhitelisted &&
		(protocolName == "tls" || protocolName == "http") {
		if protocolName == "http" {
			p.handleLocalPlainConnect(w, request, target, process)
			return
		}
		if !p.bypassLocalMITM(
			target,
			process,
			bridgeClaimedCertificateInspection,
		) {
			p.handleLocalMITMConnect(w, request, target, process)
			return
		}
		certificateIncompatible = true
	}
	// Any CONNECT reaching this point will use its original path instead of
	// local MITM. Preserve domain visibility for opaque and certificate-
	// incompatible traffic without inventing a method or API path.
	if p.config.Telemetry != nil {
		domainDecision := p.config.Telemetry.ObserveExternalAccessDomain(process, request.Host)
		if domainDecision.Action == proxypolicy.ExternalAccessBlock {
			if clientConn != nil {
				_ = clientConn.Close()
				return
			}
			http.Error(w, "network policy rejected the domain", http.StatusForbidden)
			return
		}
	}
	mitmUnavailable := route == pfuRouteGateway &&
		!certificateIncompatible &&
		!nonAIWhitelisted &&
		(protocolName == "" || (protocolName == "tls" && ipOnlyHost(target)))
	if mitmUnavailable {
		// A successful CONNECT probe that found no HTTP/TLS context is an
		// intentional fail-open decision, not a policy bypass. TLS without SNI
		// on an IP-only authority has no trustworthy MITM certificate identity.
		log.Printf(
			"connect: no MITM protocol context target=%q process=%q; preserving original route",
			target,
			process.Executable,
		)
	}
	failClosed := p.assetAuditRequired(process, request.Host, target)
	fullCapture := p.managedProxyCaptureRequired(process, request.Host, target)
	routeName := "gateway"
	if route == pfuRouteBypass {
		routeName = "direct"
	} else if route == pfuRouteReject {
		routeName = "blocked"
	}
	defer func() {
		if p.config.Telemetry != nil {
			p.config.Telemetry.End(flowID, telemetry.EndOptions{
				State:         state,
				Route:         routeName,
				StatusCode:    statusCode,
				RequestBytes:  requestBytes,
				ResponseBytes: responseBytes,
				Error:         errorText,
			})
		}
	}()
	if certificateIncompatible {
		p.beginSessionWithMode(request, flowID, "CONNECT", target, "", routeName, "certificate_bypass")
	} else if nonAIWhitelisted {
		p.beginSessionWithMode(request, flowID, "CONNECT", target, "", routeName, "non_ai_whitelist")
	} else {
		p.beginSession(request, flowID, "CONNECT", target, "", routeName)
	}
	setRoute := func(name string) {
		routeName = name
		if p.config.Telemetry != nil {
			p.config.Telemetry.UpdateRoute(flowID, name)
		}
	}
	if p.config.Telemetry != nil && process.PID > 0 {
		p.config.Telemetry.UpdateProcess(flowID, process)
	}
	// Opaque TCP cannot be content-inspected, but it still has to remain on the
	// terminal data plane. Preserve its original OS path: use the configured
	// local proxy when it applies, otherwise dial through the native direct/VPN
	// route. This also covers routes classified as bypass by network-wide raw
	// capture; attempting a proxy-free dial first turns a normal proxy-only
	// destination into a spurious 502 and pushes the connection out of Guard.
	if preserveOriginalConnectPath(route, request.Host, target) {
		if useOriginalProxy, ok := p.originalConnectUsesProxy(target); ok {
			requestBytes, responseBytes, statusCode, errorText = p.handleOriginalPathConnect(
				w, request, target, useOriginalProxy,
			)
			setRoute("direct")
			if statusCode == http.StatusOK {
				state = "closed"
			}
			return
		}
	}
	if certificateIncompatible || nonAIWhitelisted {
		// A proven certificate-incompatible connection and an exact local
		// non-AI whitelist entry are transport-only. Preserve the original
		// application path and never relay through the management gateway,
		// which would establish another origin leg and could change TLS or
		// application semantics for a connection Guard decided not to inspect.
		setRoute("direct")
		requestBytes, responseBytes, statusCode, errorText = p.handleDirectConnect(
			w, request, target, false,
		)
		if statusCode == http.StatusOK {
			state = "closed"
		}
		return
	}
	switch route {
	case pfuRouteBypass:
		requestBytes, responseBytes, statusCode, errorText = p.handleDirectConnect(w, request, target, false)
		if statusCode == http.StatusOK {
			state = "closed"
		}
		return
	case pfuRouteReject:
		statusCode = http.StatusForbidden
		errorText = "network policy rejected the connection"
		if clientConn != nil {
			_ = clientConn.Close()
			return
		}
		http.Error(w, errorText, statusCode)
		return
	}

	if mitmUnavailable {
		setRoute("direct")
		requestBytes, responseBytes, statusCode, errorText = p.handleDirectConnect(
			w,
			request,
			target,
			false,
		)
		if statusCode == http.StatusOK {
			state = "closed"
		}
		return
	}
	recoveryProbe, gatewayAllowed := p.acquireGatewayAttempt()
	if !gatewayAllowed {
		// Management-plane unavailability is a transport outage, not an asset
		// policy decision. Fail open even for audit-required assets so a lost
		// platform cannot take the terminal offline.
		setRoute("fallback")
		state = "fallback"
		errorText = "gateway circuit is open; connection sent directly"
		requestBytes, responseBytes, statusCode, errorText = p.handleDirectConnect(w, request, target, true)
		if statusCode == http.StatusOK {
			errorText = "gateway circuit recovered during direct fallback"
		} else {
			setRoute("direct")
			state = "error"
		}
		return
	}
	defer p.finishGatewayAttempt(recoveryProbe, gatewayAttemptAbandoned)

	gatewayConn, gatewayReader, response, err := p.openGatewayConnect(
		request, target, flowID, fullCapture,
	)
	if err != nil {
		if clientRequestCanceled(request, err) {
			statusCode = 499
			errorText = "client canceled gateway CONNECT"
			if clientConn != nil {
				_ = clientConn.Close()
			}
			return
		}
		if gatewayResponseAllowsDirectFallback(response) {
			if response != nil && failClosed {
				p.finishGatewayAttempt(recoveryProbe, gatewayAttemptSucceeded)
				setRoute("blocked")
				state = "blocked"
				statusCode = http.StatusBadGateway
				errorText = "gateway rejected audited traffic under fail-closed policy: " + err.Error()
				if clientConn != nil {
					_ = clientConn.Close()
					return
				}
				http.Error(w, errorText, statusCode)
				return
			}
			// A gateway-side 5xx for one target is not a transport outage: relay
			// that connection directly, but keep the circuit closed so the rest of
			// the traffic stays on the gateway. Only a failed dial/TLS/EOF means
			// the gateway itself is unreachable.
			if response == nil {
				p.noteGatewayConnectFailure(response, process)
				p.finishGatewayAttempt(recoveryProbe, gatewayAttemptFailed)
			} else {
				// Any valid gateway response proves the gateway is reachable. A
				// target-specific 5xx still falls back locally without opening the
				// shared circuit.
				p.finishGatewayAttempt(recoveryProbe, gatewayAttemptSucceeded)
			}
			directBytes, directResponseBytes, directStatus, directError := p.handleDirectConnect(w, request, target, true)
			requestBytes = directBytes
			responseBytes = directResponseBytes
			statusCode = directStatus
			if directError == "" {
				state = "fallback"
				setRoute("fallback")
				errorText = "direct fallback after gateway failure: " + err.Error()
			} else {
				setRoute("direct")
				errorText = directError
			}
			return
		}
		if response != nil {
			p.finishGatewayAttempt(recoveryProbe, gatewayAttemptSucceeded)
		}
		statusCode = http.StatusBadGateway
		if response != nil {
			statusCode = http.StatusBadGateway
		}
		errorText = err.Error()
		if clientConn != nil {
			_ = clientConn.Close()
			return
		}
		http.Error(w, "gateway CONNECT failed; traffic is blocked", statusCode)
		return
	}
	p.finishGatewayAttempt(recoveryProbe, gatewayAttemptSucceeded)
	releaseGatewayConnection := p.trackGatewayConnection(gatewayConn)
	defer releaseGatewayConnection()
	releaseSession := p.trackSession(flowID, gatewayConn)
	defer releaseSession()
	if !p.Ready() || !p.TrafficEnabled() {
		_ = gatewayConn.Close()
		if p.TrafficEnabled() {
			requestBytes, responseBytes, statusCode, errorText = p.handleDirectConnect(w, request, target, true)
			setRoute("fallback")
			if statusCode == http.StatusOK {
				state = "fallback"
				errorText = "gateway circuit opened during CONNECT; connection sent directly"
			} else {
				setRoute("direct")
			}
		} else {
			statusCode = http.StatusServiceUnavailable
			errorText = "guard was paused during CONNECT"
			if clientConn != nil {
				_ = clientConn.Close()
				return
			}
			http.Error(w, "AgenticGuard proxy is paused", statusCode)
		}
		return
	}

	if clientConn == nil {
		conn, rw, hijackErr := p.hijackOnce(w, request)
		if hijackErr != nil {
			_ = gatewayConn.Close()
			statusCode = http.StatusInternalServerError
			errorText = "connection hijacking is unavailable"
			http.Error(w, "connection hijacking is unavailable", http.StatusInternalServerError)
			return
		}
		clientConn, readWriter = conn, rw
		request = withHijackedClient(request, conn, rw)
	}
	releaseClientConnection := p.trackConnection(clientConn)
	defer releaseClientConnection()
	p.addSessionConnection(flowID, clientConn)
	defer p.removeSessionConnection(flowID, clientConn)
	if !p.Ready() || !p.TrafficEnabled() {
		if p.TrafficEnabled() {
			statusCode, errorText = p.relayDirectAfterHijack(request, clientConn, readWriter, target, flowID)
			setRoute("fallback")
			if statusCode == http.StatusOK {
				state = "fallback"
				errorText = "gateway circuit opened during CONNECT; connection sent directly"
			} else {
				setRoute("direct")
			}
		} else {
			errorText = "guard was paused during CONNECT"
		}
		return
	}
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			_ = gatewayConn.Close()
			errorText = err.Error()
			return
		}
		if err := readWriter.Flush(); err != nil {
			_ = clientConn.Close()
			_ = gatewayConn.Close()
			errorText = err.Error()
			return
		}
	}

	clientBuffered := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	gatewayBuffered := streamio.NewBufferedConn(gatewayConn, gatewayReader)
	requestBytes, responseBytes = streamio.Relay(clientBuffered, gatewayBuffered)
	state = "closed"
	statusCode = http.StatusOK
	if p.config.GatewayFailureMode != GatewayFailureModeFailClosed {
		if responseBytes == 0 {
			p.markTargetDegraded(process, request.Host, target, "gateway tunnel closed before returning data")
		} else if responseBytes > 0 {
			p.clearTargetDegraded(process, request.Host, target)
		}
	}
}

func (p *Proxy) noteGatewayConnectFailure(response *http.Response, process telemetry.ProcessInfo) {
	if p == nil || response != nil {
		return
	}
	log.Printf("gateway CONNECT failed for audited traffic process=%q pid=%d", process.Executable, process.PID)
}

func (p *Proxy) openGatewayConnect(
	request *http.Request,
	target string,
	flowID string,
	fullCapture bool,
) (net.Conn, *bufio.Reader, *http.Response, error) {
	if p.gatewayHTTP2 == nil {
		return nil, nil, nil, errors.New("gateway session transport is unavailable")
	}
	attempts := p.config.GatewayConnectRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if !p.Ready() || !p.TrafficEnabled() {
			return nil, nil, nil, errors.New("guard circuit is open")
		}
		connectHeaders := p.gatewayConnectHeaders(request, target, flowID, fullCapture)
		if targetScheme := request.Header.Get(protocol.HeaderTargetScheme); targetScheme == "http" ||
			targetScheme == "https" || targetScheme == "raw" {
			connectHeaders.Set(protocol.HeaderTargetScheme, targetScheme)
		}
		response, gatewayConn, err := p.gatewayHTTP2.open(request.Context(), target, connectHeaders)
		if err != nil {
			lastErr = err
		} else if response.StatusCode == http.StatusOK {
			return gatewayConn, bufio.NewReader(gatewayConn), response, nil
		} else {
			lastErr = fmt.Errorf("gateway CONNECT status %s", response.Status)
			_ = gatewayConn.Close()
			retryableStatus := response.StatusCode == http.StatusBadGateway ||
				response.StatusCode == http.StatusServiceUnavailable ||
				response.StatusCode == http.StatusGatewayTimeout
			if !retryableStatus || attempt+1 == attempts {
				// Preserve the final gateway response. The caller uses it to
				// distinguish a target-specific 5xx, which falls back for this
				// connection only, from a transport failure that opens the
				// shared circuit.
				return nil, nil, response, lastErr
			}
		}
		if attempt+1 < attempts {
			delay := time.Duration(attempt+1) * 100 * time.Millisecond
			select {
			case <-time.After(delay):
			case <-request.Context().Done():
				return nil, nil, nil, request.Context().Err()
			}
		}
	}
	return nil, nil, nil, lastErr
}

func (p *Proxy) gatewayConnectHeaders(
	request *http.Request,
	target string,
	flowID string,
	fullCapture bool,
) http.Header {
	headers := p.metadataHeaders(request)
	headers.Set(protocol.HeaderFlowID, flowID)
	if fullCapture {
		headers.Set(protocol.HeaderCaptureMode, protocol.CaptureModeManagedProxyFull)
	}
	source := strings.TrimSpace(request.Header.Get(protocol.HeaderSource))
	if source == "" {
		source = strings.TrimSpace(request.RemoteAddr)
	}
	setIfNotEmpty(headers, protocol.HeaderSource, source)
	destination := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if destination == "" {
		destination = target
	}
	setIfNotEmpty(headers, protocol.HeaderDestination, destination)
	relayHost := ""
	if host, _, err := net.SplitHostPort(target); err == nil {
		relayHost = strings.Trim(host, "[]")
	}
	if relayHost == "" {
		relayHost = request.URL.Hostname()
	}
	if p.config.NetworkWideIntercept && p.config.OriginRelayEnabled &&
		p.OriginRelayReady() && relayDomainAllowed(relayHost, p.config.OriginRelayDomains) &&
		p.originRelayPortAllowed(target) {
		// Every non-management network-wide flow is delivered by the platform
		// and, when this destination is in the terminal's relay allowlist, its
		// origin connection is relayed back through this terminal.
		headers.Set(protocol.HeaderRelayRequired, relayCapsTerminalV1)
	}
	return headers
}

func (p *Proxy) originRelayPortAllowed(target string) bool {
	if p == nil || p.originRelayAllPorts {
		return true
	}
	port := 443
	if _, value, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		if parsed := parseInt(value); parsed > 0 {
			port = parsed
		}
	}
	if len(p.originRelayPorts) > 0 {
		_, allowed := p.originRelayPorts[port]
		return allowed
	}
	return port == 443
}

func gatewayResponseAllowsDirectFallback(response *http.Response) bool {
	if response == nil {
		return true
	}
	// Gateway 5xx responses are data-plane failures, including 500/501/505
	// from an incompatible or broken proxy implementation. Preserve
	// connectivity by retrying the current connection directly. Explicit
	// policy decisions use 4xx responses and must not be bypassed.
	return response.StatusCode >= http.StatusInternalServerError
}

// clientRequestCanceled distinguishes a browser or application abandoning its
// request from a transport failure at the gateway. Cancellation must never
// open the shared circuit: a burst of page navigations can close several
// CONNECT requests at once, and treating those cancellations as gateway
// failures would route unrelated traffic directly for the next heartbeat.
func clientRequestCanceled(request *http.Request, err error) bool {
	if request != nil && request.Context().Err() != nil {
		return true
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (p *Proxy) handleForward(w http.ResponseWriter, request *http.Request) {
	if !request.URL.IsAbs() {
		http.Error(w, "absolute proxy request URI is required", http.StatusBadRequest)
		return
	}
	route, routeProcess := p.pfuRoute(request)
	routeProcess = telemetry.ApplicationIdentity(routeProcess)
	request = request.WithContext(withResolvedProcessIdentity(request.Context(), routeProcess))
	if route == pfuRouteGateway {
		if p.directHTTPTransport == nil {
			p.reportInternalFailure("local HTTP inspection transport is unavailable")
			route = pfuRouteBypass
		} else {
			p.handleLocalMITMHTTPForward(w, request, routeProcess)
			return
		}
	}
	flowID := p.flowIDForRequest(request)
	requestBytes := int64(0)
	responseBytes := int64(0)
	state := "error"
	statusCode := 0
	errorText := ""
	routeName := "direct"
	if route == pfuRouteReject {
		routeName = "blocked"
	}
	defer func() {
		if p.config.Telemetry != nil {
			p.config.Telemetry.End(flowID, telemetry.EndOptions{
				State:         state,
				Route:         routeName,
				StatusCode:    statusCode,
				RequestBytes:  requestBytes,
				ResponseBytes: responseBytes,
				Error:         errorText,
			})
		}
	}()
	p.beginSession(request, flowID, request.Method, request.URL.Host, request.URL.Path, routeName)
	if routeName == "blocked" {
		state = "blocked"
		statusCode = http.StatusForbidden
		errorText = "network policy rejected the request"
		http.Error(w, errorText, statusCode)
		return
	}
	if routeName == "direct" {
		requestBytes, responseBytes, statusCode, errorText = p.handleDirectForward(w, request)
		if statusCode > 0 {
			state = "closed"
		}
		return
	}
}

func (p *Proxy) handleLocalMITMHTTPForward(
	writer http.ResponseWriter,
	request *http.Request,
	process telemetry.ProcessInfo,
) {
	rawHost := strings.TrimSpace(request.URL.Host)
	if rawHost == "" {
		rawHost = strings.TrimSpace(request.Host)
	}
	host := normalizeLocalMITMHost(rawHost)
	if host == "" {
		http.Error(writer, "HTTP proxy host is unavailable", http.StatusBadRequest)
		return
	}
	target := rawHost
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(host, "80")
	}
	destination := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if destination == "" {
		destination = target
	}
	ctx := context.WithValue(
		context.WithoutCancel(request.Context()),
		resolvedProcessIdentityContextKey{},
		telemetry.ApplicationIdentity(process),
	)
	ctx = withOriginalUpstreamProxy(ctx, request)
	request = request.WithContext(ctx)
	forwarded := &localMITMForwardContext{}
	meta := newLocalPlainMITMConnection(
		target,
		destination,
		localMITMSource(request),
		process,
	)
	response, closeConnection, err := p.forwardLocalMITMRequestWithContext(
		request,
		"http",
		meta,
		forwarded,
	)
	if err != nil {
		http.Error(writer, "local HTTP inspection or origin forwarding failed", http.StatusBadGateway)
		return
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			_ = response.Body.Close()
			http.Error(writer, "HTTP upgrade is unavailable", http.StatusInternalServerError)
			return
		}
		client, readWriter, hijackErr := hijacker.Hijack()
		if hijackErr != nil {
			_ = response.Body.Close()
			return
		}
		p.relayLocalMITMUpgrade(
			ctx,
			client,
			readWriter.Reader,
			response,
			meta,
			forwarded,
		)
		return
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			writer.Header().Add(key, value)
		}
	}
	if closeConnection {
		writer.Header().Set("Connection", "close")
	}
	writer.WriteHeader(response.StatusCode)
	_, _ = copyLocalMITMResponse(
		writer, response.Body, localMITMResponseFlushEveryRead(response),
	)
}

func (p *Proxy) handleDirectForward(w http.ResponseWriter, request *http.Request) (int64, int64, int, string) {
	target := request.URL.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "80")
	}
	targetConn, err := p.dialDirectOrigin(
		request.Context(), "tcp", target, 10*time.Second,
	)
	if err != nil {
		http.Error(w, "direct forward failed", http.StatusBadGateway)
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	defer targetConn.Close()
	release := p.trackConnection(targetConn)
	defer release()
	forward := request.Clone(request.Context())
	forward.RequestURI = ""
	forward.Header = request.Header.Clone()
	removeMetadataHeaders(forward.Header)
	removeProxyHeaders(forward.Header)
	var counter *countingReadCloser
	if request.Body != nil {
		counter = &countingReadCloser{ReadCloser: request.Body}
		forward.Body = counter
	}
	if err := forward.Write(targetConn); err != nil {
		http.Error(w, "direct forward request failed", http.StatusBadGateway)
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	response, err := http.ReadResponse(bufio.NewReader(targetConn), forward)
	if err != nil {
		http.Error(w, "direct forward response failed", http.StatusBadGateway)
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	written, _ := io.Copy(w, response.Body)
	requestBytes := int64(0)
	if counter != nil {
		requestBytes = counter.bytes
	}
	return requestBytes, written, response.StatusCode, ""
}

func (p *Proxy) originalForwardUsesProxy(request *http.Request) (bool, bool) {
	if p == nil ||
		request == nil ||
		p.config.LocalProxyRoute == nil ||
		p.directOriginFallback == nil {
		return false, false
	}
	host := request.URL.Hostname()
	if host == "" {
		return false, false
	}
	useProxy := p.config.LocalProxyRoute(host, request.URL.Host)
	if useProxy &&
		(p.directHTTPTransport == nil || strings.TrimSpace(p.config.OriginRelayEgressProxy) == "") {
		return false, false
	}
	return useProxy, true
}

func (p *Proxy) handleOriginalPathForward(
	w http.ResponseWriter,
	request *http.Request,
	useProxy bool,
) (int64, int64, int, string) {
	if !useProxy {
		return p.handleDirectForward(w, request)
	}
	forward := request.Clone(request.Context())
	forward.RequestURI = ""
	forward.Header = request.Header.Clone()
	removeMetadataHeaders(forward.Header)
	var counter *countingReadCloser
	if request.Body != nil {
		counter = &countingReadCloser{ReadCloser: request.Body}
		forward.Body = counter
	}
	response, err := p.directHTTPTransport.RoundTrip(forward)
	if err != nil {
		http.Error(w, "original system proxy request failed", http.StatusBadGateway)
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	written, _ := io.Copy(w, response.Body)
	requestBytes := int64(0)
	if counter != nil {
		requestBytes = counter.bytes
	}
	return requestBytes, written, response.StatusCode, ""
}

func (p *Proxy) CheckGateway(ctx context.Context) error {
	if !p.ManagementConfigured() {
		return errors.New("management platform is not configured; terminal is running in local-only mode")
	}
	started := time.Now()
	checkContext, cancel := context.WithTimeout(ctx, DefaultHeartbeatTimeout)
	defer cancel()
	err := p.probeGatewayWithRetry(checkContext, DefaultHeartbeatTimeout)
	if err != nil {
		p.SetReady(false)
	} else {
		p.onHeartbeatSuccess()
	}
	if p.config.Telemetry != nil {
		p.config.Telemetry.RecordHeartbeat(err, time.Since(started))
	}
	return err
}

func (p *Proxy) PublishAssetInventory(ctx context.Context, assets []telemetry.AssetSummary, scannedAt time.Time) error {
	if p == nil || p.tls == nil || p.healthClient == nil || strings.TrimSpace(p.healthURL) == "" {
		return errors.New("gateway inventory transport is unavailable")
	}
	if p.config.Telemetry != nil {
		assets = p.config.Telemetry.EnrichAssetsWithNetworkEvidence(assets)
	}
	observedDomains, domainObservations := p.config.Telemetry.DomainCatalog()
	coverage, reviewQueue := p.config.Telemetry.AssetReport()
	inventory := protocol.AgentInventory{
		TerminalID:         p.config.TerminalID,
		AppID:              p.config.AppID,
		TeamID:             p.config.TeamID,
		Environment:        p.config.Environment,
		ScannedAt:          scannedAt.UTC(),
		Assets:             make([]protocol.AgentAsset, 0, len(assets)),
		ObservedDomains:    append([]string(nil), observedDomains...),
		DomainObservations: make([]protocol.AgentDomainObservation, 0, len(domainObservations)),
		Coverage: protocol.AgentCoverage{
			Complete:     coverage.Complete,
			ScannedRoots: append([]string(nil), coverage.ScannedRoots...),
			OutOfScope:   append([]string(nil), coverage.OutOfScope...),
		},
	}
	processesByPath := make(map[string]*protocol.AgentProcess)
	if p.config.Telemetry != nil {
		inventory.ProcessScannedAt = p.config.Telemetry.ProcessSnapshotAt()
		for _, process := range p.config.Telemetry.CurrentProcesses() {
			key := proxypolicy.CanonicalProcessPath(process.Executable)
			if key == "" {
				continue
			}
			item := processesByPath[key]
			if item == nil {
				item = &protocol.AgentProcess{Executable: process.Executable}
				processesByPath[key] = item
			}
			item.Executable = process.Executable
			processName := process.Name
			if strings.HasPrefix(processName, "/") {
				processName = ""
			}
			item.Name = firstNonEmptyProcessValue(item.Name, processName, filepath.Base(process.Executable))
			item.AppID = firstNonEmptyProcessValue(item.AppID, process.AppID)
			item.TeamID = firstNonEmptyProcessValue(item.TeamID, process.TeamID)
			if process.PID > 0 && !containsPID(item.PIDs, process.PID) {
				item.PIDs = append(item.PIDs, process.PID)
			}
		}
	}
	for _, process := range processesByPath {
		sort.Ints(process.PIDs)
		process.Instances = len(process.PIDs)
		if process.Instances > 0 {
			process.PID = process.PIDs[0]
		}
		inventory.Processes = append(inventory.Processes, *process)
	}
	sort.Slice(inventory.Processes, func(i, j int) bool {
		return proxypolicy.CanonicalProcessPath(inventory.Processes[i].Executable) <
			proxypolicy.CanonicalProcessPath(inventory.Processes[j].Executable)
	})
	for _, observation := range domainObservations {
		inventory.DomainObservations = append(inventory.DomainObservations, protocol.AgentDomainObservation{
			Host:         observation.Host,
			FirstSeen:    observation.FirstSeen,
			LastSeen:     observation.LastSeen,
			RequestCount: observation.RequestCount,
			SNI:          observation.SNI,
			Sources:      append([]string(nil), observation.Sources...),
		})
	}
	for _, issue := range coverage.Issues {
		inventory.Coverage.Issues = append(inventory.Coverage.Issues, protocol.AgentScanIssue{
			Surface: issue.Surface, Path: issue.Path, Status: issue.Status, Reason: issue.Reason,
		})
	}
	for _, item := range reviewQueue {
		inventory.ReviewQueue = append(inventory.ReviewQueue, protocol.AgentReviewItem{
			Name: item.Name, Path: item.Path, Score: item.Score,
			Signals: append([]string(nil), item.Signals...),
		})
	}
	for _, asset := range assets {
		identity := &telemetry.ProcessInfo{Executable: asset.Executable}
		telemetry.EnrichProcessIdentity(ctx, identity)
		processName := asset.ProcessName
		if strings.HasPrefix(processName, "/") || processName == "." {
			processName = ""
		}
		executableName := ""
		if strings.TrimSpace(asset.Executable) != "" {
			executableName = filepath.Base(asset.Executable)
		}
		item := protocol.AgentAsset{
			ID:              asset.ID,
			Name:            asset.Name,
			DisplayName:     asset.DisplayName,
			Version:         asset.Version,
			Confidence:      asset.Confidence,
			ConfidenceScore: asset.ConfidenceScore,
			AssetType:       asset.AssetType,
			Category:        asset.Category,
			AssetClass:      asset.AssetClass,
			DiscoverySource: asset.DiscoverySource,
			Source:          asset.Source,
			Identity:        asset.Identity,
			Liveness:        asset.Liveness,
			InstallPath:     asset.InstallPath,
			Capabilities:    append([]string(nil), asset.Capabilities...),
			FirstSeen:       asset.FirstSeen,
			LastSeen:        asset.LastSeen,
			Description:     asset.Description,
			PID:             asset.PID,
			ProcessName:     firstNonEmptyProcessValue(processName, executableName),
			Executable:      asset.Executable,
			BinaryPath:      asset.BinaryPath,
			AppID:           identity.AppID,
			TeamID:          identity.TeamID,
			ExtensionID:     asset.ExtensionID,
			IDEPath:         asset.IDEPath,
			Evidence:        append([]string(nil), asset.Evidence...),
			ObservedDomains: append([]string(nil), asset.ObservedDomains...),
			NetworkRequests: asset.NetworkRequests,
			NetworkBytes:    asset.NetworkBytes,
			LastNetworkAt:   asset.LastNetworkAt,
			Details:         cloneAssetDetails(asset.Details),
			SkillCount:      asset.SkillCount,
			Running:         asset.Running,
			ProxyManageable: asset.ProxyManageable,
			ProxyEnabled:    asset.ProxyEnabled,
			ProxyStatus:     asset.Status,
		}
		for _, observation := range asset.DomainObservations {
			item.DomainObservations = append(item.DomainObservations, protocol.AgentDomainObservation{
				Host:         observation.Host,
				FirstSeen:    observation.FirstSeen,
				LastSeen:     observation.LastSeen,
				RequestCount: observation.RequestCount,
				SNI:          observation.SNI,
				Sources:      append([]string(nil), observation.Sources...),
			})
		}
		for _, evidence := range asset.EvidenceDetails {
			item.EvidenceDetails = append(item.EvidenceDetails, protocol.AgentEvidence{
				Channel: evidence.Channel, Source: evidence.Source, Path: evidence.Path,
				Proof: evidence.Proof, Confidence: evidence.Confidence,
			})
		}
		if asset.Risk != nil {
			item.Risk = &protocol.AgentRisk{
				Pinned:       asset.Risk.Pinned,
				Factors:      append([]string(nil), asset.Risk.Factors...),
				EnvNames:     append([]string(nil), asset.Risk.EnvNames...),
				HeaderNames:  append([]string(nil), asset.Risk.HeaderNames...),
				Transport:    asset.Risk.Transport,
				AuditSignals: append([]string(nil), asset.Risk.AuditSignals...),
				AuditHash:    asset.Risk.AuditHash,
			}
		}
		for _, skill := range asset.Skills {
			protocolSkill := protocol.AgentSkill{
				Name:          skill.Name,
				Description:   skill.Description,
				FilePath:      skill.FilePath,
				Format:        skill.Format,
				Tools:         append([]string(nil), skill.Tools...),
				Content:       skill.Content,
				ContentHash:   skill.ContentHash,
				ContentStatus: skill.ContentStatus,
			}
			for _, file := range skill.Files {
				protocolSkill.Files = append(protocolSkill.Files, protocol.AgentSkillFile{
					Path: file.Path, Content: file.Content, Size: file.Size,
					ContentLoaded: file.ContentLoaded, Truncated: file.Truncated,
					UnavailableReason: file.UnavailableReason,
				})
			}
			item.Skills = append(item.Skills, protocolSkill)
		}
		inventory.Assets = append(inventory.Assets, item)
	}
	body, err := json.Marshal(inventory)
	if err != nil {
		return err
	}
	url := strings.TrimSuffix(p.healthURL, "/healthz") + protocol.PathAgentInventory
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Full inventories can contain several MiB of nested Skill contents.
		// Four seconds is shorter than a normal transfer over a remote or VPN
		// link and caused every successful local scan to remain marked failed.
		attemptContext, cancel := context.WithTimeout(ctx, 12*time.Second)
		request, err := http.NewRequestWithContext(
			attemptContext, http.MethodPost, url, bytes.NewReader(body),
		)
		if err != nil {
			cancel()
			return err
		}
		request.Host = p.tls.ServerName
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
		request.Header.Set(protocol.HeaderInventoryMaterial, protocol.AgentInventoryMaterialHash(inventory))
		setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
		setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
		setIfNotEmpty(request.Header, protocol.HeaderEnvironment, p.config.Environment)
		response, err := p.healthClient.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				cancel()
				return nil
			}
			lastErr = fmt.Errorf("upload asset inventory: gateway status %s", response.Status)
			if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
				cancel()
				return lastErr
			}
		} else {
			lastErr = fmt.Errorf("upload asset inventory: %w", err)
		}
		cancel()
		if attempt == 2 {
			break
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

func firstNonEmptyProcessValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func firstNonZeroInt(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func containsPID(pids []int, pid int) bool {
	for _, value := range pids {
		if value == pid {
			return true
		}
	}
	return false
}

func (p *Proxy) probeGateway(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.healthURL, nil)
	if err != nil {
		return err
	}
	request.Host = p.tls.ServerName
	request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
	request.Header.Set(proxypolicy.HeaderRevision, p.currentPolicyRevision())
	request.Header.Set(protocol.HeaderAgentCapabilities, "process-proof-v1,execution-evidence-v1,process-proof-scoped-v1")
	if p.upgradeManager != nil {
		headers := p.upgradeManager.Headers()
		setIfNotEmpty(request.Header, protocol.HeaderAgentVersion, headers["version"])
		setIfNotEmpty(request.Header, protocol.HeaderAgentPlatform, headers["platform"])
		setIfNotEmpty(request.Header, protocol.HeaderAgentArch, headers["arch"])
		setIfNotEmpty(request.Header, protocol.HeaderUpgradeJobID, headers["job_id"])
		setIfNotEmpty(request.Header, protocol.HeaderUpgradeState, headers["upgrade_state"])
		setIfNotEmpty(request.Header, protocol.HeaderUpgradePrevious, headers["previous_version"])
		setIfNotEmpty(request.Header, protocol.HeaderUpgradeDetail, headers["detail"])
		if headers["version"] != "" {
			request.Header.Set(
				protocol.HeaderAgentCapabilities,
				request.Header.Get(protocol.HeaderAgentCapabilities)+",software-upgrade-v1",
			)
		}
	}
	if p.runtimeCollectorManager != nil {
		headers := p.runtimeCollectorManager.Headers()
		setIfNotEmpty(request.Header, protocol.HeaderAgentPlatform, headers["platform"])
		setIfNotEmpty(request.Header, protocol.HeaderAgentArch, headers["arch"])
		setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollector, headers["collector"])
		setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollectorVersion, headers["version"])
		setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollectorJobID, headers["job_id"])
		setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollectorState, headers["state"])
		setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollectorDetail, headers["detail"])
		if headers["collector"] != "" {
			request.Header.Set(
				protocol.HeaderAgentCapabilities,
				request.Header.Get(protocol.HeaderAgentCapabilities)+
					","+runtimeplugin.Capability,
			)
		}
	}
	setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
	setIfNotEmpty(request.Header, protocol.HeaderProcessPath, p.config.ProcessPath)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return fmt.Errorf("gateway health request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		return fmt.Errorf("gateway health status %d", response.StatusCode)
	}
	var heartbeat struct {
		ProxyPolicyRevision        *string                 `json:"proxy_policy_revision"`
		ProxyPolicySyncIntervalSec *int                    `json:"proxy_policy_sync_interval_seconds"`
		AIDecisionWait             *bool                   `json:"ai_decision_wait"`
		TerminalUpgrade            *upgrade.Manifest       `json:"terminal_upgrade"`
		RuntimeCollector           *runtimeplugin.Manifest `json:"runtime_collector"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&heartbeat); err != nil {
		// Older gateways return a minimal health response. Keep heartbeat
		// compatibility until every guard has been upgraded.
		return nil
	}
	if err := p.syncExternalAccessPolicy(ctx); err != nil {
		return fmt.Errorf("sync external access policy: %w", err)
	}
	if heartbeat.AIDecisionWait != nil {
		p.aiAuditWait.Store(*heartbeat.AIDecisionWait)
	}
	if heartbeat.ProxyPolicyRevision == nil {
		if heartbeat.TerminalUpgrade != nil && p.upgradeManager != nil {
			p.upgradeManager.Observe(ctx, p.healthClient, p.healthURL, heartbeat.TerminalUpgrade)
		}
		if heartbeat.RuntimeCollector != nil && p.runtimeCollectorManager != nil {
			p.runtimeCollectorManager.Observe(
				ctx,
				p.healthClient,
				p.healthURL,
				heartbeat.RuntimeCollector,
			)
		}
		return nil
	}
	intervalSeconds := 0
	if heartbeat.ProxyPolicySyncIntervalSec != nil {
		intervalSeconds = *heartbeat.ProxyPolicySyncIntervalSec
	}
	interval := time.Duration(intervalSeconds) * time.Second
	if interval <= 0 {
		interval = 2 * time.Second
	}
	p.policyMu.Lock()
	if intervalSeconds > 0 {
		p.policyInterval = interval
	}
	shouldSync := !p.policyInitialized
	if !shouldSync && *heartbeat.ProxyPolicyRevision != p.policyRevision {
		shouldSync = time.Since(p.lastPolicySync) >= p.policyInterval
	}
	p.policyMu.Unlock()
	if shouldSync {
		if err := p.syncPolicy(ctx); err != nil {
			return fmt.Errorf("sync gateway proxy policy: %w", err)
		}
	}
	if heartbeat.TerminalUpgrade != nil && p.upgradeManager != nil {
		p.upgradeManager.Observe(ctx, p.healthClient, p.healthURL, heartbeat.TerminalUpgrade)
	}
	if heartbeat.RuntimeCollector != nil && p.runtimeCollectorManager != nil {
		p.runtimeCollectorManager.Observe(
			ctx,
			p.healthClient,
			p.healthURL,
			heartbeat.RuntimeCollector,
		)
	}
	return nil
}

// probeGatewayWithRetry gives a degraded WAN/VPN path independent chances to
// recover without extending the existing total heartbeat deadline. A lost SYN
// or a stalled keep-alive connection is therefore not enough to break the
// gateway circuit when a later fresh connection succeeds.
func (p *Proxy) probeGatewayWithRetry(
	ctx context.Context,
	totalTimeout time.Duration,
) error {
	if totalTimeout <= 0 {
		totalTimeout = DefaultHeartbeatTimeout
	}
	attempts := 3
	retryGap := 75 * time.Millisecond
	if totalTimeout < 3*time.Second {
		attempts = 1
		retryGap = 0
	}
	attemptTimeout := (totalTimeout - time.Duration(attempts-1)*retryGap) /
		time.Duration(attempts)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		attemptContext, cancel := context.WithTimeout(ctx, attemptTimeout)
		lastErr = p.probeGateway(attemptContext)
		cancel()
		if lastErr == nil {
			return nil
		}
		if ctx.Err() != nil || attempt == attempts-1 {
			break
		}
		timer := time.NewTimer(retryGap)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

func (p *Proxy) syncPolicy(ctx context.Context) error {
	url := strings.TrimSuffix(p.healthURL, "/healthz") + "/agenticguard/api/proxy-policy"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	request.Host = p.tls.ServerName
	request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
	setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		return fmt.Errorf("gateway policy status %d", response.StatusCode)
	}
	var policy proxypolicy.Policy
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&policy); err != nil {
		return fmt.Errorf("decode gateway proxy policy: %w", err)
	}
	p.applyGatewayPolicy(policy)
	return nil
}

// applyGatewayPolicy atomically adopts a platform-returned policy in memory
// and in the terminal SQLite mirror. External-access policy follows the same
// path whether it came from a revision sync or the heartbeat config report.
func (p *Proxy) applyGatewayPolicy(policy proxypolicy.Policy) {
	previousExternalBlocked := false
	if p.config.Telemetry != nil {
		external := p.config.Telemetry.ExternalAccessSnapshot()
		previousExternalBlocked = external.Enabled && len(external.Rules) > 0
	}
	p.policyMu.RLock()
	policyChanged := !p.policyInitialized || p.policyRevision != policy.Revision
	p.policyMu.RUnlock()
	newExternalBlocked := policy.ExternalAccess.Enabled && len(policy.ExternalAccess.Rules) > 0
	externalBlockChanged := policyChanged && (previousExternalBlocked || newExternalBlocked)
	if p.config.Telemetry != nil {
		p.config.Telemetry.ApplyGatewayPolicy(policy)
	}
	if policy.Configured && policy.DowngradeQUIC != nil {
		enabled := *policy.DowngradeQUIC
		p.quicDowngradeEnabled.Store(enabled)
		if p.config.Telemetry != nil {
			p.config.Telemetry.SetQUICDowngradeEnabled(enabled)
		}
	}
	if len(policy.Assets) > 0 || policy.AssetDefaultAction != "" || externalBlockChanged {
		// Bypass or legacy direct connections cannot be retroactively decrypted.
		// Close them when an asset policy or explicit external-access block
		// changes so cached tunnels reconnect through the current decision.
		p.closeActiveConnections()
		if p.gatewayHTTP2 != nil {
			p.gatewayHTTP2.closeSessions()
		}
	}
	// Runtime capture follows the same versioned gateway policy as proxy
	// routing. Publish every successfully applied revision so Sysmon/ADR can
	// react even when TrafficEnabled did not change.
	p.notifyPolicyChanged("gateway proxy policy applied")
	trafficEnabled := true
	if policy.Configured {
		trafficEnabled = policy.TrafficEnabled
	}
	if p.TrafficEnabled() != trafficEnabled {
		p.SetTrafficEnabled(trafficEnabled)
	}
	p.policyMu.Lock()
	p.policyRevision = policy.Revision
	p.policyInitialized = true
	p.lastPolicySync = time.Now()
	if policy.Configured && policy.SyncIntervalSeconds > 0 {
		p.policyInterval = time.Duration(policy.SyncIntervalSeconds) * time.Second
	}
	p.policyMu.Unlock()
	p.processProofMu.Lock()
	p.processProofRules = append([]proxypolicy.ProcessProofRule(nil), policy.ProcessProofRules...)
	p.processProofRevision = policy.Revision
	p.processProofMu.Unlock()
}

func (p *Proxy) currentPolicyRevision() string {
	p.policyMu.RLock()
	defer p.policyMu.RUnlock()
	return p.policyRevision
}

// RunHealthMonitor sends recurring mTLS health probes. The first confirmed
// failure opens the circuit immediately so new traffic uses the direct
// fail-open path, while probes continue until the gateway recovers.
func (p *Proxy) RunHealthMonitor(
	ctx context.Context,
	interval time.Duration,
	failureThreshold int,
	onStatus func(error),
) {
	p.RunHealthMonitorWithTimeout(ctx, interval, max(DefaultHeartbeatTimeout, interval*2), failureThreshold, onStatus)
}

func (p *Proxy) RunHealthMonitorWithTimeout(
	ctx context.Context,
	interval time.Duration,
	timeout time.Duration,
	failureThreshold int,
	onStatus func(error),
) {
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	if timeout <= 0 {
		timeout = max(DefaultHeartbeatTimeout, interval*2)
	}
	if failureThreshold <= 0 {
		failureThreshold = DefaultHeartbeatFailureThreshold
	}

	p.beginHealthMonitoring()
	type probeResult struct {
		err     error
		latency time.Duration
	}
	results := make(chan probeResult, 1)
	inFlight := false
	startProbe := func() {
		if inFlight {
			return
		}
		inFlight = true
		go func() {
			started := time.Now()
			checkContext, cancel := context.WithTimeout(ctx, timeout)
			err := p.probeGatewayWithRetry(checkContext, timeout)
			cancel()
			select {
			case results <- probeResult{err: err, latency: time.Since(started)}:
			case <-ctx.Done():
			}
		}()
	}

	probeTicker := time.NewTicker(interval)
	defer probeTicker.Stop()
	missedHeartbeats := 0

	startProbe()
	for {
		select {
		case <-ctx.Done():
			p.SetReady(false)
			return
		case result := <-results:
			inFlight = false
			probeErr := result.err
			if p.config.Telemetry != nil {
				p.config.Telemetry.RecordHeartbeat(probeErr, result.latency)
			}
			if probeErr != nil {
				missedHeartbeats++
				// Routing must leave the gateway as soon as a disconnect is
				// confirmed. Keep probing regardless of circuit state; the
				// threshold only limits repeated status/lease updates on a long
				// outage.
				p.SetReady(false)
				if onStatus != nil && (missedHeartbeats == 1 || missedHeartbeats%failureThreshold == 0) {
					onStatus(fmt.Errorf(
						"gateway heartbeat missed %d consecutive times: %w",
						missedHeartbeats,
						probeErr,
					))
				}
				continue
			}
			p.onHeartbeatSuccess()
			p.requestNetworkSessionReport(ctx)
			missedHeartbeats = 0
			if onStatus != nil {
				onStatus(nil)
			}
		case <-probeTicker.C:
			startProbe()
		}
	}
}

func (p *Proxy) metadataHeaders(request *http.Request) http.Header {
	headers := make(http.Header)
	if p.isTrustedBridgeRequest(request) {
		for _, name := range []string{
			protocol.HeaderAppID,
			protocol.HeaderTeamID,
			protocol.HeaderEnvironment,
			protocol.HeaderProcessPath,
			protocol.HeaderFlowID,
			protocol.HeaderTerminalID,
			protocol.HeaderChatSessionID,
		} {
			if value := strings.TrimSpace(request.Header.Get(name)); value != "" {
				headers.Set(name, value)
			}
		}
		setIfNotEmpty(headers, protocol.HeaderTerminalID, p.config.TerminalID)
	} else {
		setIfNotEmpty(headers, protocol.HeaderTerminalID, p.config.TerminalID)
		if identity, ok := p.hookClientIdentity(request); ok {
			// The Hook identity is authenticated by its per-install token. Forward
			// the actual client image with CONNECT metadata so Gateway audits and the
			// dashboard can attribute model traffic to codex.exe instead of showing
			// an empty process path.
			setProcessMetadata(headers, identity)
		} else if identity, ok := p.lookupClientProcess(request); ok {
			setProcessMetadata(headers, identity)
		}
		setIfNotEmpty(headers, protocol.HeaderEnvironment, p.config.Environment)
	}
	if process, ok := resolvedProcessIdentity(request.Context()); ok {
		setProcessMetadata(headers, process)
	}
	setIfNotEmpty(headers, protocol.HeaderChatSessionID, request.Header.Get(protocol.HeaderChatSessionID))
	p.applyProcessProof(headers)
	return headers
}

func (p *Proxy) applyProcessProof(headers http.Header) {
	if p == nil || p.processProofSigner == nil || headers == nil {
		return
	}
	terminalID := strings.TrimSpace(headers.Get(protocol.HeaderTerminalID))
	if terminalID == "" {
		terminalID = strings.TrimSpace(p.config.TerminalID)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(headers.Get(protocol.HeaderClientPID)))
	p.processProofMu.RLock()
	rules := append([]proxypolicy.ProcessProofRule(nil), p.processProofRules...)
	p.processProofMu.RUnlock()
	policy := proxypolicy.Policy{ProcessProofRules: rules}
	aid, allowed := proxypolicy.ProcessProofDecision(
		&policy,
		headers.Get(protocol.HeaderProcessPath),
		headers.Get(protocol.HeaderAppID),
		headers.Get(protocol.HeaderTeamID),
		headers.Get(protocol.HeaderExecutableSHA256),
	)
	if !allowed {
		headers.Del(protocol.HeaderProcessProof)
		headers.Del(protocol.HeaderProcessProofTime)
		headers.Del(protocol.HeaderProcessProofAID)
		return
	}
	proof, issuedAt, err := p.processProofSigner.Sign(processproof.Identity{
		AID:            aid,
		TerminalID:     terminalID,
		AppID:          strings.TrimSpace(headers.Get(protocol.HeaderAppID)),
		TeamID:         strings.TrimSpace(headers.Get(protocol.HeaderTeamID)),
		ProcessPath:    strings.TrimSpace(headers.Get(protocol.HeaderProcessPath)),
		ProcessStart:   strings.TrimSpace(headers.Get(protocol.HeaderProcessStart)),
		PID:            pid,
		ExecutableHash: strings.TrimSpace(headers.Get(protocol.HeaderExecutableSHA256)),
		BootID:         strings.TrimSpace(headers.Get(protocol.HeaderBootID)),
	})
	if err != nil {
		headers.Del(protocol.HeaderProcessProof)
		headers.Del(protocol.HeaderProcessProofTime)
		headers.Del(protocol.HeaderProcessProofAID)
		return
	}
	headers.Set(protocol.HeaderProcessProofAID, aid)
	headers.Set(protocol.HeaderProcessProof, proof)
	headers.Set(protocol.HeaderProcessProofTime, issuedAt)
}

func setProcessMetadata(headers http.Header, process telemetry.ProcessInfo) {
	setIfNotEmpty(headers, protocol.HeaderAppID, process.AppID)
	setIfNotEmpty(headers, protocol.HeaderTeamID, process.TeamID)
	setIfNotEmpty(headers, protocol.HeaderProcessPath, process.Executable)
	start, bootID := processExecutionEvidence(process)
	setIfNotEmpty(headers, protocol.HeaderProcessStart, start)
	setIfNotEmpty(headers, protocol.HeaderBootID, bootID)
	setIfNotEmpty(headers, protocol.HeaderExecutableSHA256, executableHash(process.Executable))
	if process.PID > 0 {
		headers.Set(protocol.HeaderClientPID, strconv.Itoa(process.PID))
	}
	setIfNotEmpty(headers, protocol.HeaderClientName, process.Name)
}

func processExecutionEvidence(process telemetry.ProcessInfo) (string, string) {
	if process.PID <= 0 {
		return "", ""
	}
	key := strconv.Itoa(process.PID) + "\x00" + strings.ToLower(strings.TrimSpace(process.Executable))
	now := time.Now()
	if cached, ok := processEvidenceCache.Load(key); ok {
		entry := cached.(processEvidence)
		if now.Sub(entry.at) < 30*time.Second {
			return entry.start, entry.bootID
		}
	}
	entry := processEvidence{
		start: processStartEvidence(process.PID), bootID: systemBootEvidence(), at: now,
	}
	processEvidenceCache.Store(key, entry)
	return entry.start, entry.bootID
}

func executableHash(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return ""
	}
	now := time.Now()
	if cached, ok := executableHashCache.Load(path); ok {
		entry := cached.(executableHashEvidence)
		if entry.size == info.Size() && entry.modTime == info.ModTime().UnixNano() &&
			now.Sub(entry.at) < 5*time.Minute {
			return entry.hash
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return ""
	}
	hash := hex.EncodeToString(digest.Sum(nil))
	executableHashCache.Store(path, executableHashEvidence{
		hash: hash, size: info.Size(), modTime: info.ModTime().UnixNano(), at: now,
	})
	return hash
}

func (p *Proxy) isTrustedBridgeRequest(request *http.Request) bool {
	if request == nil || request.Header.Get(protocol.HeaderTrustedBridge) != "1" {
		return false
	}
	localAddress, ok := request.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && localAddress.Network() == "unix"
}

func (p *Proxy) flowIDForRequest(request *http.Request) string {
	if p.isTrustedBridgeRequest(request) {
		if value := strings.TrimSpace(request.Header.Get(protocol.HeaderFlowID)); value != "" {
			return value
		}
	}
	return flowid.NewFallback()
}

func (p *Proxy) beginSession(request *http.Request, flowID, method, destination, path, route string) {
	p.beginSessionWithMode(request, flowID, method, destination, path, route, "")
}

func (p *Proxy) beginSessionWithMode(
	request *http.Request,
	flowID, method, destination, path, route, modeOverride string,
) {
	if p.config.Telemetry == nil {
		return
	}
	source := request.RemoteAddr
	mode := "explicit"
	appID := ""
	teamID := ""
	processPath := ""
	processName := ""
	clientUID := 0
	clientPID := 0
	if p.isTrustedBridgeRequest(request) {
		mode = strings.TrimSpace(request.Header.Get(protocol.HeaderMode))
		if mode == "" {
			mode = "pf_uid"
		}
		if value := strings.TrimSpace(request.Header.Get(protocol.HeaderSource)); value != "" {
			source = value
		}
		if value := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination)); value != "" {
			destination = value
		}
		appID = strings.TrimSpace(request.Header.Get(protocol.HeaderAppID))
		teamID = strings.TrimSpace(request.Header.Get(protocol.HeaderTeamID))
		processPath = strings.TrimSpace(request.Header.Get(protocol.HeaderProcessPath))
		clientUID, _ = strconv.Atoi(strings.TrimSpace(request.Header.Get(protocol.HeaderClientUID)))
		clientPID, _ = strconv.Atoi(strings.TrimSpace(request.Header.Get(protocol.HeaderClientPID)))
		processName = strings.TrimSpace(request.Header.Get(protocol.HeaderClientName))
	} else if identity, ok := p.hookClientIdentity(request); ok {
		// The Windows hook reports the process it redirects for, because its
		// sandboxed helper processes are invisible to the local TCP table.
		mode = "hook"
		processPath = identity.Executable
		processName = identity.Name
		clientPID = identity.PID
	} else if identity, ok := p.lookupClientProcess(request); ok {
		appID = identity.AppID
		teamID = identity.TeamID
		processPath = identity.Executable
		processName = identity.Name
		clientUID = identity.UID
		clientPID = identity.PID
	}
	if identity, ok := resolvedProcessIdentity(request.Context()); ok {
		appID = identity.AppID
		teamID = identity.TeamID
		processPath = identity.Executable
		processName = identity.Name
		clientUID = identity.UID
		clientPID = identity.PID
	}
	if modeOverride != "" {
		mode = modeOverride
	}
	localEndpoint := ""
	if address, ok := request.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		localEndpoint = address.String()
	}
	host := request.Host
	if host == "" {
		host = destination
	}
	p.config.Telemetry.Begin(telemetry.BeginOptions{
		ID:            flowID,
		Mode:          mode,
		Route:         route,
		Protocol:      "tcp",
		Source:        source,
		Destination:   destination,
		GuardEndpoint: localEndpoint,
		Process: telemetry.ProcessInfo{
			PID:        clientPID,
			Name:       processName,
			UID:        clientUID,
			AppID:      appID,
			TeamID:     teamID,
			Executable: processPath,
		},
		Method: method,
		Host:   host,
		Path:   path,
	})
}

const (
	pfuRouteGateway = "gateway"
	pfuRouteBypass  = "bypass"
	pfuRouteReject  = "reject"
)

type resolvedProcessIdentityContextKey struct{}

func withResolvedProcessIdentity(ctx context.Context, process telemetry.ProcessInfo) context.Context {
	return context.WithValue(ctx, resolvedProcessIdentityContextKey{}, process)
}

func resolvedProcessIdentity(ctx context.Context) (telemetry.ProcessInfo, bool) {
	process, ok := ctx.Value(resolvedProcessIdentityContextKey{}).(telemetry.ProcessInfo)
	return process, ok && (process.PID > 0 ||
		strings.TrimSpace(process.Name) != "" ||
		strings.TrimSpace(process.Executable) != "" ||
		strings.TrimSpace(process.AppID) != "")
}

func (p *Proxy) pfuRoute(request *http.Request) (string, telemetry.ProcessInfo) {
	requestHost := strings.TrimSpace(request.Header.Get(protocol.HeaderTargetHost))
	if requestHost == "" {
		requestHost = request.Host
	}
	if p.isManagementEndpoint(requestHost) {
		log.Printf("route: management plane direct client=%s host=%q", request.RemoteAddr, requestHost)
		return pfuRouteBypass, telemetry.ProcessInfo{}
	}
	if !p.isTrustedBridgeRequest(request) ||
		request.Header.Get(protocol.HeaderMode) != "pf_uid" {
		return p.explicitClientRoute(request, requestHost)
	}

	process := processFromBridgeHeaders(request)
	telemetry.EnrichProcessAncestors(request.Context(), &process)
	if process.Executable == "" && p.config.ProcessResolver != nil {
		source := strings.TrimSpace(request.Header.Get(protocol.HeaderSource))
		if source == "" {
			source = request.RemoteAddr
		}
		ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		observed, err := p.config.ProcessResolver.Lookup(ctx, source)
		cancel()
		if err == nil {
			process = observed
		}
	}
	process = telemetry.ApplicationIdentity(process)
	host := strings.TrimSpace(request.Header.Get(protocol.HeaderTargetHost))
	if host == "" {
		host = request.Host
	}
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if p.networkInterceptBypassProcess(process) {
		return pfuRouteBypass, process
	}
	if p.protocolPassForTarget(host, target) {
		return p.protocolPassRoute(process, host, target), process
	}
	if route, ok := p.explicitAssetRoute(process, host, target); ok {
		if route == pfuRouteReject || !p.networkWideIntercept(process) {
			return route, process
		}
		// Even an administrator bypass ends at this socket after classification.
		// Full-TCP capture still performs the bounded probe and MITM attempt.
		return pfuRouteGateway, process
	}
	if p.networkWideIntercept(process) {
		if p.localMITMIssuer != nil && !httpInspectableTarget(host, target) {
			log.Printf(
				"route: network-wide raw action=direct host=%q target=%q process=%q",
				host, target, process.Executable,
			)
			return pfuRouteBypass, process
		}
		return pfuRouteGateway, process
	}
	if route, ok := p.assetRoute(process, host, target); ok {
		return route, process
	}
	if p.processProxyEnabledForTarget(process, host, target) {
		return pfuRouteGateway, process
	}
	if p.config.PFUIDBypass {
		return pfuRouteBypass, process
	}
	return pfuRouteReject, process
}

// httpInspectableTarget reports whether target carries a valid TCP port.
// Port-based bypass is intentionally limited to the separately configured hard
// pass-through ports; every other port gets one bounded protocol probe and
// fails open when Guard cannot obtain an HTTP or TLS context.
func httpInspectableTarget(host, target string) bool {
	for _, candidate := range []string{target, host} {
		_, port, err := net.SplitHostPort(strings.TrimSpace(candidate))
		if err == nil {
			number, parseErr := strconv.Atoi(port)
			return parseErr == nil && number > 0 && number <= 65535
		}
	}
	return false
}

func preserveOriginalConnectPath(route, _, _ string) bool {
	// Successful browser/system-proxy connections must leave through the
	// application's original route after Guard has inspected or classified
	// them. This includes direct bypasses learned from confirmed non-AI use.
	return route == pfuRouteGateway || route == pfuRouteBypass
}

// explicitClientRoute decides the route for a request that did not arrive on the
// trusted Unix bridge, which is every request of the explicit proxy mode and of
// the Windows system-proxy delivery path.
//
// The client's application identity comes from the operating system: the local
// socket endpoint of the connection is mapped to its owning process
// (GetExtendedTcpTable on Windows, lsof on macOS). That is kernel-provided
// information, not a client-supplied header, so the per-agent policy can be
// applied here exactly as it is for bridged traffic. When identification is
// unavailable, the request stays direct because an AI agent cannot be confirmed.
func (p *Proxy) explicitClientRoute(request *http.Request, host string) (string, telemetry.ProcessInfo) {
	if p.isManagementEndpoint(host) {
		log.Printf("route: management plane direct client=%s host=%q", request.RemoteAddr, host)
		return pfuRouteBypass, telemetry.ProcessInfo{}
	}
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if !p.config.DisableExplicitClientIdentity && p.config.Telemetry != nil {
		process, ok := p.hookClientIdentity(request)
		if !ok {
			process, ok = p.lookupClientProcess(request)
		}
		if ok {
			process = telemetry.ApplicationIdentity(process)
			if route, ok := p.explicitAssetRoute(process, host, target); ok {
				if route == pfuRouteReject || !p.networkWideIntercept(process) {
					return route, process
				}
				return pfuRouteGateway, process
			}
			if p.protocolPassForTarget(host, target) {
				return p.protocolPassRoute(process, host, target), process
			}
			if p.networkWideIntercept(process) {
				return pfuRouteGateway, process
			}
			if route, ok := p.assetRoute(process, host, target); ok {
				return route, process
			}
			enabled, source := p.config.Telemetry.ProxyEnabledForTarget(process, host, host)
			log.Printf("route: client=%s pid=%d name=%q exe=%q host=%q enabled=%v source=%q", request.RemoteAddr, process.PID, process.Name, process.Executable, host, enabled, source)
			if source != "unmatched" {
				if enabled {
					return pfuRouteGateway, process
				}
				if p.config.NetworkWideIntercept {
					return pfuRouteGateway, process
				}
				return pfuRouteBypass, process
			}
		} else {
			if route, ok := p.explicitAssetRoute(telemetry.ProcessInfo{}, host, target); ok {
				if route == pfuRouteReject || !p.networkWideIntercept(telemetry.ProcessInfo{}) {
					return route, telemetry.ProcessInfo{}
				}
				return pfuRouteGateway, telemetry.ProcessInfo{}
			}
			if p.protocolPassForTarget(host, target) {
				return p.protocolPassRoute(telemetry.ProcessInfo{}, host, target), telemetry.ProcessInfo{}
			}
			if p.networkWideIntercept(telemetry.ProcessInfo{}) {
				return pfuRouteGateway, telemetry.ProcessInfo{}
			}
			if route, ok := p.assetRoute(telemetry.ProcessInfo{}, host, target); ok {
				return route, telemetry.ProcessInfo{}
			}
			log.Printf("route: client=%s identity unavailable host=%q; AI agent policy cannot match, using direct", request.RemoteAddr, host)
		}
	}
	if route, ok := p.explicitAssetRoute(telemetry.ProcessInfo{}, host, target); ok {
		if route == pfuRouteReject || !p.networkWideIntercept(telemetry.ProcessInfo{}) {
			return route, telemetry.ProcessInfo{}
		}
		return pfuRouteGateway, telemetry.ProcessInfo{}
	}
	if p.protocolPassForTarget(host, target) {
		return p.protocolPassRoute(telemetry.ProcessInfo{}, host, target), telemetry.ProcessInfo{}
	}
	if p.networkWideIntercept(telemetry.ProcessInfo{}) {
		return pfuRouteGateway, telemetry.ProcessInfo{}
	}
	if route, ok := p.assetRoute(telemetry.ProcessInfo{}, host, target); ok {
		return route, telemetry.ProcessInfo{}
	}
	if p.config.NetworkWideIntercept {
		return pfuRouteGateway, telemetry.ProcessInfo{}
	}
	return pfuRouteBypass, telemetry.ProcessInfo{}
}

func tcpPortSet(ports []int) map[int]struct{} {
	result := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port > 0 && port <= 65535 {
			result[port] = struct{}{}
		}
	}
	return result
}

func (p *Proxy) protocolPassForTarget(host, target string) bool {
	if p == nil || len(p.passThroughTCPPorts) == 0 {
		return false
	}
	for _, candidate := range []string{target, host} {
		candidate = strings.TrimSpace(candidate)
		_, portValue, err := net.SplitHostPort(candidate)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portValue)
		if err != nil {
			continue
		}
		if _, ok := p.passThroughTCPPorts[port]; ok {
			return true
		}
	}
	return false
}

func (p *Proxy) protocolPassRoute(process telemetry.ProcessInfo, host, target string) string {
	log.Printf(
		"route: pass protocol tcp host=%q target=%q process=%q",
		host,
		target,
		process.Executable,
	)
	return pfuRouteBypass
}

func (p *Proxy) explicitAssetRoute(process telemetry.ProcessInfo, host, target string) (string, bool) {
	if p == nil || p.config.Telemetry == nil {
		return "", false
	}
	decision, ok := p.config.Telemetry.AssetDecisionForTarget(process, host, target)
	if !ok || decision.Source != "asset" {
		return "", false
	}
	switch decision.Action {
	case proxypolicy.AssetAuditRequired:
		return pfuRouteGateway, true
	case proxypolicy.AssetBypassAllowed:
		return pfuRouteBypass, true
	case proxypolicy.AssetBlock:
		return pfuRouteReject, true
	default:
		return "", false
	}
}

func (p *Proxy) assetRoute(process telemetry.ProcessInfo, host, target string) (string, bool) {
	if p == nil || p.config.Telemetry == nil {
		return "", false
	}
	if p.networkWideIntercept(process) {
		decision, ok := p.config.Telemetry.AssetDecisionForTarget(process, host, target)
		if ok && decision.Source == "asset" && decision.Action == proxypolicy.AssetBlock {
			return pfuRouteReject, true
		}
		// Capture, protocol probing and MITM compatibility are independent from
		// asset routing. A bypass/audit decision takes effect only after the
		// current connection has been classified.
		return pfuRouteGateway, true
	}
	if p.targetDegraded(process, host, target) {
		log.Printf(
			"route: technical degradation action=bypass host=%q target=%q process=%q",
			host,
			target,
			process.Executable,
		)
		return pfuRouteBypass, true
	}
	decision, ok := p.config.Telemetry.AssetDecisionForTarget(process, host, target)
	if !ok {
		return "", false
	}
	if decision.Source == "asset-default" && !p.defaultAssetActionApplies(process) {
		log.Printf(
			"route: asset default bypass for unselected application host=%q target=%q process=%q",
			host,
			target,
			process.Executable,
		)
		return pfuRouteBypass, true
	}
	if decision.Source == "asset-default" &&
		decision.Action == proxypolicy.AssetAuditRequired &&
		!p.destinationRequiresAuditByDefault(process, host, target) {
		log.Printf(
			"route: asset default direct host=%q target=%q process=%q reason=no-ai-destination-evidence",
			host, target, process.Executable,
		)
		return pfuRouteBypass, true
	}
	route := ""
	switch decision.Action {
	case proxypolicy.AssetAuditRequired:
		route = pfuRouteGateway
	case proxypolicy.AssetBypassAllowed:
		route = pfuRouteBypass
	case proxypolicy.AssetBlock:
		route = pfuRouteReject
	default:
		return "", false
	}
	log.Printf(
		"route: asset policy action=%s asset=%q source=%q host=%q target=%q process=%q",
		decision.Action, decision.AssetID, decision.Source, host, target, process.Executable,
	)
	return route, true
}

// defaultAssetActionApplies preserves legacy non-network-wide behavior. In the
// production full-TCP mode every non-exempt socket first receives a bounded
// protocol probe regardless of the application's protection flag.
func (p *Proxy) defaultAssetActionApplies(process telemetry.ProcessInfo) bool {
	if p == nil || p.config.Telemetry == nil {
		return true
	}
	if p.networkWideIntercept(process) {
		return true
	}
	if process.PID == 0 && process.Executable == "" && process.AppID == "" {
		return true
	}
	if process.Executable == "" && process.AppID == protocol.NetworkWideAppID {
		return true
	}
	return p.config.Telemetry.ProcessProxyEnabled(process)
}

func (p *Proxy) destinationRequiresAuditByDefault(
	process telemetry.ProcessInfo,
	host string,
	target string,
) bool {
	if p == nil || p.config.Telemetry == nil {
		return false
	}
	if p.networkWideIntercept(process) {
		return true
	}
	hostName, portNumber := learnedFlowIdentity(host, target)
	if proxypolicy.LikelyAIServiceHost(hostName) {
		return true
	}
	if learned, confidence, _, ok := p.config.Telemetry.LearnedTrafficDecisionForTarget(
		process, hostName, target, portNumber,
	); ok && confidence == "confirmed" {
		return learned == "audit"
	}
	return true
}

func degradedTargetKey(process telemetry.ProcessInfo, host, target string) string {
	return strings.ToLower(strings.Join([]string{
		strings.TrimSpace(process.AppID),
		strings.TrimSpace(process.Executable),
		strings.TrimSpace(host),
		strings.TrimSpace(target),
	}, "\x00"))
}

func (p *Proxy) markTargetDegraded(process telemetry.ProcessInfo, host, target, reason string) {
	if p == nil {
		return
	}
	key := degradedTargetKey(process, host, target)
	p.degradedTargets.Store(key, time.Now().Add(degradedTargetTTL))
	log.Printf(
		"network degradation: target=%q host=%q process=%q ttl=%s reason=%s",
		target,
		host,
		process.Executable,
		degradedTargetTTL,
		reason,
	)
}

func (p *Proxy) clearTargetDegraded(process telemetry.ProcessInfo, host, target string) {
	if p == nil {
		return
	}
	p.degradedTargets.Delete(degradedTargetKey(process, host, target))
}

func (p *Proxy) targetDegraded(process telemetry.ProcessInfo, host, target string) bool {
	if p == nil {
		return false
	}
	key := degradedTargetKey(process, host, target)
	expires, ok := p.degradedTargets.Load(key)
	if !ok {
		return false
	}
	if expiry, valid := expires.(time.Time); valid && time.Now().Before(expiry) {
		return true
	}
	p.degradedTargets.Delete(key)
	return false
}

func (p *Proxy) assetAuditRequired(process telemetry.ProcessInfo, host, target string) bool {
	if p == nil || p.gatewayFailureMode != GatewayFailureModeFailClosed {
		return false
	}
	if p.config.Telemetry == nil {
		return p.networkWideIntercept(process)
	}
	decision, ok := p.config.Telemetry.AssetDecisionForTarget(process, host, target)
	if ok {
		if decision.Source == "asset-default" && !p.defaultAssetActionApplies(process) {
			return false
		}
		if decision.Source == "asset-default" &&
			decision.Action == proxypolicy.AssetAuditRequired {
			return p.destinationRequiresAuditByDefault(process, host, target)
		}
		return decision.Action == proxypolicy.AssetAuditRequired
	}
	return p.networkWideIntercept(process) &&
		p.destinationRequiresAuditByDefault(process, host, target)
}

func (p *Proxy) managedProxyCaptureRequired(
	process telemetry.ProcessInfo,
	host string,
	target string,
) bool {
	if p == nil || p.config.Telemetry == nil {
		return false
	}
	if decision, ok := p.config.Telemetry.AssetDecisionForTarget(process, host, target); ok &&
		decision.Matched && decision.Source == "asset" &&
		decision.Action == proxypolicy.AssetAuditRequired {
		return true
	}
	return p.processManaged(process) && p.processProxyEnabledForTarget(process, host, target)
}

func (p *Proxy) networkWideIntercept(process telemetry.ProcessInfo) bool {
	return p != nil && (p.config.NetworkWideIntercept ||
		strings.TrimSpace(process.AppID) == protocol.NetworkWideAppID)
}

func (p *Proxy) networkInterceptBypassProcess(process telemetry.ProcessInfo) bool {
	if p == nil || !p.config.NetworkWideIntercept {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(crossPlatformExecutableBase(process.Executable)), ".exe")
	if name == "" || name == "." {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(process.Name)), ".exe")
	}
	for _, candidate := range p.config.NetworkInterceptBypassProcesses {
		candidate = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".exe")
		if candidate != "" && name == candidate {
			return true
		}
	}
	return false
}

func crossPlatformExecutableBase(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	value = strings.TrimRight(value, "/")
	if index := strings.LastIndex(value, "/"); index >= 0 {
		return value[index+1:]
	}
	return value
}

func (p *Proxy) noteNetworkWideFailure(
	reason string,
	process telemetry.ProcessInfo,
	destination ...string,
) {
	if p == nil || p.config.NetworkFailureHandler == nil || process.PID <= 0 {
		return
	}
	now := time.Now()
	p.networkFailureMu.Lock()
	if !p.networkFailureAt.IsZero() && now.Sub(p.networkFailureAt) < networkFailureTriggerSpace {
		p.networkFailureMu.Unlock()
		return
	}
	cutoff := now.Add(-networkFailureWindow)
	if p.networkFailureProcesses == nil {
		p.networkFailureProcesses = make(map[string]time.Time)
	}
	for key, observed := range p.networkFailureProcesses {
		if !observed.After(cutoff) {
			delete(p.networkFailureProcesses, key)
		}
	}
	key := strconv.Itoa(process.PID)
	if len(destination) > 0 {
		if target := strings.TrimSpace(destination[0]); target != "" {
			// Distinct failing destinations from one process are a stronger
			// continuity signal than retries of one unreachable origin. The
			// destination suffix keeps a site-specific outage from opening the
			// machine-wide circuit while allowing a broken terminal data path
			// that affects several sites to fail open immediately.
			key += "\x00" + strings.ToLower(target)
		}
	}
	p.networkFailureProcesses[key] = now
	if len(p.networkFailureProcesses) < networkFailureThreshold {
		p.networkFailureMu.Unlock()
		return
	}
	p.networkFailureAt = now
	p.networkFailureProcesses = nil
	p.networkFailureMu.Unlock()
	log.Printf("network-wide capture circuit opening after repeated peer failures: last=%s", reason)
	go p.config.NetworkFailureHandler(
		fmt.Sprintf("network-wide capture stopped after %d rapid TCP failures: %s", networkFailureThreshold, reason),
	)
}

func localMITMOriginFailureRequiresFailOpen(err error) bool {
	// Remote EOFs, resets and timeouts are failures of one origin, not evidence
	// that Guard's machine-wide data plane is broken. Opening the network-safety
	// circuit for them turns ordinary third-party outages or browser navigation
	// cancellations into repeated Guard restarts and reconnect storms.
	return errors.Is(err, syscall.EADDRINUSE) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOMEM)
}

// isManagementEndpoint reports whether a destination belongs to the platform
// management plane. The gateway host and TLS server name are direct by default
// so selecting an application or a broad private CIDR can never route the
// management UI through the data plane and create an access or routing loop.
func (p *Proxy) isManagementEndpoint(value string) bool {
	if p == nil {
		return false
	}
	targetHost, targetPort := managementEndpoint(value)
	if targetHost == "" {
		return false
	}
	for _, candidate := range p.ManagementEndpoints() {
		host, port := managementEndpoint(candidate)
		if host != targetHost {
			continue
		}
		if port == "" || targetPort == "" || port == targetPort {
			return true
		}
	}
	return false
}

// ManagementEndpoints returns the management-plane endpoints that must bypass
// application policy and network-wide capture.
func (p *Proxy) ManagementEndpoints() []string {
	if p == nil {
		return nil
	}
	values := make([]string, 0, 8+len(p.config.ManagementEndpoints))
	seen := make(map[string]bool)
	add := func(value string) {
		host, port := managementEndpoint(value)
		if host == "" {
			return
		}
		if port != "" {
			value = net.JoinHostPort(host, port)
		} else {
			value = host
		}
		if !seen[value] {
			seen[value] = true
			values = append(values, value)
		}
	}
	gatewayHost, gatewayPort := managementEndpoint(p.config.GatewayAddress)
	if gatewayHost != "" {
		add(net.JoinHostPort(gatewayHost, "443"))
		add(net.JoinHostPort(gatewayHost, "9443"))
		if gatewayPort != "" {
			add(net.JoinHostPort(gatewayHost, gatewayPort))
		}
	}
	if serverName, serverPort := managementEndpoint(p.config.GatewayServerName); serverName != "" {
		add(net.JoinHostPort(serverName, "443"))
		add(net.JoinHostPort(serverName, "9443"))
		if serverPort != "" {
			add(net.JoinHostPort(serverName, serverPort))
		}
	}
	for _, endpoint := range p.config.ManagementEndpoints {
		add(endpoint)
	}
	return values
}

func (p *Proxy) isManagementRequest(request *http.Request) bool {
	if p == nil || request == nil {
		return false
	}
	host := request.Host
	if request.URL != nil && request.URL.Host != "" {
		host = request.URL.Host
	}
	if target := strings.TrimSpace(request.Header.Get(protocol.HeaderTargetHost)); target != "" {
		host = target
	}
	return p.isManagementEndpoint(host)
}

func managementEndpoint(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	scheme := ""
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil {
			scheme = strings.ToLower(parsed.Scheme)
			value = parsed.Host
		}
	}
	host, port, err := net.SplitHostPort(value)
	if err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.Trim(value, "[]")
	}
	value = strings.Trim(value, "[]")
	value = strings.TrimSuffix(value, ".")
	if ip := net.ParseIP(value); ip != nil {
		value = ip.String()
	} else {
		value = strings.ToLower(value)
	}
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return value, port
}

// lookupClientProcess resolves the process that owns the client socket. The
// resolver keeps its own short-lived cache, so the dashboard's asynchronous
// session enrichment hits the same entry.
func (p *Proxy) lookupClientProcess(request *http.Request) (telemetry.ProcessInfo, bool) {
	if localAddress, ok := request.Context().Value(http.LocalAddrContextKey).(net.Addr); ok &&
		localAddress != nil && localAddress.Network() == "tcp" {
		return p.lookupClientProcessConnection(request.Context(), request.RemoteAddr, localAddress.String())
	}
	return p.lookupClientProcessEndpoint(request.Context(), request.RemoteAddr)
}

func (p *Proxy) lookupClientProcessEndpoint(ctx context.Context, endpoint string) (telemetry.ProcessInfo, bool) {
	if p.config.ProcessResolver == nil {
		return telemetry.ProcessInfo{}, false
	}
	endpoint = strings.TrimSpace(endpoint)
	// Trusted local bridges use Unix sockets whose peer address is an abstract
	// marker such as "@". They are not TCP sockets and cannot be resolved by a
	// process-table lookup; their authenticated metadata is handled separately.
	if !isTCPProcessLookupEndpoint(endpoint) {
		return telemetry.ProcessInfo{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, clientLookupTimeout)
	defer cancel()
	process, err := p.config.ProcessResolver.Lookup(ctx, endpoint)
	return p.acceptResolvedClientProcess(ctx, endpoint, process, err)
}

func (p *Proxy) lookupClientProcessConnection(
	ctx context.Context,
	sourceEndpoint string,
	destinationEndpoint string,
) (telemetry.ProcessInfo, bool) {
	sourceEndpoint = strings.TrimSpace(sourceEndpoint)
	destinationEndpoint = strings.TrimSpace(destinationEndpoint)
	if p.config.ProcessResolver == nil ||
		!isTCPProcessLookupEndpoint(sourceEndpoint) ||
		!isTCPProcessLookupEndpoint(destinationEndpoint) {
		return telemetry.ProcessInfo{}, false
	}
	connectionResolver, ok := p.config.ProcessResolver.(telemetry.ConnectionProcessResolver)
	if !ok {
		return p.lookupClientProcessEndpoint(ctx, sourceEndpoint)
	}
	ctx, cancel := context.WithTimeout(ctx, clientLookupTimeout)
	defer cancel()
	process, err := connectionResolver.LookupConnection(ctx, sourceEndpoint, destinationEndpoint)
	return p.acceptResolvedClientProcess(ctx, sourceEndpoint, process, err)
}

func isTCPProcessLookupEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	return err == nil && strings.TrimSpace(host) != "" && strings.TrimSpace(port) != ""
}

func (p *Proxy) acceptResolvedClientProcess(
	ctx context.Context,
	endpoint string,
	process telemetry.ProcessInfo,
	err error,
) (telemetry.ProcessInfo, bool) {
	if err != nil || process.PID == 0 {
		if errors.Is(err, telemetry.ErrProcessLookupPending) {
			return telemetry.ProcessInfo{}, false
		}
		log.Printf("route: lookup %s failed: err=%v pid=%d", endpoint, err, process.PID)
		return telemetry.ProcessInfo{}, false
	}
	// Record the process so it appears in the dashboard and, in the policy store.
	// The periodic application watch can miss short-lived or package-virtualised
	// processes; observing on resolution closes that gap.
	if p.config.Telemetry != nil {
		p.config.Telemetry.ObserveProcesses([]telemetry.ProcessInfo{process}, 30*time.Second)
	}
	return process, true
}

// hydrateTrustedBridgeMetadata closes the metadata gap left by a PF bridge
// session that could not identify its process before writing CONNECT. The
// bridge-authenticated source endpoint still identifies the live client socket,
// so Guard can recover the actual executable and bundle without trusting
// arbitrary client-supplied identity headers.
func (p *Proxy) hydrateTrustedBridgeMetadata(request *http.Request) {
	if p == nil || request == nil || !p.isTrustedBridgeRequest(request) {
		return
	}
	process := processFromBridgeHeaders(request)
	if process.AppID == "" || process.Executable == "" {
		source := request.Header.Get(protocol.HeaderSource)
		originalDestination := request.Header.Get(protocol.HeaderOriginalDestination)
		observed, ok := p.lookupTrustedBridgeProcess(request.Context(), source, originalDestination)
		if !ok {
			observed, ok = p.lookupClientProcessEndpoint(request.Context(), source)
		}
		if ok {
			process.PID = firstNonZeroInt(process.PID, observed.PID)
			process.Name = firstNonEmptyProcessValue(process.Name, observed.Name)
			process.UID = firstNonZeroInt(process.UID, observed.UID)
			process.Executable = firstNonEmptyProcessValue(process.Executable, observed.Executable)
			process.AppID = firstNonEmptyProcessValue(process.AppID, observed.AppID)
			process.TeamID = firstNonEmptyProcessValue(process.TeamID, observed.TeamID)
		}
	}
	if process.PID > 0 {
		request.Header.Set(protocol.HeaderClientPID, strconv.Itoa(process.PID))
	}
	if process.UID > 0 {
		request.Header.Set(protocol.HeaderClientUID, strconv.Itoa(process.UID))
	}
	setIfNotEmpty(request.Header, protocol.HeaderClientName, process.Name)
	setIfNotEmpty(request.Header, protocol.HeaderProcessPath, process.Executable)
	setIfNotEmpty(request.Header, protocol.HeaderAppID, process.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, process.TeamID)
}

func (p *Proxy) lookupTrustedBridgeProcess(
	ctx context.Context,
	sourceEndpoint string,
	originalDestination string,
) (telemetry.ProcessInfo, bool) {
	if resolver, ok := p.config.ProcessResolver.(telemetry.TransparentConnectionProcessResolver); ok {
		lookupContext, cancel := context.WithTimeout(ctx, clientLookupTimeout)
		process, err := resolver.LookupTransparentConnection(
			lookupContext,
			sourceEndpoint,
			"",
			originalDestination,
		)
		cancel()
		if accepted, ok := p.acceptResolvedClientProcess(ctx, sourceEndpoint, process, err); ok {
			return accepted, true
		}
		if ctx.Err() != nil {
			return telemetry.ProcessInfo{}, false
		}
		if strings.TrimSpace(originalDestination) != "" {
			// A target-bound lookup must never fall back to a local-port-only
			// cache. Short-lived clients reuse ports while the cached owner may
			// still be the previous application.
			return telemetry.ProcessInfo{}, false
		}
	}
	if observed, ok := p.lookupClientProcessConnection(ctx, sourceEndpoint, originalDestination); ok {
		return observed, true
	}
	return p.lookupClientProcessEndpoint(ctx, sourceEndpoint)
}

// hookClientIdentity returns the process identity that the Windows hook attached
// to its CONNECT request. Chromium's sandboxed network service runs in its own
// network compartment, so the TCP table behind the OS resolver cannot see its
// sockets; the hook knows the answer because it runs inside the process itself.
// The token in the request keeps accidental or naive identity spoofing out; a
// local process could still bypass the hook entirely, which is the same trust
// boundary the user-mode redirect already has.
func (p *Proxy) hookClientIdentity(request *http.Request) (telemetry.ProcessInfo, bool) {
	if p.config.HookToken == "" || !isLoopbackEndpoint(request.RemoteAddr) {
		return telemetry.ProcessInfo{}, false
	}
	provided := strings.TrimSpace(request.Header.Get(protocol.HeaderClientToken))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(p.config.HookToken)) != 1 {
		return telemetry.ProcessInfo{}, false
	}
	process := telemetry.ProcessInfo{
		PID:        parseInt(request.Header.Get(protocol.HeaderClientPID)),
		Name:       strings.TrimSpace(request.Header.Get(protocol.HeaderClientName)),
		Executable: strings.TrimSpace(request.Header.Get(protocol.HeaderProcessPath)),
	}
	if process.PID <= 0 || (process.Name == "" && process.Executable == "") {
		return telemetry.ProcessInfo{}, false
	}
	// The hook's headers are authoritative for the process image, but they do
	// not contain its ancestry. Supplement them from the OS resolver when its
	// TCP table can see this (usually unsandboxed) client, so App policy can be
	// inherited by helpers such as Codex/codex.exe.
	if p.config.ProcessResolver != nil {
		ctx, cancel := context.WithTimeout(request.Context(), clientLookupTimeout)
		observed, err := p.config.ProcessResolver.Lookup(ctx, request.RemoteAddr)
		cancel()
		if err == nil && observed.PID == process.PID {
			process.Ancestors = observed.Ancestors
		}
	}
	if p.config.Telemetry != nil {
		p.config.Telemetry.ObserveProcesses([]telemetry.ProcessInfo{process}, 30*time.Second)
	}
	return process, true
}

func isLoopbackEndpoint(endpoint string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func processFromBridgeHeaders(request *http.Request) telemetry.ProcessInfo {
	return telemetry.ProcessInfo{
		PID:        parseInt(request.Header.Get(protocol.HeaderClientPID)),
		Name:       strings.TrimSpace(request.Header.Get(protocol.HeaderClientName)),
		UID:        parseInt(request.Header.Get(protocol.HeaderClientUID)),
		Executable: strings.TrimSpace(request.Header.Get(protocol.HeaderProcessPath)),
		AppID:      strings.TrimSpace(request.Header.Get(protocol.HeaderAppID)),
		TeamID:     strings.TrimSpace(request.Header.Get(protocol.HeaderTeamID)),
	}
}

func (p *Proxy) processProxyEnabled(process telemetry.ProcessInfo) bool {
	if p.config.Telemetry != nil {
		return p.config.Telemetry.ProcessProxyEnabled(process)
	}
	if len(p.config.PFUIDPrefixes) == 0 && len(p.config.PFUIDProcessNames) == 0 {
		return true
	}
	for _, prefix := range p.config.PFUIDPrefixes {
		if prefix != "" && strings.HasPrefix(process.Executable, prefix) {
			return true
		}
	}
	for _, prefix := range p.config.PFUIDProcessNames {
		if prefix != "" && strings.HasPrefix(process.Name, prefix) {
			return true
		}
	}
	return false
}

func (p *Proxy) processProxyEnabledForHost(process telemetry.ProcessInfo, host string) bool {
	return p.processProxyEnabledForTarget(process, host, "")
}

func (p *Proxy) processProxyEnabledForTarget(process telemetry.ProcessInfo, host, target string) bool {
	if p.config.Telemetry != nil {
		enabled, _ := p.config.Telemetry.ProxyEnabledForTarget(process, host, target)
		return enabled
	}
	// Without telemetry there is no process identity available. Defaulting to
	// direct is safer than silently proxying an unconfirmed process.
	return false
}

func (p *Proxy) processManaged(process telemetry.ProcessInfo) bool {
	if p.config.Telemetry != nil {
		return p.config.Telemetry.ProcessManaged(process)
	}
	if len(p.config.PFUIDPrefixes) == 0 && len(p.config.PFUIDProcessNames) == 0 {
		return true
	}
	for _, prefix := range p.config.PFUIDPrefixes {
		if prefix != "" && strings.HasPrefix(process.Executable, prefix) {
			return true
		}
	}
	for _, prefix := range p.config.PFUIDProcessNames {
		if prefix != "" && strings.HasPrefix(process.Name, prefix) {
			return true
		}
	}
	return false
}

func (p *Proxy) handleDirectConnect(
	w http.ResponseWriter,
	request *http.Request,
	fallbackTarget string,
	restoreOnGatewayRecovery bool,
) (int64, int64, int, string) {
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if target == "" {
		target = fallbackTarget
	}
	readyAtStart := p.Ready()
	// The gateway HTTP/2 stream owns a child context that is canceled when a
	// target-specific 5xx response is released. The underlying client request is
	// still alive and, in fail-open mode, must be allowed to complete on the
	// direct fallback path. Detach only the bounded setup work; the relay itself
	// continues for the lifetime of the hijacked connection.
	fallbackContext, cancelFallback := context.WithTimeout(context.WithoutCancel(request.Context()), 15*time.Second)
	defer cancelFallback()
	request = request.WithContext(fallbackContext)
	targetConn, err := p.dialDirectOrigin(
		fallbackContext, "tcp", target, 10*time.Second,
	)
	if err != nil {
		if !closeHijacked(request) {
			http.Error(w, "direct bypass failed", http.StatusBadGateway)
		}
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	trackConnection := p.trackConnection
	if restoreOnGatewayRecovery {
		trackConnection = p.trackFallbackConnection
	}
	releaseTarget := trackConnection(targetConn)
	defer releaseTarget()

	clientConn, readWriter, err := p.hijackOnce(w, request)
	if err != nil {
		http.Error(w, "connection hijacking is unavailable", http.StatusInternalServerError)
		return 0, 0, http.StatusInternalServerError, "connection hijacking is unavailable"
	}
	releaseClient := trackConnection(clientConn)
	defer releaseClient()
	if restoreOnGatewayRecovery && !readyAtStart && p.Ready() {
		// Recovery completed between the circuit check and fallback connection
		// registration. Do not leave this one connection outside the gateway.
		_ = clientConn.Close()
		_ = targetConn.Close()
		return 0, 0, http.StatusServiceUnavailable, "gateway recovered; fallback connection closed for retry"
	}
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return 0, 0, http.StatusBadGateway, err.Error()
		}
		if err := readWriter.Flush(); err != nil {
			return 0, 0, http.StatusBadGateway, err.Error()
		}
	}
	clientBuffered := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	targetBuffered := streamio.NewBufferedConn(targetConn, bufio.NewReader(targetConn))
	requestBytes, responseBytes := streamio.Relay(clientBuffered, targetBuffered)
	return requestBytes, responseBytes, http.StatusOK, ""
}

func (p *Proxy) originalConnectUsesProxy(target string) (bool, bool) {
	if p == nil ||
		p.config.LocalProxyRoute == nil ||
		p.directOriginFallback == nil {
		return false, false
	}
	host := normalizeLocalMITMHost(target)
	if host == "" {
		return false, false
	}
	if p.isManagementEndpoint(host) {
		return false, false
	}
	useProxy := p.config.LocalProxyRoute(host, target)
	if useProxy && strings.TrimSpace(p.config.OriginRelayEgressProxy) == "" {
		return false, false
	}
	return useProxy, true
}

func (p *Proxy) handleOriginalPathConnect(
	w http.ResponseWriter,
	request *http.Request,
	fallbackTarget string,
	useProxy bool,
) (int64, int64, int, string) {
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if target == "" {
		target = fallbackTarget
	}
	if target == "" || !p.TrafficEnabled() {
		return 0, 0, http.StatusServiceUnavailable, "guard traffic is disabled"
	}
	dialContext, cancel := context.WithTimeout(
		context.WithoutCancel(request.Context()),
		15*time.Second,
	)
	defer cancel()
	var (
		targetConn net.Conn
		err        error
	)
	if useProxy {
		targetConn, err = p.dialHTTPConnectProxy(
			dialContext,
			p.config.OriginRelayEgressProxy,
			target,
			p.relayEgressLocalAddress(),
		)
	} else {
		targetConn, err = p.dialDirectOrigin(
			dialContext, "tcp", target, 10*time.Second,
		)
	}
	if err != nil {
		if !closeHijacked(request) {
			http.Error(w, "original network path failed", http.StatusBadGateway)
		}
		return 0, 0, http.StatusBadGateway, err.Error()
	}
	releaseTarget := p.trackConnection(targetConn)
	defer releaseTarget()

	clientConn, readWriter, err := p.hijackOnce(w, request)
	if err != nil {
		_ = targetConn.Close()
		http.Error(w, "connection hijacking is unavailable", http.StatusInternalServerError)
		return 0, 0, http.StatusInternalServerError, "connection hijacking is unavailable"
	}
	releaseClient := p.trackConnection(clientConn)
	defer releaseClient()
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			return 0, 0, http.StatusBadGateway, err.Error()
		}
		if err := readWriter.Flush(); err != nil {
			_ = clientConn.Close()
			return 0, 0, http.StatusBadGateway, err.Error()
		}
	}
	clientBuffered := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	targetBuffered := streamio.NewBufferedConn(targetConn, bufio.NewReader(targetConn))
	requestBytes, responseBytes := streamio.Relay(clientBuffered, targetBuffered)
	return requestBytes, responseBytes, http.StatusOK, ""
}

// handleLearnedDirectConnect tries the short-lived learned route before a
// Gateway stream is opened. A failed local dial is returned as unhandled so the
// caller can continue on the original audited path without breaking the client
// CONNECT response.
func (p *Proxy) handleLearnedDirectConnect(
	w http.ResponseWriter,
	request *http.Request,
	fallbackTarget string,
) (int64, int64, int, string, bool) {
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if target == "" {
		target = fallbackTarget
	}
	if target == "" || !p.TrafficEnabled() {
		return 0, 0, 0, "guard traffic is disabled", false
	}
	dialContext, cancel := context.WithTimeout(
		context.WithoutCancel(request.Context()),
		10*time.Second,
	)
	defer cancel()
	targetConn, err := p.dialDirectOrigin(
		dialContext, "tcp", target, 10*time.Second,
	)
	if err != nil {
		return 0, 0, 0, err.Error(), false
	}
	releaseTarget := p.trackConnection(targetConn)
	defer releaseTarget()

	clientConn, readWriter, err := p.hijackOnce(w, request)
	if err != nil {
		_ = targetConn.Close()
		return 0, 0, http.StatusInternalServerError,
			"connection hijacking is unavailable", true
	}
	releaseClient := p.trackConnection(clientConn)
	defer releaseClient()
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			return 0, 0, http.StatusBadGateway, err.Error(), true
		}
		if err := readWriter.Flush(); err != nil {
			_ = clientConn.Close()
			return 0, 0, http.StatusBadGateway, err.Error(), true
		}
	}
	clientBuffered := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	targetBuffered := streamio.NewBufferedConn(targetConn, bufio.NewReader(targetConn))
	requestBytes, responseBytes := streamio.Relay(clientBuffered, targetBuffered)
	return requestBytes, responseBytes, http.StatusOK, "", true
}

func (p *Proxy) relayDirectAfterHijack(
	request *http.Request,
	clientConn net.Conn,
	readWriter *bufio.ReadWriter,
	fallbackTarget string,
	flowID string,
) (int, string) {
	target := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if target == "" {
		target = fallbackTarget
	}
	targetConn, err := p.dialDirectOrigin(
		request.Context(), "tcp", target, 10*time.Second,
	)
	if err != nil {
		if _, writeErr := io.WriteString(readWriter, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"); writeErr == nil {
			_ = readWriter.Flush()
		}
		return http.StatusBadGateway, err.Error()
	}
	releaseTarget := p.trackConnection(targetConn)
	defer releaseTarget()
	p.addSessionConnection(flowID, targetConn)
	defer p.removeSessionConnection(flowID, targetConn)
	if !p.TrafficEnabled() {
		return http.StatusServiceUnavailable, "guard was paused during CONNECT"
	}
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return http.StatusBadGateway, err.Error()
		}
		if err := readWriter.Flush(); err != nil {
			return http.StatusBadGateway, err.Error()
		}
	}
	clientBuffered := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	targetBuffered := streamio.NewBufferedConn(targetConn, bufio.NewReader(targetConn))
	_, _ = streamio.Relay(clientBuffered, targetBuffered)
	return http.StatusOK, ""
}

func parseInt(value string) int {
	parsed, _ := strconv.Atoi(strings.TrimSpace(value))
	return parsed
}

func learnedTrafficIdentity(host, target string) (string, int) {
	host = strings.TrimSpace(host)
	if name, port, err := net.SplitHostPort(host); err == nil && name != "" {
		return strings.Trim(name, "[]"), parseInt(port)
	}
	_, targetPort, _ := net.SplitHostPort(strings.TrimSpace(target))
	port := parseInt(targetPort)
	if port <= 0 {
		port = 443
	}
	if host != "" {
		return strings.Trim(host, "[]"), port
	}
	if name, parsedPort, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil && name != "" {
		return strings.Trim(name, "[]"), parseInt(parsedPort)
	}
	return "", port
}

func learnedFlowIdentity(host, target string) (string, int) {
	host = strings.TrimSpace(host)
	if name, _, err := net.SplitHostPort(host); err == nil && name != "" {
		host = name
	}
	host = strings.Trim(host, "[]")
	port := 0
	if _, value, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		port = parseInt(value)
	}
	if port <= 0 {
		_, port = learnedTrafficIdentity(host, target)
	}
	if port <= 0 {
		port = 443
	}
	return host, port
}

func (p *Proxy) learnedDirectCoolingDown(
	process telemetry.ProcessInfo,
	host string,
	port int,
) bool {
	if p == nil {
		return false
	}
	key := learnedDirectKey(process, host, port)
	value, ok := p.learnedDirectCooldowns.Load(key)
	if !ok {
		return false
	}
	until := value.(time.Time)
	if time.Now().Before(until) {
		return true
	}
	p.learnedDirectCooldowns.Delete(key)
	return false
}

func (p *Proxy) coolDownLearnedDirect(
	process telemetry.ProcessInfo,
	host string,
	port int,
) {
	if p == nil {
		return
	}
	p.learnedDirectCooldowns.Store(
		learnedDirectKey(process, host, port),
		time.Now().Add(2*time.Minute),
	)
}

func learnedDirectKey(process telemetry.ProcessInfo, host string, port int) string {
	return strings.Join([]string{
		strings.TrimSpace(process.AppID),
		proxypolicy.CanonicalProcessPath(process.Executable),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")),
		strconv.Itoa(port),
	}, "\x00")
}

var proxyHeaderDenylist = canonicalHeaderSet([]string{
	"Proxy-Authorization",
	"Proxy-Connection",
	protocol.HeaderAppID,
	protocol.HeaderTeamID,
	protocol.HeaderEnvironment,
	protocol.HeaderProcessPath,
	protocol.HeaderFlowID,
	protocol.HeaderNetworkSessionID,
	protocol.HeaderChatSessionID,
	protocol.HeaderTerminalID,
	protocol.HeaderTargetScheme,
	protocol.HeaderTrustedBridge,
	protocol.HeaderMode,
	protocol.HeaderSource,
	protocol.HeaderDestination,
	protocol.HeaderOriginalProxy,
	protocol.HeaderClientUID,
	protocol.HeaderClientPID,
	protocol.HeaderClientName,
	protocol.HeaderProcessStart,
	protocol.HeaderBootID,
	protocol.HeaderExecutableSHA256,
	protocol.HeaderProcessProof,
	protocol.HeaderProcessProofTime,
	protocol.HeaderProcessProofAID,
	protocol.HeaderProcessVerified,
	protocol.HeaderMCPMethod,
	protocol.HeaderMCPTool,
	protocol.HeaderMCPResource,
	protocol.HeaderMCPSessionID,
	protocol.HeaderRAGCollection,
	protocol.HeaderA2ATaskID,
	protocol.HeaderA2ASkill,
	protocol.HeaderModelDeployment,
	protocol.HeaderPolicyRevision,
	protocol.HeaderAccessDecisionID,
	protocol.HeaderAccessAID,
	protocol.HeaderAccessIID,
	protocol.HeaderAccessEID,
	protocol.HeaderAccessTID,
	protocol.HeaderAccessAction,
	protocol.HeaderAccessResourceID,
	protocol.HeaderAgentPass,
})

func canonicalHeaderSet(names []string) map[string]struct{} {
	result := make(map[string]struct{}, len(names))
	for _, name := range names {
		result[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	return result
}

func removeProxyHeaders(headers http.Header) {
	for name := range proxyHeaderDenylist {
		delete(headers, name)
	}
}

func (p *Proxy) trackConnection(conn net.Conn) func() {
	p.activeConnections.Store(conn, struct{}{})
	return func() {
		p.activeConnections.Delete(conn)
		_ = conn.Close()
	}
}

func (p *Proxy) trackGatewayConnection(conn net.Conn) func() {
	release := p.trackConnection(conn)
	p.gatewayConnections.Store(conn, struct{}{})
	return func() {
		p.gatewayConnections.Delete(conn)
		release()
	}
}

func (p *Proxy) trackFallbackConnection(conn net.Conn) func() {
	release := p.trackConnection(conn)
	p.fallbackConnections.Store(conn, struct{}{})
	return func() {
		p.fallbackConnections.Delete(conn)
		release()
	}
}

func (p *Proxy) closeGatewayConnections() {
	p.gatewayConnections.Range(func(key, _ any) bool {
		if connection, ok := key.(net.Conn); ok {
			_ = connection.Close()
		}
		return true
	})
}

func (p *Proxy) closeFallbackConnections() {
	p.fallbackConnections.Range(func(key, _ any) bool {
		if connection, ok := key.(net.Conn); ok {
			_ = connection.Close()
		}
		return true
	})
}

type sessionConnectionSet struct {
	mu          sync.Mutex
	connections map[net.Conn]struct{}
}

func (p *Proxy) trackSession(id string, connection net.Conn) func() {
	p.addSessionConnection(id, connection)
	return func() {
		p.removeSessionConnection(id, connection)
	}
}

func (p *Proxy) addSessionConnection(id string, connection net.Conn) {
	value, _ := p.sessionConnections.LoadOrStore(id, &sessionConnectionSet{connections: make(map[net.Conn]struct{})})
	connections := value.(*sessionConnectionSet)
	connections.mu.Lock()
	connections.connections[connection] = struct{}{}
	connections.mu.Unlock()
}

func (p *Proxy) removeSessionConnection(id string, connection net.Conn) {
	value, ok := p.sessionConnections.Load(id)
	if !ok {
		return
	}
	connections := value.(*sessionConnectionSet)
	connections.mu.Lock()
	delete(connections.connections, connection)
	empty := len(connections.connections) == 0
	connections.mu.Unlock()
	if empty {
		p.sessionConnections.CompareAndDelete(id, connections)
	}
}

func (p *Proxy) closeActiveConnections() {
	p.activeConnections.Range(func(key, _ any) bool {
		if connection, ok := key.(net.Conn); ok {
			_ = connection.Close()
		}
		return true
	})
}

func normalizeConnectTarget(request *http.Request) (string, error) {
	target := strings.TrimSpace(request.Host)
	if target == "" {
		target = strings.TrimSpace(request.RequestURI)
	}
	if target == "" {
		return "", errors.New("CONNECT target is required")
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = "443"
		if strings.EqualFold(strings.TrimSpace(request.Header.Get(protocol.HeaderTargetScheme)), "http") {
			port = "80"
		}
		target = net.JoinHostPort(host, port)
	}
	if host == "" || port == "" {
		return "", errors.New("CONNECT host and port are required")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", errors.New("CONNECT port is invalid")
	}
	return target, nil
}

func respStatus(response *http.Response) string {
	if response.Status != "" {
		return response.Status
	}
	return fmt.Sprintf("gateway status %d", response.StatusCode)
}

func setIfNotEmpty(headers http.Header, key, value string) {
	if value != "" {
		headers.Set(key, value)
	}
}

var metadataHeaderDenylist = canonicalHeaderSet([]string{
	protocol.HeaderAppID,
	protocol.HeaderTeamID,
	protocol.HeaderProcessPath,
	protocol.HeaderFlowID,
	protocol.HeaderNetworkSessionID,
	protocol.HeaderTerminalID,
	protocol.HeaderTargetScheme,
	protocol.HeaderTrustedBridge,
	protocol.HeaderMode,
	protocol.HeaderSource,
	protocol.HeaderDestination,
	protocol.HeaderOriginalProxy,
	protocol.HeaderTargetHost,
	protocol.HeaderClientUID,
	protocol.HeaderClientPID,
	protocol.HeaderClientName,
	protocol.HeaderProcessStart,
	protocol.HeaderBootID,
	protocol.HeaderExecutableSHA256,
	protocol.HeaderMCPMethod,
	protocol.HeaderMCPTool,
	protocol.HeaderMCPResource,
	protocol.HeaderMCPSessionID,
	protocol.HeaderRAGCollection,
	protocol.HeaderA2ATaskID,
	protocol.HeaderA2ASkill,
	protocol.HeaderModelDeployment,
})

var hopHeaderDenylist = canonicalHeaderSet([]string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
})

func removeMetadataHeaders(headers http.Header) {
	for name := range metadataHeaderDenylist {
		delete(headers, name)
	}
}

func removeHopHeaders(headers http.Header) {
	for name := range hopHeaderDenylist {
		delete(headers, name)
	}
}

// sanitizeLocalOriginHeaders strips all Guard metadata, proxy controls and
// hop-by-hop fields in one pass over the request's actual header map. Calling
// three fixed deny-lists of roughly sixty Header.Del operations normalized
// every name even when the request did not contain it.
func sanitizeLocalOriginHeaders(headers http.Header, preserveUpgrade bool) {
	for name := range headers {
		if _, blocked := proxyHeaderDenylist[name]; blocked {
			delete(headers, name)
			continue
		}
		if _, blocked := metadataHeaderDenylist[name]; blocked {
			delete(headers, name)
			continue
		}
		if _, blocked := hopHeaderDenylist[name]; blocked {
			if preserveUpgrade && (name == "Connection" || name == "Upgrade") {
				continue
			}
			delete(headers, name)
		}
	}
}

type countingReadCloser struct {
	io.ReadCloser
	bytes int64
}

func (reader *countingReadCloser) Read(buffer []byte) (int, error) {
	read, err := reader.ReadCloser.Read(buffer)
	reader.bytes += int64(read)
	return read, err
}

func cloneAssetDetails(details map[string]string) map[string]string {
	if len(details) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(details))
	for key, value := range details {
		cloned[key] = value
	}
	return cloned
}
