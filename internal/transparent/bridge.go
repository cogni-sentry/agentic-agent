package transparent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/flowid"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/streamio"
	"agentic-agent/internal/telemetry"
)

type DestinationResolver interface {
	Resolve(ctx context.Context, source net.Addr) (string, error)
}

// ConnectionDestinationResolver resolves metadata that is only available from
// the accepted socket itself. Linux nftables REDIRECT uses this to recover the
// pre-NAT destination with SO_ORIGINAL_DST.
type ConnectionDestinationResolver interface {
	ResolveConnection(ctx context.Context, connection net.Conn) (string, error)
}

// ConnectionIdentityResolver returns the pre-translation destination and the
// original client source for an accepted transparent connection.
type ConnectionIdentityResolver interface {
	ResolveConnectionIdentity(
		ctx context.Context,
		connection net.Conn,
	) (target string, originalSource string, err error)
}

// TransparentConnectionProcessResolver lets a native process resolver query
// the accepted socket's kernel tuple. On Linux the client socket's remote
// endpoint is the local intercept listener, while destinationEndpoint carries
// the original pre-intercept target and therefore cannot be used as an exact
// inet_diag lookup key.
type TransparentConnectionProcessResolver interface {
	LookupTransparentConnection(
		ctx context.Context,
		sourceEndpoint string,
		interceptEndpoint string,
		originalTarget string,
	) (telemetry.ProcessInfo, error)
}

type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	directRetryBaseDelay       = time.Second
	directRetryMaximumDelay    = 30 * time.Second
	directFailureEntryCapacity = 2048
	resolveFailureThreshold    = 5
	resolveFailureWindow       = 10 * time.Second
)

type BridgeConfig struct {
	GuardSocket         string
	AppID               string
	TeamID              string
	ProcessPath         string
	ClientUID           int
	LocalProxyEndpoints []string
	// IsLocalProxyEndpoint supplies the live set of loopback proxy endpoints.
	// The matcher receives a normalized IPv4 loopback "host:port" value and
	// must be safe for concurrent calls. Static LocalProxyEndpoints remain
	// supported for callers whose proxy topology does not change at runtime.
	IsLocalProxyEndpoint   func(string) bool
	SessionTTL             time.Duration
	Resolver               DestinationResolver
	ProcessResolver        telemetry.ProcessResolver
	PolicyResolver         ProcessPolicyResolver
	PolicyCacheTTL         time.Duration
	PolicyTimeout          time.Duration
	ProcessLookupTimeout   time.Duration
	RevalidateInterval     time.Duration
	BypassOnPolicyError    bool
	BypassProcessPaths     []string
	IsLocalProxyProcess    func(telemetry.ProcessInfo) bool
	IsLocalProxyConnection func(sourceEndpoint string) bool
	SchemeForTarget        func(target string) (string, error)
	DialContext            DialContextFunc
	// DirectDialContext replaces the built-in bypass dialer. Platform
	// integrations use it when the host VPN only permits its own approved
	// networking process, so Guard can preserve the original VPN route instead
	// of bypassing the VPN at the PF layer.
	DirectDialContext   DialContextFunc
	Logf                func(format string, arguments ...any)
	OnNetworkFailure    func(reason string)
	FlowTimeout         time.Duration
	PeekTimeout         time.Duration
	DirectSourcePortMin int
	DirectSourcePortMax int
	CertificateBypass   *CertificateBypass
	// NonAIBypass is an explicit operator allowlist evaluated after bounded
	// protocol/SNI discovery and before TLS termination. Matches bypass the
	// local MITM while retaining the original TLS bytes and origin path.
	NonAIBypass func(telemetry.ProcessInfo, string, int) bool
	// ExternalAccessBlocked applies explicit terminal/platform object and
	// domain blocks before certificate bypass can send a flow directly to the
	// origin. Returning true terminates the client connection without dialing.
	ExternalAccessBlocked func(telemetry.ProcessInfo, string) bool
	Telemetry             *telemetry.Store
}

type Bridge struct {
	config             BridgeConfig
	localProxyMatcher  func(string) bool
	activeMu           sync.Mutex
	active             map[net.Conn]struct{}
	directFailureMu    sync.Mutex
	directFailures     map[string]directFailure
	resolveFailures    resolveFailureGate
	sessions           *bridgeSessionTracker
	policyMu           sync.Mutex
	policies           map[string]processPolicyCache
	revalidateOnce     sync.Once
	revalidateInterval time.Duration
}

type terminalDirectObservation func(requestBytes, responseBytes int64, err error)

type directFailure struct {
	failures int
	retryAt  time.Time
}

type processPolicyCache struct {
	decision ProcessDecision
	expires  time.Time
}

type resolveFailureGate struct {
	mu         sync.Mutex
	count      int
	windowFrom time.Time
}

func (gate *resolveFailureGate) record(now time.Time) bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.windowFrom.IsZero() || now.Sub(gate.windowFrom) > resolveFailureWindow {
		gate.windowFrom = now
		gate.count = 1
		return false
	}
	gate.count++
	if gate.count < resolveFailureThreshold {
		return false
	}
	gate.count = 0
	gate.windowFrom = time.Time{}
	return true
}

func (gate *resolveFailureGate) reset() {
	gate.mu.Lock()
	gate.count = 0
	gate.windowFrom = time.Time{}
	gate.mu.Unlock()
}

func NewBridge(config BridgeConfig) (*Bridge, error) {
	if config.GuardSocket == "" {
		return nil, errors.New("guard socket is required")
	}
	if config.Resolver == nil {
		return nil, errors.New("destination resolver is required")
	}
	if config.SchemeForTarget == nil {
		config.SchemeForTarget = targetScheme
	}
	if config.DialContext == nil {
		config.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	if config.Logf == nil {
		config.Logf = log.Printf
	}
	if config.FlowTimeout <= 0 {
		config.FlowTimeout = 10 * time.Second
	}
	if config.PeekTimeout <= 0 {
		// Protocol detection is a capability probe, not a long handshake wait.
		// Production platform bridges set the same bounded value so opaque
		// protocols are handed back promptly.
		config.PeekTimeout = 150 * time.Millisecond
	}
	if config.PolicyCacheTTL <= 0 {
		config.PolicyCacheTTL = 2 * time.Second
	}
	if config.PolicyTimeout <= 0 {
		config.PolicyTimeout = 750 * time.Millisecond
	}
	if config.ProcessLookupTimeout <= 0 {
		config.ProcessLookupTimeout = 750 * time.Millisecond
	}
	if config.RevalidateInterval <= 0 {
		config.RevalidateInterval = 2 * time.Second
	}
	localProxies, err := normalizeLocalProxyEndpoints(config.LocalProxyEndpoints)
	if err != nil {
		return nil, err
	}
	localProxyMatcher := config.IsLocalProxyEndpoint
	if len(localProxies) > 0 {
		staticLocalProxyMatcher := localProxyMatcher
		localProxyMatcher = func(endpoint string) bool {
			if _, ok := localProxies[endpoint]; ok {
				return true
			}
			return staticLocalProxyMatcher != nil &&
				staticLocalProxyMatcher(endpoint)
		}
	}
	return &Bridge{
		config:             config,
		localProxyMatcher:  localProxyMatcher,
		active:             make(map[net.Conn]struct{}),
		directFailures:     make(map[string]directFailure),
		sessions:           newBridgeSessionTracker(config.SessionTTL),
		policies:           make(map[string]processPolicyCache),
		revalidateInterval: config.RevalidateInterval,
	}, nil
}

func (bridge *Bridge) Serve(ctx context.Context, listener net.Listener) error {
	bridge.startSessionRevalidation(ctx)
	go func() {
		<-ctx.Done()
		_ = listener.Close()
		bridge.closeActive()
	}()

	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept transparent connection: %w", err)
		}
		go bridge.handleConnection(ctx, connection)
	}
}

func (bridge *Bridge) ServeAll(ctx context.Context, listeners []net.Listener) error {
	if len(listeners) == 0 {
		return errors.New("at least one transparent listener is required")
	}
	serveContext, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func(listener net.Listener) {
			results <- bridge.Serve(serveContext, listener)
		}(listener)
	}

	var firstError error
	for range listeners {
		err := <-results
		if err != nil && firstError == nil {
			firstError = err
			cancel()
			for _, listener := range listeners {
				_ = listener.Close()
			}
		}
	}
	return firstError
}

func (bridge *Bridge) handleConnection(ctx context.Context, client net.Conn) {
	defer client.Close()
	bridge.track(client)
	defer bridge.untrack(client)

	lookupContext, cancelLookup := context.WithTimeout(ctx, bridge.config.FlowTimeout)
	var target string
	originalSource := client.RemoteAddr().String()
	var err error
	if resolver, ok := bridge.config.Resolver.(ConnectionIdentityResolver); ok {
		target, originalSource, err = resolver.ResolveConnectionIdentity(
			lookupContext,
			client,
		)
	} else if resolver, ok := bridge.config.Resolver.(ConnectionDestinationResolver); ok {
		target, err = resolver.ResolveConnection(lookupContext, client)
	} else {
		target, err = bridge.config.Resolver.Resolve(lookupContext, client.RemoteAddr())
	}
	cancelLookup()
	if err != nil {
		bridge.config.Logf("transparent bridge: resolve %s: %v", client.RemoteAddr(), err)
		if bridge.resolveFailures.record(time.Now()) && bridge.config.OnNetworkFailure != nil {
			bridge.config.OnNetworkFailure(err.Error())
		}
		return
	}
	// A direct connection to the transparent listener reports the listener
	// itself as SO_ORIGINAL_DST. Forwarding it back to the same listener creates
	// a recursive relay that consumes descriptors and can make policy lookups
	// time out. A connection whose original target is this listener never has a
	// legitimate proxy path, so close it instead of dialing itself.
	if endpointMatchesLocalAddr(target, client.LocalAddr()) {
		bridge.config.Logf(
			"transparent bridge: refusing recursive connection to local intercept listener %s",
			target,
		)
		return
	}
	bridge.resolveFailures.reset()
	originalTarget := target
	clientReader := bufio.NewReaderSize(client, maxTLSRecordSize+5)
	bypassReader := clientReader
	proxyConnect := false
	proxyHTTP := false
	var localProxySuccess []byte
	var localProxy *localProxyRequest
	var originalProxy string
	policyTarget := originalTarget
	policyHost := ""
	if bridge.isLocalProxy(originalTarget) {
		proxyRequest, proxyErr := peekLocalProxyRequest(
			client,
			clientReader,
			bridge.config.PeekTimeout,
		)
		if proxyErr != nil {
			if proxyRequest.socks5Selected {
				bridge.bypassSOCKS5ThroughLocalProxy(
					ctx, client, originalTarget, proxyRequest, "",
				)
				return
			}
			// A local proxy client can connect and then close before sending its
			// request headers. Re-dialing the proxy for an empty connection only
			// amplifies connection churn during application retry storms.
			if proxyRequest.bypassReader.Buffered() == 0 &&
				(errors.Is(proxyErr, io.EOF) || errors.Is(proxyErr, net.ErrClosed)) {
				return
			}
			if errors.Is(proxyErr, errLocalProxyNonHTTP) {
				bridge.bypassDirect(ctx, client, proxyRequest.bypassReader, originalTarget, "")
				return
			}
			bridge.config.Logf(
				"transparent bridge: inspect local proxy request for %s: %v; forwarding unchanged",
				client.RemoteAddr(),
				proxyErr,
			)
			bypassReader = proxyRequest.bypassReader
			bridge.bypassDirect(ctx, client, bypassReader, originalTarget, "")
			return
		}
		if !proxyRequest.connect {
			bridge.bypassDirect(ctx, client, proxyRequest.bypassReader, originalTarget, "")
			return
		}
		if proxyRequest.connect {
			target = proxyRequest.target
			policyTarget = proxyRequest.target
			policyHost = proxyRequest.host
			proxyConnect = true
			bypassReader = proxyRequest.bypassReader
			localProxySuccess = append([]byte(nil), proxyRequest.successReply...)
			proxyRequest.proxyEndpoint = originalTarget
			localProxy = &proxyRequest
			originalProxy = originalTarget
		}
	}
	flowID, err := flowid.New()
	if err != nil {
		bridge.config.Logf("transparent bridge: create flow ID: %v", err)
		return
	}
	sessionTracked := false
	startSession := func() {
		if sessionTracked {
			return
		}
		sessionTracked = true
		bridge.sessions.start(flowID)
		bridge.sessions.add(flowID, client)
	}
	defer func() {
		if sessionTracked {
			bridge.sessions.finish(flowID)
		}
	}()
	process := telemetry.ProcessInfo{}
	if bridge.config.ProcessResolver != nil {
		processContext, cancelProcess := context.WithTimeout(ctx, bridge.config.ProcessLookupTimeout)
		sourceEndpoint := originalSource
		if connectionResolver, ok := bridge.config.ProcessResolver.(TransparentConnectionProcessResolver); ok {
			process, err = connectionResolver.LookupTransparentConnection(
				processContext,
				sourceEndpoint,
				client.LocalAddr().String(),
				originalTarget,
			)
		} else if connectionResolver, ok := bridge.config.ProcessResolver.(telemetry.ConnectionProcessResolver); ok {
			process, err = connectionResolver.LookupConnection(
				processContext,
				sourceEndpoint,
				originalTarget,
			)
		} else {
			process, err = bridge.config.ProcessResolver.Lookup(processContext, sourceEndpoint)
		}
		cancelProcess()
		if err != nil {
			bridge.config.Logf(
				"transparent bridge: resolve process for %s: %v; forwarding to guard without PID",
				client.RemoteAddr(),
				err,
			)
		}
	}
	scopeKey := processCacheKey(process)
	localProxyConnection := bridge.config.IsLocalProxyProcess != nil &&
		bridge.config.IsLocalProxyProcess(process)
	if !localProxyConnection && bridge.config.IsLocalProxyConnection != nil {
		localProxyConnection = bridge.config.IsLocalProxyConnection(client.RemoteAddr().String())
	}
	if localProxyConnection {
		// The terminal proxy's own upstream socket has been captured after the
		// application side was already redirected to Guard. Re-entering that
		// same proxy through the relay creates a proxy/Guard loop, so only the
		// dynamically identified local-proxy process is allowed to dial direct.
		// The application-side connection that entered the local proxy is
		// already represented by its own Flow. Recording this egress socket as
		// a second business session doubled flow counts and SQLite writes for
		// every proxied connection without adding an independently useful
		// application event, so keep connection tracking local only.
		bridge.config.Logf(
			"transparent bridge: local proxy upstream direct egress pid=%d exe=%q for %s",
			process.PID,
			process.Executable,
			originalTarget,
		)
		bridge.bypassDirectWithTimeoutObserved(
			ctx,
			client,
			bypassReader,
			originalTarget,
			"",
			bridge.config.FlowTimeout,
			nil,
		)
		return
	}
	if bridge.isBypassProcess(process) {
		bridge.config.Logf(
			"transparent bridge: guard process bypass %s for %s",
			originalTarget,
			process.Executable,
		)
		bridge.bypassProxyRequest(ctx, client, bypassReader, originalTarget, localProxy, "")
		return
	}
	scheme, err := bridge.config.SchemeForTarget(target)
	if err != nil {
		bridge.config.Logf("transparent bridge: %v", err)
		return
	}
	tlsWithoutSNI := false
	opaqueTCP := false
	terminalProtocol := "raw_tcp"
	if !proxyConnect {
		var protocolName, protocolHost string
		clientReader, protocolName, protocolHost = peekRawEndpointProtocol(
			client,
			clientReader,
			bridge.config.PeekTimeout,
		)
		bypassReader = clientReader
		if protocolName == "connect" {
			// Enterprise and VPN HTTP proxies can live on non-loopback addresses
			// and be supplied only through a process environment. The single
			// protocol probe above recognized their CONNECT method without a
			// second wire wait; parse the already-buffered headers so Guard can
			// inspect the inner tunnel while preserving the original proxy egress.
			proxyRequest, proxyErr := peekLocalProxyRequest(
				client,
				clientReader,
				bridge.config.PeekTimeout,
			)
			if proxyErr != nil || !proxyRequest.connect {
				bridge.config.Logf(
					"transparent bridge: inspect upstream proxy CONNECT for %s: %v; forwarding unchanged",
					client.RemoteAddr(),
					proxyErr,
				)
				bridge.bypassDirect(
					ctx,
					client,
					proxyRequest.bypassReader,
					originalTarget,
					"",
				)
				return
			}
			target = proxyRequest.target
			policyTarget = proxyRequest.target
			policyHost = proxyRequest.host
			proxyConnect = true
			clientReader = proxyRequest.liveReader
			bypassReader = proxyRequest.bypassReader
			localProxySuccess = append([]byte(nil), proxyRequest.successReply...)
			proxyRequest.proxyEndpoint = originalTarget
			localProxy = &proxyRequest
			originalProxy = originalTarget
			scheme, err = bridge.config.SchemeForTarget(target)
			if err != nil {
				bridge.config.Logf("transparent bridge: %v", err)
				return
			}
		}
		if !proxyConnect && protocolName == "http" {
			// HTTP proxies send origin requests in absolute-URI form. Inspect
			// the already-buffered header so Guard can classify the request and
			// then re-issue it through the same original proxy. The second read
			// is entirely from the buffered probe result, not another wire wait.
			proxyRequest, proxyErr := peekLocalProxyRequest(
				client,
				clientReader,
				bridge.config.PeekTimeout,
			)
			if proxyErr != nil {
				bridge.config.Logf(
					"transparent bridge: inspect upstream proxy HTTP request for %s: %v; forwarding unchanged",
					client.RemoteAddr(),
					proxyErr,
				)
				bridge.bypassDirect(
					ctx,
					client,
					proxyRequest.bypassReader,
					originalTarget,
					"",
				)
				return
			}
			if proxyRequest.proxyHTTP {
				target = proxyRequest.target
				policyTarget = proxyRequest.target
				policyHost = proxyRequest.host
				// An absolute-URI proxy request is already complete. Replay it
				// after Guard's internal CONNECT handshake to its plain-HTTP
				// inspector; unlike CONNECT, no inner payload follows it.
				clientReader = proxyRequest.bypassReader
				bypassReader = proxyRequest.bypassReader
				originalProxy = originalTarget
				proxyRequest.proxyEndpoint = originalTarget
				localProxy = &proxyRequest
				proxyHTTP = true
				scheme = proxyRequest.scheme
			} else {
				// inspect consumed the header from probedReader. Restore it from
				// the replayable buffer for normal origin HTTP and for Guard to
				// consume after its CONNECT handshake.
				clientReader = proxyRequest.bypassReader
				bypassReader = proxyRequest.bypassReader
			}
		}
		if !proxyConnect {
			_, targetPort, splitErr := net.SplitHostPort(target)
			switch {
			case proxyHTTP:
			case protocolName == "tls" && splitErr == nil && protocolHost != "":
				scheme = "https"
				target = net.JoinHostPort(protocolHost, targetPort)
				policyHost = protocolHost
			case protocolName == "http" && splitErr == nil && protocolHost != "":
				scheme = "http"
				policyHost = protocolHost
			default:
				// Every non-exempt TCP connection is admitted to this bounded
				// probe. Protocols that cannot be MITM-inspected go straight to
				// the native origin path without a second Guard hop.
				tlsWithoutSNI = protocolName == "tls"
				if tlsWithoutSNI {
					terminalProtocol = "tls"
				}
				opaqueTCP = true
				bridge.config.Logf(
					"transparent bridge: no MITM protocol context for %s; returning directly to origin",
					originalTarget,
				)
			}
		}
	}
	if tlsWithoutSNI {
		scopeKey = sessionScopeKey(process, policyHost, policyTarget)
		startSession()
		bridge.configureSession(
			flowID,
			scopeKey,
			bridgeRouteDirect,
			process,
			policyHost,
			policyTarget,
		)
		bridge.bypassObservedDirect(
			ctx,
			client,
			bypassReader,
			originalTarget,
			flowID,
			bridge.config.FlowTimeout,
			process,
			policyHost,
			terminalProtocol,
			"TLS 连接缺少 SNI，无法取得可信明文；已沿原网络路径直接回源，内容未纳入 AI 审查",
		)
		return
	}
	scopeKey = sessionScopeKey(process, policyHost, policyTarget)
	if bridge.config.PolicyResolver != nil {
		decision, policyErr := bridge.processDecision(ctx, process, policyHost, policyTarget)
		if policyErr != nil {
			if bridge.config.BypassOnPolicyError {
				bridge.config.Logf("transparent bridge: policy unavailable for %s: %v; bypassing directly", client.RemoteAddr(), policyErr)
				startSession()
				bridge.configureSession(flowID, scopeKey, bridgeRouteDirect, process, policyHost, policyTarget)
				if opaqueTCP {
					bridge.bypassObservedDirect(
						ctx,
						client,
						bypassReader,
						originalTarget,
						flowID,
						bridge.config.FlowTimeout,
						process,
						policyHost,
						terminalProtocol,
						"保护策略暂时不可用，且协议无法检查；已立即直接回源，内容未纳入 AI 审查",
					)
				} else {
					observation := bridge.beginDirectObservation(
						flowID,
						client,
						originalTarget,
						policyHost,
						process,
						terminalProtocol,
						"保护策略暂时不可用；未检查内容，连接已沿原网络路径直接回源",
					)
					bridge.bypassProxyRequestObserved(
						ctx,
						client,
						bypassReader,
						originalTarget,
						localProxy,
						flowID,
						observation,
					)
				}
				return
			}
			bridge.config.Logf("transparent bridge: policy unavailable for %s: %v; failing closed", client.RemoteAddr(), policyErr)
			return
		}
		if decision.ManagementPlane {
			if proxyConnect {
				bridge.connectDirectAfterProxyCONNECT(
					ctx,
					client,
					clientReader,
					policyTarget,
					localProxySuccess,
				)
			} else {
				bridge.bypassDirect(ctx, client, bypassReader, originalTarget, "")
			}
			return
		}
		if decision.Block {
			startSession()
			bridge.configureSession(flowID, scopeKey, bridgeRouteBlocked, process, policyHost, policyTarget)
			return
		}
		if bridge.config.ExternalAccessBlocked != nil &&
			bridge.config.ExternalAccessBlocked(process, policyHost) {
			startSession()
			bridge.configureSession(flowID, scopeKey, bridgeRouteBlocked, process, policyHost, policyTarget)
			return
		}
		if !decision.ProxyEnabled {
			startSession()
			bridge.configureSession(flowID, scopeKey, bridgeRouteDirect, process, policyHost, policyTarget)
			directProtocol := terminalProtocol
			if !opaqueTCP {
				switch scheme {
				case "https":
					directProtocol = "tls"
				case "http":
					directProtocol = "http"
				}
			}
			reason := "该连接按策略直接回源；未检查内容"
			if decision.Managed {
				reason = "应用保护已暂停；未检查内容，连接已沿原网络路径直接回源"
			}
			observation := bridge.beginDirectObservation(
				flowID,
				client,
				originalTarget,
				policyHost,
				process,
				directProtocol,
				reason,
			)
			bridge.bypassProxyRequestObserved(
				ctx,
				client,
				bypassReader,
				originalTarget,
				localProxy,
				flowID,
				observation,
			)
			return
		}
	}
	if opaqueTCP {
		startSession()
		bridge.configureSession(
			flowID,
			scopeKey,
			bridgeRouteDirect,
			process,
			policyHost,
			policyTarget,
		)
		bridge.bypassObservedDirect(
			ctx,
			client,
			bypassReader,
			originalTarget,
			flowID,
			bridge.config.FlowTimeout,
			process,
			policyHost,
			terminalProtocol,
			"协议无法识别或未取得明文；已立即直接回源，内容未纳入 AI 审查",
		)
		return
	}
	if bridge.config.NonAIBypass != nil {
		_, portValue, splitErr := net.SplitHostPort(policyTarget)
		port, portErr := strconv.Atoi(portValue)
		if splitErr == nil && portErr == nil &&
			bridge.config.NonAIBypass(process, policyHost, port) {
			startSession()
			bridge.configureSession(
				flowID, scopeKey, bridgeRouteDirect, process, policyHost, policyTarget,
			)
			protocolName := "tls"
			if scheme == "http" {
				protocolName = "http"
			}
			finishObservation := bridge.beginDirectObservationMode(
				flowID,
				client,
				originalTarget,
				policyHost,
				process,
				"non_ai_whitelist",
				protocolName,
				"命中显式非 AI 白名单；连接保留原始 TLS/网络路径，未执行本地 MITM",
			)
			bridge.bypassProxyRequestObserved(
				ctx,
				client,
				clientReader,
				originalTarget,
				localProxy,
				flowID,
				finishObservation,
			)
			return
		}
	}
	if bridge.config.CertificateBypass != nil &&
		bridge.config.CertificateBypass.BypassBeforeInspection(
			process,
			policyHost,
			2*time.Second,
		) {
		bridge.config.Logf(
			"transparent bridge: certificate rejection bypass for host=%q process=%q",
			policyHost,
			process.Executable,
		)
		startSession()
		bridge.configureSession(flowID, scopeKey, bridgeRouteDirect, process, policyHost, policyTarget)
		if bridge.config.CertificateBypass.ShouldRetainSession(process, policyHost) {
			bridge.sessions.retain(flowID)
		}
		finishObservation := bridge.beginDirectObservation(
			flowID,
			client,
			originalTarget,
			policyHost,
			process,
			"tls",
			"应用拒绝本地 MITM 证书；TLS 内容不可检查，连接已沿原网络路径直接回源",
		)
		bridge.bypassProxyRequestObserved(
			ctx,
			client,
			clientReader,
			target,
			localProxy,
			flowID,
			finishObservation,
		)
		return
	}
	startSession()
	managedScope := scopeKey
	if bridge.config.PolicyResolver == nil {
		managedScope = ""
	}
	bridge.configureSession(flowID, managedScope, bridgeRouteGateway, process, policyHost, policyTarget)

	dialContext, cancelDial := context.WithTimeout(ctx, bridge.config.FlowTimeout)
	guardConnection, err := bridge.config.DialContext(dialContext, "unix", bridge.config.GuardSocket)
	cancelDial()
	if err != nil {
		bridge.config.Logf("transparent bridge: connect guard socket: %v", err)
		bridge.fallbackDirect(
			ctx, client, bypassReader, originalTarget, flowID, scopeKey,
			process, policyHost, err, localProxy,
		)
		return
	}
	defer guardConnection.Close()
	bridge.track(guardConnection)
	defer bridge.untrack(guardConnection)
	bridge.sessions.add(flowID, guardConnection)
	request := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Host: target},
		Host:       target,
		Header:     make(http.Header),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	request.Header.Set(protocol.HeaderMode, "pf_uid")
	request.Header.Set(protocol.HeaderSource, client.RemoteAddr().String())
	request.Header.Set(protocol.HeaderDestination, policyTarget)
	request.Header.Set(protocol.HeaderOriginalDestination, originalTarget)
	setHeader(request.Header, protocol.HeaderOriginalProxy, originalProxy)
	setHeader(request.Header, protocol.HeaderTargetHost, policyHost)
	if bridge.config.ClientUID > 0 {
		request.Header.Set(protocol.HeaderClientUID, strconv.Itoa(bridge.config.ClientUID))
	}
	if process.PID > 0 {
		request.Header.Set(protocol.HeaderClientPID, strconv.Itoa(process.PID))
	}
	setHeader(request.Header, protocol.HeaderClientName, process.Name)
	request.Header.Set(protocol.HeaderTargetScheme, scheme)
	request.Header.Set(protocol.HeaderFlowID, flowID)
	appIdentity := applicationIdentity(process)
	setHeader(request.Header, protocol.HeaderClientName, appIdentity.Name)
	setHeader(request.Header, protocol.HeaderAppID, appIdentity.AppID)
	setHeader(request.Header, protocol.HeaderTeamID, appIdentity.TeamID)
	if process.Executable == "" {
		setHeader(request.Header, protocol.HeaderAppID, bridge.config.AppID)
		setHeader(request.Header, protocol.HeaderTeamID, bridge.config.TeamID)
	}
	processPath := bridge.config.ProcessPath
	if appIdentity.Executable != "" {
		processPath = appIdentity.Executable
	}
	setHeader(request.Header, protocol.HeaderProcessPath, processPath)
	if err := request.Write(guardConnection); err != nil {
		bridge.config.Logf("transparent bridge: write guard CONNECT: %v", err)
		bridge.fallbackDirect(
			ctx, client, bypassReader, originalTarget, flowID, scopeKey,
			process, policyHost, err, localProxy,
		)
		return
	}

	guardReader := bufio.NewReader(guardConnection)
	response, err := http.ReadResponse(guardReader, request)
	if err != nil {
		bridge.config.Logf("transparent bridge: read guard CONNECT response: %v", err)
		bridge.fallbackDirect(
			ctx, client, bypassReader, originalTarget, flowID, scopeKey,
			process, policyHost, err, localProxy,
		)
		return
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		bridge.config.Logf("transparent bridge: guard rejected %s with %s", target, response.Status)
		if response.StatusCode >= http.StatusInternalServerError {
			bridge.fallbackDirect(
				ctx,
				client,
				bypassReader,
				originalTarget,
				flowID,
				scopeKey,
				process,
				policyHost,
				fmt.Errorf("guard CONNECT returned %s", response.Status),
				localProxy,
			)
		}
		return
	}
	if proxyConnect {
		if _, err := client.Write(localProxySuccess); err != nil {
			bridge.config.Logf("transparent bridge: acknowledge local proxy request: %v", err)
			return
		}
		bridge.config.Logf(
			"transparent bridge: local proxy request accepted target=%q",
			target,
		)
	}
	clientBuffered := streamio.NewBufferedConn(client, clientReader)
	guardBuffered := streamio.NewBufferedConn(guardConnection, guardReader)
	_, _ = streamio.Relay(clientBuffered, guardBuffered)
}

// connectDirectAfterProxyCONNECT completes a browser CONNECT that arrived via
// a local HTTP proxy without sending it back through that proxy. Management
// endpoints must never depend on the configured data-plane/VPN proxy.
func (bridge *Bridge) connectDirectAfterProxyCONNECT(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	successReply []byte,
) {
	bridge.connectDirectAfterProxyCONNECTObserved(
		ctx, client, clientReader, target, successReply, nil,
	)
}

func (bridge *Bridge) connectDirectAfterProxyCONNECTObserved(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	successReply []byte,
	observation terminalDirectObservation,
) {
	dialContext, cancel := context.WithTimeout(ctx, bridge.config.FlowTimeout)
	targetConnection, err := bridge.dialDirect(dialContext, target)
	cancel()
	if err != nil {
		bridge.config.Logf("transparent bridge: direct management dial %s: %v", target, err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	defer targetConnection.Close()
	if _, err := client.Write(successReply); err != nil {
		bridge.config.Logf("transparent bridge: acknowledge direct management proxy request: %v", err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	clientBuffered := streamio.NewBufferedConn(client, clientReader)
	requestBytes, responseBytes := streamio.Relay(clientBuffered, targetConnection)
	if observation != nil {
		observation(requestBytes, responseBytes, nil)
	}
}

func (bridge *Bridge) fallbackDirect(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	flowID string,
	scopeKey string,
	process telemetry.ProcessInfo,
	policyHost string,
	reason error,
	localProxy *localProxyRequest,
) {
	bridge.config.Logf("transparent bridge: guard unavailable for %s: %v; circuit broken to direct", target, reason)
	bridge.configureSession(flowID, scopeKey, bridgeRouteDirect, process, policyHost, target)
	observation := bridge.beginDirectObservation(
		flowID,
		client,
		target,
		policyHost,
		process,
		"tcp",
		"Guard 保护策略或审计通道暂时不可用；连接已切换为原网络路径直接回源，内容未纳入 AI 审查",
	)
	bridge.bypassProxyRequestObserved(
		ctx,
		client,
		clientReader,
		target,
		localProxy,
		flowID,
		observation,
	)
}

func (bridge *Bridge) bypassProxyRequest(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	localProxy *localProxyRequest,
	sessionID string,
) {
	bridge.bypassProxyRequestObserved(
		ctx, client, clientReader, target, localProxy, sessionID, nil,
	)
}

func (bridge *Bridge) bypassProxyRequestObserved(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	localProxy *localProxyRequest,
	sessionID string,
	observation terminalDirectObservation,
) {
	if localProxy != nil && localProxy.socks5Selected {
		bridge.bypassSOCKS5ThroughLocalProxyObserved(
			ctx, client, target, *localProxy, sessionID, observation,
		)
		return
	}
	if localProxy != nil && (localProxy.connect || localProxy.proxyHTTP) {
		bridge.bypassHTTPProxyRequestObserved(
			ctx, client, clientReader, localProxy, sessionID, observation,
		)
		return
	}
	bridge.bypassDirectWithTimeoutObserved(
		ctx,
		client,
		clientReader,
		target,
		sessionID,
		bridge.config.FlowTimeout,
		observation,
	)
}

// bypassHTTPProxyRequestObserved replays an intercepted HTTP proxy request
// through the same local proxy that supplied it. This is required after a
// certificate-pinning rejection on networks where only that proxy has a
// working route to the origin; dialing the origin directly would silently
// discard the user's original egress path.
func (bridge *Bridge) bypassHTTPProxyRequestObserved(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	request *localProxyRequest,
	sessionID string,
	observation terminalDirectObservation,
) {
	if request == nil || strings.TrimSpace(request.proxyEndpoint) == "" {
		if observation != nil {
			observation(0, 0, errors.New("HTTP proxy fallback endpoint is unavailable"))
		}
		return
	}
	dialContext, cancel := context.WithTimeout(ctx, bridge.config.FlowTimeout)
	proxyConnection, err := bridge.dialDirect(dialContext, request.proxyEndpoint)
	cancel()
	if err != nil {
		bridge.recordDirectFailure(request.proxyEndpoint)
		bridge.config.Logf(
			"transparent bridge: HTTP proxy fallback dial %s: %v",
			request.proxyEndpoint,
			err,
		)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	bridge.clearDirectFailure(request.proxyEndpoint)
	defer proxyConnection.Close()
	bridge.track(proxyConnection)
	defer bridge.untrack(proxyConnection)
	bridge.sessions.add(sessionID, proxyConnection)

	proxyReader := bufio.NewReader(proxyConnection)
	relayReader := clientReader
	if request.connect {
		// The original CONNECT header was consumed while preserving the live
		// reader. Replay that header to the proxy, then relay only the tunnel
		// payload; using bypassReader here would send a second CONNECT header
		// into the established tunnel.
		relayReader = request.liveReader
		if len(request.requestBytes) == 0 {
			if observation != nil {
				observation(0, 0, errors.New("HTTP CONNECT fallback request is incomplete"))
			}
			return
		}
		if _, err := proxyConnection.Write(request.requestBytes); err != nil {
			bridge.config.Logf("transparent bridge: HTTP proxy fallback CONNECT: %v", err)
			if observation != nil {
				observation(0, 0, err)
			}
			return
		}
		response, err := http.ReadResponse(
			proxyReader,
			&http.Request{Method: http.MethodConnect},
		)
		if err != nil {
			bridge.config.Logf("transparent bridge: read HTTP proxy fallback CONNECT response: %v", err)
			if observation != nil {
				observation(0, 0, err)
			}
			return
		}
		if response.StatusCode != http.StatusOK {
			_ = response.Body.Close()
			err := fmt.Errorf("HTTP proxy fallback CONNECT returned %s", response.Status)
			bridge.config.Logf("transparent bridge: %v", err)
			if observation != nil {
				observation(0, 0, err)
			}
			return
		}
		if _, err := client.Write(request.successReply); err != nil {
			bridge.config.Logf("transparent bridge: acknowledge HTTP proxy fallback: %v", err)
			if observation != nil {
				observation(0, 0, err)
			}
			return
		}
		proxyConnection = streamio.NewBufferedConn(proxyConnection, proxyReader)
	} else if request.proxyHTTP {
		// Plain HTTP proxy requests need their absolute-URI header replayed as
		// part of the request stream.
		relayReader = request.bypassReader
	}

	clientBuffered := streamio.NewBufferedConn(client, relayReader)
	requestBytes, responseBytes := streamio.Relay(clientBuffered, proxyConnection)
	if observation != nil {
		observation(requestBytes, responseBytes, nil)
	}
}

// bypassSOCKS5ThroughLocalProxy returns an intercepted no-auth SOCKS5
// connection to the original local proxy. Guard already told the client that
// no-auth was selected, so the replacement upstream performs the greeting
// exchange itself and only then forwards the buffered CONNECT request.
func (bridge *Bridge) bypassSOCKS5ThroughLocalProxy(
	ctx context.Context,
	client net.Conn,
	proxyTarget string,
	request localProxyRequest,
	sessionID string,
) {
	bridge.bypassSOCKS5ThroughLocalProxyObserved(
		ctx, client, proxyTarget, request, sessionID, nil,
	)
}

func (bridge *Bridge) bypassSOCKS5ThroughLocalProxyObserved(
	ctx context.Context,
	client net.Conn,
	proxyTarget string,
	request localProxyRequest,
	sessionID string,
	observation terminalDirectObservation,
) {
	if request.liveReader == nil ||
		len(request.socks5Greeting) == 0 {
		if observation != nil {
			observation(0, 0, errors.New("SOCKS5 fallback request is incomplete"))
		}
		return
	}
	dialContext, cancel := context.WithTimeout(ctx, bridge.config.FlowTimeout)
	proxyConnection, err := bridge.dialDirect(dialContext, proxyTarget)
	cancel()
	if err != nil {
		bridge.recordDirectFailure(proxyTarget)
		bridge.config.Logf("transparent bridge: SOCKS5 fallback dial %s: %v", proxyTarget, err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	bridge.clearDirectFailure(proxyTarget)
	defer proxyConnection.Close()
	bridge.track(proxyConnection)
	defer bridge.untrack(proxyConnection)
	bridge.sessions.add(sessionID, proxyConnection)
	if _, err := proxyConnection.Write(request.socks5Greeting); err != nil {
		bridge.config.Logf("transparent bridge: SOCKS5 fallback greeting: %v", err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	methodReply := make([]byte, len(socks5MethodNoAuth))
	_, methodErr := io.ReadFull(proxyConnection, methodReply)
	if methodErr != nil ||
		!bytes.Equal(methodReply, socks5MethodNoAuth) {
		if methodErr == nil {
			methodErr = errors.New("SOCKS5 fallback proxy rejected no-auth method")
		}
		bridge.config.Logf(
			"transparent bridge: SOCKS5 fallback method rejected reply=%v error=%v",
			methodReply,
			methodErr,
		)
		if observation != nil {
			observation(0, 0, methodErr)
		}
		return
	}
	if _, err := proxyConnection.Write(request.socks5Request); err != nil {
		bridge.config.Logf("transparent bridge: SOCKS5 fallback CONNECT request: %v", err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	clientBuffered := streamio.NewBufferedConn(client, request.liveReader)
	requestBytes, responseBytes := streamio.Relay(clientBuffered, proxyConnection)
	if observation != nil {
		observation(requestBytes, responseBytes, nil)
	}
}

func (bridge *Bridge) configureSession(
	id string,
	scopeKey string,
	route string,
	process telemetry.ProcessInfo,
	host string,
	target string,
) {
	bridge.sessions.setScope(id, scopeKey, route)
	bridge.sessions.setContext(id, process, host, target)
}

func (bridge *Bridge) startSessionRevalidation(ctx context.Context) {
	if bridge == nil || bridge.config.PolicyResolver == nil {
		return
	}
	statusResolver, ok := bridge.config.PolicyResolver.(GuardStatusResolver)
	if !ok {
		return
	}
	bridge.revalidateOnce.Do(func() {
		go bridge.runSessionRevalidation(ctx, statusResolver)
	})
}

func (bridge *Bridge) runSessionRevalidation(
	ctx context.Context,
	statusResolver GuardStatusResolver,
) {
	ticker := time.NewTicker(bridge.revalidateInterval)
	defer ticker.Stop()
	lastError := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		statusContext, cancel := context.WithTimeout(ctx, bridge.config.PolicyTimeout)
		status, err := statusResolver.Status(statusContext)
		cancel()
		if err != nil {
			message := err.Error()
			if message != lastError {
				bridge.config.Logf("transparent bridge: revalidate session routes: %v", err)
				lastError = message
			}
			continue
		}
		if lastError != "" {
			bridge.config.Logf("transparent bridge: session route revalidation recovered")
			lastError = ""
		}
		if !status.TrafficEnabled {
			bridge.closeManagedSessions("guard traffic is paused")
			continue
		}
		if !status.Ready {
			continue
		}
		bridge.revalidateSessionRoutes(ctx)
	}
}

func (bridge *Bridge) revalidateSessionRoutes(ctx context.Context) {
	type sessionGroup struct {
		process  telemetry.ProcessInfo
		host     string
		target   string
		sessions []bridgeSessionSnapshot
	}
	groups := make(map[string]*sessionGroup)
	for _, session := range bridge.sessions.revalidationSnapshot() {
		key := session.policyKey
		if key == "" {
			key = processCacheKey(session.process) + "\x00" + session.host + "\x00" + session.target
		}
		group := groups[key]
		if group == nil {
			group = &sessionGroup{process: session.process, host: session.host, target: session.target}
			groups[key] = group
		}
		group.sessions = append(group.sessions, session)
	}
	for _, group := range groups {
		_, err := bridge.refreshProcessDecision(ctx, group.process, group.host, group.target)
		if err != nil {
			continue
		}
		// Refresh only the decision cache used by new connections. Existing
		// HTTP/1.1 keep-alive, HTTP/2 and WebSocket sessions keep their
		// established route; tearing them down to apply a learned route is a
		// business-visible outage and can leave pages stuck in a loading state.
	}
}

func (bridge *Bridge) closeManagedSessions(reason string) {
	for _, session := range bridge.sessions.revalidationSnapshot() {
		if bridge.sessions.close(session.id) {
			bridge.config.Logf(
				"transparent bridge: closed managed %s session %s for %s: %s",
				session.route,
				session.id,
				session.host,
				reason,
			)
		}
	}
}

func (bridge *Bridge) refreshProcessDecision(
	ctx context.Context,
	process telemetry.ProcessInfo,
	host string,
	target string,
) (ProcessDecision, error) {
	cacheKey := processCacheKey(process) + "\x00" + host + "\x00" + target
	bridge.policyMu.Lock()
	delete(bridge.policies, cacheKey)
	bridge.policyMu.Unlock()
	return bridge.processDecision(ctx, process, host, target)
}

// sessionScopeKey separates sessions by domain as well as by application.
// A single Codex or Chromium app can use different routes concurrently, so an
// app-wide scope would tear down an active stream when a sibling domain opened
// a connection with the opposite policy.
func sessionScopeKey(process telemetry.ProcessInfo, policyHost, target string) string {
	scope := processCacheKey(process)
	if process.UID > 0 {
		scope += "\x00uid=" + strconv.Itoa(process.UID)
	}
	host := normalizeScopeHost(policyHost)
	if host == "" {
		host = normalizeScopeHost(target)
	}
	if host == "" {
		return scope
	}
	return scope + "\x00" + host
}

func normalizeScopeHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.Trim(value, "[]"), ".")
}

func (bridge *Bridge) isBypassProcess(process telemetry.ProcessInfo) bool {
	if process.Executable == "" {
		return false
	}
	for _, allowed := range bridge.config.BypassProcessPaths {
		if allowed != "" && process.Executable == allowed {
			return true
		}
	}
	return false
}

func (bridge *Bridge) processDecision(ctx context.Context, process telemetry.ProcessInfo, host, target string) (ProcessDecision, error) {
	cacheKey := processCacheKey(process) + "\x00" + host + "\x00" + target
	bridge.policyMu.Lock()
	if cached, ok := bridge.policies[cacheKey]; ok && time.Now().Before(cached.expires) {
		bridge.policyMu.Unlock()
		return cached.decision, nil
	}
	bridge.policyMu.Unlock()

	decisionContext, cancel := context.WithTimeout(ctx, bridge.config.PolicyTimeout)
	decision, err := bridge.config.PolicyResolver.Decide(decisionContext, process, host, target)
	cancel()
	if err != nil {
		return ProcessDecision{}, err
	}
	bridge.policyMu.Lock()
	bridge.policies[cacheKey] = processPolicyCache{
		decision: decision,
		expires:  time.Now().Add(bridge.config.PolicyCacheTTL),
	}
	bridge.policyMu.Unlock()
	return decision, nil
}

func (bridge *Bridge) bypassDirect(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	sessionID string,
) {
	bridge.bypassDirectWithTimeout(
		ctx, client, clientReader, target, sessionID, bridge.config.FlowTimeout,
	)
}

func (bridge *Bridge) bypassObservedDirect(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	sessionID string,
	timeout time.Duration,
	process telemetry.ProcessInfo,
	host string,
	protocolName string,
	reason string,
) {
	observation := bridge.beginDirectObservation(
		sessionID,
		client,
		target,
		host,
		process,
		protocolName,
		reason,
	)
	bridge.bypassDirectWithTimeoutObserved(
		ctx,
		client,
		clientReader,
		target,
		sessionID,
		timeout,
		observation,
	)
}

func (bridge *Bridge) beginDirectObservation(
	flowID string,
	client net.Conn,
	destination string,
	host string,
	process telemetry.ProcessInfo,
	protocolName string,
	reason string,
) terminalDirectObservation {
	return bridge.beginDirectObservationMode(
		flowID, client, destination, host, process, "pf_uid", protocolName, reason,
	)
}

func (bridge *Bridge) beginDirectObservationMode(
	flowID string,
	client net.Conn,
	destination string,
	host string,
	process telemetry.ProcessInfo,
	mode string,
	protocolName string,
	reason string,
) terminalDirectObservation {
	store := bridge.config.Telemetry
	if store == nil || strings.TrimSpace(flowID) == "" {
		return nil
	}
	process = applicationIdentity(process)
	if strings.TrimSpace(protocolName) == "" {
		protocolName = "tcp"
	}
	if strings.TrimSpace(mode) == "" {
		mode = "pf_uid"
	}
	if strings.TrimSpace(host) == "" {
		host = destination
	}
	store.BeginWithOptions(flowID, telemetry.BeginOptions{
		ID:            flowID,
		Mode:          mode,
		Route:         "direct",
		Protocol:      protocolName,
		Source:        client.RemoteAddr().String(),
		Destination:   destination,
		GuardEndpoint: client.LocalAddr().String(),
		Process:       process,
		Host:          host,
	})
	store.SetClassification(
		flowID,
		"non_ai",
		"confirmed",
		reason,
		[]string{"plaintext=unavailable", "content_inspection=not_applied"},
		"local_direct",
	)
	return func(requestBytes, responseBytes int64, err error) {
		state := "closed"
		errorText := ""
		if err != nil {
			state = "error"
			errorText = err.Error()
		}
		store.End(flowID, telemetry.EndOptions{
			State:         state,
			Route:         "direct",
			RequestBytes:  requestBytes,
			ResponseBytes: responseBytes,
			Error:         errorText,
		})
	}
}

func (bridge *Bridge) bypassDirectWithTimeout(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	sessionID string,
	timeout time.Duration,
) {
	bridge.bypassDirectWithTimeoutObserved(
		ctx, client, clientReader, target, sessionID, timeout, nil,
	)
}

func (bridge *Bridge) bypassDirectWithTimeoutObserved(
	ctx context.Context,
	client net.Conn,
	clientReader *bufio.Reader,
	target string,
	sessionID string,
	timeout time.Duration,
	observation terminalDirectObservation,
) {
	// A failure in the audited Gateway path is precisely when direct connectivity
	// must remain available. Never suppress the fallback dial: doing so converts
	// transient remote failures into dropped client sockets and can make a whole
	// terminal appear offline until the network stack is restarted.
	dialContext, cancel := context.WithTimeout(ctx, timeout)
	targetConnection, err := bridge.dialDirect(dialContext, target)
	cancel()
	if err != nil {
		bridge.recordDirectFailure(target)
		bridge.config.Logf("transparent bridge: direct bypass dial %s: %v", target, err)
		if observation != nil {
			observation(0, 0, err)
		}
		return
	}
	bridge.clearDirectFailure(target)
	defer targetConnection.Close()
	bridge.track(targetConnection)
	defer bridge.untrack(targetConnection)
	if sessionID != "" {
		bridge.sessions.add(sessionID, targetConnection)
	}
	clientBuffered := streamio.NewBufferedConn(client, clientReader)
	requestBytes, responseBytes := streamio.Relay(clientBuffered, targetConnection)
	if observation != nil {
		observation(requestBytes, responseBytes, nil)
	}
}

func (bridge *Bridge) dialDirect(ctx context.Context, target string) (net.Conn, error) {
	if bridge.config.DirectDialContext != nil {
		return bridge.config.DirectDialContext(ctx, "tcp", target)
	}
	minimum := bridge.config.DirectSourcePortMin
	maximum := bridge.config.DirectSourcePortMax
	if minimum <= 0 || maximum < minimum || maximum > 65535 {
		return bridge.config.DialContext(ctx, "tcp", target)
	}
	var lastErr error
	for attempt := 0; attempt < 64; attempt++ {
		port := protocol.NextSourcePortInRange(minimum, maximum)
		dialer := &net.Dialer{
			Timeout:   bridge.config.FlowTimeout,
			LocalAddr: &net.TCPAddr{Port: port},
		}
		connection, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			return connection, nil
		}
		lastErr = err
		if !isAddressInUseError(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

func endpointMatchesLocalAddr(endpoint string, localAddr net.Addr) bool {
	local, ok := localAddr.(*net.TCPAddr)
	if !ok {
		return false
	}
	host, portText, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port != local.Port {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.Equal(local.IP)
}

func directRetryDelay(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	delay := directRetryBaseDelay
	for attempt := 1; attempt < failures && delay < directRetryMaximumDelay; attempt++ {
		delay *= 2
	}
	if delay > directRetryMaximumDelay {
		delay = directRetryMaximumDelay
	}
	return delay
}

func (bridge *Bridge) directRetryWait(target string) (time.Duration, bool) {
	bridge.directFailureMu.Lock()
	defer bridge.directFailureMu.Unlock()
	failure, found := bridge.directFailures[target]
	if !found {
		return 0, false
	}
	remaining := time.Until(failure.retryAt)
	if remaining <= 0 {
		delete(bridge.directFailures, target)
		return 0, false
	}
	return remaining, true
}

func (bridge *Bridge) recordDirectFailure(target string) {
	bridge.directFailureMu.Lock()
	defer bridge.directFailureMu.Unlock()
	if len(bridge.directFailures) >= directFailureEntryCapacity {
		now := time.Now()
		for key, failure := range bridge.directFailures {
			if !now.Before(failure.retryAt) {
				delete(bridge.directFailures, key)
			}
		}
		if len(bridge.directFailures) >= directFailureEntryCapacity {
			clear(bridge.directFailures)
		}
	}
	failures := bridge.directFailures[target].failures + 1
	bridge.directFailures[target] = directFailure{
		failures: failures,
		retryAt:  time.Now().Add(directRetryDelay(failures)),
	}
}

func (bridge *Bridge) clearDirectFailure(target string) {
	bridge.directFailureMu.Lock()
	delete(bridge.directFailures, target)
	bridge.directFailureMu.Unlock()
}

func (bridge *Bridge) track(connection net.Conn) {
	bridge.activeMu.Lock()
	bridge.active[connection] = struct{}{}
	bridge.activeMu.Unlock()
}

func (bridge *Bridge) untrack(connection net.Conn) {
	bridge.activeMu.Lock()
	delete(bridge.active, connection)
	bridge.activeMu.Unlock()
}

func (bridge *Bridge) closeActive() {
	bridge.activeMu.Lock()
	defer bridge.activeMu.Unlock()
	for connection := range bridge.active {
		_ = connection.Close()
	}
}

func targetScheme(target string) (string, error) {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", fmt.Errorf("split target %q: %w", target, err)
	}
	switch port {
	case "443":
		return "https", nil

	case "80":
		return "http", nil
	default:
		return "raw", nil
	}
}

func applicationIdentity(process telemetry.ProcessInfo) telemetry.ProcessInfo {
	return telemetry.ApplicationIdentity(process)
}

func matchesConfiguredProgram(configuredPath, observedPath string) bool {
	if configuredPath == "" || observedPath == "" {
		return false
	}
	if configuredPath == observedPath {
		return true
	}
	configuredBundle := appBundlePath(configuredPath)
	observedBundle := appBundlePath(observedPath)
	return configuredBundle != "" && configuredBundle == observedBundle
}

func appBundlePath(executable string) string {
	if index := strings.Index(executable, ".app/"); index >= 0 {
		return executable[:index+len(".app")]
	}
	return ""
}

func setHeader(headers http.Header, name, value string) {
	if strings.TrimSpace(value) != "" {
		headers.Set(name, value)
	}
}

func ListenLoopback(address string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse transparent listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("transparent listener must use a loopback address")
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 0 || parsedPort > 65535 {
		return nil, errors.New("transparent listener port must be between 0 and 65535")
	}
	return net.Listen("tcp", address)
}

func ListenLoopbackFamilies(address string, enableIPv6 bool) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse transparent listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback() || ip.To4() == nil) {
		return nil, errors.New("PF transparent listener address must use an IPv4 loopback address or localhost")
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort <= 0 || parsedPort > 65535 {
		return nil, errors.New("PF transparent listener port must be between 1 and 65535")
	}
	if !enableIPv6 {
		listener, err := net.Listen("tcp4", net.JoinHostPort(host, port))
		if err != nil {
			return nil, err
		}
		return []net.Listener{listener}, nil
	}

	ipv4, err := net.Listen("tcp4", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("listen on IPv4 loopback: %w", err)
	}
	ipv6, err := net.Listen("tcp6", net.JoinHostPort("::1", port))
	if err != nil {
		_ = ipv4.Close()
		return nil, fmt.Errorf("listen on IPv6 loopback: %w", err)
	}
	return []net.Listener{ipv4, ipv6}, nil
}
