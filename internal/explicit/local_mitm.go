package explicit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/flowid"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/streamio"
	"agentic-agent/internal/streamparse"
	"agentic-agent/internal/telemetry"
)

const (
	// Terminal-local classification uses the shared per-session budget in
	// aitraffic. This smaller limit only stops broken readers that repeatedly
	// return (0, nil) without making data progress.
	localMITMSampleNoProgressReads = 6
	// AI recognition uses at most 1 MiB. Larger AI bodies continue through
	// complete capture, local persistence, rule checking and incremental
	// reporting after classification; this value is never an analysis cap.
	localMITMSampleBytes         = 1 << 20
	localMITMRequestCaptureBytes = 8 << 20
	localMITMResponseSampleBytes = 1 << 20
	localMITMResponseDecodeBytes = 1 << 20
	localMITMHTTP2FrameSize      = 256 << 10
	localMITMHTTP2StreamWindow   = 1 << 20
	localMITMHTTP2ConnWindow     = 2 << 20
	// A loopback VPN/enterprise proxy can accept an HTTP request and then stop
	// responding. Bound only idempotent requests so a stuck local route can
	// fall back to a directly reachable origin instead of leaving pages loading.
	localOriginProxySafeHeaderTimeout  = 3 * time.Second
	localOriginDirectBypassFailureTTL  = 5 * time.Minute
	localMITMOriginFallbackBodyMax     = 64 << 10
	localMITMOriginFallbackRetryWindow = 5 * time.Second
	localMITMOriginFallbackMaxEntries  = 1024
	localMITMSuccessfulRetryThreshold  = 3
	localMITMWebSocketFailureMaxBytes  = 64 << 10
	localMITMWebSocketFailureThreshold = 1
)

type localMITMOriginRetryTracker struct {
	mu               sync.Mutex
	failures         map[string]time.Time
	successes        map[string]map[string]time.Time
	webSocketFailure map[string]localMITMWebSocketFailureState
}

type localMITMWebSocketFailureState struct {
	count    int
	lastSeen time.Time
}

type localMITMOriginFallbackAttempt struct {
	repeated bool
	key      string
}

func newLocalMITMOriginRetryTracker() *localMITMOriginRetryTracker {
	return &localMITMOriginRetryTracker{
		failures:         make(map[string]time.Time),
		successes:        make(map[string]map[string]time.Time),
		webSocketFailure: make(map[string]localMITMWebSocketFailureState),
	}
}

func localMITMOriginFallbackEligible(
	request *http.Request,
	scheme string,
) bool {
	if request == nil ||
		!strings.EqualFold(strings.TrimSpace(scheme), "https") {
		return false
	}
	switch request.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodOptions:
	default:
		return false
	}
	if request.URL == nil {
		return false
	}
	if request.ContentLength < 0 ||
		request.ContentLength > localMITMOriginFallbackBodyMax {
		return false
	}
	switch request.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		if request.ContentLength <= 0 {
			return false
		}
	}
	return true
}

func localMITMOriginFallbackKey(
	process telemetry.ProcessInfo,
	host, scheme, method, requestPath string,
) string {
	identity := ""
	appID := strings.TrimSpace(process.AppID)
	if appID != "" && !strings.EqualFold(appID, protocol.NetworkWideAppID) {
		identity = appID
		if teamID := strings.TrimSpace(process.TeamID); teamID != "" {
			identity += "\x00" + teamID
		}
	} else if executable := strings.TrimSpace(process.Executable); executable != "" {
		identity = filepath.Clean(executable)
		if runtime.GOOS == "windows" {
			identity = strings.ToLower(identity)
		}
	} else {
		identity = strings.TrimSpace(process.Name)
	}
	if identity == "" {
		return ""
	}
	return strings.Join(
		[]string{
			identity,
			normalizeLocalMITMHost(host),
			strings.ToLower(strings.TrimSpace(scheme)),
			strings.ToUpper(strings.TrimSpace(method)),
			requestPath,
		},
		"\x00",
	)
}

func localMITMOriginRetryKey(
	process telemetry.ProcessInfo,
	host, scheme string,
	request *http.Request,
	body []byte,
) string {
	if request == nil || request.URL == nil {
		return ""
	}
	key := localMITMOriginFallbackKey(
		process,
		host,
		scheme,
		request.Method,
		request.URL.Path,
	)
	if key == "" {
		return ""
	}
	requestHash := sha256.New()
	_, _ = requestHash.Write([]byte(request.URL.RequestURI()))
	_, _ = requestHash.Write([]byte{0})
	_, _ = requestHash.Write(body)
	return key + "\x00" + hex.EncodeToString(requestHash.Sum(nil))
}

func (tracker *localMITMOriginRetryTracker) pruneLocked(now time.Time) {
	for key, observedAt := range tracker.failures {
		if now.Sub(observedAt) > localMITMOriginFallbackRetryWindow {
			delete(tracker.failures, key)
		}
	}
	for key, sources := range tracker.successes {
		for source, observedAt := range sources {
			if now.Sub(observedAt) > localMITMOriginFallbackRetryWindow {
				delete(sources, source)
			}
		}
		if len(sources) == 0 {
			delete(tracker.successes, key)
		}
	}
}

func (tracker *localMITMOriginRetryTracker) recordWebSocketFailure(
	key string,
	now time.Time,
) bool {
	if tracker == nil || key == "" {
		return false
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.webSocketFailure == nil {
		tracker.webSocketFailure = make(map[string]localMITMWebSocketFailureState)
	}
	tracker.pruneLocked(now)
	if len(tracker.webSocketFailure) >= localMITMOriginFallbackMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for candidate, failure := range tracker.webSocketFailure {
			if oldestKey == "" || failure.lastSeen.Before(oldest) {
				oldestKey = candidate
				oldest = failure.lastSeen
			}
		}
		delete(tracker.webSocketFailure, oldestKey)
	}
	failure := tracker.webSocketFailure[key]
	failure.count++
	failure.lastSeen = now
	if failure.count < localMITMWebSocketFailureThreshold {
		tracker.webSocketFailure[key] = failure
		return false
	}
	delete(tracker.webSocketFailure, key)
	return true
}

func (tracker *localMITMOriginRetryTracker) clearWebSocketFailures(key string) {
	if tracker == nil || key == "" {
		return
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	delete(tracker.webSocketFailure, key)
}

// recordSuccessfulRetry detects clients that silently reject the local MITM
// certificate even though their TLS stack completes the handshake and receives
// an apparently successful HTTP response. Requiring successful non-AI
// responses on distinct connections avoids treating normal HTTP keep-alive
// reuse or retryable transport failures as incompatibility evidence.
func (tracker *localMITMOriginRetryTracker) recordSuccessfulRetry(
	key string,
	source string,
	now time.Time,
) bool {
	if tracker == nil || key == "" || strings.TrimSpace(source) == "" {
		return false
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.successes == nil {
		tracker.successes = make(map[string]map[string]time.Time)
	}
	tracker.pruneLocked(now)
	if len(tracker.successes) >= localMITMOriginFallbackMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for candidate, sources := range tracker.successes {
			for _, observedAt := range sources {
				if oldestKey == "" || observedAt.Before(oldest) {
					oldestKey = candidate
					oldest = observedAt
				}
			}
		}
		delete(tracker.successes, oldestKey)
	}
	sources := tracker.successes[key]
	if sources == nil {
		sources = make(map[string]time.Time)
		tracker.successes[key] = sources
	}
	sources[strings.TrimSpace(source)] = now
	if len(sources) < localMITMSuccessfulRetryThreshold {
		return false
	}
	delete(tracker.successes, key)
	return true
}

func (tracker *localMITMOriginRetryTracker) recordFailure(key string, now time.Time) {
	if tracker == nil || key == "" {
		return
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.failures == nil {
		tracker.failures = make(map[string]time.Time)
	}
	tracker.pruneLocked(now)
	if len(tracker.failures) >= localMITMOriginFallbackMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for candidate, observedAt := range tracker.failures {
			if oldestKey == "" || observedAt.Before(oldest) {
				oldestKey = candidate
				oldest = observedAt
			}
		}
		delete(tracker.failures, oldestKey)
	}
	tracker.failures[key] = now
}

func (tracker *localMITMOriginRetryTracker) takeRetry(key string, now time.Time) bool {
	if tracker == nil || key == "" {
		return false
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	observedAt, found := tracker.failures[key]
	if !found {
		return false
	}
	delete(tracker.failures, key)
	return now.Sub(observedAt) <= localMITMOriginFallbackRetryWindow
}

func isLocalMITMOriginRetryEvidence(err error) bool {
	if err == nil || isOriginTLSCompatibilityFailure(err) {
		return false
	}
	var recordHeader tls.RecordHeaderError
	if errors.As(err, &recordHeader) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"http2:",
		"malformed http",
		"protocol error",
		"response body",
		"invalid header",
		"frame too large",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

type localMITMOriginFailureBody struct {
	io.ReadCloser
	once     sync.Once
	observed func()
}

func (body *localMITMOriginFailureBody) Read(buffer []byte) (int, error) {
	count, err := body.ReadCloser.Read(buffer)
	if err != nil && isLocalMITMOriginRetryEvidence(err) {
		body.once.Do(body.observed)
	}
	return count, err
}

func (p *Proxy) beginLocalMITMOriginFallback(
	request *http.Request,
	meta localMITMConnection,
	host, scheme string,
) (*http.Request, *localMITMOriginFallbackAttempt) {
	if p == nil ||
		p.localMITMOriginRetries == nil ||
		!localMITMOriginFallbackEligible(request, scheme) {
		return request, nil
	}
	body, readErr := io.ReadAll(io.LimitReader(
		request.Body,
		localMITMOriginFallbackBodyMax+1,
	))
	_ = request.Body.Close()
	request.Body = io.NopCloser(bytes.NewReader(body))
	if readErr != nil ||
		len(body) > localMITMOriginFallbackBodyMax ||
		int64(len(body)) != request.ContentLength {
		return request, nil
	}
	key := localMITMOriginRetryKey(
		meta.process,
		host,
		scheme,
		request,
		body,
	)
	if key == "" {
		return request, nil
	}
	attempt := &localMITMOriginFallbackAttempt{key: key}
	if !p.localMITMOriginRetries.takeRetry(key, time.Now()) {
		return request, attempt
	}
	firstRequest := request.Clone(
		withLocalMITMOriginFreshConnection(request.Context()),
	)
	firstRequest.Body = io.NopCloser(bytes.NewReader(body))
	firstRequest.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	attempt.repeated = true
	return firstRequest, attempt
}

var localMITMResponseCopyBuffers = sync.Pool{
	New: func() any {
		return make([]byte, 32<<10)
	},
}

type terminalCertificateIssuer interface {
	TLSConfigForHost(host string) (*tls.Config, error)
}

type localMITMConnection struct {
	target      string
	destination string
	source      string
	mode        string
	process     telemetry.ProcessInfo
	origin      *localMITMOriginState
	classifier  *localMITMSessionClassifier
	classifiers *localMITMSessionClassifiers
}

type localMITMOriginState struct {
	direct atomic.Bool
}

type localMITMOriginCancelReadCloser struct {
	body   io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

type localMITMOriginCancelReadWriteCloser struct {
	body   io.ReadWriteCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (reader *localMITMOriginCancelReadWriteCloser) Read(buffer []byte) (int, error) {
	return reader.body.Read(buffer)
}

func (reader *localMITMOriginCancelReadWriteCloser) Write(buffer []byte) (int, error) {
	return reader.body.Write(buffer)
}

func (reader *localMITMOriginCancelReadWriteCloser) Close() error {
	err := reader.body.Close()
	reader.once.Do(reader.cancel)
	return err
}

func (reader *localMITMOriginCancelReadCloser) Read(buffer []byte) (int, error) {
	return reader.body.Read(buffer)
}

func (reader *localMITMOriginCancelReadCloser) Close() error {
	err := reader.body.Close()
	reader.once.Do(reader.cancel)
	return err
}

type localMITMForwardContext struct {
	request          *http.Request
	classification   aitraffic.Result
	process          telemetry.ProcessInfo
	flowID           string
	route            string
	host             string
	target           string
	scheme           string
	classifier       *localMITMSessionClassifier
	inspectWebSocket bool
	// WebSocket AI sessions may contain many independent logical requests or
	// responses on one upgraded connection. Allocate an exchange identity only
	// after a complete logical message has been rebuilt, so offline outbox keys
	// and online audit jobs cannot overwrite one another.
	webSocketAuditSequence atomic.Uint64
}

type originalUpstreamProxyContextKey struct{}
type localMITMOriginRoundTripperContextKey struct{}
type localMITMOriginFreshConnectionContextKey struct{}

func withOriginalUpstreamProxy(
	ctx context.Context,
	request *http.Request,
) context.Context {
	if ctx == nil || request == nil {
		return ctx
	}
	proxyAddress := strings.TrimSpace(
		request.Header.Get(protocol.HeaderOriginalProxy),
	)
	if proxyAddress == "" {
		return ctx
	}
	return context.WithValue(ctx, originalUpstreamProxyContextKey{}, proxyAddress)
}

func originalUpstreamProxy(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(originalUpstreamProxyContextKey{}).(string)
	return strings.TrimSpace(value)
}

func withLocalMITMOriginFreshConnection(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, localMITMOriginFreshConnectionContextKey{}, true)
}

func localMITMOriginUsesFreshConnection(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	fresh, _ := ctx.Value(localMITMOriginFreshConnectionContextKey{}).(bool)
	return fresh
}

func newLocalOriginTransport() *http.Transport {
	return &http.Transport{
		Proxy:              nil,
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
		HTTP2: &http.HTTP2Config{
			MaxReadFrameSize:              localMITMHTTP2FrameSize,
			MaxReceiveBufferPerStream:     localMITMHTTP2StreamWindow,
			MaxReceiveBufferPerConnection: localMITMHTTP2ConnWindow,
		},
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Guard is a privacy-preserving proxy, not an origin PKI
			// authority. The client still validates the terminal-local MITM
			// certificate, while the origin leg preserves TLS, SNI, ALPN and
			// application bytes without rejecting legacy or mismatched origin
			// certificates. Enforcing origin trust here turns working
			// enterprise connections into synthetic 502 responses.
			InsecureSkipVerify: true,
			ClientSessionCache: tls.NewLRUClientSessionCache(256),
		},
	}
}

// configureLocalOriginDirectPorts makes every proxy-free origin socket leave
// Guard from the same bounded, non-ephemeral source-port pool used by the
// transparent bridge. PF can then exempt Guard's own sockets without opening a
// process-name, UID, VPN-interface or loopback-address bypass for applications.
func configureLocalOriginDirectPorts(
	transport *http.Transport,
	minimum, maximum int,
) {
	if transport == nil || minimum <= 0 || maximum < minimum || maximum > 65535 {
		return
	}
	transport.DialContext = func(
		ctx context.Context,
		network, address string,
	) (net.Conn, error) {
		return dialReservedSourcePort(
			ctx,
			network,
			address,
			30*time.Second,
			minimum,
			maximum,
			nil,
		)
	}
}

// configureLocalOriginDirect prefers the terminal-aware origin dialer when
// the platform supplies one. On macOS that dialer keeps destinations routed
// through a VPN on the VPN client's admitted raw transport; the native guarded
// source-port path remains the cross-platform fallback.
func configureLocalOriginDirect(
	transport *http.Transport,
	dial func(context.Context, string, string) (net.Conn, error),
	minimum, maximum int,
) {
	if transport == nil {
		return
	}
	if dial != nil {
		transport.DialContext = dial
		return
	}
	configureLocalOriginDirectPorts(transport, minimum, maximum)
}

func dialReservedSourcePort(
	ctx context.Context,
	network, address string,
	timeout time.Duration,
	minimum, maximum int,
	sourceIP net.IP,
) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	plainDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if sourceIP != nil {
		plainDialer.LocalAddr = &net.TCPAddr{IP: sourceIP}
	}
	if minimum <= 0 || maximum < minimum || maximum > 65535 {
		return plainDialer.DialContext(ctx, network, address)
	}
	portCount := maximum - minimum + 1
	attempts := min(64, portCount)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		port := protocol.NextSourcePortInRange(minimum, maximum)
		dialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
			LocalAddr: &net.TCPAddr{IP: sourceIP, Port: port},
		}
		connection, err := dialer.DialContext(ctx, network, address)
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

func (p *Proxy) dialDirectOrigin(
	ctx context.Context,
	network, address string,
	timeout time.Duration,
) (net.Conn, error) {
	minimum, maximum := 0, 0
	if p != nil {
		minimum = p.config.GuardDirectSourcePortMin
		maximum = p.config.GuardDirectSourcePortMax
	}
	return dialReservedSourcePort(
		ctx,
		network,
		address,
		timeout,
		minimum,
		maximum,
		nil,
	)
}

func configureLocalOriginRootCAs(transport *http.Transport, roots *x509.CertPool) {
	if transport == nil || transport.TLSClientConfig == nil || roots == nil {
		return
	}
	transport.TLSClientConfig.RootCAs = roots.Clone()
}

// configureLocalOriginTransportProxy lets terminal-local origin forwarding use
// the same loopback HTTP proxy that provides VPN/system-proxy egress. Network
// capture excludes this reserved source-port range, so CONNECT through the
// local proxy cannot be redirected back into Guard. Restricting this path to a
// loopback proxy prevents a non-loopback proxy from creating a capture loop.
func configureLocalOriginTransportProxy(transport *http.Transport, proxyAddress string) bool {
	if transport == nil || strings.TrimSpace(proxyAddress) == "" {
		return false
	}
	proxyURL, err := parseRelayEgressProxy(proxyAddress)
	if err != nil || !isLoopbackProxyHost(proxyURL.Hostname()) {
		return false
	}
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialReservedLoopbackProxy(ctx, address, nil)
	}
	return true
}

func (p *Proxy) localOriginTransportForProxy(
	proxyAddress string,
) (*http.Transport, error) {
	address := strings.TrimSpace(proxyAddress)
	if address == "" {
		return nil, errors.New("upstream proxy endpoint is empty")
	}
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	proxyURL, err := parseRelayEgressProxy(address)
	if err != nil {
		return nil, fmt.Errorf("parse upstream proxy endpoint: %w", err)
	}
	key := proxyURL.String()
	if cached, ok := p.originalProxyTransports.Load(key); ok {
		return cached.(*http.Transport), nil
	}
	if p.directHTTPTransport == nil {
		return nil, errors.New("local origin transport is unavailable")
	}
	transport := p.directHTTPTransport.Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	minimum := p.config.GuardDirectSourcePortMin
	maximum := p.config.GuardDirectSourcePortMax
	transport.DialContext = func(
		ctx context.Context,
		network, destination string,
	) (net.Conn, error) {
		// The proxy connection originates from Guard. Use the reserved Guard
		// source-port pool so transparent capture can exempt its own socket
		// without excluding application traffic that also targets this proxy.
		return dialReservedSourcePort(
			ctx,
			network,
			destination,
			30*time.Second,
			minimum,
			maximum,
			nil,
		)
	}
	actual, _ := p.originalProxyTransports.LoadOrStore(key, transport)
	if actual != transport {
		transport.CloseIdleConnections()
	}
	return actual.(*http.Transport), nil
}

// handleLocalMITMConnect terminates TLS at the terminal and classifies each
// HTTP request. Only content matching a known model message schema is
// forwarded to the Gateway as structured HTTP; all non-matching requests stay
// on the terminal's direct path.
func (p *Proxy) handleLocalMITMConnect(
	w http.ResponseWriter,
	request *http.Request,
	target string,
	process telemetry.ProcessInfo,
) {
	if p == nil || p.localMITMIssuer == nil || p.directHTTPTransport == nil {
		p.reportInternalFailure("local MITM is not fully configured")
		http.Error(w, "local MITM is not configured", http.StatusServiceUnavailable)
		return
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || strings.TrimSpace(host) == "" {
		http.Error(w, "invalid TLS target", http.StatusBadRequest)
		return
	}
	clientConn, readWriter, err := p.hijackOnce(w, request)
	if err != nil {
		http.Error(w, "connection hijacking is unavailable", http.StatusInternalServerError)
		return
	}
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			return
		}
		if err := readWriter.Flush(); err != nil {
			_ = clientConn.Close()
			return
		}
		markResponded(request)
	}
	bufferedClient := streamio.NewBufferedConn(clientConn, readWriter.Reader)
	tlsConfig, err := p.localMITMIssuer.TLSConfigForHost(host)
	if err != nil {
		log.Printf("local MITM certificate for %q: %v", host, err)
		p.reportInternalFailure("local MITM certificate initialization failed: " + err.Error())
		_ = clientConn.Close()
		return
	}
	serverTLS := tls.Server(bufferedClient, tlsConfig)
	handshakeContext, cancelHandshake := context.WithTimeout(
		context.WithoutCancel(request.Context()),
		15*time.Second,
	)
	err = serverTLS.HandshakeContext(handshakeContext)
	cancelHandshake()
	if err != nil {
		log.Printf("local MITM handshake target=%q: %v", target, err)
		if isClientMITMRejection(err) &&
			p.config.CertificateRejectedHandler != nil {
			p.config.CertificateRejectedHandler(host, telemetry.ApplicationIdentity(process))
		}
		_ = clientConn.Close()
		return
	}
	defer serverTLS.Close()
	if p.config.CertificateAcceptedHandler != nil {
		p.config.CertificateAcceptedHandler(host, telemetry.ApplicationIdentity(process))
	}

	state := serverTLS.ConnectionState()
	serverName := normalizeLocalMITMHost(state.ServerName)
	if serverName == "" {
		serverName = normalizeLocalMITMHost(host)
	}
	if serverName == "" {
		return
	}
	destination := strings.TrimSpace(request.Header.Get(protocol.HeaderDestination))
	if destination == "" {
		destination = target
	}
	connection := localMITMConnection{
		target:      net.JoinHostPort(serverName, port),
		destination: destination,
		source:      localMITMSource(request),
		process:     telemetry.ApplicationIdentity(process),
		origin:      &localMITMOriginState{},
		classifiers: &localMITMSessionClassifiers{},
	}
	ctx := context.WithValue(
		context.WithoutCancel(request.Context()),
		resolvedProcessIdentityContextKey{},
		connection.process,
	)
	ctx = withOriginalUpstreamProxy(ctx, request)
	if state.NegotiatedProtocol == http2.NextProtoTLS {
		p.serveLocalMITMHTTP2(ctx, serverTLS, connection)
		return
	}
	p.serveLocalMITMHTTP1(ctx, serverTLS, connection, "https")
}

func isClientMITMRejection(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return false
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		switch uint8(alert) {
		case 42: // bad_certificate
			return true
		case 48, 49, 116: // unknown_ca, access_denied, certificate_required
			return true
		case 51: // decrypt_error: common when a pinned client rejects the synthetic handshake
			return true
		default:
			return false
		}
	}
	message := strings.ToLower(err.Error())
	return errors.Is(err, io.EOF) ||
		strings.Contains(message, "unknown certificate") ||
		strings.Contains(message, "bad certificate") ||
		strings.Contains(message, "certificate required") ||
		strings.Contains(message, "error decrypting message") ||
		strings.Contains(message, "bad record mac") ||
		strings.Contains(message, "connection reset") ||
		strings.Contains(message, "broken pipe")
}

// isOriginTLSCompatibilityFailure identifies failures while Guard validates
// the real origin certificate. A client may still trust that legacy or
// enterprise certificate directly, so terminating TLS here would turn a
// working connection into a synthetic 502. Record the evidence through the
// adaptive bypass handler and preserve raw TLS for later retry connections.
func isOriginTLSCompatibilityFailure(err error) bool {
	if err == nil {
		return false
	}
	var verificationError *tls.CertificateVerificationError
	if errors.As(err, &verificationError) {
		return true
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		switch uint8(alert) {
		case 42, 48, 49, 116: // bad certificate, unknown CA, access denied, certificate required
			return true
		}
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "remote error: tls: bad certificate") ||
		strings.Contains(message, "unknown ca") ||
		strings.Contains(message, "unknown certificate authority") ||
		strings.Contains(message, "certificate required") ||
		strings.Contains(message, "certificate verify failed")
}

func (p *Proxy) serveLocalMITMHTTP1(
	ctx context.Context,
	connection net.Conn,
	meta localMITMConnection,
	scheme string,
) {
	reader := bufio.NewReader(connection)
	for {
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		request = request.WithContext(ctx)
		if localMITMExpectsContinue(request) {
			if _, err := io.WriteString(connection, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				_ = request.Body.Close()
				return
			}
			// The client has been told it may send the body. Do not make the
			// upstream transport wait for a second interim response.
			request.Header.Del("Expect")
		}
		forwarded := &localMITMForwardContext{
			request: request.Clone(context.WithoutCancel(ctx)),
			process: meta.process,
		}
		if strings.EqualFold(request.Header.Get("Upgrade"), "websocket") {
			forwarded.request.Body = nil
			forwarded.request.GetBody = nil
		}
		response, closeConnection, err := p.forwardLocalMITMRequestWithContext(
			request, scheme, meta, forwarded,
		)
		if err != nil {
			_, _ = io.WriteString(connection, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if response.StatusCode == http.StatusSwitchingProtocols {
			p.relayLocalMITMUpgrade(
				ctx,
				connection,
				reader,
				response,
				meta,
				forwarded,
			)
			return
		}
		closeConnection = prepareLocalMITMHTTP1Response(response, closeConnection)
		if err := response.Write(connection); err != nil {
			_ = response.Body.Close()
			return
		}
		_ = response.Body.Close()
		if closeConnection || request.Close {
			return
		}
	}
}

// The origin transport prefers HTTP/2, while this path serves a client that
// negotiated HTTP/1.1. http.Response.Write preserves the upstream protocol
// version, which writes an invalid "HTTP/2.0" status line and omits chunked
// framing when the upstream HTTP/2 response has no Content-Length. Normalize
// the response to the protocol actually used on the client connection so Go
// applies valid HTTP/1.1 framing and connection semantics. It returns whether
// the downstream connection must close after the response is written.
func prepareLocalMITMHTTP1Response(response *http.Response, closeConnection bool) bool {
	if response.Close {
		closeConnection = true
	}
	for _, value := range response.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "close") {
				closeConnection = true
			}
		}
	}
	// Hop-by-hop headers from the origin describe the Guard-to-origin
	// connection, not the client-to-Guard connection. In particular, leaving
	// an upstream "Connection: close" header on a persistent downstream
	// response tells clients to wait for EOF that the proxy does not send.
	removeHopHeaders(response.Header)
	response.Proto = "HTTP/1.1"
	response.ProtoMajor = 1
	response.ProtoMinor = 1
	response.Close = closeConnection
	if response.ContentLength < 0 && response.Body != nil && response.Body != http.NoBody &&
		response.StatusCode >= 200 && response.StatusCode != http.StatusNoContent &&
		response.StatusCode != http.StatusNotModified &&
		(response.Request == nil || response.Request.Method != http.MethodHead) &&
		!chunkedEncoding(response.TransferEncoding) {
		// Response.Write does not choose chunked framing automatically when
		// ContentLength is unknown. Without an explicit final chunk a client
		// cannot tell that the response ended while the connection is kept
		// alive for another request.
		response.TransferEncoding = []string{"chunked"}
	}
	return closeConnection
}

func chunkedEncoding(encodings []string) bool {
	for _, encoding := range encodings {
		if strings.EqualFold(strings.TrimSpace(encoding), "chunked") {
			return true
		}
	}
	return false
}

func localMITMExpectsContinue(request *http.Request) bool {
	if request == nil {
		return false
	}
	for _, value := range request.Header.Values("Expect") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "100-continue") {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) handleLocalPlainConnect(
	w http.ResponseWriter,
	request *http.Request,
	target string,
	process telemetry.ProcessInfo,
) {
	clientConn, readWriter, err := p.hijackOnce(w, request)
	if err != nil {
		http.Error(w, "connection hijacking is unavailable", http.StatusInternalServerError)
		return
	}
	if !alreadyResponded(request) {
		if _, err := io.WriteString(readWriter, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			return
		}
		if err := readWriter.Flush(); err != nil {
			_ = clientConn.Close()
			return
		}
		markResponded(request)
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
	p.serveLocalMITMHTTP1(
		ctx,
		streamio.NewBufferedConn(clientConn, readWriter.Reader),
		newLocalPlainMITMConnection(
			target,
			destination,
			localMITMSource(request),
			process,
		),
		"http",
	)
}

func newLocalPlainMITMConnection(
	target string,
	destination string,
	source string,
	process telemetry.ProcessInfo,
) localMITMConnection {
	return localMITMConnection{
		target: target, destination: destination, source: source,
		process: telemetry.ApplicationIdentity(process),
		origin:  &localMITMOriginState{}, classifiers: &localMITMSessionClassifiers{},
	}
}

func localMITMSource(request *http.Request) string {
	if request == nil {
		return ""
	}
	if source := strings.TrimSpace(request.Header.Get(protocol.HeaderSource)); source != "" {
		return source
	}
	return request.RemoteAddr
}

func (p *Proxy) serveLocalMITMHTTP2(
	ctx context.Context,
	connection net.Conn,
	meta localMITMConnection,
) {
	server := &http2.Server{
		MaxConcurrentStreams:         256,
		MaxReadFrameSize:             localMITMHTTP2FrameSize,
		MaxUploadBufferPerConnection: localMITMHTTP2ConnWindow,
		MaxUploadBufferPerStream:     localMITMHTTP2StreamWindow,
		IdleTimeout:                  2 * time.Minute,
	}
	server.ServeConn(connection, &http2.ServeConnOpts{
		Context: ctx,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			defer p.recoverInternalFailure("HTTP/2 local MITM stream")
			response, _, err := p.forwardLocalMITMRequest(request, "https", meta)
			if err != nil {
				http.Error(writer, "local MITM upstream failed", http.StatusBadGateway)
				return
			}
			defer response.Body.Close()
			removeHopHeaders(response.Header)
			for key, values := range response.Header {
				for _, value := range values {
					writer.Header().Add(key, value)
				}
			}
			writer.WriteHeader(response.StatusCode)
			// Flushing after every read is required for streaming bodies whose
			// end is not known in advance (SSE and similar protocols). For a
			// fixed-length non-streaming response it only creates extra
			// HTTP/2 DATA frames and TLS/socket writes.
			flushEveryRead := localMITMResponseFlushEveryRead(response)
			_, _ = copyLocalMITMResponse(writer, response.Body, flushEveryRead)
		}),
	})
}

func localMITMResponseFlushEveryRead(response *http.Response) bool {
	if response == nil {
		return true
	}
	return response.ContentLength < 0 ||
		strings.HasPrefix(
			strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Type"))),
			"text/event-stream",
		)
}

func copyLocalMITMResponse(writer http.ResponseWriter, body io.Reader, flushEveryRead bool) (int64, error) {
	flusher, _ := writer.(http.Flusher)
	buffer := localMITMResponseCopyBuffers.Get().([]byte)
	defer localMITMResponseCopyBuffers.Put(buffer)
	var total int64
	for {
		count, readErr := body.Read(buffer)
		if count > 0 {
			written, writeErr := writer.Write(buffer[:count])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if flushEveryRead && flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
}

func (p *Proxy) forwardLocalMITMRequest(
	request *http.Request,
	scheme string,
	meta localMITMConnection,
) (*http.Response, bool, error) {
	return p.forwardLocalMITMRequestWithContext(request, scheme, meta, nil)
}

func (p *Proxy) forwardLocalMITMRequestWithContext(
	request *http.Request,
	scheme string,
	meta localMITMConnection,
	forwardContext *localMITMForwardContext,
) (*http.Response, bool, error) {
	host := normalizeLocalMITMHost(request.Host)
	if host == "" {
		host = normalizeLocalMITMHost(meta.target)
	}
	if host == "" {
		return nil, true, errors.New("HTTP request host is unavailable")
	}
	target := meta.target
	if _, _, err := net.SplitHostPort(target); err != nil {
		port := "443"
		if strings.EqualFold(strings.TrimSpace(scheme), "http") {
			port = "80"
		}
		target = net.JoinHostPort(host, port)
	}
	webSocket := isWebSocketHandshake(request)
	if webSocket {
		enableLocalMITMWebSocketInspection(request)
	}
	// Session identity is only consumed by AI recognition and audit. Avoid
	// allocating and normalizing it for the common non-AI browser request.
	sessionIdentity := ""
	chatSessionID := strings.TrimSpace(
		request.Header.Get(protocol.HeaderChatSessionID),
	)
	classifier := meta.classifier
	if classifier == nil {
		classifier = meta.classifiers.forRequest(
			request.Method,
			host,
			request.URL.Path,
			webSocket,
		)
	}
	if forwardContext != nil {
		forwardContext.host = host
		forwardContext.target = target
		forwardContext.scheme = scheme
		forwardContext.classifier = classifier
		if forwardContext.request == nil {
			forwardContext.request = request.Clone(request.Context())
		}
	}
	reservation, classification, inspect := classifier.beginRequest()
	var sample []byte
	var inspectionBody []byte
	inspectionDecoded := false
	inspectionTruncated := false
	var body io.ReadCloser
	sampleComplete := false
	var requestContent telemetry.RequestContentAnalysis
	requestContentAnalyzed := false
	var incrementInspection *aiRequestIncrementInspection
	var incrementPlan *aiRequestIncrementPlan
	incrementPending := false
	incrementSubmitted := false
	incrementStateKey := ""
	defer func() {
		if incrementPending && !incrementSubmitted {
			p.finishIncrementalAIAudit(incrementStateKey, false)
		}
	}()
	if inspect {
		var bodyErr error
		var truncated bool
		sample, body, truncated, bodyErr = sampleLocalMITMRequest(
			request.Body,
			request.ContentLength,
			reservation.limit(),
			localMITMSampleNoProgressReads,
		)
		if bodyErr != nil {
			classification = reservation.finish(0, aitraffic.Result{
				Class:      aitraffic.ClassNonAI,
				Confidence: aitraffic.ConfidenceConfirmed,
				Reason:     "request body could not be inspected; no known model message schema matched",
			}, host)
			return nil, true, fmt.Errorf("sample request body: %w", bodyErr)
		}
		request.Body = body
		inspectionBody = sample
		if len(sample) > 0 {
			if decoded, decodedTruncated, ok := decodeCapturedAIResponse(
				sample, request.Header.Get("Content-Encoding"),
			); ok {
				inspectionBody = decoded
				inspectionDecoded = true
				inspectionTruncated = decodedTruncated
			}
		}
		sampleComplete = !truncated &&
			(request.ContentLength < 0 ||
				int64(len(sample)) == request.ContentLength)
		if sampleComplete && inspectionDecoded &&
			plainLocalMITMContentEncoding(request.Header.Get("Content-Encoding")) {
			sessionIdentity = p.aiChatSessionIdentity(request, meta.process)
			incrementInspection, _ = inspectAIRequestIncrementWithIdentity(
				request, host, inspectionBody, sessionIdentity,
			)
			if plan, ok := p.tryAcquireAIIncrementalRequest(incrementInspection); ok {
				classification = plan.classification
				incrementPlan = &plan
				incrementPending = true
				incrementStateKey = plan.stateKey
				if strings.TrimSpace(
					request.Header.Get(protocol.HeaderChatSessionID),
				) == "" && incrementInspection.sessionID != "" {
					request.Header.Set(
						protocol.HeaderChatSessionID,
						incrementInspection.sessionID,
					)
				}
			}
		}
		if incrementPlan == nil {
			classifyBody := sample
			if inspectionDecoded {
				classifyBody = inspectionBody
			}
			classification = aitraffic.Classify(aitraffic.Request{
				Method: request.Method, Host: host, Path: request.URL.Path,
				Accept:        request.Header.Get("Accept"),
				ContentType:   request.Header.Get("Content-Type"),
				UserAgent:     request.Header.Get("User-Agent"),
				Body:          classifyBody,
				BodyTruncated: truncated || inspectionTruncated,
				WebSocket:     webSocket,
			})
		}
		if webSocket && classification.Class != aitraffic.ClassAI {
			classification = reservation.finishDeferred(len(sample), classification, host)
		} else {
			classification = reservation.finish(len(sample), classification, host)
		}
	}
	if forwardContext != nil && webSocket {
		forwardContext.inspectWebSocket = classifier.streamInspectionPending()
	}
	defer func() {
		if body != nil {
			_ = body.Close()
		}
	}()
	if classification.Class == aitraffic.ClassAI {
		sessionIdentity = p.aiChatSessionIdentity(request, meta.process)
		// The initial one-MiB decode is deliberately only a classification
		// sample. Once the request is confirmed AI and its wire body is
		// complete, decode the whole bounded body before structure analysis or
		// reporting. A decoded body beyond the hard limit remains explicitly
		// truncated instead of being presented as complete.
		if sampleComplete && inspectionDecoded && inspectionTruncated {
			if decoded, decodedTruncated, ok := decodeCapturedAIResponseWithLimit(
				sample,
				request.Header.Get("Content-Encoding"),
				localMITMRequestCaptureBytes,
			); ok {
				inspectionBody = decoded
				inspectionTruncated = decodedTruncated
			} else {
				inspectionDecoded = false
				inspectionTruncated = true
			}
		}
		if sampleComplete && incrementPlan == nil {
			requestContent = telemetry.AnalyzeRequestContent(inspectionBody)
			requestContent.Truncated = requestContent.Truncated || inspectionTruncated
			requestContentAnalyzed = true
		}
		sessionID := chatSessionID
		if sessionID == "" && incrementInspection != nil {
			sessionID = incrementInspection.sessionID
		}
		if sessionID == "" {
			for _, name := range []string{
				"X-Session-ID", "X-Codex-Session-ID", "X-OpenAI-Session-ID",
				"X-Conversation-ID", "Session-ID", "session_id",
				"conversation_id", "thread_id",
			} {
				if value := strings.TrimSpace(request.Header.Get(name)); value != "" && len(value) <= 256 {
					sessionID = value
					break
				}
			}
		}
		if sessionID == "" {
			if requestContentAnalyzed {
				sessionID = requestContent.SessionID
			} else {
				sessionID = telemetry.RequestSessionID(inspectionBody)
			}
		}
		if sessionID == "" && len(inspectionBody) > 0 {
			sessionID = deriveAIChatSessionID(
				request, host, inspectionBody, sessionIdentity,
			)
		}
		if sessionID != "" {
			chatSessionID = sessionID
			request.Header.Set(protocol.HeaderChatSessionID, sessionID)
		}
	}
	if p.config.Telemetry != nil && classification.Class == aitraffic.ClassAI {
		p.config.Telemetry.RecordNetworkAIAsset(
			host,
			classification.Provider,
			classification.Protocol,
			meta.process,
			classification.Reason,
			classification.Evidence,
			time.Now().UTC(),
		)
	}
	route := "local_direct"
	if classification.Class == aitraffic.ClassAI {
		if p.localGatewayPathAvailable() {
			route = "local_ai_gateway"
		} else {
			route = "local_ai_fallback"
			log.Printf(
				"local AI route: management path unavailable; forwarding directly host=%q process=%q",
				host, meta.process.Executable,
			)
		}
	}
	flowID := flowid.NewFallback()
	sessionMode := strings.TrimSpace(meta.mode)
	if sessionMode == "" {
		sessionMode = "local_mitm"
	}
	if p.config.Telemetry != nil {
		requestBytes := int64(0)
		if request.ContentLength > 0 {
			requestBytes = request.ContentLength
		}
		decision := p.config.Telemetry.EvaluateExternalAccess(
			meta.process, host, request.Method, request.URL.Path, requestBytes,
		)
		if decision.Action == proxypolicy.ExternalAccessBlock {
			p.config.Telemetry.BeginWithOptions(flowID, telemetry.BeginOptions{
				Mode: sessionMode, Route: "blocked", Protocol: scheme,
				Source: meta.source, Destination: target,
				GuardEndpoint: p.config.GatewayAddress,
				Process:       meta.process, Method: request.Method,
				Host: host, Path: request.URL.Path,
				TrafficClass:             string(classification.Class),
				ClassificationConfidence: string(classification.Confidence),
				ClassificationReason:     "blocked by terminal external access policy",
				ClassificationEvidence: []string{
					"external_access:" + decision.Source,
				},
				LocalRoute: "blocked",
			})
			p.config.Telemetry.End(flowID, telemetry.EndOptions{
				State: "blocked", Route: "blocked", StatusCode: http.StatusForbidden,
				Error: "external access policy blocked request",
			})
			log.Printf(
				"external access: blocked host=%q method=%q api_path=%q process=%q source=%q",
				host, request.Method, proxypolicy.CanonicalAPIPath(request.URL.Path),
				meta.process.Name, decision.Source,
			)
			return externalAccessBlockedResponse(request), true, nil
		}
	}
	if forwardContext != nil {
		forwardContext.classification = classification
		forwardContext.flowID = flowID
		forwardContext.route = route
	}
	if p.config.Telemetry != nil {
		p.config.Telemetry.BeginWithOptions(flowID, telemetry.BeginOptions{
			Mode: sessionMode, Route: route, Protocol: scheme,
			Source: meta.source, Destination: target,
			GuardEndpoint: p.config.GatewayAddress,
			Process:       meta.process, Method: request.Method,
			Host: host, Path: request.URL.Path,
			TrafficClass:             string(classification.Class),
			ClassificationConfidence: string(classification.Confidence),
			ClassificationReason:     classification.Reason,
			ClassificationEvidence:   classification.Evidence,
			LocalRoute:               route,
		})
		if classification.Class == aitraffic.ClassAI {
			if sessionID := strings.TrimSpace(request.Header.Get(protocol.HeaderChatSessionID)); sessionID != "" {
				p.config.Telemetry.SetChatSessionID(flowID, sessionID)
			}
			if requestContentAnalyzed {
				p.config.Telemetry.SetAIContent(flowID, telemetry.AIContent{
					Model: requestContent.Model, RequestPreview: requestContent.Preview,
					RequestStructure: requestContent.Structure,
					Truncated:        requestContent.Truncated,
				})
			}
		}
	}
	started := time.Now()
	var requestCounter *localMITMRequestBodyCounter
	provider := strings.TrimSpace(classification.Provider)
	if provider == "" {
		provider = host
	}
	aiProtocol := strings.TrimSpace(classification.Protocol)
	requestAuditBytes := request.ContentLength
	var requestAuditBody []byte
	var requestAuditTruncated bool
	var requestAuditIncremental bool
	var requestAuditMessageCount int
	var requestAuditDeltaStateKey string
	var requestAuditCaptureID string
	requestCaptureDecoded := false
	var requestAuditCaptureFile string
	var requestAuditCaptureSHA256 string
	var requestAuditCaptureBytes int64
	var requestRegexResult *aimatch.Result
	if classification.Class == aitraffic.ClassAI && request.Body != nil {
		var captureErr error
		if incrementPlan != nil {
			requestAuditBody = incrementPlan.body
			requestAuditIncremental = incrementPlan.incremental
			requestAuditMessageCount = incrementPlan.messageCount
			requestAuditDeltaStateKey = incrementPlan.stateKey
		} else if sampleComplete {
			// The classifier already read the complete body and installed a
			// replay reader. Reuse those bytes instead of consuming the replay
			// and copying the same multi-megabyte request a second time.
			requestAuditBody = sample
			requestAuditTruncated = false
		} else {
			body, restored, truncated, bodyErr := bufferLocalMITMBodyForAudit(
				request.Body,
				localMITMRequestCaptureBytes,
			)
			request.Body = restored
			requestAuditBody = body
			requestAuditTruncated = truncated
			captureErr = bodyErr
		}
		requestAnalysisBody := inspectionBody
		requestAnalysisTruncated := inspectionTruncated
		requestAnalysisDecoded := sampleComplete && inspectionDecoded
		if incrementPlan != nil {
			// Incremental plans replace the full request with only the
			// messages appended to the baseline.
			requestAnalysisBody = incrementPlan.analysisBody
			requestAnalysisTruncated = requestAuditTruncated
			requestAnalysisDecoded = true
		}
		if !requestAnalysisDecoded {
			if decoded, decodedTruncated, ok := decodeCapturedAIResponse(
				requestAuditBody, request.Header.Get("Content-Encoding"),
			); ok {
				requestAnalysisBody = decoded
				requestAnalysisTruncated = decodedTruncated
				requestAnalysisDecoded = true
			}
		}
		if requestAnalysisTruncated {
			// A complete compressed wire body can still exceed the decoded
			// analysis/capture limit. Report that as a coverage gap rather than
			// presenting the decoded prefix as a complete session.
			requestAuditTruncated = true
		}
		if !incrementPending && !requestAuditTruncated {
			if incrementInspection == nil &&
				plainLocalMITMContentEncoding(request.Header.Get("Content-Encoding")) {
				incrementInspection, _ = inspectAIRequestIncrementWithIdentity(
					request, host, requestAuditBody, sessionIdentity,
				)
			}
			if plan, ok := p.tryAcquireAIIncrementalRequest(incrementInspection); ok {
				incrementPlan = &plan
				incrementPending = true
				incrementStateKey = plan.stateKey
				requestAuditBody = plan.body
				requestAuditIncremental = plan.incremental
				requestAuditMessageCount = plan.messageCount
				requestAuditDeltaStateKey = plan.stateKey
				if strings.TrimSpace(
					request.Header.Get(protocol.HeaderChatSessionID),
				) == "" && incrementInspection.sessionID != "" {
					request.Header.Set(
						protocol.HeaderChatSessionID,
						incrementInspection.sessionID,
					)
				}
			}
		}
		if chatSessionID == "" && !requestAuditTruncated &&
			strings.TrimSpace(
				request.Header.Get(protocol.HeaderChatSessionID),
			) == "" {
			identityBody := requestAuditBody
			if requestAnalysisDecoded {
				identityBody = requestAnalysisBody
			}
			chatSessionID = deriveAIChatSessionID(
				request, host, identityBody, sessionIdentity,
			)
			if chatSessionID != "" {
				request.Header.Set(
					protocol.HeaderChatSessionID,
					chatSessionID,
				)
			}
		}
		if requestAuditBytes < 0 {
			if incrementInspection != nil && incrementInspection.bodyBytes > 0 {
				requestAuditBytes = int64(incrementInspection.bodyBytes)
			} else {
				requestAuditBytes = int64(len(requestAuditBody))
			}
		}
		if captureErr != nil {
			log.Printf(
				"local AI request capture failed host=%q: %v; continuing locally",
				host,
				captureErr,
			)
		}
		if !requestContentAnalyzed {
			analysisBody := requestAuditBody
			if requestAnalysisDecoded {
				analysisBody = requestAnalysisBody
			}
			requestContent = telemetry.AnalyzeRequestContent(analysisBody)
			requestContent.Truncated =
				requestContent.Truncated || requestAnalysisTruncated
			requestContentAnalyzed = true
		}
		requestStructure := requestContent.Structure
		if p.config.Telemetry != nil && (!sampleComplete || incrementPlan != nil) {
			p.config.Telemetry.SetAIContent(flowID, telemetry.AIContent{
				Model:            requestContent.Model,
				RequestPreview:   requestContent.Preview,
				RequestStructure: requestStructure,
				Truncated:        requestAuditTruncated || requestContent.Truncated,
			})
			if sessionID := requestContent.SessionID; sessionID != "" {
				chatSessionID = sessionID
				p.config.Telemetry.SetChatSessionID(flowID, sessionID)
				request.Header.Set(protocol.HeaderChatSessionID, sessionID)
			}
		}
		if incrementPlan == nil && incrementInspection != nil {
			if plan, ok := p.acquireAIRequestLedgerPlan(
				incrementInspection, classification,
			); ok {
				incrementPlan = &plan
				incrementPending = true
				incrementStateKey = plan.stateKey
				requestAuditBody = plan.body
				requestAuditIncremental = plan.incremental
				requestAuditMessageCount = plan.messageCount
				requestAuditDeltaStateKey = plan.stateKey
				requestAuditTruncated = false
				requestAnalysisBody = plan.analysisBody
				requestAnalysisTruncated = false
				requestAnalysisDecoded = true
				if strings.TrimSpace(
					request.Header.Get(protocol.HeaderChatSessionID),
				) == "" && incrementInspection.sessionID != "" {
					request.Header.Set(
						protocol.HeaderChatSessionID,
						incrementInspection.sessionID,
					)
				}
			}
		}
		reason := ""
		if captureErr != nil {
			reason = "request_capture_error"
		} else if requestAuditTruncated {
			reason = "request_capture_truncated"
		}
		requestMatchHeaders := localAIAuditHeaders(request.Header)
		analysisRequired := incrementPlan == nil ||
			len(incrementPlan.analysisIDs) > 0
		if analysisRequired {
			requestMatchBody := requestAnalysisBody
			var requestDecodeErr error
			if requestAnalysisDecoded {
				// requestAnalysisBody already contains decoded transport bytes.
				// Keeping the origin Content-Encoding here caused a second gzip or
				// zstd pass over JSON and incorrectly reported incomplete coverage.
				delete(requestMatchHeaders, "Content-Encoding")
			} else {
				requestMatchBody, requestDecodeErr = decodeLocalAIReportBody(
					requestAnalysisBody, requestMatchHeaders,
				)
			}
			if requestAnalysisTruncated && reason == "" {
				reason = "request_capture_truncated"
			}
			if requestDecodeErr != nil && reason == "" {
				reason = localAIDecodeFailureReason("request", requestDecodeErr)
			}
			if requestDecodeErr != nil {
				log.Printf(
					"local AI request rule check could not decode host=%q process=%q encoding=%q error=%v; original request remains unchanged",
					host,
					meta.process.Executable,
					request.Header.Get("Content-Encoding"),
					requestDecodeErr,
				)
			}
			requestMatchComplete := !requestAuditTruncated &&
				!requestAnalysisTruncated &&
				captureErr == nil && requestDecodeErr == nil
			requestMatchSHA256 := ""
			if requestMatchComplete {
				requestMatchSHA256 = localContentSHA256(requestMatchBody)
			}
			result := localAIReportRegexResult(
				flowID+":request", aimatch.DirectionRequest, aiProtocol,
				requestMatchBody, nil, requestMatchHeaders, nil, 0,
				requestMatchComplete, reason, requestMatchSHA256,
			)
			requestRegexResult = &result
			if p.config.Telemetry != nil {
				p.config.Telemetry.SetAIRequestMatch(flowID, &result)
			}
			if incrementPlan != nil &&
				result.Status == aimatch.CoverageComplete {
				p.markAIRequestMessagesAnalyzed(*incrementPlan)
			}
		}
		if requestAuditTruncated && captureErr == nil && !sampleComplete {
			restoredBody, capturedRequest, captured, captureErr :=
				p.captureCompleteRequestBody(
					request.Body, flowID+":request",
					request.Header.Get("Content-Encoding"),
				)
			request.Body = restoredBody
			if captureErr != nil {
				log.Printf(
					"local AI request lossless capture failed flow=%q: %v; forwarding restored request and reporting coverage gap",
					flowID, captureErr,
				)
				requestAuditBody = nil
				requestAuditTruncated = true
			} else if captured {
				requestAuditBody = nil
				requestAuditBytes = capturedRequest.Bytes
				requestAuditTruncated = false
				requestAuditCaptureID = capturedRequest.ID
				requestAuditCaptureFile = capturedRequest.Path
				requestAuditCaptureSHA256 = capturedRequest.SHA256
				inspectedBody, readErr := os.ReadFile(capturedRequest.Path)
				if readErr != nil {
					log.Printf(
						"read captured AI request for inspection flow=%q: %v",
						flowID, readErr,
					)
				} else {
					if incrementInspection == nil {
						incrementInspection, _ =
							inspectDecodedAIRequestIncrementWithIdentity(
								request, host, inspectedBody, sessionIdentity,
							)
					}
					if chatSessionID == "" {
						if incrementInspection != nil {
							chatSessionID = incrementInspection.sessionID
						}
						if chatSessionID == "" {
							chatSessionID = deriveAIChatSessionID(
								request, host, inspectedBody, sessionIdentity,
							)
						}
					}
					if !incrementPending && incrementInspection != nil {
						if plan, ok := p.acquireAIRequestLedgerPlan(
							incrementInspection, classification,
						); ok {
							incrementPlan = &plan
							incrementPending = true
							incrementStateKey = plan.stateKey
							requestAuditIncremental = plan.incremental
							requestAuditMessageCount = plan.messageCount
							requestAuditDeltaStateKey = plan.stateKey
							requestAuditTruncated = false
							if !plan.hasReport || plan.incremental {
								_ = os.Remove(capturedRequest.Path)
								requestAuditCaptureID = ""
								requestAuditCaptureFile = ""
								requestAuditCaptureSHA256 = ""
								requestAuditCaptureBytes = 0
								requestAuditBody = plan.body
							} else {
								// The complete request is already retained as the
								// report capture. Sending both the capture identity
								// and an inline copy is rejected by the platform and
								// needlessly duplicates a large payload.
								requestAuditBody = nil
							}
							requestAnalysisBody = plan.analysisBody
							requestAnalysisTruncated = false
							requestAnalysisDecoded = true
						}
					}
				}
				if chatSessionID == "" {
					if captureFile, openErr := openLocalAICapture(capturedRequest); openErr == nil {
						chatSessionID = deriveAIChatSessionIDFromReader(
							captureFile, request, host, sessionIdentity,
						)
						_ = captureFile.Close()
					} else {
						log.Printf(
							"open captured AI request for session identity flow=%q: %v",
							flowID, openErr,
						)
					}
				}
				if chatSessionID != "" {
					request.Header.Set(
						protocol.HeaderChatSessionID, chatSessionID,
					)
					if p.config.Telemetry != nil {
						p.config.Telemetry.SetChatSessionID(
							flowID, chatSessionID,
						)
					}
				}
				if incrementPlan != nil {
					if len(incrementPlan.analysisIDs) > 0 {
						analysisHeaders := localAIAuditHeaders(request.Header)
						delete(analysisHeaders, "Content-Encoding")
						delete(analysisHeaders, "Content-Length")
						result := localAIReportRegexResult(
							flowID+":request", aimatch.DirectionRequest, aiProtocol,
							incrementPlan.analysisBody, nil, analysisHeaders,
							nil, 0, true, "", localContentSHA256(incrementPlan.analysisBody),
						)
						if p.config.Telemetry != nil {
							p.config.Telemetry.SetAIRequestMatch(flowID, &result)
						}
						requestRegexResult = &result
						if result.Status == aimatch.CoverageComplete {
							p.markAIRequestMessagesAnalyzed(*incrementPlan)
						}
					}
				} else {
					capture := aimatch.Capture{
						ID: flowID + ":request", Direction: aimatch.DirectionRequest,
						Protocol: aiProtocol, ContentType: request.Header.Get("Content-Type"),
						Complete:      true,
						ContentSHA256: capturedRequest.SHA256,
					}
					if result, matchErr := analyzeLocalAICaptureRegex(
						capturedRequest.Path, capture, requestMatchHeaders, nil, 0,
					); matchErr == nil {
						if p.config.Telemetry != nil {
							p.config.Telemetry.SetAIRequestMatch(flowID, &result)
						}
						requestRegexResult = &result
					} else {
						log.Printf("stream complete AI request for local match flow=%q failed: %v", flowID, matchErr)
					}
				}
			}
		}
		if requestAuditTruncated && sampleComplete {
			// There is no un-read wire tail to capture. Either decoding hit the
			// hard bound or the format cannot be decoded completely; the report
			// below carries an explicit truncated/coverage-gap state.
			requestAuditBody = nil
		}
		if captureErr != nil && requestAuditCaptureID == "" {
			requestAuditBody = nil
			requestAuditTruncated = true
		}
		if !incrementPending && incrementInspection != nil {
			if plan, ok := p.acquireAIRequestLedgerPlan(
				incrementInspection, classification,
			); ok {
				incrementPlan = &plan
				incrementPending = true
				incrementStateKey = plan.stateKey
				requestAuditBody = plan.body
				requestAuditIncremental = plan.incremental
				requestAuditMessageCount = plan.messageCount
				requestAuditDeltaStateKey = plan.stateKey
				requestAuditTruncated = false
				requestAnalysisBody = plan.analysisBody
				requestAnalysisDecoded = true
				requestAnalysisTruncated = false
			} else {
				incrementStateKey, requestAuditMessageCount =
					p.reserveFullAIAuditBaseline(incrementInspection, classification)
				if incrementStateKey != "" {
					incrementPending = true
					requestAuditDeltaStateKey = incrementStateKey
					requestAuditIncremental = false
				}
			}
		}
		requestCaptureBody := requestAuditBody
		requestCaptureNeedsDecodedCopy := false
		if incrementPlan == nil && requestAnalysisDecoded &&
			!requestAnalysisTruncated &&
			!plainLocalMITMContentEncoding(request.Header.Get("Content-Encoding")) {
			// Compressed complete requests are transported as the verified
			// decoded body. This allows local structure analysis, rules and the
			// management platform to consume the same complete content.
			requestCaptureBody = requestAnalysisBody
			requestCaptureNeedsDecodedCopy = true
		}
		if requestAuditCaptureID == "" &&
			!requestAuditTruncated &&
			len(requestCaptureBody) > localAIAuditInlineBodyBytes &&
			(requestCaptureNeedsDecodedCopy ||
				plainLocalMITMContentEncoding(request.Header.Get("Content-Encoding"))) {
			capturedRequest, captureErr := p.writeLocalAICapture(
				flowID+":request", bytes.NewReader(requestCaptureBody),
			)
			if captureErr != nil {
				log.Printf(
					"local AI request report capture failed flow=%q: %v; keeping bounded inline report",
					flowID, captureErr,
				)
			} else {
				requestAuditBody = nil
				requestAuditTruncated = false
				requestAuditBytes = capturedRequest.Bytes
				requestAuditCaptureID = capturedRequest.ID
				requestAuditCaptureFile = capturedRequest.Path
				requestAuditCaptureSHA256 = capturedRequest.SHA256
				requestAuditCaptureBytes = capturedRequest.Bytes
				requestCaptureDecoded = requestCaptureNeedsDecodedCopy
			}
		}
		report := localAIAuditReport(
			request,
			host,
			scheme,
			target,
			flowID,
			flowID,
			protocol.AIAuditPhaseRequest,
			provider,
			aiProtocol,
			requestAuditBody,
			requestAuditBytes,
			requestAuditTruncated,
		)
		if chatSessionID != "" {
			report.ChatSessionID = chatSessionID
		}
		report.RequestCaptureID = requestAuditCaptureID
		report.RequestCaptureFile = requestAuditCaptureFile
		report.RequestCaptureSHA256 = requestAuditCaptureSHA256
		report.RequestCaptureBytes = requestAuditCaptureBytes
		if requestCaptureDecoded {
			delete(report.RequestHeaders, "Content-Encoding")
			report.RequestHeaders["Content-Length"] = []string{
				strconv.FormatInt(requestAuditCaptureBytes, 10),
			}
		}
		if requestRegexResult != nil && requestRegexResult.ContentSHA256 != "" {
			report.AIRegexResults = append(report.AIRegexResults, *requestRegexResult)
		}
		report.RequestIncremental = requestAuditIncremental
		report.RequestMessageCount = requestAuditMessageCount
		if incrementPlan != nil {
			report.LocalStateKey = incrementPlan.stateKey
			report.LocalMessageIDs = append(
				[]string(nil), incrementPlan.reportIDs...,
			)
			report.RequestMessageIDs = append(
				[]string(nil), incrementPlan.reportIDs...,
			)
		}
		if incrementPlan != nil && !incrementPlan.hasReport {
			p.finishIncrementalAIAudit(requestAuditDeltaStateKey, true)
			incrementSubmitted = true
		} else if p.localAIAuditWaitEnabled() && p.localGatewayPathAvailable() {
			outcome := p.submitLocalAIAudit(request.Context(), request, report)
			p.finishIncrementalAIAudit(requestAuditDeltaStateKey, outcome.delivered())
			p.acknowledgeAIAuditMessages(report, outcome.delivered())
			incrementSubmitted = true
			if outcome.blocked() {
				if p.config.Telemetry != nil {
					p.config.Telemetry.End(flowID, telemetry.EndOptions{
						State:        "closed",
						Route:        route,
						StatusCode:   http.StatusForbidden,
						RequestBytes: requestAuditBytes,
						Error:        outcome.Reason,
					})
				}
				return blockedLocalAIResponse(request, outcome.Reason), request.Close, nil
			}
		} else {
			if len(report.RequestBody) > localAIAuditAsyncBodyBytes {
				report.RequestBody = report.RequestBody[:localAIAuditAsyncBodyBytes]
				report.RequestTruncated = true
			}
			p.queueLocalAIAudit(request, report, requestAuditDeltaStateKey)
			incrementSubmitted = true
		}
	}
	// HTTP/2's server sends the interim response when the inbound body is first
	// read. By this point the bounded probe/audit has completed, so the outgoing
	// origin request must not repeat the Expect negotiation.
	request.Header.Del("Expect")
	if localMITMRequestNeedsBodyCounter(request) {
		requestCounter = &localMITMRequestBodyCounter{ReadCloser: request.Body}
		request.Body = requestCounter
	}
	var response *http.Response
	var err error
	originRequest, fallbackAttempt := p.beginLocalMITMOriginFallback(
		request,
		meta,
		host,
		scheme,
	)
	if fallbackAttempt != nil && fallbackAttempt.repeated {
		if p.config.OriginTransportIncompatibleHandler != nil {
			p.config.OriginTransportIncompatibleHandler(
				host, meta.process, string(classification.Class),
			)
		}
		log.Printf(
			"local MITM transport fallback: identical request retried after a protocol or response-integrity failure; dynamically keeping subsequent client connections on raw transport for this Guard process lifetime host=%q method=%q path=%q process=%q",
			host,
			request.Method,
			request.URL.Path,
			meta.process.Executable,
		)
	}
	response, err = p.roundTripLocalOriginWithDestination(
		originRequest,
		scheme,
		target,
		meta.destination,
		meta.origin,
	)
	requestBytes := int64(len(sample))
	if requestCounter != nil && requestCounter.bytes.Load() > requestBytes {
		requestBytes = requestCounter.bytes.Load()
	}
	if err != nil {
		originTLSIncompatible := isOriginTLSCompatibilityFailure(err)
		if originTLSIncompatible && p.config.OriginTLSIncompatibleHandler != nil {
			p.config.OriginTLSIncompatibleHandler(host, meta.process)
		}
		if fallbackAttempt != nil &&
			!fallbackAttempt.repeated &&
			!originTLSIncompatible &&
			!clientRequestCanceled(request, err) &&
			isLocalMITMOriginRetryEvidence(err) {
			p.localMITMOriginRetries.recordFailure(
				fallbackAttempt.key, time.Now(),
			)
		}
		if !originTLSIncompatible && !clientRequestCanceled(request, err) {
			if p.config.OriginTransportIncompatibleHandler != nil {
				p.config.OriginTransportIncompatibleHandler(
					host, meta.process, string(classification.Class),
				)
			}
			log.Printf(
				"local MITM dynamic transport fallback: origin request failed; keeping this app and target on raw transport for this Guard process lifetime host=%q method=%q path=%q process=%q error=%v",
				host,
				request.Method,
				request.URL.Path,
				meta.process.Executable,
				err,
			)
		}
		if route == "local_direct" &&
			!clientRequestCanceled(request, err) &&
			!originTLSIncompatible &&
			localMITMOriginFailureRequiresFailOpen(err) {
			p.noteNetworkWideFailure(
				"local MITM origin connection failed for "+target+": "+err.Error(),
				meta.process,
				target,
			)
		}
		if p.config.Telemetry != nil {
			state := "error"
			errorText := err.Error()
			if clientRequestCanceled(request, err) {
				// Browser/application cancellation (navigation, superseded SSE,
				// tab close) is a normal terminal event, not an abnormal AI
				// session. Keep it visible as closed without raising a red
				// group-level error.
				state = "closed"
				errorText = ""
			}
			p.config.Telemetry.End(flowID, telemetry.EndOptions{
				State: state, Route: route, RequestBytes: requestBytes, Error: errorText,
			})
		}
		return nil, true, err
	}
	if fallbackAttempt != nil &&
		classification.Class == aitraffic.ClassNonAI &&
		response != nil &&
		response.StatusCode >= http.StatusOK &&
		response.StatusCode < http.StatusMultipleChoices &&
		p.localMITMOriginRetries.recordSuccessfulRetry(
			fallbackAttempt.key,
			meta.source,
			time.Now(),
		) {
		if p.config.OriginTransportIncompatibleHandler != nil {
			p.config.OriginTransportIncompatibleHandler(
				host, meta.process, string(classification.Class),
			)
		}
		log.Printf(
			"local MITM dynamic transport fallback: non-AI client repeatedly reconnected and received successful responses to the same request; keeping subsequent connections on raw transport for this Guard process lifetime host=%q method=%q path=%q process=%q",
			host,
			request.Method,
			request.URL.Path,
			meta.process.Executable,
		)
	}
	if classification.Class == aitraffic.ClassAI &&
		response != nil &&
		response.Body != nil &&
		response.Body != http.NoBody &&
		response.StatusCode != http.StatusSwitchingProtocols &&
		p.localAIAuditWaitEnabled() &&
		p.localGatewayPathAvailable() {
		contentEncoding := response.Header.Get("Content-Encoding")
		responseAuditBody, responseCapture, responseCaptured, captureErr :=
			p.captureCompleteResponseBeforeDelivery(
				response, flowID+":response", contentEncoding,
				localMITMResponseSampleBytes,
			)
		responseTruncated := !responseCaptured
		decodedResponse := responseCaptured
		responseCaptureID := ""
		responseCaptureFile := ""
		responseCaptureSHA256 := ""
		if responseCaptured && responseCapture.Bytes <= int64(localAIAuditInlineBodyBytes) {
			_ = os.Remove(responseCapture.Path)
			responseTruncated = false
		} else if responseCaptured {
			responseTruncated = responseCapture.Bytes > int64(len(responseAuditBody))
			responseCaptureID = responseCapture.ID
			responseCaptureFile = responseCapture.Path
			responseCaptureSHA256 = responseCapture.SHA256
		}
		semanticIncomplete := false
		if decodedResponse && responseCaptured && captureErr == nil {
			if responseCaptureID != "" {
				semanticIncomplete = !localMITMResponseCaptureSemanticallyComplete(
					responseCaptureFile,
					response.Header.Get("Content-Type"),
					response.StatusCode,
				)
			} else {
				semanticIncomplete = !localMITMResponseSemanticallyComplete(
					responseAuditBody,
					response.Header.Get("Content-Type"),
					response.StatusCode,
				)
			}
		}
		if captureErr != nil {
			log.Printf(
				"local AI response complete capture failed host=%q: %v; no partial response will be reported",
				host,
				captureErr,
			)
		}
		responseAuditBytes := response.ContentLength
		if responseAuditBytes < 0 {
			responseAuditBytes = int64(len(responseAuditBody))
		}
		report := localAIAuditReport(
			request,
			host,
			scheme,
			target,
			flowID,
			flowID,
			protocol.AIAuditPhaseResponse,
			provider,
			aiProtocol,
			requestAuditBody,
			requestAuditBytes,
			requestAuditTruncated,
		)
		if chatSessionID != "" {
			report.ChatSessionID = chatSessionID
		}
		report.RequestCaptureID = requestAuditCaptureID
		report.RequestCaptureFile = requestAuditCaptureFile
		report.RequestCaptureSHA256 = requestAuditCaptureSHA256
		report.RequestCaptureBytes = requestAuditCaptureBytes
		report.ResponseCaptureID = responseCaptureID
		report.ResponseCaptureFile = responseCaptureFile
		report.ResponseCaptureSHA256 = responseCaptureSHA256
		if responseCaptured {
			report.ResponseCaptureBytes = responseCapture.Bytes
		}
		report.RequestIncremental = requestAuditIncremental
		report.RequestMessageCount = requestAuditMessageCount
		report.ResponseStatusCode = response.StatusCode
		report.ResponseHeaders = localAIAuditHeaders(response.Header)
		if decodedResponse {
			delete(report.ResponseHeaders, "Content-Encoding")
			decodedLength := int64(len(responseAuditBody))
			if responseCaptured {
				decodedLength = responseCapture.Bytes
			}
			report.ResponseHeaders["Content-Length"] = []string{strconv.FormatInt(decodedLength, 10)}
		}
		reason := ""
		if captureErr != nil {
			reason = "response_capture_error"
		} else if !decodedResponse {
			reason = "response_decode_unavailable"
		} else if semanticIncomplete {
			reason = "response_semantic_incomplete"
		} else if responseTruncated {
			reason = "response_capture_truncated"
		}
		analysisBody := responseAuditBody
		analysisFile := ""
		analysisComplete := decodedResponse && !responseTruncated &&
			!semanticIncomplete && captureErr == nil
		if responseCaptured {
			if responseCaptureID != "" {
				analysisFile = responseCapture.Path
			}
			analysisComplete = decodedResponse && captureErr == nil && !semanticIncomplete
			if analysisComplete {
				reason = ""
			}
		}
		var responseLedgerMessages []telemetry.AIConversationMessage
		if decodedResponse && incrementInspection != nil {
			ledgerBody := append([]byte(nil), responseAuditBody...)
			if analysisFile != "" {
				if fullBody, readErr := os.ReadFile(analysisFile); readErr == nil {
					ledgerBody = fullBody
				} else {
					log.Printf(
						"read complete AI response for local message ledger flow=%q: %v",
						flowID, readErr,
					)
				}
			}
			responseLedgerMessages = p.storeAIResponseLedgerMessages(
				incrementInspection.stateKey,
				flowID+":response",
				ledgerBody,
				response.Header.Get("Content-Type"),
				response.StatusCode,
			)
		}
		var result aimatch.Result
		if analysisFile != "" {
			var matchErr error
			result, matchErr = analyzeLocalAICaptureRegex(
				analysisFile, aimatch.Capture{
					ID: flowID + ":response", Direction: aimatch.DirectionResponse,
					Protocol: aiProtocol, ContentType: response.Header.Get("Content-Type"),
					Complete:      analysisComplete,
					CaptureReason: reason, ContentSHA256: responseCaptureSHA256,
				},
				nil, localAIAuditHeaders(response.Header), response.StatusCode,
			)
			if matchErr != nil {
				result = localAIReportRegexResult(
					flowID+":response", aimatch.DirectionResponse, aiProtocol,
					nil, nil, nil, localAIAuditHeaders(response.Header),
					response.StatusCode, false, "capture_file_read_failed", "",
				)
			}
		} else {
			analysisHeaders := localAIAuditHeaders(response.Header)
			if decodedResponse {
				delete(analysisHeaders, "Content-Encoding")
			}
			responseMatchSHA256 := ""
			if decodedResponse && !responseTruncated && captureErr == nil {
				responseMatchSHA256 = localContentSHA256(analysisBody)
			}
			result = localAIReportRegexResult(
				flowID+":response", aimatch.DirectionResponse, aiProtocol,
				nil, analysisBody, nil, analysisHeaders, response.StatusCode,
				analysisComplete, reason, responseMatchSHA256,
			)
		}
		if len(responseLedgerMessages) > 0 &&
			result.Status == aimatch.CoverageComplete {
			p.markAIResponseMessagesAnalyzed(responseLedgerMessages)
		}
		if p.config.Telemetry != nil {
			p.config.Telemetry.SetAIResponseMatch(flowID, &result)
		}
		report.AIRegexResults = append(report.AIRegexResults, result)
		if responseCaptureID == "" {
			report.ResponseBody = responseAuditBody
		}
		if responseCaptured {
			responseAuditBytes = responseCapture.Bytes
		}
		report.ResponseBodyBytes = responseAuditBytes
		report.ResponseTruncated = responseTruncated || semanticIncomplete
		report.ResponseSemanticIncomplete = semanticIncomplete
		if len(responseLedgerMessages) > 0 {
			report.LocalStateKey = responseLedgerMessages[0].StateKey
			for _, message := range responseLedgerMessages {
				if message.ID() == "" {
					continue
				}
				report.LocalMessageIDs = append(report.LocalMessageIDs, message.ID())
				report.ResponseMessageIDs = append(
					report.ResponseMessageIDs, message.ID(),
				)
			}
		}
		outcome := p.submitLocalAIAudit(request.Context(), request, report)
		p.acknowledgeAIAuditMessages(report, outcome.delivered())
		if outcome.blocked() {
			_ = response.Body.Close()
			if p.config.Telemetry != nil {
				p.config.Telemetry.End(flowID, telemetry.EndOptions{
					State:        "closed",
					Route:        route,
					StatusCode:   http.StatusForbidden,
					RequestBytes: requestBytes,
					Error:        outcome.Reason,
				})
			}
			return blockedLocalAIResponse(request, outcome.Reason), request.Close, nil
		}
	}
	if classification.Class == aitraffic.ClassAI &&
		response != nil && response.Body != nil &&
		shouldCaptureAIResponse(response.Header.Get("Content-Type"), response.Header.Get("Content-Encoding")) {
		contentEncoding := response.Header.Get("Content-Encoding")
		var responseCaptureStage *os.File
		if captureStore, storeErr := p.localAICaptureStore(); storeErr == nil {
			responseCaptureStage, storeErr = captureStore.Stage()
			if storeErr != nil {
				log.Printf("create AI response capture stage flow=%q failed: %v", flowID, storeErr)
			}
		} else {
			log.Printf("open AI response capture store flow=%q failed: %v", flowID, storeErr)
		}
		response.Body = newLocalMITMCompleteResponseCapture(
			response.Body,
			localMITMResponseSampleBytes,
			responseCaptureStage,
			func(raw []byte, totalBytes int64, rawCapturePath string, captureComplete bool) {
				body := []byte(nil)
				decoded := false
				truncated := true
				semanticIncomplete := false
				responseCaptureID := ""
				responseCaptureFile := ""
				responseCaptureSHA256 := ""
				analysisBody := body
				analysisFile := ""
				analysisComplete := false
				captureFailureReason := "response_decode_unavailable"
				if captureComplete {
					capture, previewBody, captureErr := p.publishLocalAICaptureStream(
						flowID+":response", rawCapturePath, contentEncoding,
					)
					_ = os.Remove(rawCapturePath)
					if captureErr == nil {
						body = previewBody
						decoded = true
						truncated = capture.Bytes > int64(len(previewBody))
						totalBytes = capture.Bytes
						if capture.Bytes > int64(localAIAuditInlineBodyBytes) {
							responseCaptureID = capture.ID
							responseCaptureFile = capture.Path
							responseCaptureSHA256 = capture.SHA256
							analysisFile = capture.Path
						} else {
							// Small decoded bodies travel inline and need no
							// durable capture file after this point.
							_ = os.Remove(capture.Path)
						}
						// The decoded copy or verified capture file is complete;
						// only the bounded local preview may be truncated.
						analysisComplete = true
					} else {
						captureFailureReason = localAIDecodeFailureReason(
							"response", captureErr,
						)
						log.Printf(
							"publish complete AI response capture flow=%q failed: %v; no partial response will be reported",
							flowID, captureErr,
						)
					}
				} else if rawCapturePath != "" {
					_ = os.Remove(rawCapturePath)
				}
				analysisBody = body
				if decoded && captureComplete {
					if analysisFile != "" {
						semanticIncomplete = !localMITMResponseCaptureSemanticallyComplete(
							analysisFile,
							response.Header.Get("Content-Type"),
							response.StatusCode,
						)
					} else {
						semanticIncomplete = !localMITMResponseSemanticallyComplete(
							body,
							response.Header.Get("Content-Type"),
							response.StatusCode,
						)
					}
				}
				if semanticIncomplete {
					// A clean TCP/HTTP EOF is not proof that a streaming model
					// response completed. Keep this distinct from a bounded
					// preview: the capture can be byte-complete while the
					// provider event stream is semantically incomplete.
					analysisComplete = false
				}
				var responseLedgerMessages []telemetry.AIConversationMessage
				if captureComplete && decoded && incrementInspection != nil {
					ledgerBody := append([]byte(nil), body...)
					if analysisFile != "" {
						if fullBody, readErr := os.ReadFile(analysisFile); readErr == nil {
							ledgerBody = fullBody
						} else {
							log.Printf(
								"read complete AI response for local message ledger flow=%q: %v",
								flowID, readErr,
							)
						}
					}
					responseLedgerMessages = p.storeAIResponseLedgerMessages(
						incrementInspection.stateKey,
						flowID+":response",
						ledgerBody,
						response.Header.Get("Content-Type"),
						response.StatusCode,
					)
				}
				var responseRegexResult *aimatch.Result
				if p.config.Telemetry != nil {
					preview, _ := telemetry.ResponseContentPreview(body)
					requestProtocol := sessionproto.APIUnknown
					if requestContent.Structure != nil && requestContent.Structure.Protocol != nil {
						requestProtocol = requestContent.Structure.Protocol.API
					}
					structure := telemetry.ResponseStructureWithProtocol(body, preview, requestProtocol)
					if decoded {
						p.config.Telemetry.RecordAIResponse(
							flowID,
							preview,
							structure,
							truncated || semanticIncomplete,
							telemetry.AIUpstreamError(body),
						)
						responseSessionID := telemetry.ResponseSessionID(body)
						if responseSessionID != "" &&
							(chatSessionID == "" || strings.HasPrefix(chatSessionID, "ai-session-")) {
							chatSessionID = responseSessionID
							request.Header.Set(protocol.HeaderChatSessionID, responseSessionID)
							p.config.Telemetry.SetChatSessionID(flowID, responseSessionID)
						}
						if model := telemetry.ResponseModel(body); model != "" {
							p.config.Telemetry.SetAIContent(flowID, telemetry.AIContent{
								Model: model,
							})
						}
					}
				}
				reason := ""
				if !decoded {
					reason = captureFailureReason
				} else if semanticIncomplete {
					reason = "response_semantic_incomplete"
				} else if !analysisComplete {
					reason = "response_capture_truncated"
				}
				var result aimatch.Result
				if analysisFile != "" {
					var matchErr error
					result, matchErr = analyzeLocalAICaptureRegex(
						analysisFile, aimatch.Capture{
							ID: flowID + ":response", Direction: aimatch.DirectionResponse,
							Protocol: aiProtocol, ContentType: response.Header.Get("Content-Type"),
							Complete:      analysisComplete,
							CaptureReason: reason, ContentSHA256: responseCaptureSHA256,
						},
						nil, localAIAuditHeaders(response.Header), response.StatusCode,
					)
					if matchErr != nil {
						result = localAIReportRegexResult(
							flowID+":response", aimatch.DirectionResponse, aiProtocol,
							nil, nil, nil, localAIAuditHeaders(response.Header),
							response.StatusCode, false, "capture_file_read_failed", "",
						)
					}
				} else {
					analysisHeaders := localAIAuditHeaders(response.Header)
					if decoded {
						delete(analysisHeaders, "Content-Encoding")
					}
					responseMatchSHA256 := ""
					if decoded && analysisComplete {
						responseMatchSHA256 = localContentSHA256(analysisBody)
					}
					result = localAIReportRegexResult(
						flowID+":response", aimatch.DirectionResponse, aiProtocol,
						nil, analysisBody, nil, analysisHeaders, response.StatusCode,
						analysisComplete, reason, responseMatchSHA256,
					)
				}
				responseRegexResult = &result
				if len(responseLedgerMessages) > 0 &&
					result.Status == aimatch.CoverageComplete {
					p.markAIResponseMessagesAnalyzed(responseLedgerMessages)
				}
				if p.config.Telemetry != nil {
					p.config.Telemetry.SetAIResponseMatch(flowID, &result)
				}
				if p.localAIAuditWaitEnabled() && p.localGatewayPathAvailable() {
					return
				}
				report := localAIAuditReport(
					request,
					host,
					scheme,
					target,
					flowID,
					flowID,
					protocol.AIAuditPhaseResponse,
					provider,
					aiProtocol,
					requestAuditBody,
					requestAuditBytes,
					requestAuditTruncated,
				)
				if chatSessionID != "" {
					report.ChatSessionID = chatSessionID
				}
				report.RequestCaptureID = requestAuditCaptureID
				report.RequestCaptureFile = requestAuditCaptureFile
				report.RequestCaptureSHA256 = requestAuditCaptureSHA256
				report.RequestCaptureBytes = requestAuditCaptureBytes
				if responseRegexResult != nil && responseRegexResult.ContentSHA256 != "" {
					report.AIRegexResults = append(report.AIRegexResults, *responseRegexResult)
				}
				report.RequestIncremental = requestAuditIncremental
				report.RequestMessageCount = requestAuditMessageCount
				report.ResponseCaptureID = responseCaptureID
				report.ResponseCaptureFile = responseCaptureFile
				report.ResponseCaptureSHA256 = responseCaptureSHA256
				if responseCaptureID != "" {
					report.ResponseCaptureBytes = totalBytes
				}
				report.ResponseStatusCode = response.StatusCode
				report.ResponseHeaders = localAIAuditHeaders(response.Header)
				reportBody := body
				if responseCaptureID == "" && len(reportBody) > localAIAuditAsyncBodyBytes {
					reportBody = reportBody[:localAIAuditAsyncBodyBytes]
					truncated = true
				}
				if decoded {
					delete(report.ResponseHeaders, "Content-Encoding")
				}
				if responseCaptureID == "" {
					report.ResponseBody = append([]byte(nil), reportBody...)
				}
				if totalBytes <= 0 {
					totalBytes = response.ContentLength
				}
				if totalBytes < 0 {
					totalBytes = int64(len(raw))
				}
				if decoded {
					report.ResponseHeaders["Content-Length"] = []string{
						strconv.FormatInt(totalBytes, 10),
					}
				}
				report.ResponseBodyBytes = totalBytes
				report.ResponseTruncated = truncated || semanticIncomplete
				report.ResponseSemanticIncomplete = semanticIncomplete
				if len(responseLedgerMessages) > 0 {
					report.LocalStateKey = responseLedgerMessages[0].StateKey
					for _, message := range responseLedgerMessages {
						if message.ID() == "" {
							continue
						}
						report.LocalMessageIDs = append(
							report.LocalMessageIDs, message.ID(),
						)
						report.ResponseMessageIDs = append(
							report.ResponseMessageIDs, message.ID(),
						)
					}
				}
				p.queueLocalAIAudit(request, report)
			},
		)
	}
	if response != nil && response.Body != nil &&
		response.StatusCode != http.StatusSwitchingProtocols &&
		response.ContentLength < 0 {
		response.Body = newLocalMITMResponseCounter(
			response.Body,
			func(responseBytes int64) {
				if p.config.Telemetry != nil {
					p.config.Telemetry.UpdateResponseBytes(flowID, responseBytes)
				}
			},
		)
	}
	deferResponseEnd := response != nil &&
		response.Body != nil &&
		response.Body != http.NoBody &&
		response.StatusCode != http.StatusSwitchingProtocols
	if p.config.Telemetry != nil && !deferResponseEnd {
		p.config.Telemetry.End(flowID, telemetry.EndOptions{
			State: "closed", Route: route, StatusCode: response.StatusCode,
			RequestBytes:  requestBytes,
			ResponseBytes: int64(max(0, int(response.ContentLength))),
			Latency:       time.Since(started),
		})
	}
	if response != nil &&
		response.Body != nil &&
		response.Body != http.NoBody &&
		response.StatusCode != http.StatusSwitchingProtocols {
		response.Body = &localMITMOriginFailureBody{
			ReadCloser: response.Body,
			observed: func() {
				if fallbackAttempt != nil {
					p.localMITMOriginRetries.recordFailure(
						fallbackAttempt.key, time.Now(),
					)
				}
				if p.config.OriginTransportIncompatibleHandler != nil {
					p.config.OriginTransportIncompatibleHandler(
						host, meta.process, string(classification.Class),
					)
				}
				log.Printf(
					"local MITM dynamic transport fallback: response integrity failure; keeping this app and target on raw transport for this Guard process lifetime host=%q method=%q path=%q process=%q",
					host,
					request.Method,
					request.URL.Path,
					meta.process.Executable,
				)
			},
		}
	}
	if deferResponseEnd {
		response.Body = newLocalMITMResponseLifecycle(
			response.Body,
			func(responseBytes int64) {
				if p.config.Telemetry == nil {
					return
				}
				p.config.Telemetry.UpdateResponseBytes(flowID, responseBytes)
				p.config.Telemetry.End(flowID, telemetry.EndOptions{
					State:         "closed",
					Route:         route,
					StatusCode:    response.StatusCode,
					RequestBytes:  requestBytes,
					ResponseBytes: responseBytes,
					Latency:       time.Since(started),
				})
			},
		)
	}
	return response, request.Close, nil
}

func externalAccessBlockedResponse(request *http.Request) *http.Response {
	const message = "blocked by terminal external access policy\n"
	return &http.Response{
		StatusCode: http.StatusForbidden,
		Status:     "403 Forbidden",
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type": []string{"text/plain; charset=utf-8"},
		},
		Body:          io.NopCloser(strings.NewReader(message)),
		ContentLength: int64(len(message)),
		Close:         true,
		Request:       request,
	}
}

func terminalSessionID(body []byte) string {
	// Only complete JSON is authoritative. Explicit request headers remain the
	// earlier fallback for truncated or malformed bodies.
	return telemetry.RequestSessionID(body)
}

type localMITMRequestBodyCounter struct {
	io.ReadCloser
	bytes atomic.Int64
}

type localMITMRequestCapture struct {
	reader    io.ReadCloser
	buffer    bytes.Buffer
	limit     int
	bytes     int64
	truncated bool
	mu        sync.Mutex
	done      chan struct{}
	doneOnce  sync.Once
}

func newLocalMITMRequestCapture(reader io.ReadCloser, limit int) *localMITMRequestCapture {
	return &localMITMRequestCapture{reader: reader, limit: limit, done: make(chan struct{})}
}

func (capture *localMITMRequestCapture) Read(buffer []byte) (int, error) {
	count, err := capture.reader.Read(buffer)
	if count > 0 {
		capture.mu.Lock()
		capture.bytes += int64(count)
		if remaining := capture.limit - capture.buffer.Len(); remaining > 0 {
			take := min(count, remaining)
			_, _ = capture.buffer.Write(buffer[:take])
			if take < count {
				capture.truncated = true
			}
		} else {
			capture.truncated = true
		}
		capture.mu.Unlock()
	}
	if err != nil {
		capture.finish()
	}
	return count, err
}

// Close is deliberately a no-op so a Gateway transport failure before body
// delivery can still replay the same request through local fallback.
func (capture *localMITMRequestCapture) Close() error {
	capture.finish()
	return nil
}

func (capture *localMITMRequestCapture) finish() {
	capture.doneOnce.Do(func() { close(capture.done) })
}

func (capture *localMITMRequestCapture) Snapshot(ctx context.Context) ([]byte, int64, bool) {
	if capture == nil {
		return nil, 0, false
	}
	waitContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	select {
	case <-capture.done:
	case <-waitContext.Done():
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([]byte(nil), capture.buffer.Bytes()...), capture.bytes, capture.truncated
}

type localMITMResponsePreview struct {
	body    io.ReadCloser
	buffer  bytes.Buffer
	limit   int
	bytes   int64
	once    sync.Once
	onClose func([]byte, int64)
}

type localMITMResponseCounter struct {
	body   io.ReadCloser
	bytes  atomic.Int64
	once   sync.Once
	onDone func(int64)
}

func newLocalMITMResponseCounter(
	body io.ReadCloser,
	onDone func(int64),
) io.ReadCloser {
	return &localMITMResponseCounter{body: body, onDone: onDone}
}

// localMITMResponseLifecycle keeps the session active until the response body
// actually reaches EOF or is closed by the client. Marking long SSE sessions
// closed immediately after receiving headers made still-running model calls
// look finished and exposed them to terminal retention/reporting decisions.
type localMITMResponseLifecycle struct {
	body   io.ReadCloser
	bytes  atomic.Int64
	once   sync.Once
	onDone func(int64)
}

func newLocalMITMResponseLifecycle(
	body io.ReadCloser,
	onDone func(int64),
) io.ReadCloser {
	return &localMITMResponseLifecycle{body: body, onDone: onDone}
}

func (reader *localMITMResponseLifecycle) Read(buffer []byte) (int, error) {
	count, err := reader.body.Read(buffer)
	if count > 0 {
		reader.bytes.Add(int64(count))
	}
	if err != nil {
		reader.finish()
	}
	return count, err
}

func (reader *localMITMResponseLifecycle) Close() error {
	err := reader.body.Close()
	reader.finish()
	return err
}

func (reader *localMITMResponseLifecycle) finish() {
	reader.once.Do(func() {
		if reader.onDone != nil {
			reader.onDone(reader.bytes.Load())
		}
	})
}

func (reader *localMITMResponseCounter) Read(buffer []byte) (int, error) {
	count, err := reader.body.Read(buffer)
	if count > 0 {
		reader.bytes.Add(int64(count))
	}
	if errors.Is(err, io.EOF) {
		reader.finish()
	}
	return count, err
}

func (reader *localMITMResponseCounter) Close() error {
	reader.finish()
	return reader.body.Close()
}

func (reader *localMITMResponseCounter) finish() {
	reader.once.Do(func() {
		if reader.onDone != nil {
			reader.onDone(reader.bytes.Load())
		}
	})
}

func newLocalMITMResponsePreview(body io.ReadCloser, limit int, onClose func([]byte, int64)) io.ReadCloser {
	return &localMITMResponsePreview{body: body, limit: limit, onClose: onClose}
}

func localContentSHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

type localMITMCompleteResponseCapture struct {
	body      io.ReadCloser
	limit     int
	preview   bytes.Buffer
	stage     *os.File
	stagePath string
	total     int64
	writeErr  error
	once      sync.Once
	onClose   func([]byte, int64, string, bool)
}

func newLocalMITMCompleteResponseCapture(
	body io.ReadCloser,
	limit int,
	stage *os.File,
	onClose func([]byte, int64, string, bool),
) io.ReadCloser {
	stagePath := ""
	if stage != nil {
		stagePath = stage.Name()
	}
	return &localMITMCompleteResponseCapture{
		body: body, limit: limit, stage: stage, stagePath: stagePath, onClose: onClose,
	}
}

func (reader *localMITMCompleteResponseCapture) Read(buffer []byte) (int, error) {
	count, err := reader.body.Read(buffer)
	if count > 0 {
		reader.total += int64(count)
		if reader.preview.Len() < reader.limit {
			remaining := reader.limit - reader.preview.Len()
			if count < remaining {
				remaining = count
			}
			_, _ = reader.preview.Write(buffer[:remaining])
		}
		if reader.stage != nil && reader.writeErr == nil {
			written, writeErr := reader.stage.Write(buffer[:count])
			if writeErr != nil {
				reader.writeErr = writeErr
			} else if written != count {
				reader.writeErr = io.ErrShortWrite
			}
		}
	}
	if errors.Is(err, io.EOF) {
		reader.finish(true)
	} else if err != nil {
		reader.finish(false)
	}
	return count, err
}

func (reader *localMITMCompleteResponseCapture) Close() error {
	reader.finish(false)
	return reader.body.Close()
}

func (reader *localMITMCompleteResponseCapture) finish(readComplete bool) {
	reader.once.Do(func() {
		complete := readComplete && reader.writeErr == nil && reader.stage != nil
		if reader.stage != nil {
			if closeErr := reader.stage.Close(); closeErr != nil {
				complete = false
				reader.writeErr = closeErr
			}
		}
		if reader.onClose != nil {
			reader.onClose(
				append([]byte(nil), reader.preview.Bytes()...),
				reader.total, reader.stagePath, complete,
			)
		}
		if !complete && reader.stagePath != "" {
			_ = os.Remove(reader.stagePath)
		}
	})
}

func (reader *localMITMResponsePreview) Read(buffer []byte) (int, error) {
	count, err := reader.body.Read(buffer)
	if count > 0 {
		reader.bytes += int64(count)
		if reader.buffer.Len() < reader.limit {
			remaining := reader.limit - reader.buffer.Len()
			if count < remaining {
				remaining = count
			}
			_, _ = reader.buffer.Write(buffer[:remaining])
		}
	}
	if errors.Is(err, io.EOF) {
		reader.finish()
	}
	return count, err
}

func (reader *localMITMResponsePreview) Close() error {
	reader.finish()
	return reader.body.Close()
}

func (reader *localMITMResponsePreview) finish() {
	reader.once.Do(func() {
		if reader.onClose != nil {
			reader.onClose(
				append([]byte(nil), reader.buffer.Bytes()...),
				reader.bytes,
			)
		}
	})
}

func shouldCaptureAIResponse(contentType, contentEncoding string) bool {
	if !supportedAIResponseEncoding(contentEncoding) {
		return false
	}
	contentType = strings.ToLower(contentType)
	return strings.Contains(contentType, "json") ||
		strings.Contains(contentType, "text/event-stream") ||
		strings.HasPrefix(contentType, "text/") ||
		strings.TrimSpace(contentType) == "" ||
		strings.Contains(contentType, "application/octet-stream")
}

func localMITMResponseSemanticallyComplete(
	body []byte,
	contentType string,
	_ int,
) bool {
	if !localMITMLooksLikeSSE(body, contentType) {
		return true
	}
	return streamparse.EventStreamComplete(bytes.NewReader(body))
}

func localMITMResponseCaptureSemanticallyComplete(
	path string,
	contentType string,
	statusCode int,
) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	if strings.Contains(
		strings.ToLower(strings.TrimSpace(contentType)),
		"text/event-stream",
	) {
		_, _ = file.Seek(0, io.SeekStart)
		return streamparse.EventStreamComplete(file)
	}
	prefix := make([]byte, 64<<10)
	count, readErr := file.Read(prefix)
	if readErr != nil && readErr != io.EOF {
		return false
	}
	if !sessionproto.LooksLikeSSE(prefix[:count]) {
		return true
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return false
	}
	return streamparse.EventStreamComplete(file)
}

func localMITMLooksLikeSSE(body []byte, contentType string) bool {
	if strings.Contains(
		strings.ToLower(strings.TrimSpace(contentType)),
		"text/event-stream",
	) {
		return true
	}
	return sessionproto.LooksLikeSSE(body)
}

func supportedAIResponseEncoding(value string) bool {
	for _, encoding := range strings.Split(strings.ToLower(strings.TrimSpace(value)), ",") {
		switch strings.TrimSpace(encoding) {
		case "", "identity", "gzip", "x-gzip", "deflate", "zstd":
		default:
			return false
		}
	}
	return true
}

func plainLocalMITMContentEncoding(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "" || value == "identity"
}

func (reader *localMITMRequestBodyCounter) Read(buffer []byte) (int, error) {
	count, err := reader.ReadCloser.Read(buffer)
	reader.bytes.Add(int64(count))
	return count, err
}

// A failed RoundTrip may close the body it was given. The wrapper's close is
// deliberately a no-op so the terminal can still replay an untouched body
// through its direct fallback. The original body is closed by the caller.
func (reader *localMITMRequestBodyCounter) Close() error {
	return nil
}

func (p *Proxy) roundTripLocalOrigin(
	request *http.Request,
	scheme string,
	target string,
) (*http.Response, error) {
	return p.roundTripLocalOriginWithState(request, scheme, target, nil)
}

func (p *Proxy) roundTripLocalOriginWithState(
	request *http.Request,
	scheme string,
	target string,
	state *localMITMOriginState,
) (*http.Response, error) {
	return p.roundTripLocalOriginWithDestination(request, scheme, target, target, state)
}

func (p *Proxy) roundTripLocalOriginWithDestination(
	request *http.Request,
	scheme string,
	target string,
	destination string,
	state *localMITMOriginState,
) (*http.Response, error) {
	if p == nil || p.directHTTPTransport == nil {
		return nil, errors.New("local origin transport is unavailable")
	}
	forward := request.Clone(request.Context())
	forward.RequestURI = ""
	forward.Header = request.Header.Clone()
	sanitizeLocalOriginHeaders(
		forward.Header,
		strings.EqualFold(strings.TrimSpace(request.Header.Get("Upgrade")), "websocket"),
	)
	originAuthority, hostHeader := localOriginAuthority(request.Host, target)
	forward.URL = &url.URL{
		Scheme:   scheme,
		Host:     originAuthority,
		Path:     request.URL.Path,
		RawPath:  request.URL.RawPath,
		RawQuery: request.URL.RawQuery,
	}
	forward.Host = hostHeader
	if originTransport, ok := forward.Context().Value(
		localMITMOriginRoundTripperContextKey{},
	).(http.RoundTripper); ok && originTransport != nil {
		return originTransport.RoundTrip(forward)
	}
	if proxyAddress := originalUpstreamProxy(request.Context()); proxyAddress != "" {
		transport, transportErr := p.localOriginTransportForProxy(proxyAddress)
		if transportErr != nil {
			return nil, transportErr
		}
		// The application reached this request through an explicitly supplied
		// non-loopback HTTP proxy. Keep that exact original egress for both
		// audited and non-AI traffic instead of silently bypassing the proxy or
		// treating its listening port as the origin port.
		response, responseErr := transport.RoundTrip(forward)
		if responseErr != nil {
			return nil, responseErr
		}
		if localOriginProxyRetrySafeStatus(forward.Method, response) {
			if response.Body != nil {
				_ = response.Body.Close()
			}
			return nil, fmt.Errorf("configured upstream proxy returned %s", response.Status)
		}
		return response, nil
	}
	if p.config.LocalProxyRoute == nil &&
		localOriginDestinationRequiresPinning(target, destination) {
		transport := p.directOriginTransportForDestination(target, destination)
		if transport == nil {
			return nil, errors.New("local origin destination transport is unavailable")
		}
		response, err := transport.RoundTrip(forward)
		if err != nil {
			return nil, err
		}
		return response, nil
	}
	bypassHost := normalizeLocalMITMHost(request.Host)
	if bypassHost == "" {
		bypassHost = normalizeLocalMITMHost(hostHeader)
	}
	if p.directOriginFallback != nil &&
		p.config.LocalProxyRoute != nil &&
		!p.config.LocalProxyRoute(bypassHost, destination) {
		// Preserve the application's original network path after interception:
		// proxy bypasses and a disabled system proxy must use a direct socket,
		// while an active system proxy keeps the configured proxy transport.
		// This decision does not bypass Guard capture or policy evaluation.
		failureKey := bypassHost + "\x00" + destination
		if p.directOriginBypassRecentlyFailed(failureKey) &&
			p.directHTTPTransport != nil &&
			p.localOriginProxyFallbackAllowed() {
			return p.directHTTPTransport.RoundTrip(forward)
		}
		var directBody *localMITMRequestBodyCounter
		if forward.Body != nil {
			directBody = &localMITMRequestBodyCounter{ReadCloser: forward.Body}
			forward.Body = directBody
		}
		directRequest := forward
		var cancelDirect context.CancelFunc
		var directHeaderTimer *time.Timer
		if localOriginRetryWithoutProxySafe(request) {
			// A bypass-route GET/HEAD may otherwise spend the transport's full
			// TLS timeout on a direct path that is unavailable from Guard before
			// falling back to the already configured local proxy. Bound only
			// replay-safe methods; requests with bodies keep the original path
			// until a concrete dial error proves they were not sent.
			directContext, cancel := context.WithCancel(forward.Context())
			cancelDirect = cancel
			directHeaderTimer = time.AfterFunc(localOriginProxySafeHeaderTimeout, cancelDirect)
			directRequest = forward.Clone(directContext)
		}
		response, directErr := p.directOriginTransportForDestination(target, destination).RoundTrip(directRequest)
		if directHeaderTimer != nil && !directHeaderTimer.Stop() {
			// The header deadline won the race against the direct transport.
			// Treat it as a failed attempt so the configured proxy can serve a
			// replay-safe request and no partially canceled response escapes.
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			response = nil
			directErr = context.DeadlineExceeded
		}
		if directErr == nil {
			p.directOriginBypassFailed.Delete(failureKey)
			if cancelDirect != nil {
				return retainLocalOriginResponseContext(response, cancelDirect), nil
			}
			return response, nil
		}
		if cancelDirect != nil {
			cancelDirect()
		}
		if p.directHTTPTransport == nil ||
			!p.localOriginProxyFallbackAllowed() ||
			request.Context().Err() != nil ||
			!localOriginCanFallbackAfterDirectFailure(request, directErr, directBody) {
			return nil, directErr
		}
		p.directOriginBypassFailed.Store(
			failureKey,
			time.Now().Add(localOriginDirectBypassFailureTTL),
		)
		log.Printf(
			"local origin original direct path failed; falling back to configured local proxy host=%q destination=%q error=%v",
			hostHeader,
			destination,
			directErr,
		)
		return p.directHTTPTransport.RoundTrip(forward)
	}
	if state != nil && state.direct.Load() && p.directOriginFallback != nil {
		response, err := p.directOriginTransportForDestination(target, destination).RoundTrip(forward)
		if err == nil {
			return response, nil
		}
		return nil, err
	}
	if localOriginRetryWithoutProxySafe(request) && p.directOriginFallback != nil {
		return p.roundTripLocalOriginHedged(
			request, forward, hostHeader, target, destination, state,
		)
	}
	originTransport := p.directHTTPTransport
	if localMITMOriginUsesFreshConnection(forward.Context()) &&
		p.directHTTPTransportNoReuse != nil {
		// Connection-oriented SDKs may treat a reused upstream connection
		// boundary as a failed RPC even when the HTTP status is 200. Keep them
		// on the normal inspected path but give each bounded request its own
		// origin connection, matching the client's native per-request TLS
		// lifecycle.
		originTransport = p.directHTTPTransportNoReuse
	}
	response, err := originTransport.RoundTrip(forward)
	if err == nil && localOriginProxyRetrySafeStatus(forward.Method, response) {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, fmt.Errorf("configured local proxy returned %s", response.Status)
	}
	return response, err
}

type localOriginRoundTripResult struct {
	response *http.Response
	err      error
}

// roundTripLocalOriginHedged keeps the original local-proxy request alive
// after the safe-header deadline. If it has not produced headers, a proxy-free
// GET/HEAD starts in parallel; the first usable response wins and the other
// request is canceled. Canceling the original request at the deadline made a
// cold but healthy VPN proxy look broken and could turn a near-ready 4-second
// first response into another full timeout. Errors are still detected
// immediately (connection refusal and 502/503/504), so a dead proxy pays no
// additional hedge delay.
func (p *Proxy) roundTripLocalOriginHedged(
	request, forward *http.Request,
	hostHeader, target, destination string,
	state *localMITMOriginState,
) (*http.Response, error) {
	primaryContext, cancelPrimary := context.WithCancel(request.Context())
	primaryRequest := forward.Clone(primaryContext)
	primary := make(chan localOriginRoundTripResult, 1)
	go func() {
		response, err := p.directHTTPTransport.RoundTrip(primaryRequest)
		primary <- localOriginRoundTripResult{response: response, err: err}
	}()
	timer := time.NewTimer(localOriginProxySafeHeaderTimeout)
	defer timer.Stop()

	primaryPending := true
	var primaryErr error
	select {
	case result := <-primary:
		primaryPending = false
		if response, err := normalizeLocalOriginProxyResult(forward.Method, result); err == nil {
			return retainLocalOriginResponseContext(response, cancelPrimary), nil
		} else {
			primaryErr = err
			cancelPrimary()
		}
	case <-timer.C:
		// Keep the cold proxy request alive while starting the direct hedge.
	}

	fallbackRequest := forward.Clone(request.Context())
	fallbackRequest.Body = http.NoBody
	fallbackRequest.ContentLength = 0
	fallbackRequest.GetBody = nil
	fallbackContext, cancelFallback := context.WithCancel(request.Context())
	fallbackRequest = fallbackRequest.Clone(fallbackContext)
	fallback := make(chan localOriginRoundTripResult, 1)
	go func() {
		response, err := p.directOriginTransportForDestination(target, destination).
			RoundTrip(fallbackRequest)
		fallback <- localOriginRoundTripResult{response: response, err: err}
	}()

	fallbackPending := true
	var fallbackErr error
	for primaryPending || fallbackPending {
		var result localOriginRoundTripResult
		var fromPrimary bool
		select {
		case result = <-primary:
			primaryPending = false
			fromPrimary = true
		case result = <-fallback:
			fallbackPending = false
		}
		if fromPrimary {
			response, err := normalizeLocalOriginProxyResult(forward.Method, result)
			if err == nil {
				cancelFallback()
				if fallbackPending {
					drainLocalOriginRoundTrip(fallback)
				}
				return retainLocalOriginResponseContext(response, cancelPrimary), nil
			}
			primaryErr = err
			cancelPrimary()
			continue
		}
		if result.err == nil && result.response != nil {
			cancelPrimary()
			if primaryPending {
				drainLocalOriginRoundTrip(primary)
			}
			if state != nil {
				state.direct.Store(true)
			}
			reason := primaryErr
			if reason == nil {
				reason = errors.New("slow local proxy header response")
			}
			log.Printf(
				"local origin reached directly after configured local proxy failed host=%q target=%q error=%v",
				hostHeader, target, reason,
			)
			return retainLocalOriginResponseContext(result.response, cancelFallback), nil
		}
		fallbackErr = result.err
		if fallbackErr == nil {
			fallbackErr = errors.New("direct fallback returned no response")
		}
	}
	cancelPrimary()
	cancelFallback()
	if primaryErr == nil {
		primaryErr = fallbackErr
	}
	log.Printf(
		"local origin direct fallback failed host=%q target=%q proxy_error=%v direct_error=%v",
		hostHeader, target, primaryErr, fallbackErr,
	)
	if primaryErr == nil {
		primaryErr = errors.New("configured local proxy and direct fallback both failed")
	}
	return nil, primaryErr
}

func normalizeLocalOriginProxyResult(
	method string,
	result localOriginRoundTripResult,
) (*http.Response, error) {
	if result.err != nil {
		return nil, result.err
	}
	if result.response == nil {
		return nil, errors.New("configured local proxy returned no response")
	}
	if localOriginProxyRetrySafeStatus(method, result.response) {
		if result.response.Body != nil {
			_ = result.response.Body.Close()
		}
		return nil, fmt.Errorf("configured local proxy returned %s", result.response.Status)
	}
	return result.response, nil
}

func retainLocalOriginResponseContext(
	response *http.Response,
	cancel context.CancelFunc,
) *http.Response {
	if response != nil && response.Body != nil {
		if stream, ok := response.Body.(io.ReadWriteCloser); ok {
			response.Body = &localMITMOriginCancelReadWriteCloser{
				body: stream, cancel: cancel,
			}
			return response
		}
		response.Body = &localMITMOriginCancelReadCloser{
			body: response.Body, cancel: cancel,
		}
		return response
	}
	cancel()
	return response
}

func drainLocalOriginRoundTrip(results <-chan localOriginRoundTripResult) {
	go func() {
		result := <-results
		if result.response != nil && result.response.Body != nil {
			_ = result.response.Body.Close()
		}
	}()
}

func (p *Proxy) directOriginBypassRecentlyFailed(key string) bool {
	value, ok := p.directOriginBypassFailed.Load(key)
	if !ok {
		return false
	}
	expires, ok := value.(time.Time)
	if !ok || !time.Now().Before(expires) {
		p.directOriginBypassFailed.Delete(key)
		return false
	}
	return true
}

func (p *Proxy) localOriginProxyFallbackAllowed() bool {
	return p == nil ||
		p.config.LocalProxyFallbackAllowed == nil ||
		p.config.LocalProxyFallbackAllowed()
}

func localOriginCanFallbackAfterDirectFailure(
	request *http.Request,
	err error,
	body *localMITMRequestBodyCounter,
) bool {
	if localOriginRetryWithoutProxySafe(request) {
		return true
	}
	if body != nil && body.bytes.Load() != 0 {
		return false
	}
	var operation *net.OpError
	return errors.As(err, &operation) && strings.EqualFold(operation.Op, "dial")
}

func localOriginDestinationRequiresPinning(target, destination string) bool {
	if strings.EqualFold(strings.TrimSpace(target), strings.TrimSpace(destination)) {
		return false
	}
	targetHost, _, targetErr := net.SplitHostPort(strings.TrimSpace(target))
	destinationHost, _, destinationErr := net.SplitHostPort(strings.TrimSpace(destination))
	if targetErr != nil || destinationErr != nil {
		return false
	}
	return net.ParseIP(strings.Trim(targetHost, "[]")) != nil &&
		net.ParseIP(strings.Trim(destinationHost, "[]")) != nil
}

// directOriginTransportForDestination preserves the address that the
// application originally resolved for its connection. Re-resolving a hostname
// through Guard can select a different address than the OS/VPN route that the
// system-proxy decision was based on. TLS still uses the request hostname for
// SNI and certificate verification because the URL and Host header are left
// unchanged; only the dialed socket address is pinned.
func (p *Proxy) directOriginTransportForDestination(
	target string,
	destination string,
) *http.Transport {
	if p == nil {
		return nil
	}
	base := p.directOriginFallback
	if base == nil {
		base = p.directHTTPTransport
	}
	if base == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(target), strings.TrimSpace(destination)) {
		return base
	}
	targetHost, _, targetErr := net.SplitHostPort(strings.TrimSpace(target))
	if targetErr != nil || strings.TrimSpace(targetHost) == "" {
		return base
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(destination))
	if err != nil || strings.TrimSpace(host) == "" {
		return base
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return base
	}
	dialDestination := net.JoinHostPort(ip.String(), port)
	if cached, ok := p.directOriginDestinations.Load(dialDestination); ok {
		return cached.(*http.Transport)
	}
	transport := base.Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if p.config.LocalOriginDial != nil {
			return p.config.LocalOriginDial(ctx, network, dialDestination)
		}
		timeout := 30 * time.Second
		if p.directHTTPTransport != nil {
			timeout = localOriginProxySafeHeaderTimeout
		}
		return dialReservedSourcePort(
			ctx,
			network,
			dialDestination,
			timeout,
			p.config.GuardDirectSourcePortMin,
			p.config.GuardDirectSourcePortMax,
			nil,
		)
	}
	actual, _ := p.directOriginDestinations.LoadOrStore(dialDestination, transport)
	if actual != transport {
		transport.CloseIdleConnections()
	}
	return actual.(*http.Transport)
}

func localOriginProxyRetrySafeStatus(method string, response *http.Response) bool {
	if response == nil {
		return false
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch response.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func localOriginRetryWithoutProxySafe(request *http.Request) bool {
	if request == nil {
		return false
	}
	return request.Body == nil ||
		request.Body == http.NoBody ||
		request.ContentLength == 0
}

func localMITMRequestNeedsBodyCounter(request *http.Request) bool {
	if request == nil || request.Body == nil || request.Body == http.NoBody {
		return false
	}
	// GET/HEAD bodies may already have been replayed through an empty
	// io.NopCloser while retaining ContentLength zero. Wrapping that reader as
	// an unknown-length streaming body prevents Go's transport from retrying a
	// safe request after an HTTP/2 GOAWAY and turns a recoverable upstream
	// connection reset into a synthetic 502.
	return request.ContentLength != 0
}

// localOriginAuthority keeps a trustworthy DNS identity when transparent
// capture reached Guard by destination IP. Reusing the IP as URL host makes
// Go verify the origin certificate against the IP and also drops the HTTP Host
// identity, which breaks IP-addressed CDNs and enterprise reverse proxies.
func localOriginAuthority(requestHost, target string) (string, string) {
	targetHost, targetPort, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return target, target
	}
	hostHeader := strings.TrimSpace(requestHost)
	requestHostname := normalizeLocalMITMHost(hostHeader)
	if net.ParseIP(targetHost) != nil &&
		requestHostname != "" &&
		net.ParseIP(requestHostname) == nil {
		authority := net.JoinHostPort(requestHostname, targetPort)
		return authority, hostHeader
	}
	if hostHeader == "" {
		hostHeader = target
	}
	return target, hostHeader
}

func (p *Proxy) localGatewayPathAvailable() bool {
	// Platform availability controls whether plaintext AI messages are
	// submitted for an audit decision. It never controls origin connectivity:
	// the terminal always dials the origin itself and never asks the gateway to
	// return the original model response.
	return p != nil && p.Ready()
}

func sampleLocalMITMRequest(
	body io.ReadCloser,
	contentLength int64,
	limit int,
	maxNoProgressReads int,
) ([]byte, io.ReadCloser, bool, error) {
	if body == nil || body == http.NoBody || contentLength == 0 {
		return nil, body, false, nil
	}
	if limit <= 0 {
		limit = localMITMSampleBytes
	}
	if maxNoProgressReads <= 0 {
		maxNoProgressReads = localMITMSampleNoProgressReads
	}
	capacity := limit
	if contentLength >= 0 && contentLength < int64(capacity) {
		capacity = int(contentLength)
	}
	raw := make([]byte, 0, capacity)
	var scratch [8 << 10]byte
	buffer := scratch[:min(limit, len(scratch))]
	zeroProgressReads := 0
	sawEOF := false
	for len(raw) < limit {
		want := min(len(buffer), limit-len(raw))
		count, err := body.Read(buffer[:want])
		if count > 0 {
			raw = append(raw, buffer[:count]...)
			zeroProgressReads = 0
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				sawEOF = true
				break
			}
			_ = body.Close()
			return nil, nil, false, err
		}
		if count == 0 {
			// A zero-length progress read is not a data packet. Bound retries
			// so a broken body implementation cannot spin forever.
			zeroProgressReads++
			if zeroProgressReads >= maxNoProgressReads {
				break
			}
		}
	}
	knownComplete := contentLength >= 0 && int64(len(raw)) >= contentLength
	truncated := !sawEOF && !knownComplete && len(raw) >= limit
	remaining := io.Reader(bytes.NewReader(raw))
	if !sawEOF {
		// Replay every captured byte, then continue the unread tail.
		remaining = io.MultiReader(bytes.NewReader(raw), body)
	} else {
		_ = body.Close()
	}
	// Both the returned sample and the replay reader treat this buffer as
	// immutable. Returning it directly avoids an extra full-body allocation.
	return raw, io.NopCloser(remaining), truncated, nil
}

func normalizeLocalMITMHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.Trim(value, "[]"), ".")
}

func (p *Proxy) localMITMEnabled(target string) bool {
	if p == nil || p.localMITMIssuer == nil {
		return false
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || strings.TrimSpace(host) == "" {
		return false
	}
	if p.isManagementEndpoint(host) || p.protocolPassForTarget(host, target) {
		return false
	}
	return true
}

func (p *Proxy) bypassLocalMITM(
	target string,
	process telemetry.ProcessInfo,
	claimedByBridge bool,
) bool {
	if p == nil || p.config.CertificateBypass == nil {
		return false
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	host = normalizeLocalMITMHost(host)
	if host == "" {
		return false
	}
	process = telemetry.ApplicationIdentity(process)
	if !claimedByBridge &&
		strings.TrimSpace(process.Executable) == "" &&
		strings.TrimSpace(process.Name) == "" &&
		strings.TrimSpace(process.AppID) == "" {
		// Explicit system-proxy clients can be short-lived or otherwise opaque
		// to process lookup. A host-wide fallback learned from one unidentified
		// transparent-bridge client must not disable MITM for every one of
		// them; doing so sends ordinary traffic through the opaque fallback
		// path and makes unrelated sites fail together.
		return false
	}
	if claimedByBridge {
		// The network-wide bridge already claimed the pre-inspection lease
		// before opening the trusted Unix CONNECT. Waiting again here waits on
		// the same lease until it times out because no MITM handshake can start
		// until this function returns.
		if !p.config.CertificateBypass.ShouldBypass(process, host) {
			return false
		}
		// The trusted bridge cannot always attribute a short-lived client
		// before forwarding the CONNECT. Its pending lease must be released
		// when this layer proves that durable application-scoped bypass
		// evidence already exists; otherwise later connections wait for a
		// handshake that this bypassed connection will never perform.
		p.config.CertificateBypass.InspectionSucceeded(host)
	} else {
		if !p.config.CertificateBypass.BypassBeforeInspection(
			process,
			host,
			localMITMCertificateInspectionWait,
		) {
			return false
		}
		p.config.CertificateBypass.InspectionSucceeded(host)
	}
	log.Printf(
		"local MITM certificate incompatibility bypass for target=%q process=%q",
		net.JoinHostPort(host, connectPort(target)),
		process.Executable,
	)
	return true
}
