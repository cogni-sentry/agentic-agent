package explicit

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/relayproto"
	"agentic-agent/internal/streamio"
	"agentic-agent/internal/telemetry"
)

const (
	relayClientDialTimeout      = 14 * time.Second
	relayEgressProxyDialTimeout = 12 * time.Second
	relayClientRetryMinimum     = 1 * time.Second
	relayClientRetryMaximum     = 15 * time.Second
	relayClientWriteDeadline    = 30 * time.Second
	maxRelayQueuedFrames        = 256
	maxConcurrentRelayDials     = 64
)

var (
	errRelayStreamQueueFull = errors.New("terminal relay stream queue is full")
	errRelayStreamClosed    = errors.New("terminal relay stream is closed")
)

// RunOriginRelay keeps a reverse origin-relay registration alive. The gateway
// sends logical TCP targets over this stream and guard dials them through the
// configured egress proxy, which may be a VPN's local HTTP CONNECT listener.
func (p *Proxy) RunOriginRelay(ctx context.Context) {
	if p == nil || !p.config.OriginRelayEnabled {
		return
	}
	retry := relayClientRetryMinimum
	for {
		if err := p.runOriginRelaySession(ctx); err != nil && ctx.Err() == nil {
			log.Printf("origin relay client disconnected: %v; retrying in %s", err, retry)
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		retry = min(retry*2, relayClientRetryMaximum)
		if p.gatewayHTTP2 != nil {
			p.gatewayHTTP2.closeIdleConnections()
		}
	}
}

func (p *Proxy) runOriginRelaySession(ctx context.Context) error {
	egress, egressType := relayEgressMetadata(p.config.OriginRelayEgressProxy)
	reader, writer, err := p.gatewayHTTP2.openRelay(
		ctx,
		p.config.TerminalID,
		p.config.OriginRelayDomains,
		egress,
		egressType,
	)
	if err != nil {
		return err
	}
	p.originRelayReady.Store(true)
	defer p.originRelayReady.Store(false)
	sessionContext, cancel := context.WithCancel(ctx)
	session := &guardRelaySession{
		proxy:          p,
		reader:         reader,
		writer:         writer,
		ctx:            sessionContext,
		cancel:         cancel,
		pending:        make(map[uint32]struct{}),
		pendingCancels: make(map[uint32]context.CancelFunc),
		canceled:       make(map[uint32]struct{}),
		connections:    make(map[uint32]*guardRelayStream),
		dialSem:        make(chan struct{}, maxConcurrentRelayDials),
		done:           make(chan struct{}),
	}
	log.Printf("origin relay registered terminal=%q egress=%q", p.config.TerminalID, egress)
	session.readFrames()
	session.close(errors.New("origin relay session ended"))
	return nil
}

// OriginRelayReady reports whether the mandatory terminal egress relay has an
// active gateway registration. It is always true when the relay is disabled.
func (p *Proxy) OriginRelayReady() bool {
	return p == nil || !p.config.OriginRelayEnabled || p.originRelayReady.Load()
}

// OriginRelayRequired reports whether audited origin dials depend on terminal
// egress. Network-wide interception must remain disabled until this is ready.
func (p *Proxy) OriginRelayRequired() bool {
	return p != nil && p.config.OriginRelayEnabled
}

func relayEgressMetadata(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "direct", "direct"
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return value, "http-connect"
	}
	parsed.User = nil
	return parsed.String(), parsed.Scheme
}

type guardRelaySession struct {
	proxy          *Proxy
	reader         io.ReadCloser
	writer         *io.PipeWriter
	ctx            context.Context
	cancel         context.CancelFunc
	writerMu       sync.Mutex
	mu             sync.Mutex
	pending        map[uint32]struct{}
	pendingCancels map[uint32]context.CancelFunc
	canceled       map[uint32]struct{}
	connections    map[uint32]*guardRelayStream
	dialSem        chan struct{}
	done           chan struct{}
	closeOnce      sync.Once
}

func (session *guardRelaySession) readFrames() {
	for {
		frame, err := relayproto.ReadFrame(session.reader)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("origin relay read: %v", err)
			}
			return
		}
		switch frame.Type {
		case relayproto.FrameOpen:
			session.beginOpen(frame.StreamID, string(frame.Payload))
		case relayproto.FrameData:
			session.mu.Lock()
			connection := session.connections[frame.StreamID]
			session.mu.Unlock()
			if connection != nil {
				if err := connection.enqueue(frame.Payload); err != nil {
					session.abortStream(frame.StreamID, connection, err.Error())
				}
			}
		case relayproto.FrameClose:
			session.closeStreamFromPeer(frame.StreamID)
		default:
			return
		}
	}
}

func (session *guardRelaySession) beginOpen(streamID uint32, target string) {
	session.mu.Lock()
	if _, exists := session.connections[streamID]; exists {
		session.mu.Unlock()
		return
	}
	if _, exists := session.pending[streamID]; exists {
		session.mu.Unlock()
		session.writeOpenError(streamID, "duplicate relay stream")
		return
	}
	select {
	case <-session.done:
		session.mu.Unlock()
		return
	default:
	}
	if len(session.connections)+len(session.pending) >= 256 {
		session.mu.Unlock()
		session.writeOpenError(streamID, "terminal relay connection limit reached")
		return
	}
	parent := session.ctx
	if parent == nil {
		parent = context.Background()
	}
	openContext, cancelOpen := context.WithCancel(parent)
	session.pending[streamID] = struct{}{}
	session.pendingCancels[streamID] = cancelOpen
	session.mu.Unlock()
	go session.open(openContext, streamID, target)
}

func (session *guardRelaySession) relayDialLimiter() chan struct{} {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.dialSem == nil {
		session.dialSem = make(chan struct{}, maxConcurrentRelayDials)
	}
	return session.dialSem
}

func (session *guardRelaySession) open(
	parent context.Context,
	streamID uint32,
	target string,
) {
	if parent == nil {
		parent = context.Background()
	}
	dialSem := session.relayDialLimiter()
	select {
	case dialSem <- struct{}{}:
		defer func() { <-dialSem }()
	case <-parent.Done():
		if session.finishPending(streamID) {
			session.writeOpenError(streamID, parent.Err().Error())
		}
		return
	case <-session.done:
		if session.finishPending(streamID) {
			session.writeOpenError(streamID, "relay session closed")
		}
		return
	}
	dialContext, cancel := context.WithTimeout(parent, relayClientDialTimeout)
	defer cancel()
	connection, err := session.proxy.openOriginRelayTarget(dialContext, target)
	if err != nil {
		if !session.finishPending(streamID) {
			return
		}
		log.Printf("origin relay egress failed target=%q: %v", target, err)
		session.writeOpenError(streamID, err.Error())
		return
	}
	log.Printf("origin relay egress connected target=%q", target)

	session.mu.Lock()
	_, stillPending := session.pending[streamID]
	_, canceled := session.canceled[streamID]
	delete(session.pending, streamID)
	delete(session.canceled, streamID)
	if !stillPending || canceled {
		session.mu.Unlock()
		_ = connection.Close()
		return
	}
	select {
	case <-session.done:
		session.mu.Unlock()
		_ = connection.Close()
		return
	default:
	}
	stream := newGuardRelayStream(session, streamID, connection)
	session.connections[streamID] = stream
	session.mu.Unlock()
	if stream.isClosed() {
		session.finishStream(streamID, stream, false)
		return
	}
	if err := session.writeFrame(relayproto.Frame{
		Type: relayproto.FrameOpenOK, StreamID: streamID,
	}); err != nil {
		log.Printf("origin relay open_ok stream=%d failed: %v", streamID, err)
		session.finishStream(streamID, stream, false)
		return
	}
	if stream.isClosed() {
		session.finishStream(streamID, stream, false)
		return
	}
	go session.copyFromTerminal(stream)
}

func (session *guardRelaySession) finishPending(streamID uint32) bool {
	session.mu.Lock()
	_, pending := session.pending[streamID]
	_, canceled := session.canceled[streamID]
	cancelOpen := session.pendingCancels[streamID]
	delete(session.pending, streamID)
	delete(session.pendingCancels, streamID)
	delete(session.canceled, streamID)
	select {
	case <-session.done:
		canceled = true
	default:
	}
	session.mu.Unlock()
	if cancelOpen != nil {
		cancelOpen()
	}
	return pending && !canceled
}

func (session *guardRelaySession) writeOpenError(streamID uint32, reason string) {
	_ = session.writeFrame(relayproto.Frame{
		Type: relayproto.FrameOpenError, StreamID: streamID,
		Payload: []byte(reason),
	})
}

func (session *guardRelaySession) copyFromTerminal(stream *guardRelayStream) {
	buffer := make([]byte, relayproto.MaxPayloadBytes)
	for {
		count, err := stream.connection.Read(buffer)
		if count > 0 {
			if writeErr := session.writeFrame(relayproto.Frame{
				Type: relayproto.FrameData, StreamID: stream.streamID,
				Payload: append([]byte(nil), buffer[:count]...),
			}); writeErr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	session.finishStream(stream.streamID, stream, true)
}

func (session *guardRelaySession) closeStreamFromPeer(streamID uint32) {
	session.mu.Lock()
	current := session.connections[streamID]
	delete(session.connections, streamID)
	if current == nil {
		if _, pending := session.pending[streamID]; pending {
			delete(session.pending, streamID)
			session.canceled[streamID] = struct{}{}
			if cancelOpen := session.pendingCancels[streamID]; cancelOpen != nil {
				delete(session.pendingCancels, streamID)
				cancelOpen()
			}
		}
	}
	session.mu.Unlock()
	if current != nil {
		current.close()
	}
}

func (session *guardRelaySession) abortStream(
	streamID uint32,
	connection *guardRelayStream,
	reason string,
) {
	log.Printf("origin relay reset stream=%d target=%q: %s", streamID, connection.connection.RemoteAddr(), reason)
	if session.proxy != nil {
		session.proxy.noteNetworkWideFailure(
			"origin relay stream failed: "+reason,
			telemetry.ProcessInfo{},
		)
	}
	session.finishStream(streamID, connection, true)
}

func (session *guardRelaySession) finishStream(
	streamID uint32,
	connection *guardRelayStream,
	notifyPeer bool,
) {
	session.mu.Lock()
	current := session.connections[streamID]
	if current == connection {
		delete(session.connections, streamID)
	}
	session.mu.Unlock()
	connection.close()
	if notifyPeer && current == connection {
		_ = session.writeFrame(relayproto.Frame{
			Type: relayproto.FrameClose, StreamID: streamID,
		})
	}
}

func (session *guardRelaySession) writeFrame(frame relayproto.Frame) error {
	session.writerMu.Lock()
	defer session.writerMu.Unlock()
	return relayproto.WriteFrame(session.writer, frame)
}

func (session *guardRelaySession) close(reason error) {
	session.closeOnce.Do(func() {
		close(session.done)
		if session.cancel != nil {
			session.cancel()
		}
		_ = session.writer.Close()
		_ = session.reader.Close()
		session.mu.Lock()
		connections := session.connections
		pendingCancels := session.pendingCancels
		session.connections = make(map[uint32]*guardRelayStream)
		session.pending = make(map[uint32]struct{})
		session.pendingCancels = make(map[uint32]context.CancelFunc)
		session.canceled = make(map[uint32]struct{})
		session.mu.Unlock()
		for _, cancelOpen := range pendingCancels {
			cancelOpen()
		}
		for _, connection := range connections {
			connection.close()
		}
	})
}

type guardRelayStream struct {
	session    *guardRelaySession
	streamID   uint32
	connection net.Conn
	mu         sync.Mutex
	cond       *sync.Cond
	queue      [][]byte
	closed     bool
}

func newGuardRelayStream(
	session *guardRelaySession,
	streamID uint32,
	connection net.Conn,
) *guardRelayStream {
	stream := &guardRelayStream{
		session: session, streamID: streamID, connection: connection,
	}
	stream.cond = sync.NewCond(&stream.mu)
	go stream.writeLoop()
	return stream
}

func (stream *guardRelayStream) enqueue(data []byte) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return errRelayStreamClosed
	}
	// Apply backpressure to the relay mux instead of dropping a valid stream.
	// A large agent prompt can briefly outrun the user's upstream proxy; the
	// old non-blocking rejection reset otherwise healthy model requests as soon
	// as this bounded queue filled.
	for len(stream.queue) >= maxRelayQueuedFrames && !stream.closed {
		stream.cond.Wait()
	}
	if stream.closed {
		return errRelayStreamClosed
	}
	stream.queue = append(stream.queue, append([]byte(nil), data...))
	stream.cond.Signal()
	return nil
}

func (stream *guardRelayStream) writeLoop() {
	for {
		stream.mu.Lock()
		for len(stream.queue) == 0 && !stream.closed {
			stream.cond.Wait()
		}
		if len(stream.queue) == 0 {
			stream.mu.Unlock()
			return
		}
		data := stream.queue[0]
		stream.queue[0] = nil
		stream.queue = stream.queue[1:]
		stream.cond.Broadcast()
		stream.mu.Unlock()

		_ = stream.connection.SetWriteDeadline(time.Now().Add(relayClientWriteDeadline))
		if err := writeRelayData(stream.connection, data); err != nil {
			stream.session.abortStream(stream.streamID, stream, "terminal egress write failed")
			return
		}
		_ = stream.connection.SetWriteDeadline(time.Time{})
	}
}

func writeRelayData(connection net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := connection.Write(data)
		if written > 0 {
			data = data[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (stream *guardRelayStream) close() {
	stream.mu.Lock()
	if stream.closed {
		stream.mu.Unlock()
		return
	}
	stream.closed = true
	stream.queue = nil
	stream.cond.Broadcast()
	stream.mu.Unlock()
	_ = stream.connection.Close()
}

func (stream *guardRelayStream) isClosed() bool {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.closed
}

func (p *Proxy) openOriginRelayTarget(ctx context.Context, target string) (net.Conn, error) {
	if p.originRelayDial != nil {
		return p.originRelayDial(ctx, target)
	}
	return p.dialRelayTarget(ctx, target)
}

func (p *Proxy) dialRelayTarget(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return nil, fmt.Errorf("invalid relay target %q: %w", target, err)
	}
	ipLiteral := net.ParseIP(strings.Trim(host, "[]")) != nil
	if ipLiteral && !p.originRelayAllPorts {
		return nil, errors.New("origin relay IP target requires all-ports relay mode")
	}
	if !ipLiteral && !relayDomainAllowed(host, p.config.OriginRelayDomains) {
		return nil, fmt.Errorf("origin relay target %q is not allowed", host)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber <= 0 || portNumber > 65535 {
		return nil, fmt.Errorf("invalid relay target port %q", port)
	}
	if !p.originRelayAllPorts && len(p.originRelayPorts) > 0 {
		if _, allowed := p.originRelayPorts[portNumber]; !allowed {
			return nil, fmt.Errorf("origin relay target port %d is not allowed", portNumber)
		}
	} else if !p.originRelayAllPorts && portNumber != 443 {
		return nil, fmt.Errorf("origin relay target port %d is not allowed", portNumber)
	}
	gatewayHost, _, _ := net.SplitHostPort(p.config.GatewayAddress)
	if strings.EqualFold(strings.Trim(host, "[]"), strings.Trim(gatewayHost, "[]")) {
		return nil, errors.New("origin relay target must not be the gateway")
	}
	addresses, directResolveErr := p.resolveRelayAddresses(ctx, host)
	candidateAddresses, candidateResolveErr := p.resolveRelayAddressesAllowUnsafe(ctx, host)
	gatewayAddresses, gatewayResolveErr := p.resolveRelayAddressesAllowUnsafe(
		ctx,
		strings.Trim(gatewayHost, "[]"),
	)
	if gatewayResolveErr != nil {
		return nil, fmt.Errorf("resolve gateway for origin relay loop check: %w", gatewayResolveErr)
	}
	if candidateResolveErr == nil {
		for _, address := range candidateAddresses {
			for _, gatewayAddress := range gatewayAddresses {
				if address == gatewayAddress {
					return nil, errors.New("origin relay target resolves to the gateway")
				}
			}
		}
	}
	if strings.TrimSpace(p.config.OriginRelayEgressProxy) == "" {
		if directResolveErr != nil {
			return nil, directResolveErr
		}
		addresses = preferIPv4RelayAddresses(addresses)
		return dialRelayTargetsDirect(ctx, target, addresses, port, p.config.OriginRelayDial)
	}
	log.Printf("origin relay egress proxy=%q target=%q", p.config.OriginRelayEgressProxy, target)
	proxyTimeout := p.originRelayProxyTimeout
	if proxyTimeout <= 0 {
		proxyTimeout = relayEgressProxyDialTimeout
	}
	localAddress := p.relayEgressLocalAddress()
	proxyContext, cancelProxy := context.WithTimeout(ctx, proxyTimeout)
	defer cancelProxy()
	// Preserve the original hostname for CONNECT. The terminal's local proxy
	// must resolve the origin itself so polluted or split-horizon system DNS
	// answers do not force a connection to an unreachable IP.
	connection, proxyErr := p.dialHTTPConnectProxy(
		proxyContext,
		p.config.OriginRelayEgressProxy,
		target,
		localAddress,
	)
	if proxyErr == nil {
		return connection, nil
	}
	if directResolveErr != nil {
		return nil, fmt.Errorf(
			"dial relay target %s through egress proxy: %v; direct fallback unavailable: %w",
			target,
			proxyErr,
			directResolveErr,
		)
	}
	addresses = preferIPv4RelayAddresses(addresses)
	connection, directErr := dialRelayTargetsDirect(
		ctx, target, addresses, port, p.config.OriginRelayDial,
	)
	if directErr == nil {
		log.Printf(
			"origin relay egress proxy failed; falling back to terminal direct target=%q proxy=%q error=%v",
			target, p.config.OriginRelayEgressProxy, proxyErr,
		)
		return connection, nil
	}
	return nil, fmt.Errorf(
		"dial relay target %s through egress proxy: %v; direct fallback: %w",
		target, proxyErr, directErr,
	)
}

func (p *Proxy) relayEgressLocalAddress() string {
	if p == nil {
		return ""
	}
	if p.config.OriginRelayEgressLocalAddrFunc != nil {
		return strings.TrimSpace(p.config.OriginRelayEgressLocalAddrFunc())
	}
	return strings.TrimSpace(p.config.OriginRelayEgressLocalAddr)
}

func dialRelayTargetsDirect(
	ctx context.Context,
	target string,
	addresses []netip.Addr,
	port string,
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: relayClientDialTimeout}).DialContext
	}
	var lastErr error
	for _, address := range addresses {
		dialTarget := net.JoinHostPort(address.String(), port)
		connection, dialErr := dial(ctx, "tcp", dialTarget)
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("dial relay target %s: %w", target, lastErr)
}

func (p *Proxy) resolveRelayAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses, err := p.resolveRelayAddressesAllowUnsafe(ctx, host)
	if err != nil {
		return nil, err
	}
	allowed := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		explicit := p.relayAddressMatchesAllowedCIDR(address)
		if len(p.originRelayNetworks) > 0 && !explicit {
			continue
		}
		if len(p.originRelayNetworks) == 0 && !address.IsGlobalUnicast() {
			continue
		}
		allowed = append(allowed, address)
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("origin relay target %q resolves only to disallowed addresses", host)
	}
	return allowed, nil
}

func preferIPv4RelayAddresses(addresses []netip.Addr) []netip.Addr {
	ordered := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if address.Is4() {
			ordered = append(ordered, address)
		}
	}
	if len(ordered) > 0 {
		return ordered
	}
	for _, address := range addresses {
		if !address.Is4() {
			ordered = append(ordered, address)
		}
	}
	return ordered
}

func (p *Proxy) resolveRelayAddressesAllowUnsafe(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, errors.New("origin relay target host is empty")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address.Unmap()}, nil
	}
	lookup := p.originRelayLookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	resolved, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve origin relay target %q: %w", host, err)
	}
	seen := make(map[netip.Addr]struct{}, len(resolved))
	addresses := make([]netip.Addr, 0, len(resolved))
	for _, address := range resolved {
		address = address.Unmap().WithZone("")
		if !address.IsValid() {
			continue
		}
		if _, duplicate := seen[address]; duplicate {
			continue
		}
		seen[address] = struct{}{}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("origin relay target %q has no usable addresses", host)
	}
	return addresses, nil
}

func (p *Proxy) relayAddressMatchesAllowedCIDR(address netip.Addr) bool {
	for _, network := range p.originRelayNetworks {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

func relayDomainAllowed(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		domain = strings.TrimPrefix(domain, "*.")
		domain = strings.TrimPrefix(domain, ".")
		if domain == "*" {
			return true
		}
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}

func dialHTTPConnectProxy(ctx context.Context, proxyAddress, target, localAddress string) (net.Conn, error) {
	return dialHTTPConnectProxyWithPorts(
		ctx,
		proxyAddress,
		target,
		localAddress,
		0,
		0,
	)
}

func (p *Proxy) dialHTTPConnectProxy(
	ctx context.Context,
	proxyAddress, target, localAddress string,
) (net.Conn, error) {
	minimum, maximum := 0, 0
	if p != nil {
		minimum = p.config.GuardDirectSourcePortMin
		maximum = p.config.GuardDirectSourcePortMax
	}
	return dialHTTPConnectProxyWithPorts(
		ctx,
		proxyAddress,
		target,
		localAddress,
		minimum,
		maximum,
	)
}

func dialHTTPConnectProxyWithPorts(
	ctx context.Context,
	proxyAddress, target, localAddress string,
	directPortMin, directPortMax int,
) (net.Conn, error) {
	proxyURL, err := parseRelayEgressProxy(proxyAddress)
	if err != nil {
		return nil, err
	}
	host := proxyURL.Host
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "80")
	}
	var sourceIP net.IP
	if ip := net.ParseIP(strings.TrimSpace(localAddress)); ip != nil &&
		ip.To4() != nil && !ip.IsLoopback() {
		sourceIP = ip
	}
	var connection net.Conn
	if isLoopbackProxyHost(proxyURL.Hostname()) {
		connection, err = dialReservedSourcePort(
			ctx,
			"tcp",
			host,
			relayClientDialTimeout,
			protocol.LocalProxyEgressSourcePortMin,
			protocol.LocalProxyEgressSourcePortMax,
			nil,
		)
	} else {
		connection, err = dialReservedSourcePort(
			ctx,
			"tcp",
			host,
			relayClientDialTimeout,
			directPortMin,
			directPortMax,
			sourceIP,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("dial relay egress proxy: %w", err)
	}
	// Force pending I/O to observe cancellation without closing a socket that
	// is concurrently inside Write. On Windows, two concurrent closes can wait
	// on the same netpoll operation and leave the CONNECT admission path stuck.
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.SetDeadline(time.Now())
	})
	defer stopCancellation()
	deadline := time.Now().Add(relayClientDialTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("set relay egress proxy deadline: %w", err)
	}
	var requestBuilder strings.Builder
	requestBuilder.WriteString("CONNECT " + target + " HTTP/1.1\r\n")
	requestBuilder.WriteString("Host: " + target + "\r\n")
	requestBuilder.WriteString("Proxy-Connection: Keep-Alive\r\n")
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		requestBuilder.WriteString("Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username()+":"+password)) + "\r\n")
	}
	requestBuilder.WriteString("\r\n")
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- writeRelayData(connection, []byte(requestBuilder.String()))
	}()
	var writeErr error
	writePending := false
	select {
	case writeErr = <-writeDone:
	case <-ctx.Done():
		writeErr = ctx.Err()
		writePending = true
	}
	if writeErr != nil {
		if writePending {
			_ = connection.SetDeadline(time.Now())
			go func() {
				<-writeDone
				_ = connection.Close()
			}()
		} else {
			_ = connection.Close()
		}
		return nil, fmt.Errorf("write relay egress CONNECT: %w", writeErr)
	}
	reader := bufio.NewReader(connection)
	request := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: target},
		Host:   target,
		Header: make(http.Header),
	}).WithContext(ctx)
	type responseResult struct {
		response *http.Response
		err      error
	}
	responseDone := make(chan responseResult, 1)
	go func() {
		response, readErr := http.ReadResponse(reader, request)
		responseDone <- responseResult{response: response, err: readErr}
	}()
	var response *http.Response
	readPending := false
	select {
	case result := <-responseDone:
		response, err = result.response, result.err
	case <-ctx.Done():
		err = ctx.Err()
		readPending = true
	}
	if err != nil {
		if readPending {
			_ = connection.SetDeadline(time.Now())
			go func() {
				result := <-responseDone
				if result.response != nil && result.response.Body != nil {
					_ = result.response.Body.Close()
				}
				_ = connection.Close()
			}()
		} else {
			_ = connection.Close()
		}
		return nil, fmt.Errorf("read relay egress CONNECT: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		_ = connection.Close()
		return nil, fmt.Errorf("relay egress proxy CONNECT status %s", response.Status)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("clear relay egress proxy deadline: %w", err)
	}
	return streamio.NewBufferedConn(connection, reader), nil
}

func dialReservedLoopbackProxy(
	ctx context.Context,
	address string,
	sourceIP net.IP,
) (net.Conn, error) {
	const attempts = 64
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		port := protocol.NextSourcePortInRange(
			protocol.LocalProxyEgressSourcePortMin,
			protocol.LocalProxyEgressSourcePortMax,
		)
		dialer := &net.Dialer{
			Timeout: relayClientDialTimeout,
			LocalAddr: &net.TCPAddr{
				IP:   sourceIP,
				Port: port,
			},
		}
		connection, err := dialer.DialContext(ctx, "tcp", address)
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

func parseRelayEgressProxy(proxyAddress string) (*url.URL, error) {
	proxyAddress = strings.TrimSpace(proxyAddress)
	if proxyAddress == "" {
		return nil, fmt.Errorf("relay egress proxy address is empty")
	}
	if !strings.Contains(proxyAddress, "://") {
		proxyAddress = "http://" + proxyAddress
	}
	proxyURL, err := url.Parse(proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("parse relay egress proxy: %w", err)
	}
	if proxyURL.Scheme != "http" {
		return nil, fmt.Errorf("unsupported relay egress proxy scheme %q", proxyURL.Scheme)
	}
	return proxyURL, nil
}

func isLoopbackProxyHost(host string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
