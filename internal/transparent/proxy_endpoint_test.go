package transparent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPeekLocalProxyRequestParsesCONNECT(t *testing.T) {
	client, proxy := net.Pipe()
	defer client.Close()
	defer proxy.Close()

	result := make(chan localProxyRequest, 1)
	errs := make(chan error, 1)
	go func() {
		request, err := peekLocalProxyRequest(proxy, bufioReader(proxy), 250*time.Millisecond)
		result <- request
		errs <- err
	}()
	if _, err := client.Write([]byte(
		"CONNECT chat.deepseek.com:443 HTTP/1.1\r\n" +
			"Host: chat.deepseek.com:443\r\n\r\n",
	)); err != nil {
		t.Fatal(err)
	}
	request := <-result
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	if !request.connect || request.target != "chat.deepseek.com:443" ||
		request.host != "chat.deepseek.com" {
		t.Fatalf("parsed request = %+v", request)
	}
}

func TestPeekLocalProxyRequestPreservesBypassBytes(t *testing.T) {
	client, proxy := net.Pipe()
	defer client.Close()
	defer proxy.Close()

	request, err := peekLocalProxyRequest(
		proxy,
		bufioReader(strings.NewReader("CONNECT example.com:443 HTTP/1.1\r\n\r\n")),
		250*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	buffer := make([]byte, 80)
	count, err := request.bypassReader.Read(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buffer[:count]); !strings.HasPrefix(got, "CONNECT example.com:443 HTTP/1.1") {
		t.Fatalf("preserved bytes = %q", got)
	}
}

func TestPeekLocalProxyRequestParsesSOCKS5DomainConnect(t *testing.T) {
	host := "chat.deepseek.com"
	wire := []byte{socks5Version, 1, socks5NoAuth}
	wire = append(wire, socks5Version, socks5Connect, 0, socks5AddressDomain, byte(len(host)))
	wire = append(wire, []byte(host)...)
	wire = append(wire, 0x01, 0xbb)

	reader := bufio.NewReader(bytes.NewReader(wire))
	connection := &memoryConn{}
	request, err := peekLocalProxyRequest(
		connection,
		reader,
		250*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !request.connect || !request.socks5 ||
		request.target != host+":443" || request.host != host {
		t.Fatalf("parsed SOCKS5 request = %+v", request)
	}
	if !bytes.Equal(request.successReply, socks5ConnectSuccess) {
		t.Fatalf("SOCKS5 success reply = %v", request.successReply)
	}
	if !bytes.Equal(connection.writes.Bytes(), socks5MethodNoAuth) {
		t.Fatalf("SOCKS5 method reply = %v, want %v", connection.writes.Bytes(), socks5MethodNoAuth)
	}
	preserved, err := io.ReadAll(request.bypassReader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(preserved, wire) {
		t.Fatalf("preserved SOCKS5 bytes = %v, want %v", preserved, wire)
	}
}

func TestPeekLocalProxyRequestLeavesNonTLSAndAuthenticatedSOCKS5Untouched(t *testing.T) {
	for name, wire := range map[string][]byte{
		"port 80": {
			socks5Version, 1, socks5NoAuth,
			socks5Version, socks5Connect, 0, socks5AddressIPv4,
			127, 0, 0, 1, 0, 80,
		},
		"authentication required": {
			socks5Version, 1, 0x02,
		},
		"udp associate": {
			socks5Version, 1, socks5NoAuth,
			socks5Version, 0x03, 0, socks5AddressIPv4,
			127, 0, 0, 1, 0, 53,
		},
	} {
		t.Run(name, func(t *testing.T) {
			request, err := peekLocalProxyRequest(
				&memoryConn{},
				bufio.NewReader(bytes.NewReader(wire)),
				250*time.Millisecond,
			)
			if !errors.Is(err, errLocalProxyNonHTTP) {
				t.Fatalf("error = %v, want errLocalProxyNonHTTP", err)
			}
			preserved, readErr := io.ReadAll(request.bypassReader)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(preserved, wire) {
				t.Fatalf("preserved bytes = %v, want %v", preserved, wire)
			}
		})
	}
}

func TestNormalizeLocalProxyEndpointsRejectsOriginAddresses(t *testing.T) {
	if _, err := normalizeLocalProxyEndpoints([]string{"10.0.0.8:7890"}); err == nil {
		t.Fatal("non-loopback local proxy endpoint was accepted")
	}
	endpoints, err := normalizeLocalProxyEndpoints([]string{"localhost:7890"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := endpoints["127.0.0.1:7890"]; !ok {
		t.Fatalf("normalized endpoints = %v", endpoints)
	}
}

func TestBridgeUsesDynamicLocalProxyEndpointMatcher(t *testing.T) {
	const dynamicEndpoint = "127.0.0.1:7891"
	var enabled atomic.Bool
	var calls atomic.Int32
	bridge, err := NewBridge(BridgeConfig{
		GuardSocket: filepath.Join(t.TempDir(), "unused.sock"),
		Resolver:    staticResolver{target: dynamicEndpoint},
		IsLocalProxyEndpoint: func(endpoint string) bool {
			calls.Add(1)
			return enabled.Load() && endpoint == dynamicEndpoint
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bridge.isLocalProxy("localhost:7891") {
		t.Fatal("disabled dynamic endpoint was treated as a local proxy")
	}
	enabled.Store(true)
	if !bridge.isLocalProxy("localhost:7891") {
		t.Fatal("newly enabled dynamic endpoint was not recognized")
	}
	enabled.Store(false)
	if bridge.isLocalProxy("127.0.0.1:7891") {
		t.Fatal("removed dynamic endpoint remained active")
	}
	before := calls.Load()
	if bridge.isLocalProxy("10.0.0.8:7891") {
		t.Fatal("non-loopback address was treated as a local proxy")
	}
	if calls.Load() != before {
		t.Fatal("dynamic matcher received a non-loopback target")
	}
}

func bufioReader(reader io.Reader) *bufio.Reader {
	return bufio.NewReader(reader)
}

type memoryConn struct {
	net.Conn
	writes bytes.Buffer
}

func (*memoryConn) SetReadDeadline(time.Time) error {
	return nil
}

func (connection *memoryConn) Write(payload []byte) (int, error) {
	return connection.writes.Write(payload)
}
