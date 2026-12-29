package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/telemetry"
)

// BenchmarkLocalMITMNonAIHTTPS measures ordinary HTTPS traffic that Guard must
// inspect, classify as non-AI, and forward. The churn variant creates a fresh
// CONNECT/TLS flow for every request; the reused variant keeps browser-like
// HTTP/2 connections alive.
func BenchmarkLocalMITMNonAIHTTPS(b *testing.B) {
	const responseBytes = 64 << 10
	for _, connectionMode := range []struct {
		name       string
		disableKA  bool
		forceHTTP2 bool
	}{
		{name: "reused", forceHTTP2: true},
		{name: "churn", disableKA: true, forceHTTP2: true},
	} {
		for _, workers := range []int{32, 96} {
			b.Run(fmt.Sprintf("%s/workers_%d", connectionMode.name, workers), func(b *testing.B) {
				client, cleanup := newLocalMITMBenchmarkClient(b, responseBytes, connectionMode.disableKA, connectionMode.forceHTTP2, workers)
				defer cleanup()

				b.SetBytes(responseBytes)
				b.ReportAllocs()
				b.ResetTimer()
				runLocalMITMBenchmarkWorkers(b, workers, func() error {
					response, err := client.Get("https://nonai.example.test:9443/download")
					if err != nil {
						return err
					}
					_, copyErr := io.Copy(io.Discard, response.Body)
					closeErr := response.Body.Close()
					if copyErr != nil {
						return copyErr
					}
					if closeErr != nil {
						return closeErr
					}
					if response.StatusCode != http.StatusOK {
						return fmt.Errorf("unexpected status %d", response.StatusCode)
					}
					return nil
				})
			})
		}
	}
}

func newLocalMITMBenchmarkClient(
	b *testing.B,
	responseBytes int,
	disableKeepAlives bool,
	forceHTTP2 bool,
	maxIdleConnections int,
) (*http.Client, func()) {
	b.Helper()
	authority, err := pki.EnsureLocalAuthority(b.TempDir(), "local-mitm-perf")
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte{'x'}, responseBytes)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/octet-stream")
		_, _ = writer.Write(payload)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()

	store := telemetry.NewStore(1, time.Now(), "", "", "127.0.0.1:18080", "", nil)
	proxy, err := NewProxy(Config{
		GatewayOptional: true,
		AppID:           "com.example.browser",
		TerminalID:      "local-mitm-perf",
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID: 42, Name: "browser", Executable: "/Applications/Browser.app/Contents/MacOS/Browser",
		}},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		origin.Close()
		b.Fatal(err)
	}
	originAddress := origin.Listener.Addr().String()
	originTransport := newLocalOriginTransport()
	originTransport.ForceAttemptHTTP2 = forceHTTP2
	originTransport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		raw, dialErr := net.Dial("tcp", originAddress)
		if dialErr != nil {
			return nil, dialErr
		}
		connection := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if handshakeErr := connection.HandshakeContext(ctx); handshakeErr != nil {
			_ = raw.Close()
			return nil, handshakeErr
		}
		return connection, nil
	}
	proxy.directHTTPTransport = originTransport
	server := httptest.NewServer(proxy)
	proxyURL, err := url.Parse(server.URL)
	if err != nil {
		server.Close()
		origin.Close()
		b.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			RootCAs:            roots,
			ClientSessionCache: tls.NewLRUClientSessionCache(maxIdleConnections * 4),
			NextProtos:         []string{"h2", "http/1.1"},
		},
		ForceAttemptHTTP2:   forceHTTP2,
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        maxIdleConnections,
		MaxIdleConnsPerHost: maxIdleConnections,
		MaxConnsPerHost:     maxIdleConnections,
	}
	client := &http.Client{Transport: transport}
	return client, func() {
		transport.CloseIdleConnections()
		server.Close()
		origin.Close()
		_ = store.Close()
	}
}

func runLocalMITMBenchmarkWorkers(b *testing.B, workers int, run func() error) {
	b.Helper()
	if b.N == 0 {
		return
	}
	if workers > b.N {
		workers = b.N
	}
	jobs := make(chan struct{}, workers)
	errors := make(chan error, workers)
	var waitGroup sync.WaitGroup
	waitGroup.Add(workers)
	for range workers {
		go func() {
			defer waitGroup.Done()
			for range jobs {
				if err := run(); err != nil {
					select {
					case errors <- err:
					default:
					}
					return
				}
			}
		}()
	}
	b.ResetTimer()
	for range b.N {
		jobs <- struct{}{}
	}
	close(jobs)
	waitGroup.Wait()
	b.StopTimer()
	select {
	case err := <-errors:
		b.Fatal(err)
	default:
	}
}
