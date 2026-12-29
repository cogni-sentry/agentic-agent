package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/telemetry"
)

// TestGuardStressProcess is a test-binary helper for the local-only stress
// harness. Normal test runs skip it. The harness starts the origin, proxy and
// load client as separate OS processes so the proxy's CPU time can be measured
// independently from the application producing the load.
func TestGuardStressProcess(t *testing.T) {
	mode := os.Getenv("AGENTICGUARD_STRESS_MODE")
	if mode == "" {
		t.Skip("stress helper")
	}
	log.SetOutput(io.Discard)
	switch mode {
	case "origin":
		runStressOrigin(t)
	case "proxy":
		runStressProxy(t)
	case "load":
		runStressLoad(t)
	default:
		t.Fatalf("unknown AGENTICGUARD_STRESS_MODE %q", mode)
	}
}

func runStressOrigin(t *testing.T) {
	t.Helper()
	responseBytes := stressEnvInt(t, "AGENTICGUARD_STRESS_RESPONSE_BYTES", 64<<10)
	payload := bytes.Repeat([]byte{'x'}, responseBytes)
	var connections sync.Map
	connectionCount := atomic.Int64{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, loaded := connections.LoadOrStore(request.RemoteAddr, struct{}{}); !loaded {
			connectionCount.Add(1)
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = writer.Write(payload)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	writeStressReady(t, server.Listener.Addr().String())
	time.Sleep(stressEnvDuration("AGENTICGUARD_STRESS_DURATION", 15*time.Second))
	fmt.Printf("STRESS_ORIGIN_CONNECTIONS %d\n", connectionCount.Load())
}

func runStressProxy(t *testing.T) {
	t.Helper()
	originAddress := os.Getenv("AGENTICGUARD_STRESS_ORIGIN")
	if originAddress == "" {
		t.Fatal("AGENTICGUARD_STRESS_ORIGIN is required")
	}
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "guard-stress")
	if err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore(os.Getpid(), time.Now(), "", "", "127.0.0.1:0", "", nil)
	if os.Getenv("AGENTICGUARD_STRESS_PERSIST") == "1" {
		databaseDirectory, directoryErr := os.MkdirTemp("", "agenticguard-stress-db-")
		if directoryErr != nil {
			t.Fatal(directoryErr)
		}
		defer os.RemoveAll(databaseDirectory)
		database, databaseErr := telemetry.OpenSQLite(
			filepath.Join(databaseDirectory, "guard.db"),
			telemetry.SQLiteOptions{
				MaxBytes:      1 << 30,
				Retention:     168 * time.Hour,
				AnalyticsPath: filepath.Join(databaseDirectory, "analytics.db"),
			},
		)
		if databaseErr != nil {
			t.Fatal(databaseErr)
		}
		if attachErr := store.AttachSQLite(database); attachErr != nil {
			_ = database.Close()
			t.Fatal(attachErr)
		}
		defer store.Close()
	}
	proxy, err := NewProxy(Config{
		GatewayOptional: true,
		AppID:           "com.example.browser",
		TerminalID:      "guard-stress",
		Telemetry:       store,
		ProcessResolver: staticProcessResolver{process: telemetry.ProcessInfo{
			PID: 42, Name: "browser", Executable: "/Applications/Browser.app/Contents/MacOS/Browser",
		}},
		NetworkWideIntercept: true,
		LocalMITMCertificate: authority.Certificate,
		LocalMITMKey:         authority.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := newLocalOriginTransport()
	transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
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
	proxy.directHTTPTransport = transport
	server := httptest.NewServer(proxy)
	defer server.Close()
	if interval := stressEnvDuration("AGENTICGUARD_STRESS_SNAPSHOT_INTERVAL", 0); interval > 0 {
		stopSnapshots := make(chan struct{})
		defer close(stopSnapshots)
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					_ = store.Snapshot(telemetry.ResourceSnapshot{})
				case <-stopSnapshots:
					return
				}
			}
		}()
	}
	writeStressReady(t, server.URL)
	time.Sleep(stressEnvDuration("AGENTICGUARD_STRESS_DURATION", 12*time.Second))
}

func runStressLoad(t *testing.T) {
	t.Helper()
	proxyValue := os.Getenv("AGENTICGUARD_STRESS_PROXY")
	if proxyValue == "" {
		t.Fatal("AGENTICGUARD_STRESS_PROXY is required")
	}
	proxyURL, err := url.Parse(proxyValue)
	if err != nil {
		t.Fatal(err)
	}
	workers := stressEnvInt(t, "AGENTICGUARD_STRESS_WORKERS", 96)
	duration := stressEnvDuration("AGENTICGUARD_STRESS_DURATION", 8*time.Second)
	responseBytes := stressEnvInt(t, "AGENTICGUARD_STRESS_RESPONSE_BYTES", 64<<10)
	churn := os.Getenv("AGENTICGUARD_STRESS_CHURN") == "1"
	uniquePaths := os.Getenv("AGENTICGUARD_STRESS_UNIQUE_PATHS") == "1"
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ClientSessionCache: tls.NewLRUClientSessionCache(workers * 4),
			NextProtos:         []string{"h2", "http/1.1"},
		},
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   churn,
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers * 2,
		MaxConnsPerHost:     workers * 2,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	const target = "https://nonai.example.test:9443/download"

	var succeeded atomic.Int64
	var failed atomic.Int64
	var requestSequence atomic.Uint64
	latencies := make([][]time.Duration, workers)
	started := time.Now()
	deadline := started.Add(duration)
	var waitGroup sync.WaitGroup
	waitGroup.Add(workers)
	for worker := range workers {
		go func() {
			defer waitGroup.Done()
			local := make([]time.Duration, 0, 1024)
			for time.Now().Before(deadline) {
				requestStarted := time.Now()
				requestTarget := target
				if uniquePaths {
					requestTarget = fmt.Sprintf(
						"%s/%d", target, requestSequence.Add(1),
					)
				}
				response, requestErr := client.Get(requestTarget)
				if requestErr == nil {
					count, copyErr := io.Copy(io.Discard, response.Body)
					closeErr := response.Body.Close()
					if copyErr == nil && closeErr == nil &&
						response.StatusCode == http.StatusOK && count == int64(responseBytes) {
						local = append(local, time.Since(requestStarted))
						succeeded.Add(1)
						continue
					}
				}
				failed.Add(1)
			}
			latencies[worker] = local
		}()
	}
	waitGroup.Wait()
	elapsed := time.Since(started)
	all := make([]time.Duration, 0, int(succeeded.Load()))
	for _, local := range latencies {
		all = append(all, local...)
	}
	sort.Slice(all, func(left, right int) bool { return all[left] < all[right] })
	total := succeeded.Load()
	result := map[string]any{
		"duration_seconds":              elapsed.Seconds(),
		"requests":                      total,
		"failed":                        failed.Load(),
		"requests_per_second":           float64(total) / elapsed.Seconds(),
		"response_megabytes_per_second": float64(total*int64(responseBytes)) / (1 << 20) / elapsed.Seconds(),
		"p50_ms":                        stressPercentileMilliseconds(all, 0.50),
		"p95_ms":                        stressPercentileMilliseconds(all, 0.95),
		"p99_ms":                        stressPercentileMilliseconds(all, 0.99),
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("STRESS_RESULT %s\n", encoded)
}

func stressPercentileMilliseconds(samples []time.Duration, percentile float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	index := int(float64(len(samples)-1) * percentile)
	return float64(samples[index].Microseconds()) / 1000
}

func writeStressReady(t *testing.T, value string) {
	t.Helper()
	path := os.Getenv("AGENTICGUARD_STRESS_READY")
	if path == "" {
		return
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporary, path); err != nil {
		t.Fatal(err)
	}
}

func stressEnvInt(t *testing.T, name string, fallback int) int {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		t.Fatalf("%s=%q is not a positive integer", name, value)
	}
	return parsed
}

func stressEnvDuration(name string, fallback time.Duration) time.Duration {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
