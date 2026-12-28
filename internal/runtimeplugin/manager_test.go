package runtimeplugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestValidatePackageForSupportedCollectors(t *testing.T) {
	adr := writePluginZip(t, map[string][]byte{
		"adr":                   append([]byte{0x7f, 'E', 'L', 'F'}, []byte("adr")...),
		"agenticguard-adr.yaml": []byte("version: 2\n"),
	})
	if err := ValidatePackage(adr, "adr", "linux"); err != nil {
		t.Fatalf("valid ADR package rejected: %v", err)
	}
	sysmon := writePluginZip(t, map[string][]byte{
		"Sysmon64.exe":            append([]byte{'M', 'Z'}, []byte("sysmon")...),
		"agenticguard-sysmon.xml": []byte("<Sysmon/>"),
		"Eula.txt":                []byte("license"),
	})
	if err := ValidatePackage(sysmon, "sysmon", "windows"); err != nil {
		t.Fatalf("valid Sysmon package rejected: %v", err)
	}
	unsafe := writePluginZip(t, map[string][]byte{
		"adr":                   append([]byte{0x7f, 'E', 'L', 'F'}, []byte("adr")...),
		"agenticguard-adr.yaml": []byte("version: 2\n"),
		"../escape":             []byte("escape"),
	})
	if err := ValidatePackage(unsafe, "adr", "linux"); err == nil {
		t.Fatal("unsafe package path was accepted")
	}
	nonELF := writePluginZip(t, map[string][]byte{
		"adr":                   []byte("not an executable"),
		"agenticguard-adr.yaml": []byte("version: 2\n"),
	})
	if err := ValidatePackage(nonELF, "adr", "linux"); err == nil {
		t.Fatal("non-ELF ADR package was accepted")
	}
}

func TestManagerInstallsOnlyExplicitlyAssignedMTLSManifest(t *testing.T) {
	packagePath := writePluginZip(t, map[string][]byte{
		"adr":                   append([]byte{0x7f, 'E', 'L', 'F'}, []byte("runtime collector")...),
		"agenticguard-adr.yaml": []byte("version: 2\n"),
	})
	packageBytes, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(packageBytes)
	var mu sync.Mutex
	var reported []string
	server, client := newMutualTLSTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-AgenticGuard-Terminal-ID") != "terminal-adr" {
			http.Error(writer, "missing terminal identity", http.StatusBadRequest)
			return
		}
		switch request.URL.Path {
		case "/agenticguard/api/runtime-collectors/job-1/package":
			_, _ = writer.Write(packageBytes)
		case "/agenticguard/api/runtime-collectors/job-1/status":
			var body struct {
				State string `json:"state"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			reported = append(reported, body.State)
			mu.Unlock()
			_, _ = writer.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	activated := 0
	prepared := 0
	manager, err := NewManager(Options{
		Enabled: true, TerminalID: "terminal-adr", Root: root,
		Collector: "adr", Platform: "linux", Architecture: "amd64",
		Prepare: func() error {
			mu.Lock()
			prepared++
			mu.Unlock()
			return nil
		},
		Activate: func() error {
			mu.Lock()
			activated++
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := &Manifest{
		JobID: "job-1", PackageID: "package-1", Collector: "adr",
		Platform: "linux", Architecture: "amd64", Version: "0.1.0",
		Filename: "adr.zip", SizeBytes: int64(len(packageBytes)),
		SHA256:       hex.EncodeToString(digest[:]),
		DownloadPath: "/agenticguard/api/runtime-collectors/job-1/package",
		ReportPath:   "/agenticguard/api/runtime-collectors/job-1/status",
		IssuedAt:     time.Now().UTC(),
	}
	manager.Observe(context.Background(), client, server.URL, manifest)
	waitForManager(t, manager, func(headers map[string]string) bool {
		return headers["state"] == "succeeded" &&
			headers["version"] == "0.1.0"
	})
	waitForReportedState(t, &mu, &reported, "succeeded")
	expected := filepath.Join(root, "adr", "adr")
	info, err := os.Stat(expected)
	if err != nil {
		t.Fatalf("installed ADR executable = %v, err=%v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("installed ADR executable = %v has no execute permission", info)
	}
	if _, err := os.Stat(filepath.Join(root, "adr", "agenticguard-adr.yaml")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if activated != 1 {
		t.Fatalf("activation calls = %d, want 1", activated)
	}
	if prepared != 1 {
		t.Fatalf("preparation calls = %d, want 1", prepared)
	}
	if len(reported) == 0 || reported[len(reported)-1] != "succeeded" {
		t.Fatalf("reported collector states = %#v", reported)
	}
	for _, state := range reported {
		switch state {
		case "downloading", "verifying", "installing", "activating", "succeeded":
		default:
			t.Fatalf("reported invalid collector state %q in %#v", state, reported)
		}
	}
}

func TestMutualTLSConnectionIsRequiredForCollectorDownload(t *testing.T) {
	packagePath := writePluginZip(t, map[string][]byte{
		"adr":                   append([]byte{0x7f, 'E', 'L', 'F'}, []byte("runtime collector")...),
		"agenticguard-adr.yaml": []byte("version: 2\n"),
	})
	packageBytes, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(packageBytes)
	server, mutualClient := newMutualTLSTestServer(t, http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/agenticguard/api/runtime-collectors/job-mtls/package" {
				_, _ = writer.Write(packageBytes)
				return
			}
			http.NotFound(writer, request)
		},
	))
	defer server.Close()
	manifestFactory := func() *Manifest {
		return &Manifest{
			JobID: "job-mtls", PackageID: "package-mtls", Collector: "adr",
			Platform: "linux", Architecture: "amd64", Version: "0.1.0",
			Filename: "adr.zip", SizeBytes: int64(len(packageBytes)),
			SHA256:       hex.EncodeToString(digest[:]),
			DownloadPath: "/agenticguard/api/runtime-collectors/job-mtls/package",
			ReportPath:   "/agenticguard/api/runtime-collectors/job-mtls/status",
			IssuedAt:     time.Now().UTC(),
		}
	}

	root := t.TempDir()
	manager, err := NewManager(Options{
		Enabled: true, TerminalID: "terminal-mtls", Root: root,
		Collector: "adr", Platform: "linux", Architecture: "amd64",
		Activate: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	manager.Observe(context.Background(), mutualClient, server.URL, manifestFactory())
	waitForManager(t, manager, func(headers map[string]string) bool {
		return headers["state"] == "succeeded"
	})
	if _, err := os.Stat(filepath.Join(root, "adr", "adr")); err != nil {
		t.Fatalf("mTLS download did not install collector: %v", err)
	}

	unauthorizedRoot := t.TempDir()
	unauthorized, err := NewManager(Options{
		Enabled: true, TerminalID: "terminal-mtls", Root: unauthorizedRoot,
		Collector: "adr", Platform: "linux", Architecture: "amd64",
		Activate: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	rootCAs := mutualClient.Transport.(*http.Transport).TLSClientConfig.RootCAs
	noClientCertificate := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    rootCAs,
		},
		DisableKeepAlives: true,
	}}
	unauthorized.Observe(
		context.Background(),
		noClientCertificate,
		server.URL,
		manifestFactory(),
	)
	waitForManager(t, unauthorized, func(headers map[string]string) bool {
		return headers["state"] == "failed"
	})
	if _, err := os.Stat(filepath.Join(unauthorizedRoot, "adr", "adr")); !os.IsNotExist(err) {
		t.Fatalf("collector installed without client certificate: err=%v", err)
	}
}

func TestManagerInstallsServerDistributedSysmonPackage(t *testing.T) {
	packagePath := writePluginZip(t, map[string][]byte{
		"Sysmon64.exe":            append([]byte{'M', 'Z'}, []byte("sysmon")...),
		"agenticguard-sysmon.xml": []byte("<Sysmon/>"),
		"Eula.txt":                []byte("license"),
	})
	packageBytes, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(packageBytes)
	server := httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/agenticguard/api/runtime-collectors/windows-job/package":
				_, _ = writer.Write(packageBytes)
			case "/agenticguard/api/runtime-collectors/windows-job/status":
				_, _ = writer.Write([]byte(`{"ok":true}`))
			default:
				http.NotFound(writer, request)
			}
		},
	))
	defer server.Close()
	root := t.TempDir()
	manager, err := NewManager(Options{
		Enabled: true, TerminalID: "terminal-windows", Root: root,
		Collector: "sysmon", Platform: "windows", Architecture: "amd64",
		Activate: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	manager.Observe(context.Background(), server.Client(), server.URL, &Manifest{
		JobID: "windows-job", PackageID: "sysmon-package",
		Collector: "sysmon", Platform: "windows", Architecture: "amd64",
		Version: "15.22.0.0", Filename: "sysmon.zip",
		SizeBytes: int64(len(packageBytes)), SHA256: hex.EncodeToString(digest[:]),
		DownloadPath: "/agenticguard/api/runtime-collectors/windows-job/package",
		ReportPath:   "/agenticguard/api/runtime-collectors/windows-job/status",
		IssuedAt:     time.Now().UTC(),
	})
	waitForManager(t, manager, func(headers map[string]string) bool {
		return headers["state"] == "succeeded" &&
			headers["collector"] == "sysmon"
	})
	for _, name := range []string{
		"Sysmon64.exe", "agenticguard-sysmon.xml", "Eula.txt",
	} {
		info, err := os.Stat(filepath.Join(root, "sysmon", name))
		if err != nil || info.Size() == 0 {
			t.Fatalf("installed Sysmon plugin file %s = %v, err=%v", name, info, err)
		}
	}
}

func TestUndistributedPluginStaysDisabledAndInactive(t *testing.T) {
	activated := false
	manager, err := NewManager(Options{
		Enabled: true, Root: t.TempDir(),
		Collector: "adr", Platform: "linux", Architecture: "amd64",
		Activate: func() error {
			activated = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ActivateInstalled(); err != nil {
		t.Fatal(err)
	}
	if activated || manager.InstalledVersion() != "" {
		t.Fatal("runtime collector activated before an administrator distribution")
	}
}

func newMutualTLSTestServer(
	t *testing.T,
	handler http.Handler,
) (*httptest.Server, *http.Client) {
	t.Helper()
	caCertificate, caKey := testCertificateAuthority(t)
	serverCertificate := testSignedCertificate(
		t, caCertificate, caKey, "server", true,
	)
	clientCertificate := testSignedCertificate(
		t, caCertificate, caKey, "client", false,
	)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    poolWithCertificate(caCertificate),
	}
	server.StartTLS()
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      poolWithCertificate(caCertificate),
		Certificates: []tls.Certificate{clientCertificate},
	}
	client.Transport = transport
	return server, client
}

func testCertificateAuthority(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "runtime collector test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func testSignedCertificate(
	t *testing.T,
	ca *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	commonName string,
	server bool,
) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if server {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, ca, &key.PublicKey, caKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func poolWithCertificate(certificate *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	return pool
}

func writePluginZip(t *testing.T, files map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plugin.zip")
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitForManager(
	t *testing.T,
	manager *Manager,
	condition func(map[string]string) bool,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition(manager.Headers()) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("runtime collector manager did not reach expected state: %#v", manager.Headers())
}

func waitForReportedState(
	t *testing.T,
	mu *sync.Mutex,
	reported *[]string,
	state string,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		found := len(*reported) > 0 && (*reported)[len(*reported)-1] == state
		mu.Unlock()
		if found {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("runtime collector reports did not end with %q: %#v", state, *reported)
}
