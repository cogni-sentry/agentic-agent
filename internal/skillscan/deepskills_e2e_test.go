package skillscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

// TestManagerLiveDeepSkillsE2E is opt-in so ordinary unit runs never contact an
// external scanner. Run it with the normal system trust store, or pass a
// temporary CA file for an isolated test, and:
//
//	AGENTICGUARD_DEEPSKILLS_E2E_ENDPOINT=scanner.example:8080 \
//	AGENTICGUARD_DEEPSKILLS_E2E_CA=/path/to/ca.crt go test \
//	  ./internal/skillscan -run TestManagerLiveDeepSkillsE2E -v
func TestManagerLiveDeepSkillsE2E(t *testing.T) {
	endpoint := os.Getenv("AGENTICGUARD_DEEPSKILLS_E2E_ENDPOINT")
	if endpoint == "" {
		t.Skip("set AGENTICGUARD_DEEPSKILLS_E2E_ENDPOINT to run the live DeepSkills API check")
	}
	canonical, err := NormalizeEngineEndpoint(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "review-helper")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte(
		"---\nname: review-helper\ndescription: Reviews local text files for typos.\n---\n\nRead only the selected text file and summarize likely typos.\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	store := telemetryStoreForScanTest(skillPath, "e2e-agent")
	manager, err := NewManager(
		store, &standaloneRemote{}, "e2e-terminal",
		filepath.Join(t.TempDir(), "skill-state.jsonl"), time.Minute, DefaultAutoUploadLimit,
	)
	if err != nil {
		t.Fatal(err)
	}
	var client engineScanner
	if caPath := os.Getenv("AGENTICGUARD_DEEPSKILLS_E2E_CA"); caPath != "" {
		roots, rootErr := x509.SystemCertPool()
		if rootErr != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		pemData, readErr := os.ReadFile(caPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !roots.AppendCertsFromPEM(pemData) {
			t.Fatalf("live scanner CA %q contains no certificates", caPath)
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		}
		client, err = newEngineClientWithHTTPClient(canonical, &http.Client{
			Transport: transport,
			Timeout:   DefaultEngineTimeout,
		})
	} else {
		client, err = newEngineClient(canonical)
	}
	if err != nil {
		t.Fatal(err)
	}
	manager.engineEndpoint = canonical
	manager.engine = client
	if _, err := manager.ScanNow(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	manager.Sync(ctx)
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Engine.RateLimited && snapshot.Engine.RetryAt != nil {
		wait := time.Until(*snapshot.Engine.RetryAt)
		if wait > 90*time.Second {
			t.Fatalf("rate-limit retry delay %s is unexpectedly long", wait)
		}
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			case <-timer.C:
			}
		}
		manager.Sync(ctx)
		snapshot = store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	}
	if snapshot.Total != 1 || snapshot.Scanned != 1 || snapshot.Errors != 0 {
		t.Fatalf("live DeepSkills snapshot = %#v", snapshot)
	}
	item := snapshot.Items[0]
	if item.Status != "completed" && item.Status != "partial" {
		t.Fatalf("live DeepSkills item status = %#v", item)
	}
	if item.ScanID == "" || item.RiskLevel == "" || item.Summary == "" || item.Engine != "third_party:"+canonical {
		t.Fatalf("live DeepSkills result was not normalized for display: %#v", item)
	}
}
