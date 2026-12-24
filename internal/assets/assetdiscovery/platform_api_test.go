package assetdiscovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	assetplugin "github.com/ai-asset-discovery/plugin"
)

const platformAPITestToken = "guard-platform-api-test-token"

func TestScanPlatformAPISourcesMaterializesParsesAndCleansUp(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "identity-api.json")
	if err := os.WriteFile(sourcePath, []byte(`{"surface":"identity"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var materializedRoot string
	original := materializePlatformAPI
	materializePlatformAPI = func(_ context.Context, root, _ string) (assetplugin.PlatformAPIMaterialization, error) {
		materializedRoot = root
		target := filepath.Join(root, "okta", "apps.json")
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return assetplugin.PlatformAPIMaterialization{}, err
		}
		body := `[{"id":"agent-1","label":"Sierra","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://sierra.ai/oauth/okta/callback"]}}},{"id":"decoy-1","label":"Agent Directory","status":"ACTIVE","settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"redirect_uris":["https://directory.example/callback"]}}}]`
		if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
			return assetplugin.PlatformAPIMaterialization{}, err
		}
		return assetplugin.PlatformAPIMaterialization{
			Root: root, Surface: "identity", Files: []string{"okta/apps.json"}, Pages: 1, Bytes: int64(len(body)),
		}, nil
	}
	t.Cleanup(func() { materializePlatformAPI = original })

	plugin := newWithHomeDirectory(t.TempDir()).WithAssetAPISources([]string{sourcePath})
	items, report, err := plugin.scanPlatformAPISources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Coverage.Complete || len(report.Coverage.ScannedRoots) != 1 || report.Coverage.ScannedRoots[0] != sourcePath {
		t.Fatalf("platform API coverage = %#v", report.Coverage)
	}
	if materializedRoot == "" {
		t.Fatal("materialization root was not created")
	}
	if _, statErr := os.Stat(materializedRoot); !os.IsNotExist(statErr) {
		t.Fatalf("materialized export was not cleaned up: %v", statErr)
	}
	var found bool
	for _, item := range items {
		if item.ID != "platform:identity:app:agent-1" {
			continue
		}
		found = true
		if item.DiscoverySource != "platform:identity" || item.Source != "identity" ||
			item.Liveness != "declared_only" || item.AssetClass != "agent" ||
			item.Details["transport_evidence"] != "authorized_api" ||
			item.Details["source_config"] != filepath.Base(sourcePath) {
			t.Fatalf("platform API asset = %#v", item)
		}
		if strings.Contains(item.Description, platformAPITestToken) {
			t.Fatal("credential leaked into asset")
		}
	}
	if !found {
		t.Fatalf("authorized platform API asset missing: %#v", items)
	}
	for _, item := range items {
		if item.ID == "platform:identity:app:decoy-1" {
			t.Fatal("name-only vendor decoy was counted")
		}
	}
}

func TestScanPlatformAPISourcesReportsSanitizedFailure(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "identity-api.json")
	if err := os.WriteFile(sourcePath, []byte(`{"surface":"identity"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	original := materializePlatformAPI
	materializePlatformAPI = func(context.Context, string, string) (assetplugin.PlatformAPIMaterialization, error) {
		return assetplugin.PlatformAPIMaterialization{}, errors.New("asset API request failed: bearer " + platformAPITestToken)
	}
	t.Cleanup(func() { materializePlatformAPI = original })
	plugin := newWithHomeDirectory(t.TempDir()).WithAssetAPISources([]string{sourcePath})
	items, report, err := plugin.scanPlatformAPISources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 || report.Coverage.Complete || len(report.Coverage.Issues) != 1 {
		t.Fatalf("failure result = %#v / %#v", items, report.Coverage)
	}
	issue := report.Coverage.Issues[0]
	if issue.Surface != "platform_api" || issue.Status != "unavailable" ||
		strings.Contains(issue.Reason, platformAPITestToken) {
		t.Fatalf("sanitized issue = %#v", issue)
	}
}
