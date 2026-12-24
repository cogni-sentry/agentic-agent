package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestBrowserScannerDiscoversVersionedChromiumExtension(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Extensions")
	extensionPath := filepath.Join(root, "abcdefghijklmnopabcdefghijklmnop", "1.2.3")
	if err := os.MkdirAll(extensionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extensionPath, "manifest.json"), []byte(`{
		"name": "AI Browser Assistant",
		"description": "Chat with AI while browsing",
		"version": "1.2.3"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []model.AgentRule{{
		Name: "ai-browser-extensions", DisplayName: "AI Browser Extension",
		Category: "ai_browser_extension",
		Browser: &model.BrowserRule{
			ScanPaths: []model.BrowserScanPath{{Path: root, Label: "Chrome"}},
			ExtIDs:    []string{"abcdefghijklmnopabcdefghijklmnop"},
		},
	}}
	assets, err := NewBrowserScanner().Scan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("browser assets = %#v", assets)
	}
	asset := assets[0]
	if asset.Category != "ai_browser_extension" ||
		asset.AssetType != model.AssetTypeBrowserExtension ||
		asset.DisplayName != "AI Browser Assistant" ||
		asset.Extension == nil ||
		asset.Extension.ID != "abcdefghijklmnopabcdefghijklmnop" {
		t.Fatalf("browser asset = %#v", asset)
	}
}

func TestBrowserScannerDiscoversBrowserOperatorByDescription(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Extensions")
	extensionPath := filepath.Join(root, "cecngibhkljoiafhjfmcgbmikfogdiko", "0.0.60")
	if err := os.MkdirAll(extensionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extensionPath, "manifest.json"), []byte(`{
		"name": "Manus AI Browser Operator",
		"description": "Connect your browser to Manus Agent and complete everyday tasks.",
		"version": "0.0.60"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []model.AgentRule{{
		Name: "ai-browser-extensions", DisplayName: "AI Browser Extension",
		Category: "ai_browser_extension",
		Browser: &model.BrowserRule{
			ScanPaths: []model.BrowserScanPath{{Path: root, Label: "Edge"}},
			Keywords:  []string{"browser operator"},
		},
	}}
	assets, err := NewBrowserScanner().Scan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].DisplayName != "Manus AI Browser Operator" {
		t.Fatalf("browser operator assets = %#v", assets)
	}
}

func TestBrowserScannerResolvesLocalizedManifestName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Extensions")
	extensionPath := filepath.Join(root, "dnnnpknldmkaejffpeacnanjhmimcecf", "1.1.0")
	localePath := filepath.Join(extensionPath, "_locales", "en")
	if err := os.MkdirAll(localePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extensionPath, "manifest.json"), []byte(`{
		"name": "__MSG_appName__",
		"description": "__MSG_appDesc__",
		"version": "1.1.0",
		"default_locale": "en"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localePath, "messages.json"), []byte(`{
		"appName": {"message": "EasyClaw Browser Assistant"},
		"appDesc": {"message": "The official companion browser extension for EasyClaw AI."}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []model.AgentRule{{
		Name: "ai-browser-extensions", DisplayName: "AI Browser Extension",
		Category: "ai_browser_extension",
		Browser: &model.BrowserRule{
			ScanPaths: []model.BrowserScanPath{{Path: root, Label: "Edge"}},
			ExtIDs:    []string{"dnnnpknldmkaejffpeacnanjhmimcecf"},
		},
	}}
	assets, err := NewBrowserScanner().Scan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].DisplayName != "EasyClaw Browser Assistant" {
		t.Fatalf("localized browser assets = %#v", assets)
	}
}
