package scanner

import (
	"context"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestApplicationScannerPropagatesHomeOnly(t *testing.T) {
	original := nativeApplicationsProvider
	t.Cleanup(func() { nativeApplicationsProvider = original })
	var gotHomeOnly bool
	nativeApplicationsProvider = func(
		_ context.Context,
		_ string,
		homeOnly bool,
	) ([]InstalledApplication, []model.ScanIssue) {
		gotHomeOnly = homeOnly
		return nil, nil
	}
	scanner := NewApplicationScanner()
	scanner.SetHomeDir(t.TempDir())
	scanner.SetHomeOnly(true)
	scanner.ScanContext(context.Background(), []model.AgentRule{{
		Name: "codex",
		Application: &model.ApplicationRule{
			IDs: []string{"com.openai.codex"},
		},
	}})
	if !gotHomeOnly {
		t.Fatal("application scanner did not propagate home-only policy")
	}
}

func TestApplicationScannerIdentifiesInstalledAppWithoutRunningProcess(t *testing.T) {
	original := nativeApplicationsProvider
	nativeApplicationsProvider = func(context.Context, string, bool) ([]InstalledApplication, []model.ScanIssue) {
		return []InstalledApplication{{
			ID:          "com.tencent.workbuddy.mac",
			Name:        "WorkBuddy",
			DisplayName: "WorkBuddy",
			Version:     "1.4.2",
			InstallPath: "/Applications/WorkBuddy.app",
			Executable:  "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
			Source:      "macos_application",
			Scope:       "machine",
		}}, nil
	}
	t.Cleanup(func() { nativeApplicationsProvider = original })

	scanner := NewApplicationScanner()
	results, issues := scanner.ScanContext(context.Background(), []model.AgentRule{{
		Name: "workbuddy", DisplayName: "WorkBuddy", Category: "desktop_assistant",
		MinConfidence: "possible",
		Application: &model.ApplicationRule{
			IDs: []string{"com.tencent.workbuddy.mac"},
		},
	}})
	if len(issues) != 0 || len(results) != 1 {
		t.Fatalf("results=%#v issues=%#v", results, issues)
	}
	got := results[0]
	if got.AssetType != model.AssetTypeApplication || got.Liveness != "installed" ||
		got.Version != "1.4.2" || got.Application == nil ||
		got.Application.InstallPath != "/Applications/WorkBuddy.app" ||
		got.Application.Executable != "/Applications/WorkBuddy.app/Contents/MacOS/Electron" {
		t.Fatalf("installed application = %#v", got)
	}
}

func TestApplicationScannerUsesExistingDesktopProcessFingerprints(t *testing.T) {
	original := nativeApplicationsProvider
	nativeApplicationsProvider = func(context.Context, string, bool) ([]InstalledApplication, []model.ScanIssue) {
		return []InstalledApplication{{
			ID: "com.example.marvis", Name: "Marvis", DisplayName: "Marvis",
			InstallPath: "/Applications/Marvis.app", Source: "macos_application",
		}}, nil
	}
	t.Cleanup(func() { nativeApplicationsProvider = original })

	results, _ := NewApplicationScanner().ScanContext(context.Background(), []model.AgentRule{{
		Name: "marvis", DisplayName: "Marvis", Category: "desktop_assistant",
		MinConfidence: "possible",
		Process: &model.ProcessRule{NamePatterns: []model.PatternRule{{
			Type: "word", Value: "Marvis",
		}}},
	}})
	if len(results) != 1 || results[0].Name != "marvis" {
		t.Fatalf("derived installed-application rule results = %#v", results)
	}
}

func TestApplicationScannerDoesNotAliasDifferentBrowserByExecutableName(t *testing.T) {
	original := nativeApplicationsProvider
	nativeApplicationsProvider = func(context.Context, string, bool) ([]InstalledApplication, []model.ScanIssue) {
		return []InstalledApplication{{
			ID: "org.torproject.torbrowser", Name: "Tor Browser", DisplayName: "Tor Browser",
			InstallPath: "/Applications/Tor Browser.app",
			Executable:  "/Applications/Tor Browser.app/Contents/MacOS/firefox",
			Aliases:     []string{"Tor Browser", "firefox"},
			Source:      "macos_application",
		}}, nil
	}
	t.Cleanup(func() { nativeApplicationsProvider = original })

	results, _ := NewApplicationScanner().ScanContext(context.Background(), []model.AgentRule{{
		Name: "mozilla-firefox", DisplayName: "Mozilla Firefox", Category: "browser",
		MinConfidence: "possible",
		Process: &model.ProcessRule{NamePatterns: []model.PatternRule{{
			Type: "word", Value: "firefox",
		}}},
	}})
	if len(results) != 0 {
		t.Fatalf("Tor Browser was misidentified as Firefox: %#v", results)
	}
}

func TestApplicationScannerGenericRuleRequiresStrongAISignal(t *testing.T) {
	original := nativeApplicationsProvider
	nativeApplicationsProvider = func(context.Context, string, bool) ([]InstalledApplication, []model.ScanIssue) {
		return []InstalledApplication{
			{
				ID: "com.example.notes", Name: "Notes", DisplayName: "Notes",
				Description: "Email assistant for shared folders",
				InstallPath: "/Applications/Notes.app", Source: "macos_application",
			},
			{
				ID: "com.example.future", Name: "Future", DisplayName: "Future",
				Description: "Private AI assistant for knowledge work",
				InstallPath: "/Applications/Future.app", Source: "macos_application",
			},
		}, nil
	}
	t.Cleanup(func() { nativeApplicationsProvider = original })

	rule := model.AgentRule{
		Name: "generic-ai-application", DisplayName: "AI Application",
		Category: "desktop_assistant", MinConfidence: "possible",
		Application: &model.ApplicationRule{
			DiscoverAllAI: true,
			Keywords:      []string{"ai assistant", "人工智能", "大模型"},
		},
	}
	results, _ := NewApplicationScanner().ScanContext(context.Background(), []model.AgentRule{rule})
	if len(results) != 1 || results[0].DisplayName != "Future" ||
		results[0].Confidence != model.ConfidencePossible ||
		results[0].Metadata["classification_signal"] != "ai assistant" {
		t.Fatalf("generic installed-application results = %#v", results)
	}
}

func TestInstalledApplicationFromRegistryValues(t *testing.T) {
	app, ok := installedApplicationFromRegistryValues(map[string]string{
		"displayname":     "WorkBuddy",
		"displayversion":  "1.8.0",
		"publisher":       "Tencent",
		"installlocation": `C:\Program Files\WorkBuddy`,
		"displayicon":     `"C:\Program Files\WorkBuddy\WorkBuddy.exe",0`,
		"systemcomponent": "0",
	}, "machine\\uninstall\\workbuddy", "machine")
	if !ok || app.ID == "" || app.Name != "WorkBuddy" || app.Version != "1.8.0" ||
		app.Publisher != "Tencent" || app.Executable != `C:\Program Files\WorkBuddy\WorkBuddy.exe` {
		t.Fatalf("registry application = %#v, ok=%v", app, ok)
	}
	if _, ok := installedApplicationFromRegistryValues(map[string]string{
		"displayname": "Security Update", "releasetype": "Security Update",
	}, "machine\\uninstall\\update", "machine"); ok {
		t.Fatal("update entry was counted as an application")
	}
}

func TestInstalledApplicationFromDesktopEntry(t *testing.T) {
	app, ok := installedApplicationFromDesktopEntry(
		"/usr/share/applications/ai-assistant.desktop",
		"machine",
		[]byte("[Desktop Entry]\nType=Application\nName=Future Agent\nName[zh_CN]=未来助手\n"+
			"Comment=AI assistant for local tasks\nExec=\"/opt/AI App/future-agent\" --open %U\n"+
			"Categories=Utility;ArtificialIntelligence;\n"),
	)
	if !ok || app.ID != "ai-assistant" || app.DisplayName != "Future Agent" ||
		app.Executable != "/opt/AI App/future-agent" ||
		app.Description != "AI assistant for local tasks" {
		t.Fatalf("desktop application = %#v, ok=%v", app, ok)
	}
}

func TestParseXMLApplicationPlist(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.agent</string>
<key>CFBundleShortVersionString</key>
<string>2.3.4</string>
<key>CFBundleExecutable</key><string>Agent</string>
</dict></plist>`)
	values, err := parseXMLApplicationPlist(data)
	if err != nil {
		t.Fatal(err)
	}
	if plistText(values, "CFBundleIdentifier") != "com.example.agent" ||
		plistText(values, "CFBundleShortVersionString") != "2.3.4" {
		t.Fatalf("plist values = %#v", values)
	}
}
