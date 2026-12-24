package telemetry

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseLsofProcess(t *testing.T) {
	output := []byte(`p912
ccurl
u501
n127.0.0.1:51000->93.184.216.34:443
p913
cOther
u501
n127.0.0.1:52000->1.1.1.1:443
`)
	process, err := parseLsofProcess(output, "127.0.0.1:51000")
	if err != nil {
		t.Fatal(err)
	}
	if process.PID != 912 || process.Name != "curl" || process.UID != 501 {
		t.Fatalf("process = %#v", process)
	}
}

func TestParseLsofSnapshotAndPaths(t *testing.T) {
	output := []byte(`p912
ccurl
u501
n127.0.0.1:51000->93.184.216.34:443
p913
cOther
u501
n[::1]:52000->[2001:db8::1]:443
`)
	processes := parseLsofSnapshot(output)
	if processes["127.0.0.1:51000"].PID != 912 {
		t.Fatalf("IPv4 snapshot = %#v", processes)
	}
	if processes["[::1]:52000"].Name != "Other" {
		t.Fatalf("IPv6 snapshot = %#v", processes)
	}
	paths := parseProcessPaths([]byte("912 /usr/bin/curl\n913 /Applications/Other App.app/Contents/MacOS/Other\n"))
	if paths[912] != "/usr/bin/curl" || paths[913] != "/Applications/Other App.app/Contents/MacOS/Other" {
		t.Fatalf("paths = %#v", paths)
	}
}

func TestEnrichProcessIdentityReadsMacOSBundle(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS bundle identity test")
	}
	bundle := filepath.Join(t.TempDir(), "Example.app")
	contents := filepath.Join(bundle, "Contents")
	if err := os.MkdirAll(contents, 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.agent</string>
</dict></plist>
`
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	process := ProcessInfo{
		Executable: filepath.Join(bundle, "Contents", "MacOS", "agent"),
	}
	enrichProcessIdentity(context.Background(), &process)
	if process.AppID != "com.example.agent" {
		t.Fatalf("AppID = %q, want com.example.agent", process.AppID)
	}
}

func TestMacOSApplicationBundleUsesInnermostNestedBundle(t *testing.T) {
	executable := "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
	if got := macOSApplicationBundle(executable); got !=
		"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app" {
		t.Fatalf("nested bundle = %q", got)
	}
}

func TestParseCodeSignTeamIdentifier(t *testing.T) {
	output := "Identifier=com.example.agent\nTeamIdentifier=EXAMPLE123\n"
	if got := parseCodeSignTeamIdentifier(output); got != "EXAMPLE123" {
		t.Fatalf("team identifier = %q", got)
	}
}

func TestParseResponsibleProcess(t *testing.T) {
	output := `bsd proc info = {
	pid = 22345
	ppid = 1
}
responsible pid = 22151
responsible path = /System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari
`
	pid, path := parseResponsibleProcess(output)
	if pid != 22151 || path !=
		"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari" {
		t.Fatalf("responsible process = %d %q", pid, path)
	}
	if got := normalizeApplicationExecutablePath(path); got !=
		"/Applications/Safari.app/Contents/MacOS/Safari" {
		t.Fatalf("normalized path = %q", got)
	}
}

func TestApplicationIdentityPrefersResponsibleAppOverWebKitHelperBundle(t *testing.T) {
	process := ProcessInfo{
		PID:        22345,
		Name:       "com.apple.WebKit.Networking",
		Executable: "/System/Library/Frameworks/WebKit.framework/com.apple.WebKit.Networking",
		AppID:      "com.apple.WebKit.Networking",
		Ancestors: []ProcessInfo{{
			PID:        22151,
			Name:       "Safari",
			Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
			AppID:      "com.apple.Safari",
		}},
	}
	identity := ApplicationIdentity(process)
	if identity.PID != 22151 || identity.AppID != "com.apple.Safari" ||
		identity.Executable != "/Applications/Safari.app/Contents/MacOS/Safari" {
		t.Fatalf("application identity = %#v", identity)
	}
}

func TestParseCodeSignTeamIdentifierNotSet(t *testing.T) {
	if got := parseCodeSignTeamIdentifier("TeamIdentifier=not set\n"); got != "" {
		t.Fatalf("team identifier = %q, want empty", got)
	}
}

func TestParseLSAppInfoString(t *testing.T) {
	output := `"LSDisplayName"="Safari浏览器 Networking"
"CFBundleExecutablePath"="/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari"
`
	if got := parseLSAppInfoString(output, "LSDisplayName"); got != "Safari浏览器 Networking" {
		t.Fatalf("display name = %q", got)
	}
	if got := parseLSAppInfoString(output, "CFBundleExecutablePath"); !strings.HasSuffix(got, "/Safari") {
		t.Fatalf("executable path = %q", got)
	}
}
