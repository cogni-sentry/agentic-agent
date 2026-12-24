package pfuid

import (
	"context"
	"strings"
	"testing"
)

const testTerminalPFAnchor = "com.apple/agenticguard-0123456789abcdef"

func TestManagerRequiresTerminalScopedAnchor(t *testing.T) {
	for _, anchor := range []string{
		"",
		"com.apple/agenticguard",
		"com.apple/agenticguard-other-terminal",
		"com.apple/agenticguard-0123456789abcde",
	} {
		if _, err := NewManager(ManagerConfig{Anchor: anchor}); err == nil {
			t.Fatalf("manager accepted non-terminal PF anchor %q", anchor)
		}
	}
	if _, err := NewManager(ManagerConfig{Anchor: testTerminalPFAnchor}); err != nil {
		t.Fatalf("manager rejected terminal-scoped PF anchor: %v", err)
	}
}

func TestPFAnchorRulesIgnorePFCTLDiagnostics(t *testing.T) {
	diagnostics := "No ALTQ support in kernel\nALTQ related functions disabled\n"
	if hasPFAnchorRules([]byte(diagnostics)) {
		t.Fatal("pfctl diagnostics were mistaken for an active PF anchor")
	}
	if !hasPFAnchorRules([]byte(diagnostics + "pass out quick inet proto tcp all\n")) {
		t.Fatal("real PF rule was not recognized after diagnostics")
	}
}

func TestManagerApplyRestoresFlushedMainPFRuleset(t *testing.T) {
	var calls []string
	mainRulesLoaded := false
	childRulesLoaded := false
	manager, err := NewManager(ManagerConfig{
		Anchor:  testTerminalPFAnchor,
		Geteuid: func() int { return 0 },
		Runner: func(_ context.Context, name string, arguments []string, stdin string) ([]byte, error) {
			call := name + " " + strings.Join(arguments, " ")
			calls = append(calls, call+" stdin="+strings.TrimSpace(stdin))
			switch call {
			case "/sbin/pfctl -f /etc/pf.conf":
				mainRulesLoaded = true
				return nil, nil
			case "/sbin/pfctl -sr":
				if mainRulesLoaded {
					return []byte("anchor \"com.apple/*\" all\nload anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -sr":
				if childRulesLoaded {
					return []byte("pass out quick inet proto tcp all\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -sn":
				if childRulesLoaded {
					return []byte("rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -f -":
				childRulesLoaded = true
				return nil, nil
			case "/usr/sbin/sysctl -n net.inet.ip.forwarding":
				return []byte("0\n"), nil
			case "/sbin/pfctl -E":
				return []byte("Token : 42\n"), nil
			default:
				return nil, nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(context.Background(), "pass out route-to (lo0 127.0.0.1) inet proto tcp all"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if strings.Count(joined, "/sbin/pfctl -f /etc/pf.conf") != 1 {
		t.Fatalf("PF main rules were not restored exactly once:\n%s", joined)
	}
	if !strings.Contains(joined, "/sbin/pfctl -a "+testTerminalPFAnchor+" -f -") {
		t.Fatalf("dedicated PF anchor was not loaded after restoring the main ruleset:\n%s", joined)
	}
}

func TestManagerApplyKeepsActiveMainPFRuleset(t *testing.T) {
	reloaded := false
	childActive := false
	manager, err := NewManager(ManagerConfig{
		Anchor:  testTerminalPFAnchor,
		Geteuid: func() int { return 0 },
		Runner: func(_ context.Context, _ string, arguments []string, _ string) ([]byte, error) {
			call := strings.Join(arguments, " ")
			switch call {
			case "-sr":
				return []byte("anchor \"com.apple/*\" all\n"), nil
			case "-a " + testTerminalPFAnchor + " -sr":
				if childActive {
					return []byte("pass out quick inet proto tcp all\n"), nil
				}
				return nil, nil
			case "-a " + testTerminalPFAnchor + " -sn":
				if childActive {
					return []byte("rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\n"), nil
				}
				return nil, nil
			case "-a " + testTerminalPFAnchor + " -f -":
				childActive = true
				return nil, nil
			case "-f /etc/pf.conf":
				reloaded = true
			case "-n net.inet.ip.forwarding":
				return []byte("0\n"), nil
			case "-E":
				return []byte("Token : 43\n"), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(context.Background(), "pass out route-to (lo0 127.0.0.1) inet proto tcp all"); err != nil {
		t.Fatal(err)
	}
	if reloaded {
		t.Fatal("active PF main ruleset was unnecessarily reloaded")
	}
}

func TestManagerUpdateAndClearRulesUseDedicatedAnchor(t *testing.T) {
	var calls []string
	manager, err := NewManager(ManagerConfig{
		Anchor:  testTerminalPFAnchor,
		Geteuid: func() int { return 0 },
		Runner: func(_ context.Context, name string, arguments []string, stdin string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(arguments, " ")+" stdin="+strings.TrimSpace(stdin))
			if strings.Join(arguments, " ") == "-sr" {
				return []byte("anchor \"com.apple/*\" all\n"), nil
			}
			if strings.Join(arguments, " ") == "-a "+testTerminalPFAnchor+" -sr" {
				return []byte("pass out quick inet proto tcp all\n"), nil
			}
			if strings.Join(arguments, " ") == "-a "+testTerminalPFAnchor+" -sn" {
				return []byte("rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\n"), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rules := "pass out quick inet proto tcp from any to any"
	if err := manager.UpdateRules(context.Background(), rules); err != nil {
		t.Fatal(err)
	}
	if err := manager.ClearRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, expected := range []string{
		"/sbin/pfctl -n -a " + testTerminalPFAnchor + " -f -",
		"/sbin/pfctl -a " + testTerminalPFAnchor + " -f -",
		"/sbin/pfctl -a " + testTerminalPFAnchor + " -F all",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("manager calls do not contain %q:\n%s", expected, joined)
		}
	}
}

func TestManagerDetectsRealPFDriftAndRestoresParentAndChild(t *testing.T) {
	mainPresent := true
	childPresent := false
	var calls []string
	manager, err := NewManager(ManagerConfig{
		Anchor:  testTerminalPFAnchor,
		Geteuid: func() int { return 0 },
		Runner: func(_ context.Context, name string, arguments []string, stdin string) ([]byte, error) {
			call := name + " " + strings.Join(arguments, " ")
			calls = append(calls, call+" stdin="+strings.TrimSpace(stdin))
			switch call {
			case "/sbin/pfctl -sr":
				if mainPresent {
					return []byte("anchor \"com.apple/*\" all\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -sr":
				if childPresent {
					return []byte("pass out quick inet proto tcp all\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -sn":
				if childPresent {
					return []byte("rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\n"), nil
				}
				return nil, nil
			case "/sbin/pfctl -f /etc/pf.conf":
				mainPresent = true
			case "/sbin/pfctl -a " + testTerminalPFAnchor + " -f -":
				childPresent = true
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := manager.RulesActive(context.Background())
	if err != nil || active {
		t.Fatalf("RulesActive before drift = %v, %v", active, err)
	}

	mainPresent = false
	if err := manager.RestoreRules(context.Background(), "pass out quick inet proto tcp all"); err != nil {
		t.Fatal(err)
	}
	active, err = manager.RulesActive(context.Background())
	if err != nil || !active {
		t.Fatalf("RulesActive after restore = %v, %v", active, err)
	}
	joined := strings.Join(calls, "\n")
	if strings.Count(joined, "/sbin/pfctl -f /etc/pf.conf") != 1 ||
		!strings.Contains(joined, "/sbin/pfctl -a "+testTerminalPFAnchor+" -f -") {
		t.Fatalf("PF restoration calls:\n%s", joined)
	}
}

func TestManagerDetectsMissingRedirectTableWithFilterRulesRemaining(t *testing.T) {
	redirectPresent := false
	manager, err := NewManager(ManagerConfig{
		Anchor:  testTerminalPFAnchor,
		Geteuid: func() int { return 0 },
		Runner: func(_ context.Context, _ string, arguments []string, _ string) ([]byte, error) {
			switch strings.Join(arguments, " ") {
			case "-sr":
				return []byte("anchor \"com.apple/*\" all\n"), nil
			case "-a " + testTerminalPFAnchor + " -sr":
				return []byte("pass out quick route-to lo0 inet proto tcp all\n"), nil
			case "-a " + testTerminalPFAnchor + " -sn":
				if redirectPresent {
					return []byte("rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\n"), nil
				}
				return nil, nil
			case "-a " + testTerminalPFAnchor + " -f -":
				redirectPresent = true
				return nil, nil
			case "-f /etc/pf.conf":
				return nil, nil
			default:
				return nil, nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := manager.RulesActive(context.Background())
	if err != nil || active {
		t.Fatalf("RulesActive with missing rdr table = %v, %v", active, err)
	}
	if err := manager.RestoreRules(context.Background(), "rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082\npass out quick route-to lo0 inet proto tcp all\n"); err != nil {
		t.Fatal(err)
	}
	active, err = manager.RulesActive(context.Background())
	if err != nil || !active {
		t.Fatalf("RulesActive after restoring rdr table = %v, %v", active, err)
	}
}

func TestManagerClearRulesKillsDedicatedRedirectStates(t *testing.T) {
	var calls []string
	manager, err := NewManager(ManagerConfig{
		Anchor:       testTerminalPFAnchor,
		Geteuid:      func() int { return 0 },
		EnableIPv6:   true,
		RedirectIPv4: "127.0.0.2",
		Runner: func(_ context.Context, name string, arguments []string, stdin string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(arguments, " ")+" stdin="+strings.TrimSpace(stdin))
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ClearRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, expected := range []string{
		"/sbin/pfctl -a " + testTerminalPFAnchor + " -F all",
		"/sbin/pfctl -k 0.0.0.0/0 -k 127.0.0.2",
		"/sbin/pfctl -k 127.0.0.2",
		"/sbin/pfctl -k ::/0 -k ::1",
	} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("state cleanup calls do not contain %q:\n%s", expected, joined)
		}
	}
	if strings.Contains(joined, "-F states") {
		t.Fatalf("dedicated cleanup must not flush the host's complete state table:\n%s", joined)
	}
}
