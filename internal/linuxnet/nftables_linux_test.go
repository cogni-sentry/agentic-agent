//go:build linux

package linuxnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/telemetry"
)

func TestNftablesRulesCaptureAllUIDsAndExplicitBypasses(t *testing.T) {
	rules, err := renderNftRules(NftBackendConfig{
		InterceptPort:       18082,
		EnableIPv6:          true,
		PassThroughPorts:    []int{22, 3389},
		ManagementNetworks:  []string{"198.51.100.92", "2001:db8::1"},
		LocalProxyEndpoints: []string{"http://127.0.0.1:7897"},
		DowngradeQUIC:       true,
		GuardCgroupPath:     "/agenticguard.slice/agenticguard-guard.slice/agenticguard-guard.service",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`socket cgroupv2 level 3 "agenticguard.slice/agenticguard-guard.slice/agenticguard-guard.service" return`,
		`tcp dport { 22, 3389 } return`,
		`ip daddr { 198.51.100.92/32 } return`,
		`ip6 daddr { 2001:db8::1/128 } return`,
		`ip daddr 127.0.0.1 tcp dport { 7897 } redirect to :18082`,
		`ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } return`,
		`ip6 daddr { ::/128, ::1/128, fe80::/10, ff00::/8 } return`,
		`tcp dport 1-65535 redirect to :18082`,
		`chain quic_downgrade`,
		`type filter hook output priority 0; policy accept`,
		`udp dport 443 reject with icmpx type port-unreachable`,
	} {
		if !strings.Contains(rules, expected) {
			t.Fatalf("nftables rules do not contain %q:\n%s", expected, rules)
		}
	}
	if strings.Contains(rules, "skuid") || strings.Contains(rules, "uid") {
		t.Fatalf("nftables full-TCP rules contain a UID restriction:\n%s", rules)
	}
	if strings.Contains(rules, "udp dport 443 redirect") {
		t.Fatalf("QUIC downgrade still redirects UDP/443 into userspace:\n%s", rules)
	}
	management := strings.Index(rules, `ip daddr { 198.51.100.92/32 } return`)
	redirect := strings.Index(rules, `tcp dport 1-65535 redirect to :18082`)
	localProxy := strings.Index(rules, `ip daddr 127.0.0.1 tcp dport { 7897 } redirect to :18082`)
	loopback := strings.Index(rules, `ip daddr { 0.0.0.0/8, 127.0.0.0/8`)
	if management < 0 || redirect < 0 || localProxy < 0 || loopback < 0 ||
		management > redirect || localProxy > loopback {
		t.Fatalf("management bypass must precede catch-all redirect:\n%s", rules)
	}
}

func TestNftablesRulesLeaveIPv6DirectWhenListenerIsUnavailable(t *testing.T) {
	rules, err := renderNftRules(NftBackendConfig{
		InterceptPort:    18082,
		EnableIPv6:       false,
		PassThroughPorts: []int{22, 3389},
		GuardCgroupPath:  "/agenticguard.slice/agenticguard-guard.slice/agenticguard-guard.service",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "meta nfproto ipv6 return") {
		t.Fatalf("IPv6 was not left direct without an IPv6 listener:\n%s", rules)
	}
}

func TestNftablesRulesRequireNonRootGuardCgroup(t *testing.T) {
	if _, err := renderNftRules(NftBackendConfig{
		InterceptPort:    18082,
		GuardCgroupPath:  "/",
		PassThroughPorts: []int{22, 3389},
	}); err == nil {
		t.Fatal("nftables full-TCP capture accepted a root Guard cgroup without self exclusion")
	}
}

func TestNftablesRulesNormalizeMountedCgroupPath(t *testing.T) {
	rules, err := renderNftRules(NftBackendConfig{
		InterceptPort:    18082,
		GuardCgroupPath:  "/sys/fs/cgroup/agenticguard.slice/guard.service",
		PassThroughPorts: []int{22, 3389},
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := `socket cgroupv2 level 2 "agenticguard.slice/guard.service" return`
	if !strings.Contains(rules, expected) {
		t.Fatalf("mounted cgroup path was not normalized; want %q in:\n%s", expected, rules)
	}
}

func TestNftablesRulesRejectArbitraryPassThroughPorts(t *testing.T) {
	if _, err := renderNftRules(NftBackendConfig{
		InterceptPort:    18082,
		GuardCgroupPath:  "/agenticguard.slice/agenticguard-guard.slice/agenticguard-guard.service",
		PassThroughPorts: []int{443},
	}); err == nil {
		t.Fatal("nftables accepted a pass-through port other than 22 or 3389")
	}
}

func TestNftablesRulesParseWithNft(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("nft syntax validation requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is unavailable")
	}
	guardCgroup, err := currentProcessCgroupPath()
	if err != nil {
		t.Skipf("current process cgroup is unavailable: %v", err)
	}
	rules, err := renderNftRules(NftBackendConfig{
		InterceptPort:       18082,
		EnableIPv6:          true,
		PassThroughPorts:    []int{22, 3389},
		ManagementNetworks:  []string{"198.51.100.92", "2001:db8::1"},
		LocalProxyEndpoints: []string{"127.0.0.1:7897"},
		GuardCgroupPath:     guardCgroup,
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("nft", "-c", "-f", "-")
	command.Stdin = strings.NewReader(rules)
	if output, err := command.CombinedOutput(); err != nil {
		if nftCgroupPathUnavailable(string(output)) {
			t.Skipf("nft cannot resolve the current process cgroup in this namespace: %s", output)
		}
		t.Fatalf("nft rejected rendered rules: %v\n%s\nrules:\n%s", err, output, rules)
	}
}

func nftCgroupPathUnavailable(output string) bool {
	return strings.Contains(output, "socket cgroupv2") &&
		strings.Contains(output, "Could not process rule: No such file or directory")
}

func TestNftablesFallbackCapturesAllUsersAndOriginalDestination(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("nftables integration requires root")
	}
	if _, err := exec.LookPath("runuser"); err != nil {
		t.Skip("runuser is unavailable")
	}
	if connection, err := net.DialTimeout("tcp", "127.0.0.1:18082", 100*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Skip("another Guard network backend already owns transparent port 18082")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	guardCgroup := filepath.Join(
		"/sys/fs/cgroup",
		fmt.Sprintf("agenticguard-nft-guard-test-%d", os.Getpid()),
	)
	if err := os.Mkdir(guardCgroup, 0o755); err != nil {
		t.Skipf("nftables integration requires a writable cgroup hierarchy: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(guardCgroup) })
	backend, err := NewNftBackendWithConfig(NftBackendConfig{
		InterceptPort:    port,
		EnableIPv6:       true,
		PassThroughPorts: []int{22, 3389},
		GuardCgroupPath:  guardCgroup,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if err := backend.SetEnabled(true); err != nil {
		if nftCgroupPathUnavailable(err.Error()) {
			t.Skipf("nft cannot resolve the test cgroup in this namespace: %v", err)
		}
		t.Fatal(err)
	}
	defer backend.SetEnabled(false)

	for _, testCase := range []struct {
		name string
		args []string
	}{
		{
			name: "root",
			args: []string{"/usr/bin/curl"},
		},
		{
			name: "unprivileged",
			args: []string{"runuser", "-u", "nobody", "--", "/usr/bin/curl"},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			accepted := make(chan net.Conn, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr == nil {
					accepted <- connection
				}
			}()
			arguments := append([]string(nil), testCase.args[1:]...)
			arguments = append(
				arguments,
				"--noproxy", "*", "--silent", "--max-time", "4", "http://1.1.1.1/",
			)
			command := exec.Command(testCase.args[0], arguments...)
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if command.Process != nil {
					_ = command.Process.Kill()
				}
				_ = command.Wait()
			})
			var connection net.Conn
			select {
			case connection = <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("nftables did not redirect the TCP connection")
			}
			defer connection.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			target, err := backend.ResolveConnection(ctx, connection)
			if err != nil {
				t.Fatal(err)
			}
			if target != "1.1.1.1:80" {
				t.Fatalf("nftables original destination = %q", target)
			}
			processResolver := telemetry.NewCachedNetlinkResolver(10 * time.Second)
			process, err := processResolver.LookupTransparentConnection(
				ctx,
				connection.RemoteAddr().String(),
				connection.LocalAddr().String(),
				target,
			)
			if err != nil {
				t.Fatalf("generic process resolution: %v", err)
			}
			if process.PID <= 0 || !strings.HasSuffix(process.Executable, "/curl") {
				t.Fatalf(
					"generic process identity = %#v, want curl",
					process,
				)
			}
			_ = command.Process.Kill()
			_ = command.Wait()
		})
	}
	if err := backend.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("nft", "list", "table", "inet", backend.tableName).CombinedOutput(); err == nil {
		t.Fatalf("nftables table remained after disable: %s", output)
	}
}

func TestNftablesBackendReinstallsExternallyRemovedTable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("nftables integration requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is unavailable")
	}
	guardCgroup := filepath.Join(
		"/sys/fs/cgroup",
		fmt.Sprintf("agenticguard-nft-guard-test-%d", os.Getpid()),
	)
	if err := os.Mkdir(guardCgroup, 0o755); err != nil {
		t.Skipf("nftables integration requires a writable cgroup hierarchy: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(guardCgroup) })

	backend, err := NewNftBackendWithConfig(NftBackendConfig{
		InterceptPort:    18083,
		EnableIPv6:       true,
		PassThroughPorts: []int{22, 3389},
		GuardCgroupPath:  guardCgroup,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if err := backend.SetEnabled(true); err != nil {
		if nftCgroupPathUnavailable(err.Error()) {
			t.Skipf("nft cannot resolve the test cgroup in this namespace: %v", err)
		}
		t.Fatal(err)
	}
	if output, err := exec.Command(
		"nft",
		"delete",
		"table",
		"inet",
		backend.tableName,
	).CombinedOutput(); err != nil {
		t.Fatalf("delete nftables table: %v: %s", err, output)
	}
	if output, err := exec.Command(
		"nft",
		"list",
		"table",
		"inet",
		backend.tableName,
	).CombinedOutput(); err == nil {
		t.Fatalf("nftables table still exists after external delete: %s", output)
	}

	if err := backend.SetEnabled(true); err != nil {
		t.Fatalf("re-enable after external table removal: %v", err)
	}
	if output, err := exec.Command(
		"nft",
		"list",
		"table",
		"inet",
		backend.tableName,
	).CombinedOutput(); err != nil {
		t.Fatalf("nftables table was not reinstalled: %v: %s", err, output)
	}
	if !backend.enabled {
		t.Fatal("nftables backend did not restore its enabled state")
	}
}
