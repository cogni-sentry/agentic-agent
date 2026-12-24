//go:build linux

package linuxnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeEBPFCapturesTCPOriginAndProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native eBPF integration requires root")
	}
	if err := Supported(); err != nil {
		t.Skipf("native eBPF is unavailable: %v", err)
	}
	if nestedPIDNamespace() {
		t.Skip("native eBPF process attribution requires a shared PID namespace")
	}
	if connection, err := net.DialTimeout("tcp", "127.0.0.1:18082", 100*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Skip("another Guard network backend already owns transparent port 18082")
	}
	cgroup := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("agenticguard-ebpf-test-%d", os.Getpid()))
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Skipf("create test cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgroup) })

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	backend, err := NewBackend(BackendConfig{CgroupPath: cgroup, InterceptPort: port})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()

	command := exec.Command(
		"sh", "-c",
		fmt.Sprintf("printf '%%s\\n' $$ > %s/cgroup.procs; exec /usr/bin/curl --noproxy '*' --silent --max-time 4 http://1.1.1.1/", cgroup),
	)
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
		t.Fatal("eBPF did not redirect the TCP connection")
	}
	t.Cleanup(func() { _ = connection.Close() })
	resolveContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	target, err := backend.Resolve(resolveContext, connection.RemoteAddr())
	if err != nil {
		t.Fatal(err)
	}
	if target != "1.1.1.1:80" {
		t.Fatalf("eBPF origin = %q", target)
	}
	process, err := backend.LookupTransparentConnection(
		resolveContext,
		connection.RemoteAddr().String(),
		connection.LocalAddr().String(),
		target,
	)
	if err != nil {
		t.Fatal(err)
	}
	if process.PID != command.Process.Pid || !strings.HasSuffix(process.Executable, "/curl") {
		t.Fatalf("eBPF proxy process attribution = %#v command_pid=%s", process, strconv.Itoa(command.Process.Pid))
	}
	for _, protectedPort := range []int{22, 3389} {
		protectedAccepted := make(chan net.Conn, 1)
		go func() {
			connection, acceptErr := listener.Accept()
			if acceptErr == nil {
				protectedAccepted <- connection
			}
		}()
		protected := exec.Command(
			"sh", "-c",
			fmt.Sprintf(
				"printf '%%s\\n' $$ > %s/cgroup.procs; exec /usr/bin/curl --noproxy '*' --silent --connect-timeout 1 --max-time 1 http://1.1.1.1:%d/",
				cgroup,
				protectedPort,
			),
		)
		if err := protected.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case connection := <-protectedAccepted:
			_ = connection.Close()
			_ = protected.Process.Kill()
			_ = protected.Wait()
			t.Fatalf("eBPF intercepted protected TCP port %d", protectedPort)
		case <-time.After(350 * time.Millisecond):
		}
		if protected.Process != nil {
			_ = protected.Process.Kill()
		}
		_ = protected.Wait()
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	notCaptured := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			notCaptured <- connection
		}
	}()
	afterClose := exec.Command(
		"sh", "-c",
		fmt.Sprintf("printf '%%s\\n' $$ > %s/cgroup.procs; exec /usr/bin/curl --noproxy '*' --silent --max-time 1 http://1.1.1.1/", cgroup),
	)
	_ = afterClose.Start()
	select {
	case connection := <-notCaptured:
		_ = connection.Close()
		t.Fatal("eBPF interception remained active after backend close")
	case <-time.After(400 * time.Millisecond):
	}
	if afterClose.Process != nil {
		_ = afterClose.Process.Kill()
	}
	_ = afterClose.Wait()
}

func nestedPIDNamespace() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if namespacePIDs, ok := strings.CutPrefix(line, "NSpid:"); ok {
			return len(strings.Fields(namespacePIDs)) > 1
		}
	}
	return false
}

func TestNativeEBPFCapturesManagementBypassNetworks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native eBPF integration requires root")
	}
	if err := Supported(); err != nil {
		t.Skipf("native eBPF is unavailable: %v", err)
	}
	cgroup := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("agenticguard-ebpf-bypass-test-%d", os.Getpid()))
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Skipf("create test cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgroup) })
	backend, err := NewBackend(BackendConfig{
		CgroupPath:          cgroup,
		InterceptPort:       18082,
		StartDisabled:       true,
		ManagementNetworks:  []string{"198.51.100.92", "2001:db8::/64"},
		LocalProxyEndpoints: []string{"http://127.0.0.1:7897"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	ipv4Key := managementKeyV4{PrefixLength: 32}
	ipv4 := net.ParseIP("198.51.100.92").To4()
	copy(ipv4Key.Address[:], ipv4)
	var value uint8
	if err := backend.managementV4.Lookup(ipv4Key, &value); err != nil || value != 1 {
		t.Fatalf("IPv4 management bypass lookup = %d, %v", value, err)
	}
	ipv6Key := managementKeyV6{PrefixLength: 64}
	ipv6 := net.ParseIP("2001:db8::").To16()
	copy(ipv6Key.Address[:], ipv6)
	if err := backend.managementV6.Lookup(ipv6Key, &value); err != nil || value != 1 {
		t.Fatalf("IPv6 management bypass lookup = %d, %v", value, err)
	}
	localProxyKey := localProxyKeyV4{Port: 7897}
	localProxy := net.ParseIP("127.0.0.1").To4()
	copy(localProxyKey.Address[:], localProxy)
	if err := backend.localProxyV4.Lookup(localProxyKey, &value); err != nil || value != 1 {
		t.Fatalf("local proxy capture lookup = %d, %v", value, err)
	}
}
