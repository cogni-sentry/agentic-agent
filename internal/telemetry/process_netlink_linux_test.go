//go:build linux

package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCachedNetlinkResolverFindsCurrentProcessWithoutExternalCommand(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		defer server.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback test connection was not accepted")
	}

	resolver := NewCachedNetlinkResolver(10 * time.Second)
	process, lookupErr := resolver.Lookup(
		context.Background(),
		client.LocalAddr().String(),
	)
	if lookupErr != nil {
		records, snapshotErr := dumpInetDiagnostics(
			context.Background(),
			unix.AF_INET,
			tcpEstablishedMask,
		)
		t.Fatalf(
			"resolve loopback socket owner %s: %v (snapshot err=%v, records=%#v)",
			client.LocalAddr(),
			lookupErr,
			snapshotErr,
			records,
		)
	}
	if process.PID != os.Getpid() {
		t.Fatalf("socket owner PID = %d, want current process %d", process.PID, os.Getpid())
	}
	if process.Executable == "" {
		t.Fatalf("socket owner executable is empty: %#v", process)
	}
}

func TestCachedNetlinkResolverUsesExactTransparentConnectionLookup(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		defer server.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback test connection was not accepted")
	}

	resolver := NewCachedNetlinkResolver(10 * time.Second)
	process, err := resolver.LookupTransparentConnection(
		context.Background(),
		client.LocalAddr().String(),
		listener.Addr().String(),
		client.RemoteAddr().String(),
	)
	if err != nil {
		t.Fatalf("resolve exact transparent socket owner: %v", err)
	}
	if process.PID != os.Getpid() {
		t.Fatalf("socket owner PID = %d, want current process %d", process.PID, os.Getpid())
	}
}

func TestCachedNetlinkResolverRefreshesStaleSnapshotForTransparentConnection(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		defer server.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback test connection was not accepted")
	}

	resolver := NewCachedNetlinkResolver(10 * time.Second)
	resolver.RefreshInterval = time.Hour
	// Simulate a recent ordinary lookup that raced the socket creation while
	// exact REDIRECT metadata is unavailable for this connection.
	resolver.lastAttempt = time.Now()
	process, err := resolver.LookupTransparentConnection(
		context.Background(),
		client.LocalAddr().String(),
		"127.0.0.1:1",
		"127.0.0.1:2",
	)
	if err != nil {
		t.Fatalf("resolve transparent socket after stale snapshot: %v", err)
	}
	if process.PID != os.Getpid() {
		t.Fatalf("socket owner PID = %d, want current process %d", process.PID, os.Getpid())
	}
}

func TestCachedNetlinkResolverRefreshesStaleInodeOwnerForTransparentConnection(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		defer server.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback test connection was not accepted")
	}

	resolver := NewCachedNetlinkResolver(10 * time.Second)
	resolver.ProcScanInterval = time.Hour
	// Simulate a recent background /proc scan that raced this new socket. The
	// exact inet_diag lookup finds the inode, but its owner is not cached yet.
	resolver.lastProcScan = time.Now()
	process, err := resolver.LookupTransparentConnection(
		context.Background(),
		client.LocalAddr().String(),
		listener.Addr().String(),
		client.RemoteAddr().String(),
	)
	if err != nil {
		t.Fatalf("resolve transparent socket after stale inode scan: %v", err)
	}
	if process.PID != os.Getpid() {
		t.Fatalf("socket owner PID = %d, want current process %d", process.PID, os.Getpid())
	}
}

func TestCachedNetlinkResolverBoundsRefreshAndFailureStorms(t *testing.T) {
	var calls atomic.Int32
	resolver := NewCachedNetlinkResolver(time.Minute)
	resolver.socketSnapshot = func(context.Context) ([]linuxSocketRecord, error) {
		calls.Add(1)
		return nil, nil
	}
	resolver.RefreshInterval = time.Minute
	resolver.FailureBackoff = time.Hour
	for index := 0; index < 100; index++ {
		if _, err := resolver.Lookup(
			context.Background(),
			net.JoinHostPort("127.0.0.1", strconv.Itoa(10000+index)),
		); !errors.Is(err, ErrProcessLookupPending) {
			t.Fatalf("lookup %d error = %v, want deferred miss", index, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("socket snapshots = %d, want one within the refresh interval", got)
	}

	var failingCalls atomic.Int32
	failing := NewCachedNetlinkResolver(time.Minute)
	failing.socketSnapshot = func(context.Context) ([]linuxSocketRecord, error) {
		failingCalls.Add(1)
		return nil, errors.New("diagnostics unavailable")
	}
	failing.RefreshInterval = time.Minute
	failing.FailureBackoff = time.Hour
	if _, err := failing.Lookup(context.Background(), "127.0.0.1:20000"); err == nil {
		t.Fatal("failing socket snapshot unexpectedly succeeded")
	}
	for index := 0; index < 100; index++ {
		if _, err := failing.Lookup(
			context.Background(),
			net.JoinHostPort("127.0.0.1", strconv.Itoa(20001+index)),
		); !errors.Is(err, ErrProcessLookupPending) {
			t.Fatalf("backed-off lookup %d error = %v, want deferred miss", index, err)
		}
	}
	if got := failingCalls.Load(); got != 1 {
		t.Fatalf("failed socket snapshots = %d, want one before backoff expires", got)
	}
}

func TestParseInetDiagnosticsReturnsSocketInode(t *testing.T) {
	const sequence = uint32(77)
	message := make([]byte, netlinkHeaderSize+inetDiagMessageSize+netlinkHeaderSize)
	binary.NativeEndian.PutUint32(message[0:4], netlinkHeaderSize+inetDiagMessageSize)
	binary.NativeEndian.PutUint16(message[4:6], netlinkInetDiag)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	payload := message[netlinkHeaderSize:]
	payload[0] = unix.AF_INET
	binary.BigEndian.PutUint16(payload[4:6], 51000)
	binary.BigEndian.PutUint16(payload[6:8], 443)
	copy(payload[8:12], []byte{127, 0, 0, 1})
	copy(payload[24:28], []byte{93, 184, 216, 34})
	binary.NativeEndian.PutUint32(payload[64:68], 1001)
	binary.NativeEndian.PutUint32(payload[68:72], 123456)
	binary.NativeEndian.PutUint32(message[netlinkHeaderSize+inetDiagMessageSize:], netlinkHeaderSize)
	binary.NativeEndian.PutUint16(message[netlinkHeaderSize+inetDiagMessageSize+4:], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint32(message[netlinkHeaderSize+inetDiagMessageSize+8:], sequence)

	records, done, err := parseInetDiagnostics(message, sequence)
	if err != nil {
		t.Fatal(err)
	}
	if !done || len(records) != 1 {
		t.Fatalf("records=%#v done=%v", records, done)
	}
	if records[0].local != "127.0.0.1:51000" ||
		records[0].remote != "93.184.216.34:443" ||
		records[0].uid != 1001 ||
		records[0].inode != 123456 {
		t.Fatalf("record = %#v", records[0])
	}
}

func TestLinuxDestroyTCPConnectionUsesSocketDiagnostics(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server net.Conn
	select {
	case server = <-accepted:
		defer server.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback test connection was not accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = LinuxDestroyTCPConnection(
		ctx,
		client.LocalAddr().String(),
		client.RemoteAddr().String(),
	)
	if errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOPROTOOPT) ||
		errors.Is(err, unix.EINVAL) {
		t.Skipf("inet_diag destroy is unavailable on this kernel: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if deadlineErr := server.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	buffer := make([]byte, 1)
	if _, readErr := server.Read(buffer); readErr == nil {
		t.Fatal("destroyed connection remained open")
	}
}

func TestProcfsSocketMappingAndCompatibilityTable(t *testing.T) {
	root := t.TempDir()
	fdDirectory := filepath.Join(root, "4242", "fd")
	if err := os.MkdirAll(fdDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[998877]", filepath.Join(fdDirectory, "9")); err != nil {
		t.Fatal(err)
	}
	found := scanProcSocketOwners(
		context.Background(),
		root,
		map[uint32]struct{}{
			998877: {},
			112233: {},
		},
	)
	if found[998877] != 4242 || len(found) != 1 {
		t.Fatalf("socket owners = %#v", found)
	}

	procNet := filepath.Join(root, "tcp")
	content := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode
   0: 0100007F:C678 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1001 0 998877 1 0
   1: 0100007F:C679 22D8B85D:01BB 0A 00000000:00000000 00:00000000 00000000  1001 0 998878 1 0
`
	if err := os.WriteFile(procNet, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := readProcNetTCP(procNet, "01")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 ||
		records[0].local != "127.0.0.1:50808" ||
		records[0].remote != "93.184.216.34:443" ||
		records[0].uid != 1001 ||
		records[0].inode != 998877 {
		t.Fatalf("fallback records = %#v", records)
	}
}
