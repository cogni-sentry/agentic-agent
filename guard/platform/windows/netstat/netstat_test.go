//go:build windows

package netstat

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"
	"unsafe"
)

func TestNetworkPortSwapsNetworkOrder(t *testing.T) {
	// 443 is 0x01bb on the wire; the table stores it in the low half of a
	// little-endian DWORD, so the value read as uint32 is 0xbb01.
	if got := networkPort(0xbb01); got != 443 {
		t.Fatalf("networkPort(0xbb01) = %d, want 443", got)
	}
	if got := networkPort(0x5000); got != 80 {
		t.Fatalf("networkPort(0x5000) = %d, want 80", got)
	}
}

func TestDottedIPv4(t *testing.T) {
	if got := dottedIPv4(0x0100007f); got != "127.0.0.1" {
		t.Fatalf("dottedIPv4 = %q", got)
	}
}

// tcp4Table builds a MIB_TCPTABLE_OWNER_PID buffer.
func tcp4Table(rows ...mibTCPRowOwnerPID) []byte {
	size := 4 + len(rows)*int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	buffer := make([]byte, size)
	binary.LittleEndian.PutUint32(buffer[:4], uint32(len(rows)))
	for index, row := range rows {
		offset := 4 + index*int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		copy(buffer[offset:], unsafe.Slice((*byte)(unsafe.Pointer(&row)), int(unsafe.Sizeof(row))))
	}
	return buffer
}

func TestParseTCP4Table(t *testing.T) {
	table := tcp4Table(
		mibTCPRowOwnerPID{
			State:      5,
			LocalAddr:  0x0100007f,
			LocalPort:  uint32(networkPort(50000)),
			RemoteAddr: 0x08080808,
			RemotePort: uint32(networkPort(443)),
			OwningPID:  4242,
		},
	)
	connections := parseTCP4Table(table)
	if len(connections) != 1 {
		t.Fatalf("connections = %#v", connections)
	}
	connection := connections[0]
	if connection.Local != "127.0.0.1:50000" {
		t.Fatalf("local = %q", connection.Local)
	}
	if connection.Remote != "8.8.8.8:443" {
		t.Fatalf("remote = %q", connection.Remote)
	}
	if connection.PID != 4242 || connection.State != 5 {
		t.Fatalf("row = %#v", connection)
	}
}

func TestParseTCP6Table(t *testing.T) {
	var local [16]byte
	local[15] = 1 // ::1
	var remote [16]byte
	remote[0] = 0x20
	remote[1] = 0x01
	row := mibTCP6RowOwnerPID{
		LocalAddr:  local,
		LocalPort:  uint32(networkPort(50001)),
		RemoteAddr: remote,
		RemotePort: uint32(networkPort(80)),
		State:      5,
		OwningPID:  99,
	}
	buffer := make([]byte, 4+int(unsafe.Sizeof(row)))
	binary.LittleEndian.PutUint32(buffer[:4], 1)
	copy(buffer[4:], unsafe.Slice((*byte)(unsafe.Pointer(&row)), int(unsafe.Sizeof(row))))
	connections := parseTCP6Table(buffer)
	if len(connections) != 1 {
		t.Fatalf("connections = %#v", connections)
	}
	if connections[0].Local != "[::1]:50001" {
		t.Fatalf("local = %q", connections[0].Local)
	}
	if connections[0].Remote != "[2001::]:80" {
		t.Fatalf("remote = %q", connections[0].Remote)
	}
	if connections[0].PID != 99 {
		t.Fatalf("pid = %d", connections[0].PID)
	}
}

func TestParseTableRejectsShortBuffer(t *testing.T) {
	if connections := parseTCP4Table([]byte{1, 0}); len(connections) != 0 {
		t.Fatalf("short buffer parsed: %#v", connections)
	}
}

func TestNormalizeEndpoint(t *testing.T) {
	if got, ok := normalizeEndpoint("127.0.0.1:5000"); !ok || got != "127.0.0.1:5000" {
		t.Fatalf("normalizeEndpoint = %q, %v", got, ok)
	}
	if got, ok := normalizeEndpoint("[::ffff:127.0.0.1]:5000"); !ok || got != "127.0.0.1:5000" {
		t.Fatalf("mapped endpoint = %q, %v", got, ok)
	}
	if _, ok := normalizeEndpoint("garbage"); ok {
		t.Fatal("expected garbage endpoint to be rejected")
	}
}

func TestImageName(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\App\app.EXE`: "app",
		`C:\Program Files\App\app.exe`: "app",
		`C:\tools\agent`:               "agent",
	}
	for path, expected := range cases {
		if got := imageName(path); got != expected {
			t.Fatalf("imageName(%q) = %q, want %q", path, got, expected)
		}
	}
}

func newTestResolver(t *testing.T, connections []Connection) *Resolver {
	t.Helper()
	resolver := NewResolver()
	resolver.table = func() ([]Connection, error) { return connections, nil }
	resolver.process = func(pid int) (ProcessInfo, error) {
		return ProcessInfo{PID: pid, Name: "demo", Path: `C:\App\demo.exe`}, nil
	}
	return resolver
}

func TestResolverMapsEndpointToProcess(t *testing.T) {
	resolver := newTestResolver(t, []Connection{
		{Local: "127.0.0.1:50000", Remote: "93.184.216.34:443", PID: 4242, State: 5},
	})
	process, err := resolver.Lookup(context.Background(), "127.0.0.1:50000")
	if err != nil {
		t.Fatal(err)
	}
	if process.PID != 4242 || process.Name != "demo" || process.Executable != `C:\App\demo.exe` {
		t.Fatalf("process = %#v", process)
	}
}

func TestResolverCachesResolvedEndpoint(t *testing.T) {
	resolver := newTestResolver(t, []Connection{
		{Local: "127.0.0.1:50000", PID: 4242},
	})
	if _, err := resolver.Lookup(context.Background(), "127.0.0.1:50000"); err != nil {
		t.Fatal(err)
	}
	// The snapshot now reports nothing, but the endpoint cache must still answer.
	resolver.table = func() ([]Connection, error) { return nil, nil }
	resolver.snapshotAt = time.Time{}
	process, err := resolver.Lookup(context.Background(), "127.0.0.1:50000")
	if err != nil {
		t.Fatal(err)
	}
	if process.PID != 4242 {
		t.Fatalf("cached process = %#v", process)
	}
}

func TestResolverIncludesProcessAncestors(t *testing.T) {
	resolver := newTestResolver(t, []Connection{
		{Local: "127.0.0.1:50000", PID: 4242},
	})
	resolver.parents = map[int]int{4242: 3000, 3000: 2000}
	resolver.parentsAt = time.Now().Add(time.Hour)
	resolver.process = func(pid int) (ProcessInfo, error) {
		switch pid {
		case 4242:
			return ProcessInfo{PID: pid, Name: "codex", Path: `C:\Tools\codex.exe`, ParentPID: 3000}, nil
		case 3000:
			return ProcessInfo{PID: pid, Name: "desktop", Path: `C:\Apps\desktop.exe`, ParentPID: 2000}, nil
		default:
			return ProcessInfo{PID: pid, Name: "shell", Path: `C:\Windows\System32\explorer.exe`}, nil
		}
	}
	process, err := resolver.Lookup(context.Background(), "127.0.0.1:50000")
	if err != nil {
		t.Fatal(err)
	}
	if len(process.Ancestors) != 2 ||
		process.Ancestors[0].PID != 3000 ||
		process.Ancestors[1].PID != 2000 {
		t.Fatalf("ancestors = %#v", process.Ancestors)
	}
}

func TestResolverRefreshesOnMiss(t *testing.T) {
	resolver := newTestResolver(t, nil)
	if _, err := resolver.Lookup(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("expected the miss to fail")
	}
	// A connection that appeared after the snapshot was taken must be found: a
	// CONNECT reaches guard milliseconds after its socket was created.
	resolver.table = func() ([]Connection, error) {
		return []Connection{{Local: "127.0.0.1:2", PID: 7}}, nil
	}
	process, err := resolver.Lookup(context.Background(), "127.0.0.1:2")
	if err != nil {
		t.Fatal(err)
	}
	if process.PID != 7 {
		t.Fatalf("process = %#v", process)
	}
}

func TestRunningAppsIncludesCurrentProcess(t *testing.T) {
	apps, err := RunningApps()
	if err != nil {
		t.Fatalf("RunningApps: %v", err)
	}
	if len(apps) == 0 {
		t.Fatal("no running applications were enumerated")
	}
	current := os.Getpid()
	for _, app := range apps {
		if app.PID == current {
			if app.Path == "" {
				t.Fatalf("current process has no image path: %#v", app)
			}
			if app.CreateTime == 0 {
				t.Fatalf("current process has no creation time: %#v", app)
			}
			return
		}
	}
	t.Fatalf("current process %d not present in %d applications", current, len(apps))
}
