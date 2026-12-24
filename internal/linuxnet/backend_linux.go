//go:build linux

package linuxnet

import (
	"bytes"
	"context"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"agentic-agent/internal/telemetry"
)

const (
	AFInet          = 2
	AFInet6         = 10
	originWait      = 500 * time.Millisecond
	originPollDelay = 5 * time.Millisecond
)

//go:embed agenticguard_bpfel.o
var bpfObjects embed.FS

type BackendConfig struct {
	CgroupPath          string
	InterceptPort       uint16
	StartDisabled       bool
	ManagementNetworks  []string
	LocalProxyEndpoints []string
}

type Backend struct {
	mu           sync.RWMutex
	collection   *ebpf.Collection
	configMap    *ebpf.Map
	byPort       *ebpf.Map
	managementV4 *ebpf.Map
	managementV6 *ebpf.Map
	localProxyV4 *ebpf.Map
	links        []link.Link
	enabled      bool
	resolvedMu   sync.Mutex
	resolvedPID  map[string]resolvedOrigin
}

type resolvedOrigin struct {
	pid     int
	expires time.Time
}

type bpfConfig struct {
	Enabled       uint32
	SelfPID       uint32
	InterceptPort uint16
	Pad           uint16
}

type bpfOrigin struct {
	Family  uint8
	Pad     uint8
	Port    uint16
	Address [16]byte
	PID     uint32
	Pad2    uint32
}

type flowKey struct {
	Address uint32
	Port    uint16
	Pad     uint16
}

type managementKeyV4 struct {
	PrefixLength uint32
	Address      [4]byte
}

type managementKeyV6 struct {
	PrefixLength uint32
	Address      [16]byte
}

type localProxyKeyV4 struct {
	Address [4]byte
	Port    uint16
	Pad     uint16
}

func NewBackend(config BackendConfig) (*Backend, error) {
	if strings.TrimSpace(config.CgroupPath) == "" {
		return nil, errors.New("cgroup v2 path is required")
	}
	if config.InterceptPort == 0 {
		return nil, errors.New("intercept port is required")
	}
	managementNetworks, err := normalizeManagementNetworks(config.ManagementNetworks)
	if err != nil {
		return nil, err
	}
	localProxies, err := normalizeLocalProxyEndpoints(config.LocalProxyEndpoints)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(config.CgroupPath, 0o755); err != nil {
		return nil, fmt.Errorf("create eBPF cgroup: %w", err)
	}
	object, err := bpfObjects.ReadFile("agenticguard_bpfel.o")
	if err != nil {
		return nil, fmt.Errorf("read embedded eBPF object: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("parse eBPF object: %w", err)
	}
	collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelInstruction},
	})
	if err != nil {
		return nil, fmt.Errorf("load eBPF programs: %w", err)
	}
	backend := &Backend{
		collection:   collection,
		configMap:    collection.Maps["configuration"],
		byPort:       collection.Maps["by_port"],
		managementV4: collection.Maps["management_v4_map"],
		managementV6: collection.Maps["management_v6_map"],
		localProxyV4: collection.Maps["local_proxy_v4_map"],
		resolvedPID:  make(map[string]resolvedOrigin),
	}
	if backend.configMap == nil || backend.byPort == nil ||
		backend.managementV4 == nil || backend.managementV6 == nil ||
		backend.localProxyV4 == nil {
		collection.Close()
		return nil, errors.New("eBPF object is missing required maps")
	}
	for _, endpoint := range localProxies {
		key := localProxyKeyV4{Port: endpoint.Port()}
		address := endpoint.Addr().As4()
		copy(key.Address[:], address[:])
		if err := backend.localProxyV4.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
			collection.Close()
			return nil, fmt.Errorf("configure local proxy capture %s: %w", endpoint, err)
		}
	}
	for _, network := range managementNetworks {
		if network.Addr().Is4() {
			key := managementKeyV4{PrefixLength: uint32(network.Bits())}
			address := network.Addr().As4()
			copy(key.Address[:], address[:])
			if err := backend.managementV4.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				collection.Close()
				return nil, fmt.Errorf("configure IPv4 management bypass %s: %w", network, err)
			}
			continue
		}
		key := managementKeyV6{PrefixLength: uint32(network.Bits())}
		address := network.Addr().As16()
		copy(key.Address[:], address[:])
		if err := backend.managementV6.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
			collection.Close()
			return nil, fmt.Errorf("configure IPv6 management bypass %s: %w", network, err)
		}
	}
	connect4 := collection.Programs["agenticguard_connect4"]
	connect6 := collection.Programs["agenticguard_connect6"]
	sockOps := collection.Programs["agenticguard_sockops"]
	if connect4 == nil || connect6 == nil || sockOps == nil {
		collection.Close()
		return nil, errors.New("eBPF object is missing required programs")
	}
	configValue := bpfConfig{
		SelfPID:       uint32(os.Getpid()),
		InterceptPort: config.InterceptPort,
	}
	if !config.StartDisabled {
		configValue.Enabled = 1
	}
	if err := backend.configMap.Update(uint32(0), configValue, ebpf.UpdateAny); err != nil {
		collection.Close()
		return nil, fmt.Errorf("configure eBPF map: %w", err)
	}

	attach := func(program *ebpf.Program, attachType ebpf.AttachType) error {
		cgroupLink, attachErr := link.AttachCgroup(link.CgroupOptions{
			Path:    config.CgroupPath,
			Attach:  attachType,
			Program: program,
		})
		if attachErr != nil {
			return attachErr
		}
		backend.links = append(backend.links, cgroupLink)
		return nil
	}
	if err := attach(connect4, ebpf.AttachCGroupInet4Connect); err != nil {
		backend.Close()
		return nil, fmt.Errorf("attach IPv4 connect program: %w", err)
	}
	if err := attach(connect6, ebpf.AttachCGroupInet6Connect); err != nil {
		backend.Close()
		return nil, fmt.Errorf("attach IPv6 connect program: %w", err)
	}
	if err := attach(sockOps, ebpf.AttachCGroupSockOps); err != nil {
		backend.Close()
		return nil, fmt.Errorf("attach sockops program: %w", err)
	}
	backend.enabled = !config.StartDisabled
	return backend, nil
}

func (backend *Backend) SetEnabled(enabled bool) error {
	if backend == nil || backend.configMap == nil {
		return errors.New("eBPF backend is unavailable")
	}
	value := bpfConfig{
		SelfPID:       uint32(os.Getpid()),
		InterceptPort: 0,
	}
	var previous bpfConfig
	if err := backend.configMap.Lookup(uint32(0), &previous); err == nil {
		value = previous
	}
	if enabled {
		value.Enabled = 1
	} else {
		value.Enabled = 0
	}
	if value.InterceptPort == 0 {
		return errors.New("eBPF backend has no intercept port")
	}
	if err := backend.configMap.Update(uint32(0), value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update eBPF enabled state: %w", err)
	}
	backend.mu.Lock()
	backend.enabled = enabled
	backend.mu.Unlock()
	return nil
}

func (backend *Backend) Close() error {
	if backend == nil {
		return nil
	}
	var failures []error
	for index := len(backend.links) - 1; index >= 0; index-- {
		if err := backend.links[index].Close(); err != nil {
			failures = append(failures, err)
		}
	}
	backend.links = nil
	if backend.collection != nil {
		backend.collection.Close()
		backend.collection = nil
	}
	return errors.Join(failures...)
}

func (backend *Backend) Resolve(ctx context.Context, source net.Addr) (string, error) {
	tcp, ok := source.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.IP == nil || tcp.Port <= 0 {
		return "", fmt.Errorf("unsupported eBPF source address %T", source)
	}
	key, err := flowKeyFor(tcp.IP, tcp.Port)
	if err != nil {
		return "", err
	}
	deadline := time.Now().Add(originWait)
	for {
		var origin bpfOrigin
		err = backend.byPort.LookupAndDelete(key, &origin)
		if err == nil {
			target, targetErr := originTarget(origin)
			if targetErr == nil && origin.PID > 0 {
				backend.rememberResolved(
					source.String()+"\x00"+target,
					int(origin.PID),
				)
			}
			return target, targetErr
		}
		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			return "", fmt.Errorf("lookup eBPF origin: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if time.Now().After(deadline) {
			return "", errors.New("eBPF origin mapping is unavailable")
		}
		time.Sleep(originPollDelay)
	}
}

func (backend *Backend) LookupTransparentConnection(
	ctx context.Context,
	sourceEndpoint string,
	_ string,
	originalTarget string,
) (telemetry.ProcessInfo, error) {
	backend.resolvedMu.Lock()
	key := sourceEndpoint + "\x00" + originalTarget
	resolved, ok := backend.resolvedPID[key]
	if ok {
		delete(backend.resolvedPID, key)
	}
	backend.resolvedMu.Unlock()
	if !ok || resolved.pid <= 0 || time.Now().After(resolved.expires) {
		return telemetry.ProcessInfo{}, telemetry.ErrProcessLookupPending
	}
	return linuxProcessInfo(resolved.pid, ctx)
}

func (backend *Backend) rememberResolved(key string, pid int) {
	now := time.Now()
	backend.resolvedMu.Lock()
	if len(backend.resolvedPID) >= 8192 {
		for cachedKey, resolved := range backend.resolvedPID {
			if now.After(resolved.expires) {
				delete(backend.resolvedPID, cachedKey)
			}
		}
		if len(backend.resolvedPID) >= 16384 {
			backend.resolvedPID = make(map[string]resolvedOrigin)
		}
	}
	backend.resolvedPID[key] = resolvedOrigin{
		pid:     pid,
		expires: now.Add(10 * time.Second),
	}
	backend.resolvedMu.Unlock()
}

func linuxProcessInfo(pid int, ctx context.Context) (telemetry.ProcessInfo, error) {
	if pid <= 0 {
		return telemetry.ProcessInfo{}, telemetry.ErrProcessLookupPending
	}
	if err := ctx.Err(); err != nil {
		return telemetry.ProcessInfo{}, err
	}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	executable, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil {
		return telemetry.ProcessInfo{}, telemetry.ErrProcessLookupPending
	}
	nameBytes, _ := os.ReadFile(filepath.Join(base, "comm"))
	statusBytes, _ := os.ReadFile(filepath.Join(base, "status"))
	uid := 0
	for _, line := range strings.Split(string(statusBytes), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) > 0 {
			uid, _ = strconv.Atoi(fields[0])
		}
		break
	}
	return telemetry.ProcessInfo{
		PID:        pid,
		Name:       strings.TrimSpace(string(nameBytes)),
		UID:        uid,
		Executable: executable,
		AppID:      "linux:" + executable,
	}, nil
}

func flowKeyFor(ip net.IP, port int) (flowKey, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return flowKey{}, errors.New("eBPF source must use IPv4 loopback")
	}
	if port <= 0 || port > 65535 {
		return flowKey{}, fmt.Errorf("invalid source port %d", port)
	}
	return flowKey{
		Address: binary.NativeEndian.Uint32(ip4),
		Port:    uint16(port),
	}, nil
}

func originTarget(origin bpfOrigin) (string, error) {
	var ip net.IP
	switch origin.Family {
	case AFInet:
		ip = net.IP(append([]byte(nil), origin.Address[12:16]...))
	case AFInet6:
		ip = net.IP(append([]byte(nil), origin.Address[:]...))
	default:
		return "", fmt.Errorf("unsupported eBPF address family %d", origin.Family)
	}
	if origin.Port == 0 {
		return "", errors.New("eBPF origin port is missing")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(origin.Port))), nil
}

func Supported() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("kernel BTF is unavailable: %w", err)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return fmt.Errorf("cgroup v2 is unavailable: %w", err)
	}
	return nil
}
