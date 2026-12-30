//go:build linux

package linuxnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	nftTableName      = "agenticguard_guard"
	soOriginalDst     = 80
	nftCommandTimeout = 5 * time.Second
)

type NftBackend struct {
	mu            sync.Mutex
	interceptPort uint16
	tableName     string
	config        NftBackendConfig
	downgradeQUIC bool
	rules         string
	enabled       bool
}

type NftBackendConfig struct {
	InterceptPort         uint16
	DowngradeQUIC         bool
	EnableIPv6            bool
	PassThroughPorts      []int
	ManagementNetworks    []string
	LocalContainerSources []string
	LocalProxyEndpoints   []string
	GuardCgroupPath       string
}

func NewNftBackend(interceptPort uint16) (*NftBackend, error) {
	guardCgroup, err := currentProcessCgroupPath()
	if err != nil {
		return nil, err
	}
	return NewNftBackendWithConfig(NftBackendConfig{
		InterceptPort:    interceptPort,
		EnableIPv6:       true,
		PassThroughPorts: []int{22, 3389},
		GuardCgroupPath:  guardCgroup,
	})
}

func NewNftBackendWithConfig(config NftBackendConfig) (*NftBackend, error) {
	if config.InterceptPort == 0 {
		return nil, errors.New("nftables intercept port is required")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("nftables interception requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("nft command is unavailable: %w", err)
	}
	rules, err := renderNftRules(config)
	if err != nil {
		return nil, err
	}
	return &NftBackend{
		interceptPort: config.InterceptPort,
		tableName:     nftTableNameForPort(config.InterceptPort),
		config:        config,
		downgradeQUIC: config.DowngradeQUIC,
		rules:         rules,
	}, nil
}

func renderNftRules(config NftBackendConfig) (string, error) {
	if config.InterceptPort == 0 {
		return "", errors.New("nftables intercept port is required")
	}
	guardCgroupRule, err := nftGuardCgroupRule(config.GuardCgroupPath)
	if err != nil {
		return "", err
	}
	management, err := normalizeManagementNetworks(config.ManagementNetworks)
	if err != nil {
		return "", err
	}
	containerSources, err := normalizeNetworkPrefixes(config.LocalContainerSources)
	if err != nil {
		return "", fmt.Errorf("normalize local container source networks: %w", err)
	}
	localProxies, err := normalizeLocalProxyEndpoints(config.LocalProxyEndpoints)
	if err != nil {
		return "", err
	}
	var management4, management6, containerSources4, containerSources6 []string
	for _, network := range management {
		if network.Addr().Is4() {
			management4 = append(management4, network.String())
		} else {
			management6 = append(management6, network.String())
		}
	}
	for _, network := range containerSources {
		if network.Addr().Is4() {
			containerSources4 = append(containerSources4, network.String())
		} else {
			containerSources6 = append(containerSources6, network.String())
		}
	}
	passThrough := map[int]struct{}{22: {}, 3389: {}}
	for _, port := range config.PassThroughPorts {
		if port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid nftables pass-through TCP port %d", port)
		}
		if port != 22 && port != 3389 {
			return "", fmt.Errorf("nftables pass-through TCP port %d is not allowed", port)
		}
	}
	ports := make([]int, 0, len(passThrough))
	for port := range passThrough {
		ports = append(ports, port)
	}
	sort.Ints(ports)

	var rules strings.Builder
	fmt.Fprintf(&rules, "table inet %s {\n", nftTableNameForPort(config.InterceptPort))
	rules.WriteString("  chain output {\n")
	rules.WriteString("    type nat hook output priority -100; policy accept;\n")
	fmt.Fprintf(&rules, "    %s\n", guardCgroupRule)
	fmt.Fprintf(&rules, "    tcp dport { %s } return\n", joinInts(ports))
	if len(management4) > 0 {
		fmt.Fprintf(&rules, "    ip daddr { %s } return\n", strings.Join(management4, ", "))
	}
	if len(management6) > 0 {
		fmt.Fprintf(&rules, "    ip6 daddr { %s } return\n", strings.Join(management6, ", "))
	}
	if len(containerSources4) > 0 {
		fmt.Fprintf(&rules, "    ip saddr { %s } return\n", strings.Join(containerSources4, ", "))
	}
	if len(containerSources6) > 0 {
		fmt.Fprintf(&rules, "    ip6 saddr { %s } return\n", strings.Join(containerSources6, ", "))
	}
	localProxyPorts := make(map[string][]uint16)
	for _, endpoint := range localProxies {
		address := endpoint.Addr().String()
		localProxyPorts[address] = append(localProxyPorts[address], endpoint.Port())
	}
	proxyAddresses := make([]string, 0, len(localProxyPorts))
	for address := range localProxyPorts {
		proxyAddresses = append(proxyAddresses, address)
	}
	sort.Strings(proxyAddresses)
	for _, address := range proxyAddresses {
		ports := localProxyPorts[address]
		sort.Slice(ports, func(left, right int) bool { return ports[left] < ports[right] })
		fmt.Fprintf(
			&rules,
			"    ip daddr %s tcp dport { %s } redirect to :%d\n",
			address,
			joinUint16s(ports),
			config.InterceptPort,
		)
	}
	rules.WriteString("    ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } return\n")
	rules.WriteString("    ip6 daddr { ::/128, ::1/128, fe80::/10, ff00::/8 } return\n")
	if !config.EnableIPv6 {
		rules.WriteString("    meta nfproto ipv6 return\n")
	}
	fmt.Fprintf(&rules, "    tcp dport 1-65535 redirect to :%d\n", config.InterceptPort)
	rules.WriteString("  }\n")
	if config.DowngradeQUIC {
		rules.WriteString("  chain quic_downgrade {\n")
		rules.WriteString("    type filter hook output priority 0; policy accept;\n")
		rules.WriteString("    ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } return\n")
		rules.WriteString("    ip6 daddr { ::/128, ::1/128, fe80::/10, ff00::/8 } return\n")
		if !config.EnableIPv6 {
			rules.WriteString("    meta nfproto ipv6 return\n")
		}
		rules.WriteString("    udp dport 443 reject with icmpx type port-unreachable\n")
		rules.WriteString("  }\n")
	}
	rules.WriteString("}\n")
	return rules.String(), nil
}

func joinInts(values []int) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.Itoa(value))
	}
	return strings.Join(parts, ", ")
}

func joinUint16s(values []uint16) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.Itoa(int(value)))
	}
	return strings.Join(parts, ", ")
}

func currentProcessCgroupPath() (string, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read current process cgroup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		value = filepath.Clean(value)
		if value == "." || value == "" {
			value = "/"
		}
		return value, nil
	}
	return "", errors.New("cgroup v2 membership is unavailable")
}

func nftGuardCgroupRule(cgroupPath string) (string, error) {
	cgroupPath = filepath.Clean(strings.TrimSpace(cgroupPath))
	if cgroupPath == "." || cgroupPath == "" || cgroupPath == "/" {
		return "", errors.New("nftables full-TCP capture needs a non-root Guard cgroup")
	}
	relative := strings.TrimPrefix(cgroupPath, "/")
	const cgroupMount = "sys/fs/cgroup"
	switch {
	case relative == cgroupMount:
		relative = ""
	case strings.HasPrefix(relative, cgroupMount+"/"):
		relative = strings.TrimPrefix(relative, cgroupMount+"/")
	}
	if relative == "" {
		return "", errors.New("nftables full-TCP capture needs a non-root Guard cgroup")
	}
	parts := strings.Split(relative, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid Guard cgroup path %q", cgroupPath)
		}
	}
	return fmt.Sprintf(
		"socket cgroupv2 level %d %s return",
		len(parts),
		strconv.Quote(relative),
	), nil
}

func (backend *NftBackend) SetEnabled(enabled bool) error {
	if backend == nil {
		return errors.New("nftables backend is unavailable")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if !enabled {
		if !backend.enabled {
			return nil
		}
		return backend.disableLocked()
	}
	if backend.enabled {
		present, err := backend.tablePresentLocked()
		if err != nil {
			backend.enabled = false
			return err
		}
		if present {
			return nil
		}
		backend.enabled = false
	}
	_ = backend.disableLocked()
	return backend.loadRulesLocked(backend.rules)
}

// SetQUICDowngrade re-renders the exact filter table only when the effective
// setting changes. Existing rules are removed before the replacement is
// loaded, so capture is briefly fail-open during the update. The Guard
// synchronization loop calls this before promoting capture, allowing a
// platform or terminal toggle to take effect without a restart.
func (backend *NftBackend) SetQUICDowngrade(enabled bool) error {
	if backend == nil {
		return errors.New("nftables backend is unavailable")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if enabled == backend.downgradeQUIC {
		return nil
	}
	config := backend.config
	config.DowngradeQUIC = enabled
	return backend.updateConfigLocked(config)
}

// SetLocalContainerSources refreshes the local Docker bridge source bypasses.
// Docker may create bridge interfaces after Guard starts; refreshing keeps
// host-to-container service traffic out of transparent interception without
// restarting Guard or widening the bypass to arbitrary private networks.
func (backend *NftBackend) SetLocalContainerSources(sources []string) error {
	if backend == nil {
		return errors.New("nftables backend is unavailable")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	config := backend.config
	config.LocalContainerSources = append([]string(nil), sources...)
	return backend.updateConfigLocked(config)
}

func (backend *NftBackend) updateConfigLocked(config NftBackendConfig) error {
	nextRules, err := renderNftRules(config)
	if err != nil {
		return err
	}
	if nextRules == backend.rules {
		backend.config = config
		backend.downgradeQUIC = config.DowngradeQUIC
		return nil
	}
	if !backend.enabled {
		backend.config = config
		backend.downgradeQUIC = config.DowngradeQUIC
		backend.rules = nextRules
		return nil
	}
	previousRules := backend.rules
	if err := backend.disableLocked(); err != nil {
		return err
	}
	if err := backend.loadRulesLocked(nextRules); err != nil {
		_ = backend.loadRulesLocked(previousRules)
		return err
	}
	backend.config = config
	backend.downgradeQUIC = config.DowngradeQUIC
	backend.rules = nextRules
	return nil
}

func (backend *NftBackend) loadRulesLocked(rules string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader(rules)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("load nftables interception: %w: %s", err, strings.TrimSpace(string(output)))
	}
	backend.enabled = true
	return nil
}

func (backend *NftBackend) tablePresentLocked() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "nft", "list", "table", "inet", backend.tableName)
	output, err := command.CombinedOutput()
	if err == nil {
		return true, nil
	}
	if bytes.Contains(output, []byte("No such file or directory")) {
		return false, nil
	}
	return false, fmt.Errorf(
		"inspect nftables interception: %w: %s",
		err,
		strings.TrimSpace(string(output)),
	)
}

func (backend *NftBackend) disableLocked() error {
	if !backend.enabled {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "nft", "delete", "table", "inet", backend.tableName)
	output, err := command.CombinedOutput()
	if err != nil && !bytes.Contains(output, []byte("No such file or directory")) {
		return fmt.Errorf("remove nftables interception: %w: %s", err, strings.TrimSpace(string(output)))
	}
	backend.enabled = false
	return nil
}

func nftTableNameForPort(port uint16) string {
	if port == 18082 {
		return nftTableName
	}
	return fmt.Sprintf("%s_%d", nftTableName, port)
}

func (backend *NftBackend) Close() error {
	if backend == nil {
		return nil
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	return backend.disableLocked()
}

func (backend *NftBackend) Resolve(context.Context, net.Addr) (string, error) {
	return "", errors.New("nftables requires the accepted connection for SO_ORIGINAL_DST")
}

func (backend *NftBackend) ResolveConnection(ctx context.Context, connection net.Conn) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tcp, ok := connection.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("nftables interception requires TCP, got %T", connection)
	}
	localIP := tcp.LocalAddr().(*net.TCPAddr).IP
	if localIP.To4() == nil {
		return originalDstIPv6(tcp)
	}
	return originalDstIPv4(tcp)
}

func originalDstIPv4(connection *net.TCPConn) (string, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return "", err
	}
	var address unix.RawSockaddrInet4
	var callErr error
	if err := raw.Control(func(fd uintptr) {
		size := uint32(unix.SizeofSockaddrInet4)
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			unix.SOL_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&address)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			callErr = errno
		}
	}); err != nil {
		return "", err
	}
	if callErr != nil {
		return "", fmt.Errorf("read SO_ORIGINAL_DST: %w", callErr)
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&address.Port))[:])
	ip := net.IPv4(address.Addr[0], address.Addr[1], address.Addr[2], address.Addr[3])
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}

func originalDstIPv6(connection *net.TCPConn) (string, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return "", err
	}
	var address unix.RawSockaddrInet6
	var callErr error
	if err := raw.Control(func(fd uintptr) {
		size := uint32(unix.SizeofSockaddrInet6)
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			unix.SOL_IPV6,
			soOriginalDst,
			uintptr(unsafe.Pointer(&address)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			callErr = errno
		}
	}); err != nil {
		return "", err
	}
	if callErr != nil {
		return "", fmt.Errorf("read IP6T_SO_ORIGINAL_DST: %w", callErr)
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&address.Port))[:])
	ip := net.IP(address.Addr[:])
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}
