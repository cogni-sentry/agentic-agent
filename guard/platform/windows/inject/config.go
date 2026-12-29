//go:build windows

package inject

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// ConfigKeyPath is the per-user registry key the hook DLL reads at load time and
// refreshes every few seconds. HKCU keeps the configuration aligned with the
// injecting user and needs no elevation.
const ConfigKeyPath = `Software\AgenticGuard\Hook`

var configKeyPath = ConfigKeyPath

// HookConfig is the DLL configuration. It is shared by every injected process of
// the current user, so it describes the guard endpoint, not the target.
type HookConfig struct {
	GuardAddress       string
	Ports              []int
	LogPath            string
	RequireHostname443 bool
	// BlockQUIC is retained as an explicit legacy compatibility switch. Native
	// QUIC interception reflects UDP/443 into the shared frontdoor instead of
	// relying on TCP fallback, so it is disabled by default.
	BlockQUIC bool
	// DeferChildCig defers the Chromium code-integrity (CIG) policy for the
	// creation call, injects the hook, then re-applies the policy from inside the
	// child. This is how ProxyLane reaches CIG-protected helpers.
	DeferChildCig bool
	// InjectChildren loads the hook into child processes at creation time. This is
	// the only way into Chromium's sandboxed network service, which applies its
	// signature-only image policy before the first instruction executes.
	InjectChildren bool
	// ClientToken is echoed in the hook's identity headers. Sandboxed browser
	// helpers run in their own network compartment, so their sockets are invisible
	// to the local TCP table and guard must receive the identity from the hook.
	ClientToken string
	// LocalProxyPorts are loopback proxy listeners whose clients should be
	// forwarded to Guard without changing their HTTP proxy protocol.
	LocalProxyPorts []int
	Enabled         bool
}

// DefaultHookConfig returns the configuration used by `guard steer`.
func DefaultHookConfig(guardAddress string, ports []int, logPath string) HookConfig {
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	return HookConfig{
		GuardAddress:       guardAddress,
		Ports:              ports,
		LogPath:            logPath,
		RequireHostname443: false,
		BlockQUIC:          false,
		InjectChildren:     true,
		DeferChildCig:      true,
		Enabled:            true,
	}
}

// WriteHookConfig validates and stores the configuration.
func WriteHookConfig(config HookConfig) error {
	if strings.TrimSpace(config.GuardAddress) == "" {
		return errors.New("guard address is required")
	}
	if _, _, err := splitHostPort(config.GuardAddress); err != nil {
		return err
	}
	if len(config.Ports) == 0 {
		return errors.New("at least one intercepted port is required")
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, configKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open hook configuration: %w", err)
	}
	defer key.Close()
	enabled := uint32(0)
	if config.Enabled {
		enabled = 1
	}
	blockQUIC := uint32(0)
	if config.BlockQUIC {
		blockQUIC = 1
	}
	requireHostname := uint32(0)
	if config.RequireHostname443 {
		requireHostname = 1
	}
	deferChildCig := uint32(0)
	if config.DeferChildCig {
		deferChildCig = 1
	}
	injectChildren := uint32(0)
	if config.InjectChildren {
		injectChildren = 1
	}
	ports := make([]string, 0, len(config.Ports))
	for _, port := range config.Ports {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("invalid port %d", port)
		}
		ports = append(ports, strconv.Itoa(port))
	}
	for _, port := range config.LocalProxyPorts {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("invalid local proxy port %d", port)
		}
	}
	sort.Slice(ports, func(left, right int) bool {
		leftPort, _ := strconv.Atoi(ports[left])
		rightPort, _ := strconv.Atoi(ports[right])
		return leftPort < rightPort
	})
	for name, value := range map[string]string{
		"GuardAddress":    config.GuardAddress,
		"Ports":           strings.Join(ports, ","),
		"LogPath":         config.LogPath,
		"ClientToken":     config.ClientToken,
		"LocalProxyPorts": formatPorts(config.LocalProxyPorts),
	} {
		if err := key.SetStringValue(name, value); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	for name, value := range map[string]uint32{
		"Enabled":            enabled,
		"RequireHostname443": requireHostname,
		"BlockQUIC":          blockQUIC,
		"InjectChildren":     injectChildren,
		"DeferChildCig":      deferChildCig,
	} {
		if err := key.SetDWordValue(name, value); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// ReadHookConfig loads the configuration, for diagnostics and tests.
func ReadHookConfig() (HookConfig, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, configKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return HookConfig{}, fmt.Errorf("open hook configuration: %w", err)
	}
	defer key.Close()
	config := HookConfig{}
	if value, _, err := key.GetStringValue("GuardAddress"); err == nil {
		config.GuardAddress = value
	}
	if value, _, err := key.GetStringValue("Ports"); err == nil {
		for _, item := range strings.Split(value, ",") {
			if port, convertErr := strconv.Atoi(strings.TrimSpace(item)); convertErr == nil {
				config.Ports = append(config.Ports, port)
			}
		}
	}
	if value, _, err := key.GetStringValue("LogPath"); err == nil {
		config.LogPath = value
	}
	if value, _, err := key.GetStringValue("ClientToken"); err == nil {
		config.ClientToken = value
	}
	if value, _, err := key.GetStringValue("LocalProxyPorts"); err == nil {
		config.LocalProxyPorts = parsePorts(value)
	}
	if value, _, err := key.GetIntegerValue("Enabled"); err == nil {
		config.Enabled = value != 0
	}
	if value, _, err := key.GetIntegerValue("RequireHostname443"); err == nil {
		config.RequireHostname443 = value != 0
	}
	if value, _, err := key.GetIntegerValue("DeferChildCig"); err == nil {
		config.DeferChildCig = value != 0
	}
	if value, _, err := key.GetIntegerValue("InjectChildren"); err == nil {
		config.InjectChildren = value != 0
	}
	return config, nil
}

// ClearHookConfig removes the configuration so already injected processes stop
// redirecting new connections.
func ClearHookConfig() error {
	key, err := registry.OpenKey(registry.CURRENT_USER, configKeyPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer key.Close()
	for _, name := range []string{"GuardAddress", "Ports", "LogPath", "Enabled", "RequireHostname443", "BlockQUIC", "InjectChildren", "DeferChildCig", "ClientToken", "LocalProxyPorts"} {
		_ = key.DeleteValue(name)
	}
	return nil
}

func formatPorts(values []int) string {
	unique := make(map[int]bool, len(values))
	ports := make([]int, 0, len(values))
	for _, port := range values {
		if port <= 0 || port > 65535 || unique[port] {
			continue
		}
		unique[port] = true
		ports = append(ports, port)
	}
	sort.Ints(ports)
	items := make([]string, 0, len(ports))
	for _, port := range ports {
		items = append(items, strconv.Itoa(port))
	}
	return strings.Join(items, ",")
}

func parsePorts(value string) []int {
	seen := make(map[int]bool)
	var ports []int
	for _, item := range strings.FieldsFunc(value, func(character rune) bool {
		return character == ',' || character == ';' || character == ' ' ||
			character == '\t' || character == '\r' || character == '\n'
	}) {
		port, err := strconv.Atoi(strings.TrimSpace(item))
		if err != nil || port <= 0 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

// WriteLocalProxyFile mirrors non-secret proxy ports next to the Hook DLL.
// Sandboxed Chromium network services cannot read HKCU and use this file as a
// configuration fallback.
func WriteLocalProxyFile(installationRoot string, ports []int) error {
	if strings.TrimSpace(installationRoot) == "" {
		return nil
	}
	path := filepath.Join(installationRoot, "hook.local-proxy")
	content := formatPorts(ports)
	if content == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove local proxy file: %w", err)
		}
		return nil
	}
	if err := os.WriteFile(path, []byte(content+"\n"), 0o644); err != nil {
		return fmt.Errorf("write local proxy file: %w", err)
	}
	return nil
}

func splitHostPort(address string) (string, string, error) {
	index := strings.LastIndex(address, ":")
	if index <= 0 || index == len(address)-1 {
		return "", "", fmt.Errorf("invalid guard address %q (want host:port)", address)
	}
	port, err := strconv.Atoi(address[index+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", "", fmt.Errorf("invalid guard port in %q", address)
	}
	return address[:index], address[index+1:], nil
}
