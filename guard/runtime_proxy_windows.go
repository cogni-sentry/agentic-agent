//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// discoverRuntimeLocalProxy reads Windows Internet Settings each time Guard
// starts instead of trusting a proxy value frozen into the installed launcher.
func discoverRuntimeLocalProxy(guardListen, guardStateFile string) (string, bool) {
	addresses, err := detectWindowsSystemProxyAddresses()
	if err == nil {
		if endpoint, ok := selectRuntimeLocalProxy(addresses, guardListen); ok {
			return endpoint, true
		}
	}
	statePath := filepath.Join(filepath.Dir(guardStateFile), "system-proxy-state.json")
	data, readErr := os.ReadFile(statePath)
	if readErr != nil {
		return "", false
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var state struct {
		Managed             bool   `json:"managed"`
		OriginalProxyEnable int    `json:"original_proxy_enable"`
		OriginalProxyServer string `json:"original_proxy_server"`
	}
	if json.Unmarshal(data, &state) != nil || !state.Managed ||
		state.OriginalProxyEnable != 1 {
		return "", false
	}
	return selectRuntimeLocalProxy([]string{state.OriginalProxyServer}, guardListen)
}

func selectRuntimeLocalProxy(addresses []string, guardListen string) (string, bool) {
	for _, raw := range addresses {
		host, port, parseErr := parseProxyEndpoint(raw)
		if parseErr != nil || !loopsBack(host) || port <= 0 || port > 65535 {
			continue
		}
		host = strings.Trim(host, "[]")
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		endpoint := net.JoinHostPort(ip.To4().String(), strconv.Itoa(port))
		if strings.EqualFold(endpoint, guardListen) {
			continue
		}
		return endpoint, true
	}
	return "", false
}
