//go:build darwin

package main

import "testing"

func TestSelectDarwinRuntimeLocalProxyUsesLoopbackHTTPProxy(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 1
  HTTPProxy : 127.0.0.1
  HTTPPort : 7890
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7890
  SOCKSEnable : 1
  SOCKSProxy : 127.0.0.1
  SOCKSPort : 1080
}`
	endpoint, ok := selectDarwinRuntimeLocalProxy(output, "127.0.0.1:18080")
	if !ok || endpoint != "127.0.0.1:7890" {
		t.Fatalf("runtime local proxy = %q, %v; want 127.0.0.1:7890, true", endpoint, ok)
	}
}

func TestSelectDarwinRuntimeLocalProxyIgnoresDisabledAndSOCKSOnlySettings(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 0
  HTTPProxy : 127.0.0.1
  HTTPPort : 7890
  HTTPSEnable : 0
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7890
  SOCKSEnable : 1
  SOCKSProxy : 127.0.0.1
  SOCKSPort : 7890
}`
	endpoint, ok := selectDarwinRuntimeLocalProxy(output, "127.0.0.1:18080")
	if ok || endpoint != "" {
		t.Fatalf("runtime local proxy = %q, %v; want empty, false", endpoint, ok)
	}
}

func TestSelectDarwinRuntimeLocalProxyExcludesGuardListener(t *testing.T) {
	output := `<dictionary> {
  HTTPEnable : 1
  HTTPProxy : 127.0.0.1
  HTTPPort : 18080
}`
	endpoint, ok := selectDarwinRuntimeLocalProxy(output, "127.0.0.1:18080")
	if ok || endpoint != "" {
		t.Fatalf("runtime local proxy = %q, %v; want empty, false", endpoint, ok)
	}
}
