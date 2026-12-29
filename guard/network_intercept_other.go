//go:build !darwin && !linux && !windows

package main

import (
	"context"
	"errors"

	"agentic-agent/internal/telemetry"
	"agentic-agent/internal/transparent"
)

type platformNetworkInterceptConfig struct {
	QUICDowngradeEnabled        func() bool
	GuardSocket                 string
	ListenAddress               string
	LocalProxyListenAddress     string
	InternalLoopbackEndpoints   []string
	Mode                        string
	CgroupPath                  string
	Store                       *telemetry.Store
	EnableIPv6                  bool
	DestPorts                   string
	DestHosts                   string
	PassThroughPorts            []int
	ManagementEndpoints         []string
	OriginRelayRequired         bool
	OriginRelayReady            func() bool
	ActivationReady             func() bool
	ActivationIssue             func() (string, string)
	OriginRelayEgressProxy      string
	NetworkFailureSignals       chan string
	PFAnchor                    string
	PFAnchorFile                string
	DisableLocalProxyDiscovery  bool
	ExplicitLocalProxyEndpoints []string
	CertificateBypass           *transparent.CertificateBypass
	ExternalAccessBlocked       func(telemetry.ProcessInfo, string) bool
	Status                      func(telemetry.NetworkInterceptSnapshot)
}

func defaultNetworkInterceptMode() string {
	return "off"
}

func startPlatformNetworkIntercept(
	context.Context,
	platformNetworkInterceptConfig,
) (func(), error) {
	return nil, errors.New("platform transparent interception is unavailable")
}
