package transparent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

type ProcessDecision struct {
	ProxyEnabled    bool `json:"proxy_enabled"`
	Bypass          bool `json:"bypass"`
	Managed         bool `json:"managed"`
	Block           bool `json:"block"`
	ManagementPlane bool `json:"management_plane"`
}

type ProcessPolicyResolver interface {
	Decide(ctx context.Context, process telemetry.ProcessInfo, host, destination string) (ProcessDecision, error)
}

type BridgeStatus struct {
	// Ready means the gateway data plane has completed recovery. During a
	// half-open probe it remains false even though GatewayAvailable is true.
	Ready            bool     `json:"ready"`
	GatewayAvailable bool     `json:"gateway_available,omitempty"`
	TrafficEnabled   bool     `json:"traffic_enabled"`
	PolicyRevision   string   `json:"policy_revision,omitempty"`
	PrivateNetworks  []string `json:"private_networks,omitempty"`
}

type GuardStatusResolver interface {
	Status(ctx context.Context) (BridgeStatus, error)
}

type GuardProcessPolicyClient struct {
	socket string
	client *http.Client
}

func NewGuardProcessPolicyClient(socket string) (*GuardProcessPolicyClient, error) {
	if socket == "" {
		return nil, errors.New("guard socket is required")
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	return &GuardProcessPolicyClient{
		socket: socket,
		client: &http.Client{Transport: transport},
	}, nil
}

func (client *GuardProcessPolicyClient) Decide(ctx context.Context, process telemetry.ProcessInfo, host, destination string) (ProcessDecision, error) {
	identity := applicationIdentity(process)
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"http://guard/internal/pf/process/decision",
		nil,
	)
	if err != nil {
		return ProcessDecision{}, err
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	if process.PID > 0 {
		request.Header.Set(protocol.HeaderClientPID, strconv.Itoa(process.PID))
	}
	if process.UID > 0 {
		request.Header.Set(protocol.HeaderClientUID, strconv.Itoa(process.UID))
	}
	setHeader(request.Header, protocol.HeaderClientName, identity.Name)
	setHeader(request.Header, protocol.HeaderProcessPath, identity.Executable)
	setHeader(request.Header, protocol.HeaderAppID, identity.AppID)
	setHeader(request.Header, protocol.HeaderTeamID, identity.TeamID)
	setHeader(request.Header, protocol.HeaderTargetHost, host)
	setHeader(request.Header, protocol.HeaderDestination, destination)

	response, err := client.client.Do(request)
	if err != nil {
		return ProcessDecision{}, fmt.Errorf("query process policy: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ProcessDecision{}, fmt.Errorf("process policy status %s", response.Status)
	}
	var decision ProcessDecision
	if err := json.NewDecoder(response.Body).Decode(&decision); err != nil {
		return ProcessDecision{}, fmt.Errorf("decode process policy: %w", err)
	}
	return decision, nil
}

func (client *GuardProcessPolicyClient) Status(ctx context.Context) (BridgeStatus, error) {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"http://guard/internal/pf/status",
		nil,
	)
	if err != nil {
		return BridgeStatus{}, err
	}
	request.Header.Set(protocol.HeaderTrustedBridge, "1")
	response, err := client.client.Do(request)
	if err != nil {
		return BridgeStatus{}, fmt.Errorf("query bridge status: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return BridgeStatus{}, fmt.Errorf("bridge status endpoint returned %s", response.Status)
	}
	var status BridgeStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		return BridgeStatus{}, fmt.Errorf("decode bridge status: %w", err)
	}
	return status, nil
}

func (client *GuardProcessPolicyClient) Close() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func processCacheKey(process telemetry.ProcessInfo) string {
	if program := processProgramPath(process.Executable); program != "" {
		return program
	}
	if strings.TrimSpace(process.Name) != "" {
		return "name:" + process.Name
	}
	return "unknown"
}

func processProgramPath(executable string) string {
	if index := strings.Index(executable, ".app/"); index >= 0 {
		return executable[:index+len(".app")]
	}
	return executable
}
