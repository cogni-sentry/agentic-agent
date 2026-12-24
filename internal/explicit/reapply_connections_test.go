package explicit

import (
	"context"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/reproxy"
	"agentic-agent/internal/telemetry"
)

func TestReapplyExistingConnectionsRequiresExplicitAdapter(t *testing.T) {
	proxy := &Proxy{}
	_, err := proxy.ReapplyEstablishedConnections(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("ReapplyEstablishedConnections() error = %v, want explicit adapter error", err)
	}
}

func TestReapplyExistingConnectionsUsesInjectedAdapter(t *testing.T) {
	want := reproxy.Result{Inspected: 7, Matched: 3}
	called := false
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "reapply-existing")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := pki.NewIssuer(authority.Certificate, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		config: Config{
			Telemetry:       telemetry.NewStore(1, time.Now(), "", "", "", "", nil),
			ProcessResolver: staticProcessResolver{},
			ReapplyExistingConnections: func(_ context.Context, config reproxy.Config) (reproxy.Result, error) {
				called = true
				if !config.AllPorts {
					t.Fatal("ReapplyEstablishedConnections() cleared AllPorts")
				}
				if len(config.Ports) != 2 {
					t.Fatalf("reapply ports = %v, want [80 443]", config.Ports)
				}
				return want, nil
			},
		},
		localMITMIssuer:     issuer,
		directHTTPTransport: &http.Transport{},
	}
	proxy.enabled.Store(true)
	proxy.ready.Store(true)

	got, err := proxy.ReapplyEstablishedConnections(context.Background(), "")
	if err != nil {
		t.Fatalf("ReapplyEstablishedConnections() error = %v", err)
	}
	if !called {
		t.Fatal("injected reapply adapter was not called")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReapplyEstablishedConnections() = %#v, want %#v", got, want)
	}

	if _, err := (&Proxy{config: Config{
		ReapplyExistingConnections: func(context.Context, reproxy.Config) (reproxy.Result, error) {
			return reproxy.Result{}, errors.New("adapter failed")
		},
	}}).ReapplyEstablishedConnections(context.Background(), ""); err == nil ||
		!strings.Contains(err.Error(), "process policy store is unavailable") {
		t.Fatalf("guard validation error = %v, want missing store error", err)
	}
}

func TestReconcileEstablishedConnectionsIncludesUnconfirmedAppsWithoutGateway(t *testing.T) {
	authority, err := pki.EnsureLocalAuthority(t.TempDir(), "reconcile-existing")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := pki.NewIssuer(authority.Certificate, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	var captured reproxy.Config
	proxy := &Proxy{
		config: Config{
			Telemetry:       telemetry.NewStore(1, time.Now(), "", "", "", "", nil),
			ProcessResolver: staticProcessResolver{},
			ReapplyExistingConnections: func(_ context.Context, config reproxy.Config) (reproxy.Result, error) {
				captured = config
				return reproxy.Result{Matched: 1, Reset: 1}, nil
			},
			NetworkWideIntercept:            true,
			NetworkInterceptBypassProcesses: []string{"private-agent"},
			ManagementEndpoints:             []string{"203.0.113.8:8443"},
			GuardDirectSourcePortMin:        33000,
			GuardDirectSourcePortMax:        33511,
		},
		passThroughTCPPorts: tcpPortSet([]int{22, 3389}),
		localMITMIssuer:     issuer,
		directHTTPTransport: &http.Transport{},
	}
	proxy.enabled.Store(true)
	// A platform outage must not suppress local MITM reconciliation.
	proxy.ready.Store(false)

	if _, err := proxy.ReconcileEstablishedConnections(context.Background()); err != nil {
		t.Fatalf("ReconcileEstablishedConnections() error = %v", err)
	}
	if !captured.AllPorts || !captured.IncludeUnidentified {
		t.Fatalf("reconcile config = %#v, want all ports and unidentified processes", captured)
	}
	if !reflect.DeepEqual(captured.ExcludePorts, []int{22, 3389}) {
		t.Fatalf("excluded ports = %v, want [22 3389]", captured.ExcludePorts)
	}
	if !captured.Match(telemetry.ProcessInfo{
		Name:       "Safari",
		AppID:      "com.apple.Safari",
		Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
	}) {
		t.Fatal("unconfirmed Safari process was excluded from connection reconciliation")
	}
	if captured.Match(telemetry.ProcessInfo{Name: "private-agent"}) {
		t.Fatal("explicit pass-through process was selected for reconciliation")
	}
	if captured.Match(telemetry.ProcessInfo{Name: "agenticguard"}) {
		t.Fatal("Guard process was selected for reconciliation")
	}
	if captured.MatchConnection == nil {
		t.Fatal("reconciliation did not install a connection matcher")
	}
	if captured.MatchConnection(reproxy.Connection{Local: "192.0.2.10:33001", Remote: "198.51.100.20:443"}) {
		t.Fatal("Guard internal source-port connection was selected")
	}
	if captured.MatchConnection(reproxy.Connection{PID: os.Getpid(), Local: "192.0.2.10:50002", Remote: "198.51.100.20:443"}) {
		t.Fatal("Guard process connection was selected")
	}
	if !captured.MatchConnection(reproxy.Connection{Local: "192.0.2.10:50000", Remote: "198.51.100.20:443"}) {
		t.Fatal("ordinary pre-existing browser connection was excluded")
	}
	if captured.MatchConnection(reproxy.Connection{Local: "192.0.2.10:50001", Remote: "203.0.113.8:8443"}) {
		t.Fatal("management endpoint connection was selected")
	}
}
