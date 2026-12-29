package pfuid

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestLivePFQUICDowngrade verifies the installed kernel path without depending
// on QUIC client behavior: an outbound UDP/443 packet must produce an ICMP
// port-unreachable response visible to the connected socket as ECONNREFUSED.
func TestLivePFQUICDowngrade(t *testing.T) {
	if os.Getenv("AGENTICGUARD_LIVE_PF_QUIC_TEST") != "1" {
		t.Skip("set AGENTICGUARD_LIVE_PF_QUIC_TEST=1 to exercise installed PF downgrade")
	}
	connection, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP: net.ParseIP("1.1.1.1"), Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err = connection.Write([]byte("quic-downgrade-smoke")); err != nil {
		t.Fatal(err)
	}
	if err = connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	_, err = connection.Read(buffer)
	if os.Getenv("AGENTICGUARD_LIVE_PF_QUIC_DISABLED") == "1" {
		if errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatal("disabled QUIC downgrade still returned ICMP port-unreachable")
		}
		return
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("UDP/443 did not receive ICMP port-unreachable: %v", err)
	}
}

// TestLivePFQUICDowngradeThenTLS exercises the complete downgrade sequence: a
// QUIC attempt is rejected by ICMP, then the same destination succeeds through
// ordinary HTTPS/TLS and the installed local MITM CA.
func TestLivePFQUICDowngradeThenTLS(t *testing.T) {
	if os.Getenv("AGENTICGUARD_LIVE_PF_QUIC_TEST") != "1" {
		t.Skip("set AGENTICGUARD_LIVE_PF_QUIC_TEST=1 to exercise installed PF downgrade")
	}
	target := strings.TrimSpace(os.Getenv("AGENTICGUARD_LIVE_QUIC_URL"))
	if target == "" {
		target = "https://cloudflare-quic.com/"
	}
	parsedTarget, err := url.Parse(target)
	if err != nil || parsedTarget.Scheme != "https" || parsedTarget.Hostname() == "" {
		t.Fatalf("invalid AGENTICGUARD_LIVE_QUIC_URL %q", target)
	}
	host := parsedTarget.Hostname()
	targetPort := parsedTarget.Port()
	if targetPort == "" {
		targetPort = "443"
	}
	if targetPort != "443" {
		t.Fatalf("AGENTICGUARD_LIVE_QUIC_URL must use HTTPS port 443 for the QUIC downgrade check, got %s", targetPort)
	}
	addresses, err := net.LookupIP(host)
	if err != nil {
		t.Fatalf("resolve %s: %v", host, err)
	}
	var targetIP net.IP
	for _, address := range addresses {
		if ipv4 := address.To4(); ipv4 != nil {
			targetIP = ipv4
			break
		}
	}
	if targetIP == nil {
		t.Fatalf("target %s has no IPv4 address for the downgrade check", host)
	}
	targetAddress := net.JoinHostPort(targetIP.String(), targetPort)
	connection, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP: targetIP, Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Write([]byte("quic-downgrade-smoke")); err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = connection.Read(make([]byte, 1500))
	_ = connection.Close()
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("QUIC attempt was not rejected with ICMP port-unreachable: %v", err)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", targetAddress)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		strings.TrimSuffix(target, "/")+"/quic-downgrade-tls-smoke",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("TLS retry for %s failed after QUIC rejection: %v", host, err)
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 500 {
		t.Fatalf("TLS retry status=%d", response.StatusCode)
	}
	if response.TLS == nil {
		t.Fatal("retry did not use TLS")
	}
	if len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("TLS retry did not return a peer certificate")
	}
	issuer := response.TLS.PeerCertificates[0].Issuer
	issuedByGuard := false
	for _, organization := range issuer.Organization {
		if strings.EqualFold(organization, "AgenticGuard") {
			issuedByGuard = true
			break
		}
	}
	if !issuedByGuard {
		t.Fatalf("TLS retry bypassed the installed local MITM CA: issuer=%q", issuer.String())
	}
	t.Logf(
		"host=%s address=%s QUIC=ECONNREFUSED TLS=%x issuer=%q status=%d",
		host, targetAddress,
		response.TLS.Version,
		issuer.String(),
		response.StatusCode,
	)
}
