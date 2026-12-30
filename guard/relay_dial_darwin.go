//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentic-agent/internal/protocol"
)

var routeVPNInterfacePattern = regexp.MustCompile(`interface:\s+((?:utun|ipsec|ppp|tun|tap)[0-9]*)`)
var routeInterfaceLinePattern = regexp.MustCompile(`(?m)^\s*interface:\s+(\S+)\s*$`)
var ifconfigIPv4Pattern = regexp.MustCompile(`(?m)^\s*inet\s+([0-9.]+)\s+`)

var originRelayEgressSourceCache struct {
	mu       sync.Mutex
	value    string
	observed time.Time
}

func originRelayEgressLocalAddr() string {
	originRelayEgressSourceCache.mu.Lock()
	defer originRelayEgressSourceCache.mu.Unlock()
	if time.Since(originRelayEgressSourceCache.observed) < 2*time.Second {
		return originRelayEgressSourceCache.value
	}
	originRelayEgressSourceCache.value = darwinPrimaryIPv4Source()
	originRelayEgressSourceCache.observed = time.Now()
	return originRelayEgressSourceCache.value
}

// platformOriginRelayDialer keeps ordinary relay traffic on Go's native
// dialer. When a destination is routed through a VPN interface, it uses the
// Apple-signed system netcat client as a raw TCP transport. This covers VPN
// products which allowlist their process and reject sockets created by Guard.
func platformOriginRelayDialer(
	ctx context.Context,
	network string,
	address string,
) (net.Conn, error) {
	if network != "tcp" {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
	}
	usesVPN := routeUsesVPN(ctx, address)
	portCount := protocol.GuardDirectSourcePortMax -
		protocol.GuardDirectSourcePortMin + 1
	var lastErr error
	for attempt := 0; attempt < min(64, portCount); attempt++ {
		port := protocol.NextSourcePortInRange(
			protocol.GuardDirectSourcePortMin,
			protocol.GuardDirectSourcePortMax,
		)
		var (
			connection net.Conn
			err        error
		)
		if usesVPN {
			connection, err = dialNCTunnel(ctx, address, port)
		} else {
			dialer := &net.Dialer{
				Timeout:   10 * time.Second,
				LocalAddr: &net.TCPAddr{Port: port},
			}
			connection, err = dialer.DialContext(ctx, relayIPNetwork(network), address)
		}
		if err == nil {
			return connection, nil
		}
		lastErr = err
		if !relaySourcePortInUse(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

// platformLocalOriginDialer gives local-MITM direct origin traffic the same
// VPN-process-aware transport used by relayed origins. Some enterprise VPNs
// admit only their own application or an Apple-signed helper; a socket created
// directly by Guard can otherwise be rejected even though the original client
// connection works.
func platformLocalOriginDialer() func(context.Context, string, string) (net.Conn, error) {
	return platformOriginRelayDialer
}

func relaySourcePortInUse(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EADDRINUSE) ||
		strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

func relayIPNetwork(network string) string {
	if network == "tcp" {
		return "tcp4"
	}
	return network
}

func routeUsesVPN(ctx context.Context, address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	commandContext, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(commandContext, "/sbin/route", "-n", "get", host).CombinedOutput()
	if err != nil {
		return false
	}
	if !routeOutputUsesVPN(output) {
		return false
	}
	interfaceName := routeInterfaceName(output)
	if interfaceName == "" {
		return true
	}
	interfaceContext, cancelInterface := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancelInterface()
	interfaceOutput, err := exec.CommandContext(interfaceContext, "/sbin/ifconfig", interfaceName).CombinedOutput()
	if err != nil {
		return true
	}
	return !interfaceIPv4IsProxyTunnel(interfaceOutput)
}

func routeOutputUsesVPN(output []byte) bool {
	return routeVPNInterfacePattern.Match(output)
}

func routeInterfaceName(output []byte) string {
	match := routeInterfaceLinePattern.FindSubmatch(output)
	if len(match) != 2 {
		return ""
	}
	return string(match[1])
}

func interfaceIPv4IsProxyTunnel(output []byte) bool {
	match := ifconfigIPv4Pattern.FindSubmatch(output)
	if len(match) != 2 {
		return false
	}
	address := net.ParseIP(string(match[1])).To4()
	return address != nil && address[0] == 198 && (address[1] == 18 || address[1] == 19)
}

func dialNCTunnel(ctx context.Context, address string, sourcePort int) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse VPN tunnel target: %w", err)
	}
	command := exec.CommandContext(
		context.WithoutCancel(ctx),
		"/usr/bin/nc",
		"-4",
		"-G", "10",
		"-p", strconv.Itoa(sourcePort),
		host, port,
	)
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("start VPN netcat tunnel: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
	}()
	select {
	case err := <-done:
		_ = stdin.Close()
		message := strings.TrimSpace(stderr.String())
		if err == nil {
			err = errors.New("netcat tunnel closed during connect")
		}
		if message != "" {
			return nil, fmt.Errorf("VPN netcat tunnel failed: %w: %s", err, message)
		}
		return nil, fmt.Errorf("VPN netcat tunnel failed: %w", err)
	case <-time.After(300 * time.Millisecond):
	case <-ctx.Done():
		_ = command.Process.Kill()
		return nil, ctx.Err()
	}
	return &processTunnelConn{
		command: command, reader: stdout, writer: stdin,
		done: done, remote: pipeAddress(address),
	}, nil
}

type processTunnelConn struct {
	command *exec.Cmd
	reader  io.ReadCloser
	writer  io.WriteCloser
	done    chan error
	remote  net.Addr
	once    sync.Once
}

func (connection *processTunnelConn) Read(data []byte) (int, error) {
	return connection.reader.Read(data)
}

func (connection *processTunnelConn) Write(data []byte) (int, error) {
	return connection.writer.Write(data)
}

func (connection *processTunnelConn) Close() error {
	var closeErr error
	connection.once.Do(func() {
		_ = connection.writer.Close()
		if connection.command.Process != nil {
			_ = connection.command.Process.Kill()
		}
		select {
		case processErr := <-connection.done:
			if processErr != nil &&
				!strings.Contains(processErr.Error(), "signal: killed") {
				closeErr = processErr
			}
		case <-time.After(time.Second):
		}
	})
	return closeErr
}

func (connection *processTunnelConn) LocalAddr() net.Addr  { return pipeAddress("local") }
func (connection *processTunnelConn) RemoteAddr() net.Addr { return connection.remote }
func (connection *processTunnelConn) SetDeadline(time.Time) error {
	return nil
}
func (connection *processTunnelConn) SetReadDeadline(time.Time) error {
	return nil
}
func (connection *processTunnelConn) SetWriteDeadline(time.Time) error {
	return nil
}

type pipeAddr string

func pipeAddress(value string) net.Addr  { return pipeAddr(value) }
func (address pipeAddr) Network() string { return "process-tunnel" }
func (address pipeAddr) String() string  { return string(address) }
