package pfuid

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type CachedPFStateResolver struct {
	PFCTL  string
	Runner CommandRunner
	TTL    time.Duration

	mu        sync.Mutex
	refreshed time.Time
	output    []byte
}

func (resolver *CachedPFStateResolver) Resolve(ctx context.Context, source net.Addr) (string, error) {
	tcpSource, ok := source.(*net.TCPAddr)
	if !ok {
		return "", fmt.Errorf("unsupported source address %T", source)
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()

	ttl := resolver.TTL
	if ttl <= 0 {
		ttl = 100 * time.Millisecond
	}
	now := time.Now()
	if resolver.refreshed.IsZero() || now.Sub(resolver.refreshed) >= ttl {
		_ = resolver.refreshLocked(ctx)
	}
	target, err := ParseOriginalDestination(
		resolver.output,
		tcpSource.IP.String(),
		uint16(tcpSource.Port),
	)
	if err == nil {
		return target, nil
	}
	if refreshErr := resolver.refreshLocked(ctx); refreshErr != nil {
		return "", refreshErr
	}
	return ParseOriginalDestination(
		resolver.output,
		tcpSource.IP.String(),
		uint16(tcpSource.Port),
	)
}

func (resolver *CachedPFStateResolver) ResolveSource(
	ctx context.Context,
	source net.Addr,
) (string, error) {
	tcpSource, ok := source.(*net.TCPAddr)
	if !ok {
		return "", fmt.Errorf("unsupported source address %T", source)
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()

	ttl := resolver.TTL
	if ttl <= 0 {
		ttl = 100 * time.Millisecond
	}
	now := time.Now()
	if resolver.refreshed.IsZero() || now.Sub(resolver.refreshed) >= ttl {
		_ = resolver.refreshLocked(ctx)
	}
	originalSource, err := ParseOriginalSource(
		resolver.output,
		tcpSource.IP.String(),
		uint16(tcpSource.Port),
	)
	if err == nil {
		return originalSource, nil
	}
	if refreshErr := resolver.refreshLocked(ctx); refreshErr != nil {
		return "", refreshErr
	}
	return ParseOriginalSource(
		resolver.output,
		tcpSource.IP.String(),
		uint16(tcpSource.Port),
	)
}

func (resolver *CachedPFStateResolver) refreshLocked(ctx context.Context) error {
	runner := resolver.Runner
	if runner == nil {
		runner = runCommand
	}
	commandPath := resolver.PFCTL
	if commandPath == "" {
		commandPath = "/sbin/pfctl"
	}
	output, err := runner(ctx, commandPath, []string{"-s", "state"}, "")
	resolver.refreshed = time.Now()
	if err != nil {
		return fmt.Errorf("read PF state: %w", err)
	}
	resolver.output = output
	return nil
}

func ParseOriginalDestination(output []byte, sourceAddress string, sourcePort uint16) (string, error) {
	sourceAddress = strings.TrimPrefix(sourceAddress, "::ffff:")
	sourceIPv6 := strings.Contains(sourceAddress, ":")
	portText := strconv.Itoa(int(sourcePort))
	sourceCandidates := []string{sourceAddress + ":" + portText}
	if sourceIPv6 {
		// macOS pfctl prints IPv6 state endpoints as "address[port]" while
		// net.JoinHostPort produces "[address]:port". Accept both forms so
		// loopback redirected states can be correlated with their original
		// outgoing state entry.
		sourceCandidates = []string{
			sourceAddress + "[" + portText + "]",
			net.JoinHostPort(sourceAddress, portText),
		}
	}
	for _, rawLine := range strings.Split(string(output), "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		for index := 0; index < len(fields); index++ {
			endpoint := strings.Trim(fields[index], "()")
			matchesSource := false
			for _, source := range sourceCandidates {
				if endpoint == source {
					matchesSource = true
					break
				}
			}
			if !matchesSource {
				continue
			}
			// A redirected inbound connection is printed in the reverse form:
			//   local-listener <- original-destination <- original-source
			// The accepted socket's peer is original-source (the final
			// endpoint), while original-destination is the middle endpoint.
			// This layout is used for both local-proxy redirection and
			// route-to loopback interception on macOS.
			if index >= 4 && fields[index-1] == "<-" && fields[index-3] == "<-" {
				target, err := normalizePFEndpoint(fields[index-2])
				if err == nil {
					return target, nil
				}
			}
			for tail := index + 1; tail+1 < len(fields); tail++ {
				if fields[tail] != "->" {
					continue
				}
				target, err := normalizePFEndpoint(fields[tail+1])
				if err == nil {
					return target, nil
				}
			}
		}
	}
	return "", errors.New("could not resolve original destination from PF state")
}

func ParseOriginalSource(output []byte, mappedAddress string, mappedPort uint16) (string, error) {
	mappedAddress = strings.TrimPrefix(mappedAddress, "::ffff:")
	portText := strconv.Itoa(int(mappedPort))
	mappedCandidates := []string{
		mappedAddress + ":" + portText,
		mappedAddress + "[" + portText + "]",
		net.JoinHostPort(mappedAddress, portText),
	}
	for _, rawLine := range strings.Split(string(output), "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		for index, rawField := range fields {
			endpoint := strings.Trim(rawField, "()")
			matches := false
			for _, candidate := range mappedCandidates {
				if endpoint == candidate {
					matches = true
					break
				}
			}
			if !matches || index < 2 || index+1 >= len(fields) ||
				fields[index-1] != "->" || fields[index+1] != "->" {
				continue
			}
			originalSource, err := normalizePFEndpoint(strings.Trim(fields[index-2], "()"))
			if err == nil {
				return originalSource, nil
			}
		}
	}
	return "", errors.New("could not resolve original source from PF state")
}

func normalizePFEndpoint(endpoint string) (string, error) {
	endpoint = strings.TrimSuffix(endpoint, ")")
	if strings.HasSuffix(endpoint, "]") {
		open := strings.LastIndex(endpoint, "[")
		if open > 0 {
			host := strings.Trim(endpoint[:open], "[]")
			port := endpoint[open+1 : len(endpoint)-1]
			portNumber, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return "", fmt.Errorf("invalid PF endpoint %q", endpoint)
			}
			return net.JoinHostPort(host, strconv.Itoa(int(portNumber))), nil
		}
	}
	separator := strings.LastIndex(endpoint, ":")
	if separator <= 0 || separator == len(endpoint)-1 {
		return "", fmt.Errorf("invalid PF endpoint %q", endpoint)
	}
	host := strings.Trim(endpoint[:separator], "[]")
	port, err := strconv.ParseUint(endpoint[separator+1:], 10, 16)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}
