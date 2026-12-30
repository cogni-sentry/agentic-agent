//go:build !darwin

package main

import (
	"context"
	"net"
	"time"
)

func originRelayEgressLocalAddr() string {
	return ""
}

func platformOriginRelayDialer(
	ctx context.Context,
	network string,
	address string,
) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
}

// Other platforms retain the bounded native source-port pool configured by
// internal/explicit; only Darwin needs a process-aware VPN helper.
func platformLocalOriginDialer() func(context.Context, string, string) (net.Conn, error) {
	return nil
}
