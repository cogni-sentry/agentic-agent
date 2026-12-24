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
