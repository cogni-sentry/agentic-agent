package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type gatewayCheckOptions struct {
	Gateway    string
	ServerName string
	CAFile     string
	ClientCert string
	ClientKey  string
	Timeout    time.Duration
}

func runGatewayCheck(arguments []string) error {
	options := gatewayCheckOptions{Timeout: 5 * time.Second}
	flags := flag.NewFlagSet("guard gateway-check", flag.ContinueOnError)
	flags.StringVar(&options.Gateway, "gateway", "", "gateway host:port")
	flags.StringVar(&options.ServerName, "server-name", "", "gateway TLS server name")
	flags.StringVar(&options.CAFile, "gateway-ca", "", "gateway transport CA bundle")
	flags.StringVar(&options.ClientCert, "client-cert", "", "guard mTLS certificate")
	flags.StringVar(&options.ClientKey, "client-key", "", "guard mTLS private key")
	flags.DurationVar(&options.Timeout, "timeout", options.Timeout, "end-to-end health-check timeout")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	return checkGatewayMTLS(context.Background(), options)
}

func checkGatewayMTLS(ctx context.Context, options gatewayCheckOptions) error {
	gateway := strings.TrimSpace(options.Gateway)
	if gateway == "" {
		return errors.New("--gateway is required")
	}
	host, port, err := net.SplitHostPort(gateway)
	if err != nil {
		return fmt.Errorf("parse --gateway: %w", err)
	}
	serverName := strings.TrimSpace(options.ServerName)
	if serverName == "" {
		serverName = host
	}
	if options.Timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	roots, err := loadCertPool(options.CAFile)
	if err != nil {
		return err
	}
	certificate, err := tls.LoadX509KeyPair(options.ClientCert, options.ClientKey)
	if err != nil {
		return fmt.Errorf("load mTLS client certificate: %w", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   serverName,
		RootCAs:      roots,
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"http/1.1"},
	}
	transport := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		DialTLSContext: func(dialContext context.Context, _, _ string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: options.Timeout}
			connection, dialErr := dialer.DialContext(dialContext, "tcp", gateway)
			if dialErr != nil {
				return nil, dialErr
			}
			tlsConnection := tls.Client(connection, tlsConfig.Clone())
			if handshakeErr := tlsConnection.HandshakeContext(dialContext); handshakeErr != nil {
				_ = connection.Close()
				return nil, handshakeErr
			}
			return tlsConnection, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: options.Timeout}
	url := "https://" + net.JoinHostPort(serverName, port) + "/healthz"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("gateway mTLS health check: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("gateway health status %d", response.StatusCode)
	}
	return nil
}
