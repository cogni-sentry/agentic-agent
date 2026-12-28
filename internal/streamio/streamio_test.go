package streamio

import (
	"bufio"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayCountsBothDirections(t *testing.T) {
	client, relayClient := tcpPair(t)
	relayServer, server := tcpPair(t)
	defer client.Close()
	defer server.Close()

	done := make(chan [2]int64, 1)
	go func() {
		requestBytes, responseBytes := Relay(
			NewBufferedConn(relayClient, bufio.NewReader(relayClient)),
			NewBufferedConn(relayServer, bufio.NewReader(relayServer)),
		)
		done <- [2]int64{requestBytes, responseBytes}
	}()
	go func() {
		payload := make([]byte, 4)
		_, _ = io.ReadFull(server, payload)
		_, _ = server.Write([]byte("pong"))
		_ = server.CloseWrite()
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write([]byte("ping"))
	response := make([]byte, 4)
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	_ = client.CloseWrite()
	counts := <-done
	if counts[0] != 4 || counts[1] != 4 {
		t.Fatalf("counts = %v", counts)
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type acceptResult struct {
		connection *net.TCPConn
		err        error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		connection, acceptErr := listener.(*net.TCPListener).AcceptTCP()
		accepted <- acceptResult{connection: connection, err: acceptErr}
	}()

	var dialed net.Conn
	var dialErr error
	for attempt := 0; attempt < 5; attempt++ {
		dialed, dialErr = net.DialTimeout("tcp4", listener.Addr().String(), 5*time.Second)
		if dialErr == nil {
			break
		}
		var operationError *net.OpError
		if !errors.As(dialErr, &operationError) || operationError.Op != "dial" || attempt == 4 {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 150 * time.Millisecond)
	}
	if dialErr != nil {
		_ = listener.Close()
		result := <-accepted
		if result.connection != nil {
			_ = result.connection.Close()
		}
		t.Fatalf("dial test TCP listener: %v", dialErr)
	}
	result := <-accepted
	_ = listener.Close()
	if result.err != nil {
		_ = dialed.Close()
		t.Fatalf("accept test TCP connection: %v", result.err)
	}
	return dialed.(*net.TCPConn), result.connection
}
