package streamio

import (
	"bufio"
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
	_ = client.SetDeadline(time.Now().Add(time.Second))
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
	defer listener.Close()
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		connection, _ := listener.Accept()
		accepted <- connection.(*net.TCPConn)
	}()
	dialed, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return dialed.(*net.TCPConn), <-accepted
}
