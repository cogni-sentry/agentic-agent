package streamio

import (
	"bufio"
	"io"
	"net"
)

type BufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func NewBufferedConn(connection net.Conn, reader *bufio.Reader) *BufferedConn {
	return &BufferedConn{Conn: connection, reader: reader}
}

func (connection *BufferedConn) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func (connection *BufferedConn) CloseWrite() error {
	return CloseWrite(connection.Conn)
}

func Relay(first, second net.Conn) (int64, int64) {
	type result struct {
		direction int
		bytes     int64
	}
	done := make(chan result, 2)
	copyDirection := func(destination, source net.Conn) {
		written, _ := io.Copy(destination, source)
		_ = CloseWrite(destination)
		direction := 0
		if destination == first {
			direction = 1
		}
		done <- result{direction: direction, bytes: written}
	}
	go copyDirection(first, second)
	go copyDirection(second, first)
	firstResult := <-done
	secondResult := <-done
	_ = first.Close()
	_ = second.Close()
	if firstResult.direction == 0 {
		return firstResult.bytes, secondResult.bytes
	}
	return secondResult.bytes, firstResult.bytes
}

func CloseWrite(connection net.Conn) error {
	if closer, ok := connection.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return nil
}
