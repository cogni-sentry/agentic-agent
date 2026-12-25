package transparent

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const maxHTTPHeaderBytes = 64 * 1024

func peekHTTPHost(
	connection net.Conn,
	reader *bufio.Reader,
	timeout time.Duration,
) (*bufio.Reader, string, error) {
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil && reader.Buffered() == 0 {
		return reader, "", err
	}
	defer connection.SetReadDeadline(time.Time{})

	var header bytes.Buffer
	for header.Len() < maxHTTPHeaderBytes {
		line, err := reader.ReadString('\n')
		header.WriteString(line)
		if strings.HasSuffix(header.String(), "\r\n\r\n") ||
			strings.HasSuffix(header.String(), "\n\n") {
			break
		}
		if err != nil {
			wrapped := bufio.NewReaderSize(
				io.MultiReader(bytes.NewReader(header.Bytes()), reader),
				maxTLSRecordSize+5,
			)
			return wrapped, "", fmt.Errorf("read HTTP headers: %w", err)
		}
	}
	wrapped := bufio.NewReaderSize(
		io.MultiReader(bytes.NewReader(header.Bytes()), reader),
		maxTLSRecordSize+5,
	)
	if header.Len() >= maxHTTPHeaderBytes {
		return wrapped, "", fmt.Errorf("HTTP headers exceed %d bytes", maxHTTPHeaderBytes)
	}
	for _, line := range strings.Split(header.String(), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(name, "Host") {
			host := strings.TrimSpace(value)
			if parsed, _, err := net.SplitHostPort(host); err == nil {
				host = parsed
			}
			return wrapped, strings.Trim(host, "[]"), nil
		}
	}
	return wrapped, "", fmt.Errorf("HTTP Host header not found")
}
