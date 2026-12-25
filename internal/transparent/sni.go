package transparent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const maxTLSRecordSize = 64 * 1024

func peekTLSServerName(connection net.Conn, reader *bufio.Reader, timeout time.Duration) (string, error) {
	if err := connection.SetReadDeadline(time.Now().Add(timeout)); err != nil && reader.Buffered() == 0 {
		return "", err
	}
	defer connection.SetReadDeadline(time.Time{})

	header, err := reader.Peek(5)
	if err != nil {
		return "", fmt.Errorf("peek TLS record header: %w", err)
	}
	if header[0] != 22 {
		return "", errors.New("connection did not start with a TLS handshake record")
	}
	recordLength := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLength <= 0 || recordLength > maxTLSRecordSize {
		return "", fmt.Errorf("invalid TLS record length %d", recordLength)
	}
	record, err := reader.Peek(5 + recordLength)
	if err != nil {
		return "", fmt.Errorf("peek TLS ClientHello: %w", err)
	}
	return parseClientHelloServerName(record[5:])
}

func parseClientHelloServerName(handshake []byte) (string, error) {
	if len(handshake) < 4 || handshake[0] != 1 {
		return "", errors.New("TLS record does not contain a ClientHello")
	}
	helloLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if helloLength < 38 || len(handshake) < 4+helloLength {
		return "", errors.New("truncated TLS ClientHello")
	}
	position := 4 + 2 + 32
	if position >= len(handshake) {
		return "", errors.New("truncated TLS ClientHello session ID")
	}
	sessionLength := int(handshake[position])
	position += 1 + sessionLength
	if position+2 > len(handshake) {
		return "", errors.New("truncated TLS ClientHello cipher suites")
	}
	cipherLength := int(binary.BigEndian.Uint16(handshake[position : position+2]))
	position += 2 + cipherLength
	if position+1 > len(handshake) {
		return "", errors.New("truncated TLS ClientHello compression methods")
	}
	compressionLength := int(handshake[position])
	position += 1 + compressionLength
	if position+2 > len(handshake) {
		return "", errors.New("TLS ClientHello has no extensions")
	}
	extensionsLength := int(binary.BigEndian.Uint16(handshake[position : position+2]))
	position += 2
	end := position + extensionsLength
	if end > len(handshake) {
		return "", errors.New("truncated TLS ClientHello extensions")
	}
	for position+4 <= end {
		extensionType := binary.BigEndian.Uint16(handshake[position : position+2])
		extensionLength := int(binary.BigEndian.Uint16(handshake[position+2 : position+4]))
		position += 4
		if position+extensionLength > end {
			return "", errors.New("truncated TLS ClientHello extension")
		}
		if extensionType != 0 {
			position += extensionLength
			continue
		}
		data := handshake[position : position+extensionLength]
		if len(data) < 5 {
			return "", errors.New("truncated TLS server name extension")
		}
		listLength := int(binary.BigEndian.Uint16(data[:2]))
		if listLength+2 > len(data) {
			return "", errors.New("truncated TLS server name list")
		}
		namePosition := 2
		nameEnd := 2 + listLength
		for namePosition+3 <= nameEnd {
			nameType := data[namePosition]
			nameLength := int(binary.BigEndian.Uint16(data[namePosition+1 : namePosition+3]))
			namePosition += 3
			if namePosition+nameLength > nameEnd {
				return "", errors.New("truncated TLS server name")
			}
			if nameType == 0 {
				name := strings.TrimSpace(string(data[namePosition : namePosition+nameLength]))
				if name == "" || strings.ContainsAny(name, "\x00/\\") {
					return "", errors.New("invalid TLS server name")
				}
				return name, nil
			}
			namePosition += nameLength
		}
		return "", errors.New("TLS ClientHello has no host name")
	}
	return "", errors.New("TLS ClientHello has no server name extension")
}
