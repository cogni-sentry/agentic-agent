package aitraffic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxSessionRequests and MaxSessionBytes define the complete content
	// inspection budget for one terminal-local network session. Once either
	// limit is exhausted without positive cloud-model evidence, the remainder
	// of that session is passed through without touching its payload.
	MaxSessionRequests = 6
	// Recognition retains at most 1 MiB of context. Once positive AI evidence
	// is found, complete-message analysis and incremental processing happen
	// outside this bounded recognition window.
	MaxSessionBytes = 1 << 20

	maxWebSocketFrameBytes = 1 << 20
)

var ErrUnsupportedWebSocketCompression = errors.New("compressed WebSocket messages are not inspectable")

// DecodeSSEPayloads reconstructs complete server-sent event data payloads.
// Multiple data lines in one event are joined according to the SSE grammar.
func DecodeSSEPayloads(data []byte) [][]byte {
	return decodeSSEPayloads(data)
}

func decodeSSEPayloads(data []byte) [][]byte {
	payloads := make([][]byte, 0, 8)
	var current bytes.Buffer
	hasData := false
	flush := func() {
		payload := bytes.TrimSpace(current.Bytes())
		current.Reset()
		hasData = false
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			return
		}
		payloads = append(payloads, append([]byte(nil), payload...))
	}
	for start := 0; start <= len(data); {
		end := start
		for end < len(data) && data[end] != '\r' && data[end] != '\n' {
			end++
		}
		line := data[start:end]
		if len(line) == 0 {
			flush()
		} else if value, ok := sseDataValue(line); ok {
			if hasData {
				current.WriteByte('\n')
			}
			current.Write(value)
			hasData = true
		}
		if end == len(data) {
			break
		}
		start = end + 1
		if data[end] == '\r' && start < len(data) && data[start] == '\n' {
			start++
		}
	}
	flush()
	return payloads
}

// sseDataValue returns the value of an SSE data field. Per the event-stream
// grammar only one optional leading space after the colon is removed; other
// whitespace belongs to the event payload and must be preserved while
// multi-line data fields are reconstructed.
func sseDataValue(line []byte) ([]byte, bool) {
	if bytes.Equal(line, []byte("data")) {
		return nil, true
	}
	if !bytes.HasPrefix(line, []byte("data:")) {
		return nil, false
	}
	value := line[len("data:"):]
	if len(value) > 0 && value[0] == ' ' {
		value = value[1:]
	}
	return value, true
}

// WebSocketFrame is one wire-level WebSocket frame. Raw retains the exact
// bytes so a relay can replay or forward the frame without changing masking or
// framing. Payload is unmasked for content inspection.
type WebSocketFrame struct {
	Raw        []byte
	Opcode     byte
	Fin        bool
	Compressed bool
	Payload    []byte
}

// ReadWebSocketFrame consumes exactly one frame, bounding both header and
// payload so a peer cannot force unbounded inspection memory.
func ReadWebSocketFrame(reader io.Reader, limit int) (WebSocketFrame, error) {
	if reader == nil {
		return WebSocketFrame{}, errors.New("WebSocket reader is unavailable")
	}
	if limit <= 0 || limit > maxWebSocketFrameBytes {
		limit = maxWebSocketFrameBytes
	}
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return WebSocketFrame{}, err
	}
	frame := WebSocketFrame{
		Opcode: header[0] & 0x0f,
		Fin:    header[0]&0x80 != 0,
	}
	if header[0]&0x70 != 0 {
		frame.Compressed = header[0]&0x40 != 0
		if !frame.Compressed {
			return WebSocketFrame{}, fmt.Errorf("unsupported WebSocket RSV bits 0x%x", header[0]&0x70)
		}
	}
	masked := header[1]&0x80 != 0
	payloadLength := uint64(header[1] & 0x7f)
	extended := make([]byte, 0, 8)
	switch payloadLength {
	case 126:
		lengthBytes := make([]byte, 2)
		if _, err := io.ReadFull(reader, lengthBytes); err != nil {
			return WebSocketFrame{}, err
		}
		extended = append(extended, lengthBytes...)
		payloadLength = uint64(binary.BigEndian.Uint16(lengthBytes))
	case 127:
		lengthBytes := make([]byte, 8)
		if _, err := io.ReadFull(reader, lengthBytes); err != nil {
			return WebSocketFrame{}, err
		}
		extended = append(extended, lengthBytes...)
		payloadLength = binary.BigEndian.Uint64(lengthBytes)
	}
	if payloadLength > uint64(limit) {
		return WebSocketFrame{}, fmt.Errorf("WebSocket frame payload exceeds %d bytes", limit)
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(reader, mask[:]); err != nil {
			return WebSocketFrame{}, err
		}
	}
	headerLength := 2 + len(extended)
	if masked {
		headerLength += len(mask)
	}
	raw := make([]byte, headerLength+int(payloadLength))
	copy(raw, header)
	copy(raw[2:], extended)
	payloadStart := 2 + len(extended)
	if masked {
		copy(raw[payloadStart:], mask[:])
		payloadStart += len(mask)
	}
	if _, err := io.ReadFull(reader, raw[payloadStart:]); err != nil {
		return WebSocketFrame{}, err
	}
	frame.Raw = raw
	if masked {
		payload := make([]byte, int(payloadLength))
		for index, value := range raw[payloadStart:] {
			payload[index] = value ^ mask[index%len(mask)]
		}
		frame.Payload = payload
	} else {
		// Raw and Payload share the immutable wire buffer for unmasked frames.
		// This avoids four full payload copies for a burst-sized frame.
		frame.Payload = raw[payloadStart:]
	}
	return frame, nil
}

// WebSocketMessageReconstructor joins fragmented text/binary frames and
// validates continuation ordering. Callers only classify complete messages.
type WebSocketMessageReconstructor struct {
	opcode            byte
	lastMessageOpcode byte
	payload           []byte
	capacity          int
}

func (reconstructor *WebSocketMessageReconstructor) Add(
	frame WebSocketFrame,
	limit int,
) ([]byte, bool, error) {
	if reconstructor == nil {
		return nil, false, errors.New("WebSocket reconstructor is nil")
	}
	if limit <= 0 || limit > MaxSessionBytes {
		limit = MaxSessionBytes
	}
	if frame.Opcode >= 0x8 {
		return nil, false, nil
	}
	switch frame.Opcode {
	case 0x1, 0x2:
		if reconstructor.opcode != 0 {
			reconstructor.opcode = 0
			reconstructor.payload = nil
			return nil, false, errors.New("new WebSocket message started before continuation completed")
		}
		reconstructor.capacity = limit
		reconstructor.opcode = frame.Opcode
	case 0x0:
		if reconstructor.opcode == 0 {
			return nil, false, errors.New("unexpected WebSocket continuation frame")
		}
	default:
		return nil, false, fmt.Errorf("unsupported WebSocket data opcode 0x%x", frame.Opcode)
	}
	remaining := reconstructor.capacity - len(reconstructor.payload)
	if remaining > 0 {
		take := len(frame.Payload)
		if take > remaining {
			take = remaining
		}
		reconstructor.payload = append(reconstructor.payload, frame.Payload[:take]...)
	}
	if !frame.Fin {
		return nil, false, nil
	}
	message := append([]byte(nil), reconstructor.payload...)
	reconstructor.lastMessageOpcode = reconstructor.opcode
	reconstructor.opcode = 0
	reconstructor.payload = nil
	reconstructor.capacity = 0
	return message, true, nil
}

// LastMessageOpcode returns the data opcode of the most recently completed
// WebSocket message after continuation frames have been joined.
func (reconstructor *WebSocketMessageReconstructor) LastMessageOpcode() byte {
	if reconstructor == nil {
		return 0
	}
	return reconstructor.lastMessageOpcode
}

// InspectionBudgetExhausted reports that an unfinished fragmented message
// has already filled the bounded inspection prefix. Callers can classify that
// prefix immediately and release the remaining fragments directly instead of
// buffering a potentially unbounded message.
func (reconstructor *WebSocketMessageReconstructor) InspectionBudgetExhausted() bool {
	return reconstructor != nil &&
		reconstructor.opcode != 0 &&
		reconstructor.capacity > 0 &&
		len(reconstructor.payload) >= reconstructor.capacity
}

// InspectionPrefix returns a detached copy of the bounded prefix accumulated
// for an unfinished message.
func (reconstructor *WebSocketMessageReconstructor) InspectionPrefix() []byte {
	if reconstructor == nil || reconstructor.opcode == 0 {
		return nil
	}
	return append([]byte(nil), reconstructor.payload...)
}
