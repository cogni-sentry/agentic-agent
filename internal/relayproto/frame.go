package relayproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	FrameOpen byte = iota + 1
	FrameOpenOK
	FrameOpenError
	FrameData
	FrameClose
)

const (
	headerSize      = 9
	MaxPayloadBytes = 64 << 10
)

type Frame struct {
	Type     byte
	StreamID uint32
	Payload  []byte
}

func ReadFrame(reader io.Reader) (Frame, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(header[5:9])
	if length > MaxPayloadBytes {
		return Frame{}, fmt.Errorf("relay frame payload %d exceeds %d", length, MaxPayloadBytes)
	}
	frame := Frame{
		Type:     header[0],
		StreamID: binary.BigEndian.Uint32(header[1:5]),
		Payload:  make([]byte, length),
	}
	if length > 0 {
		if _, err := io.ReadFull(reader, frame.Payload); err != nil {
			return Frame{}, err
		}
	}
	if frame.StreamID == 0 {
		return Frame{}, errors.New("relay frame stream id must be non-zero")
	}
	return frame, nil
}

func WriteFrame(writer io.Writer, frame Frame) error {
	if frame.StreamID == 0 {
		return errors.New("relay frame stream id must be non-zero")
	}
	if len(frame.Payload) > MaxPayloadBytes {
		return fmt.Errorf("relay frame payload %d exceeds %d", len(frame.Payload), MaxPayloadBytes)
	}
	var header [headerSize]byte
	header[0] = frame.Type
	binary.BigEndian.PutUint32(header[1:5], frame.StreamID)
	binary.BigEndian.PutUint32(header[5:9], uint32(len(frame.Payload)))
	if err := writeAll(writer, header[:]); err != nil {
		return err
	}
	if len(frame.Payload) == 0 {
		return nil
	}
	return writeAll(writer, frame.Payload)
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if written > 0 {
			data = data[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
