package relayproto

import (
	"bytes"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var encoded bytes.Buffer
	want := Frame{Type: FrameData, StreamID: 42, Payload: []byte("hello")}
	if err := WriteFrame(&encoded, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.StreamID != want.StreamID ||
		string(got.Payload) != string(want.Payload) {
		t.Fatalf("frame = %#v, want %#v", got, want)
	}
}

func TestFrameWriteHandlesShortWrites(t *testing.T) {
	var encoded bytes.Buffer
	writer := &shortWriter{writer: &encoded, maximum: 2}
	want := Frame{Type: FrameData, StreamID: 42, Payload: []byte("partial writes")}
	if err := WriteFrame(writer, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.StreamID != want.StreamID ||
		string(got.Payload) != string(want.Payload) {
		t.Fatalf("frame = %#v, want %#v", got, want)
	}
}

type shortWriter struct {
	writer  io.Writer
	maximum int
}

func (writer *shortWriter) Write(data []byte) (int, error) {
	if len(data) > writer.maximum {
		data = data[:writer.maximum]
	}
	return writer.writer.Write(data)
}
