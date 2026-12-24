package explicit

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

type localOriginBidirectionalTestBody struct {
	input  bytes.Buffer
	output bytes.Buffer
	closed bool
}

func (body *localOriginBidirectionalTestBody) Read(buffer []byte) (int, error) {
	return body.input.Read(buffer)
}

func (body *localOriginBidirectionalTestBody) Write(buffer []byte) (int, error) {
	return body.output.Write(buffer)
}

func (body *localOriginBidirectionalTestBody) Close() error {
	body.closed = true
	return nil
}

func TestRetainedOriginContextPreservesWebSocketReadWriteBody(t *testing.T) {
	upstream := &localOriginBidirectionalTestBody{}
	upstream.input.WriteString("from-upstream")
	canceled := 0
	response := retainLocalOriginResponseContext(
		&http.Response{Body: upstream},
		func() { canceled++ },
	)
	stream, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatalf("upgrade body lost ReadWriteCloser: %T", response.Body)
	}
	if _, err := stream.Write([]byte("to-upstream")); err != nil {
		t.Fatal(err)
	}
	if upstream.output.String() != "to-upstream" {
		t.Fatalf("written=%q", upstream.output.String())
	}
	read, err := io.ReadAll(stream)
	if err != nil || string(read) != "from-upstream" {
		t.Fatalf("read=%q err=%v", read, err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if canceled != 1 || !upstream.closed {
		t.Fatalf("canceled=%d closed=%v", canceled, upstream.closed)
	}
}
