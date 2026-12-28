package explicit

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestDecodeLocalAIReportBodySupportsSharedTransportEncodings(t *testing.T) {
	payload := []byte(`{"messages":[{"role":"user","content":"decode fixture"}]}`)

	gzipBody := gzipFixture(t, payload)
	zlibBody := zlibFixture(t, payload)
	rawDeflateBody := rawDeflateFixture(t, payload)
	zstdBody := zstdFixture(t, payload)
	stackedBody := zstdFixture(t, gzipBody)

	tests := []struct {
		name     string
		body     []byte
		encoding []string
	}{
		{name: "identity", body: payload},
		{name: "gzip", body: gzipBody, encoding: []string{"gzip"}},
		{name: "x-gzip", body: gzipBody, encoding: []string{"x-gzip"}},
		{name: "zlib deflate", body: zlibBody, encoding: []string{"deflate"}},
		{name: "raw deflate", body: rawDeflateBody, encoding: []string{"deflate"}},
		{name: "zstd", body: zstdBody, encoding: []string{"zstd"}},
		{
			name: "stacked encoding",
			body: stackedBody, encoding: []string{"gzip", "zstd"},
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			headers := map[string][]string{}
			if len(testCase.encoding) > 0 {
				headers["Content-Encoding"] = testCase.encoding
			}
			decoded, err := decodeLocalAIReportBody(testCase.body, headers)
			if err != nil {
				t.Fatalf("decode local report: %v", err)
			}
			if !bytes.Equal(decoded, payload) {
				t.Fatalf("decoded body = %q, want %q", decoded, payload)
			}
		})
	}
}

func TestDecodeLocalAIReportBodyReportsActionableFailureReasons(t *testing.T) {
	payload := bytes.Repeat([]byte("decode failure fixture"), 4)
	encoded := gzipFixture(t, payload)
	corrupt := append([]byte(nil), encoded...)
	corrupt[len(corrupt)-1] ^= 0xff

	_, err := decodeLocalAIReportBody(
		corrupt,
		map[string][]string{"Content-Encoding": {"gzip"}},
	)
	if got := localAIDecodeFailureReason("request", err); got != "request_decode_failed" {
		t.Fatalf("corrupt encoding reason = %q", got)
	}

	_, err = decodeLocalAIReportBody(
		encoded[:len(encoded)/2],
		map[string][]string{"Content-Encoding": {"gzip"}},
	)
	if got := localAIDecodeFailureReason("request", err); got != "request_decode_incomplete" {
		t.Fatalf("truncated encoding reason = %q", got)
	}

	_, err = decodeLocalAIReportBody(
		payload,
		map[string][]string{"Content-Encoding": {"br"}},
	)
	if got := localAIDecodeFailureReason("request", err); got != "request_decode_encoding_unsupported" {
		t.Fatalf("unsupported encoding reason = %q", got)
	}

	_, err = decodeLocalAIReportBodyWithLimit(
		encoded,
		map[string][]string{"Content-Encoding": {"gzip"}},
		8,
	)
	if got := localAIDecodeFailureReason("request", err); got != "request_decode_limit_exceeded" {
		t.Fatalf("decode limit reason = %q", got)
	}
}

func TestDecodeCapturedAIResponseUsesTheSameEncodingSupport(t *testing.T) {
	payload := []byte("shared decoder response")
	rawDeflate := rawDeflateFixture(t, payload)
	decoded, truncated, ok := decodeCapturedAIResponse(rawDeflate, "deflate")
	if !ok || truncated || !bytes.Equal(decoded, payload) {
		t.Fatalf(
			"decoded=%q truncated=%v ok=%v",
			decoded, truncated, ok,
		)
	}
	if _, _, ok := decodeCapturedAIResponse([]byte("plain"), "br"); ok {
		t.Fatal("unsupported response encoding was reported as decoded")
	}
}

func gzipFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func zlibFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zlib.NewWriter(&buffer)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func rawDeflateFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := flate.NewWriter(&buffer, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func zstdFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := zstd.NewWriter(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(writer, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
