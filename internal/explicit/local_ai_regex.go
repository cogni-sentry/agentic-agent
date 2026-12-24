package explicit

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aimatchbridge"
)

// The management platform evaluates an inline report with the shared
// streamparse path up to this bound. Larger uploaded captures use the
// streaming matcher instead. Mirroring the split keeps offline terminal
// results equivalent to platform recomputation.
const localAIReportInlineLimit int64 = 8 << 20

// localAIReportRegexResult evaluates the same decoded request/response bytes
// that are submitted to the management platform. It deliberately does not use
// display structures because those structures redact secrets and exist only
// for bounded terminal previews.
func localAIReportRegexResult(
	captureID string,
	direction aimatch.Direction,
	protocolName string,
	requestBody, responseBody []byte,
	requestHeaders, responseHeaders map[string][]string,
	statusCode int,
	complete bool,
	reason string,
	contentSHA256 string,
) aimatch.Result {
	result := aimatchbridge.FromAuditPayload(
		captureID, direction, protocolName,
		requestBody, responseBody,
		requestHeaders, responseHeaders, statusCode,
		complete, reason,
	)
	result.ContentSHA256 = contentSHA256
	return result
}

// decodeLocalAIReportBody applies the same transport decoding as the
// management platform for inline report bodies. Unknown encodings are left
// untouched, matching the platform's audit decoder contract.
func decodeLocalAIReportBody(
	body []byte,
	headers map[string][]string,
) ([]byte, error) {
	encoding := strings.ToLower(strings.TrimSpace(headerValueFold(headers, "Content-Encoding")))
	if len(body) == 0 || encoding == "" || encoding == "identity" {
		return body, nil
	}
	var reader io.Reader
	var closeReader func() error
	switch encoding {
	case "gzip", "x-gzip":
		decoded, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		reader = decoded
		closeReader = decoded.Close
	case "zstd":
		decoded, err := zstd.NewReader(
			bytes.NewReader(body),
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(64<<20),
		)
		if err != nil {
			return nil, err
		}
		reader = decoded
		closeReader = func() error {
			decoded.Close()
			return nil
		}
	default:
		return body, nil
	}
	decoded, err := io.ReadAll(io.LimitReader(reader, localAIReportInlineLimit+1))
	closeErr := closeReader()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(decoded)) > localAIReportInlineLimit {
		decoded = decoded[:localAIReportInlineLimit]
	}
	return decoded, nil
}

func headerValueFold(headers map[string][]string, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// analyzeLocalAICaptureRegex follows the platform's inline/streaming split:
// reported captures up to 8 MiB are parsed by streamparse before matching;
// larger captures use the dedicated streaming matcher.
func analyzeLocalAICaptureRegex(
	path string,
	capture aimatch.Capture,
	requestHeaders, responseHeaders map[string][]string,
	statusCode int,
) (aimatch.Result, error) {
	info, err := os.Stat(path)
	if err != nil {
		return aimatch.Result{}, err
	}
	if info.Size() > localAIReportInlineLimit {
		return aimatch.AnalyzeFile(path, capture)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return aimatch.Result{}, err
	}
	var requestBody, responseBody []byte
	if capture.Direction == aimatch.DirectionRequest {
		requestBody = body
	} else {
		responseBody = body
	}
	return localAIReportRegexResult(
		capture.ID, capture.Direction, capture.Protocol,
		requestBody, responseBody, requestHeaders, responseHeaders,
		statusCode, capture.Complete, capture.CaptureReason,
		capture.ContentSHA256,
	), nil
}
