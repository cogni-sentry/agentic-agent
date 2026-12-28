package explicit

import (
	"os"
	"strings"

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

func headerValueFold(headers map[string][]string, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return strings.Join(values, ", ")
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
