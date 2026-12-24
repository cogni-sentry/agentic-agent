package explicit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"agentic-agent/internal/protocol"
)

// PlatformAuditResults reads the bounded management review window. Newer
// platforms return raw evidence references; the terminal supplements legacy
// results that omitted those references from its own same-flow capture.
func (p *Proxy) PlatformAuditResults(
	ctx context.Context,
	terminalID string,
	since time.Time,
	limit int,
) (protocol.PlatformAuditResultsResponse, error) {
	var result protocol.PlatformAuditResultsResponse
	query := url.Values{}
	if !since.IsZero() {
		query.Set("since", since.UTC().Format(time.RFC3339))
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	path := protocol.PathPlatformAuditResults
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	request, err := p.skillScanRequest(ctx, http.MethodGet, path, terminalID, nil)
	if err != nil {
		return result, err
	}
	response, err := p.healthClient.Do(request)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, gatewayResponseError(response)
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&result)
	return result, err
}
