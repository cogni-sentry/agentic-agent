package explicit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
)

func (p *Proxy) UploadADRBatch(ctx context.Context, metadata protocol.ADRBatchMetadata, archivePath string) (protocol.ADRBatchReceipt, error) {
	var receipt protocol.ADRBatchReceipt
	file, err := os.Open(archivePath)
	if err != nil {
		return receipt, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return receipt, err
	}
	if info.Size() != metadata.CompressedBytes {
		return receipt, fmt.Errorf("ADR compressed size mismatch: file=%d metadata=%d", info.Size(), metadata.CompressedBytes)
	}
	path := protocol.PathADRBatchUpload
	if metadata.Collector != "" && !strings.EqualFold(metadata.Collector, "adr") {
		path = protocol.PathRuntimeBatchUpload
	}
	request, err := p.skillScanRequest(ctx, http.MethodPost, path, metadata.TerminalID, file)
	if err != nil {
		return receipt, err
	}
	request.ContentLength = metadata.CompressedBytes
	request.Header.Set("Content-Type", "application/zstd")
	request.Header.Set("Content-Encoding", "zstd")
	request.Header.Set(protocol.HeaderADRBatchID, metadata.BatchID)
	request.Header.Set(protocol.HeaderADREventCount, strconv.Itoa(metadata.EventCount))
	request.Header.Set(protocol.HeaderADRUncompressedBytes, strconv.FormatInt(metadata.UncompressedBytes, 10))
	request.Header.Set(protocol.HeaderADRStartedAt, metadata.StartedAt.UTC().Format(time.RFC3339Nano))
	request.Header.Set(protocol.HeaderADREndedAt, metadata.EndedAt.UTC().Format(time.RFC3339Nano))
	request.Header.Set(protocol.HeaderADRSHA256, metadata.SHA256)
	request.Header.Set(protocol.HeaderADRHost, metadata.Host)
	setIfNotEmpty(request.Header, protocol.HeaderRuntimeCollector, metadata.Collector)
	setIfNotEmpty(request.Header, protocol.HeaderRuntimePlatform, metadata.Platform)
	setIfNotEmpty(request.Header, protocol.HeaderRuntimeVersion, metadata.CollectorVersion)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return receipt, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return receipt, gatewayResponseError(response)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}
