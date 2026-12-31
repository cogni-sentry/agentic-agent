package explicit

import (
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"

	"agentic-agent/internal/aicapture"
)

func (p *Proxy) localAICaptureStore() (*aicapture.Store, error) {
	if p == nil {
		return nil, fmt.Errorf("proxy is unavailable")
	}
	p.aiCaptureStoreMu.Lock()
	defer p.aiCaptureStoreMu.Unlock()
	if p.aiCaptureStore != nil {
		return p.aiCaptureStore, nil
	}
	directory := ""
	if p.config.Telemetry != nil {
		storagePath := strings.TrimSpace(p.config.Telemetry.StoragePath())
		if storagePath != "" && !strings.HasPrefix(storagePath, ":") &&
			!strings.HasPrefix(strings.ToLower(storagePath), "file::memory:") {
			directory = filepath.Join(filepath.Dir(storagePath), "ai-captures")
		}
	}
	if directory == "" {
		directory = filepath.Join(os.TempDir(), "agenticguard-ai-captures")
	}
	store, err := aicapture.New(directory)
	if err != nil {
		return nil, err
	}
	p.aiCaptureStore = store
	return store, nil
}

func (p *Proxy) writeLocalAICapture(
	captureID string,
	source io.Reader,
) (aicapture.Capture, error) {
	store, err := p.localAICaptureStore()
	if err != nil {
		return aicapture.Capture{}, err
	}
	return store.Write(captureID, source)
}

// PruneAICaptureStorage applies the capture directory's time and capacity
// policy. Guard calls it on its periodic maintenance path so an offline
// management platform cannot let pending captures grow without bound.
func (p *Proxy) PruneAICaptureStorage() (aicapture.PruneResult, error) {
	store, err := p.localAICaptureStore()
	if err != nil {
		return aicapture.PruneResult{}, err
	}
	return store.PruneNow(), nil
}

func openLocalAICapture(capture aicapture.Capture) (*os.File, error) {
	return os.Open(capture.Path)
}

type removingFileReadCloser struct {
	file *os.File
	path string
	once sync.Once
}

// captureCompleteRequestBody stores a complete decoded request while keeping
// the original encoded bytes available to the upstream transport. A failed
// capture still restores a readable raw stream so auditing never breaks the
// business request.
func (p *Proxy) captureCompleteRequestBody(
	body io.ReadCloser,
	captureID, contentEncoding string,
) (io.ReadCloser, aicapture.Capture, bool, error) {
	store, err := p.localAICaptureStore()
	if err != nil {
		return body, aicapture.Capture{}, false, err
	}
	stage, err := store.Stage()
	if err != nil {
		return body, aicapture.Capture{}, false, err
	}
	stagePath := stage.Name()
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.Remove(stagePath)
		}
	}()
	_, copyErr := io.Copy(stage, body)
	_ = body.Close()
	if closeErr := stage.Close(); copyErr == nil {
		copyErr = closeErr
	}
	deliveryFile, openErr := os.Open(stagePath)
	if openErr != nil {
		return http.NoBody, aicapture.Capture{}, false, fmt.Errorf(
			"reopen complete AI request: %w", openErr,
		)
	}
	restored := &removingFileReadCloser{file: deliveryFile, path: stagePath}
	cleanupStage = false
	if copyErr != nil {
		return restored, aicapture.Capture{}, false, copyErr
	}
	capture, _, captureErr := p.publishLocalAICaptureStream(
		captureID, stagePath, contentEncoding,
	)
	if captureErr != nil {
		return restored, aicapture.Capture{}, false, captureErr
	}
	return restored, capture, true, nil
}

func (reader *removingFileReadCloser) Read(buffer []byte) (int, error) {
	return reader.file.Read(buffer)
}

func (reader *removingFileReadCloser) Close() error {
	closeErr := reader.file.Close()
	reader.once.Do(func() { _ = os.Remove(reader.path) })
	return closeErr
}

// captureCompleteResponseBeforeDelivery stores a response in full before it
// is returned to the AI client. It is used only when an inline decision needs
// the complete content; ordinary traffic stays on the streaming path.
func (p *Proxy) captureCompleteResponseBeforeDelivery(
	response *http.Response,
	captureID, contentEncoding string,
	previewLimit int,
) (previewBody []byte, capture aicapture.Capture, complete bool, captureErr error) {
	store, err := p.localAICaptureStore()
	if err != nil {
		return nil, aicapture.Capture{}, false, err
	}
	stage, err := store.Stage()
	if err != nil {
		return nil, aicapture.Capture{}, false, err
	}
	stagePath := stage.Name()
	defer func() {
		// Once reopened for delivery, removingFileReadCloser owns cleanup.
		_ = os.Remove(stagePath)
	}()
	rawPreview := make([]byte, 0, minInt64(localMITMResponseSampleBytes, 64<<10))
	_, copyErr := io.Copy(io.MultiWriter(stage, &boundedCapturePreview{
		buffer: &rawPreview, limit: previewLimit,
	}), response.Body)
	_ = response.Body.Close()
	if closeErr := stage.Close(); copyErr == nil {
		copyErr = closeErr
	}
	deliveryFile, openErr := os.Open(stagePath)
	if openErr != nil {
		return nil, aicapture.Capture{}, false, fmt.Errorf("reopen complete AI response: %w", openErr)
	}
	response.Body = &removingFileReadCloser{file: deliveryFile, path: stagePath}
	if copyErr != nil {
		return nil, aicapture.Capture{}, false, copyErr
	}
	capture, previewBody, captureErr = p.publishLocalAICaptureStream(
		captureID, stagePath, contentEncoding,
	)
	if captureErr != nil {
		return nil, aicapture.Capture{}, false, captureErr
	}
	return previewBody, capture, true, nil
}

type boundedCapturePreview struct {
	buffer *[]byte
	limit  int
}

func (writer *boundedCapturePreview) Write(data []byte) (int, error) {
	if remaining := writer.limit - len(*writer.buffer); remaining > 0 {
		if len(data) > remaining {
			*writer.buffer = append(*writer.buffer, data[:remaining]...)
		} else {
			*writer.buffer = append(*writer.buffer, data...)
		}
	}
	return len(data), nil
}

// publishLocalAICaptureStream decodes a fully received raw response into the
// immutable capture store. Every encoder is drained to EOF, so a truncated
// compressed stream cannot publish content.
func (p *Proxy) publishLocalAICaptureStream(
	captureID string,
	rawPath string,
	contentEncoding string,
) (aicapture.Capture, []byte, error) {
	store, err := p.localAICaptureStore()
	if err != nil {
		return aicapture.Capture{}, nil, err
	}
	currentPath := rawPath
	generated := make([]string, 0, 2)
	defer func() {
		for _, path := range generated {
			_ = os.Remove(path)
		}
	}()
	encodings := strings.Split(strings.ToLower(strings.TrimSpace(contentEncoding)), ",")
	for index := len(encodings) - 1; index >= 0; index-- {
		encoding := strings.TrimSpace(encodings[index])
		if encoding == "" || encoding == "identity" {
			continue
		}
		next, err := store.Stage()
		if err != nil {
			return aicapture.Capture{}, nil, err
		}
		nextPath := next.Name()
		generated = append(generated, nextPath)
		limit := aiCaptureDecodeLimit(currentPath)
		decodeErr := decodeAICaptureFile(currentPath, encoding, next, limit)
		closeErr := next.Close()
		if decodeErr != nil {
			return aicapture.Capture{}, nil, decodeErr
		}
		if closeErr != nil {
			return aicapture.Capture{}, nil, closeErr
		}
		currentPath = nextPath
	}
	file, err := os.Open(currentPath)
	if err != nil {
		return aicapture.Capture{}, nil, err
	}
	capture, writeErr := store.Write(captureID, file)
	_ = file.Close()
	if writeErr != nil {
		return aicapture.Capture{}, nil, writeErr
	}
	published, err := store.Open(captureID)
	if err != nil {
		return aicapture.Capture{}, nil, err
	}
	defer published.Close()
	// A compressed body that is tiny on the wire can expand to several MiB.
	// Keep that bounded decoded copy available to local structure analysis,
	// persistence and reporting. Uncompressed bodies already have a verified
	// capture file; only return a bounded preview so concurrent responses do
	// not each allocate up to 8 MiB merely because an encoding header was not
	// present.
	readLimit := int64(localMITMResponseSampleBytes)
	if !plainLocalMITMContentEncoding(contentEncoding) &&
		capture.Bytes <= localMITMRequestCaptureBytes {
		readLimit = capture.Bytes
	}
	preview, _ := io.ReadAll(io.LimitReader(published, readLimit))
	return capture, preview, nil
}

func aiCaptureDecodeLimit(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= 0 {
		return localMITMRequestCaptureBytes
	}
	// Bound both output size and expansion ratio. The floor avoids rejecting
	// ordinary small JSON bodies with highly repetitive fields; the absolute
	// ceiling keeps every layer within the complete-capture inspection budget.
	ratioLimit := info.Size() * 256
	if ratioLimit < 8<<20 {
		ratioLimit = 8 << 20
	}
	const maxDecodedCaptureBytes int64 = 16 << 20
	if ratioLimit < maxDecodedCaptureBytes {
		return ratioLimit
	}
	return maxDecodedCaptureBytes
}

type aiCaptureHardLimitWriter struct {
	destination io.Writer
	remaining   int64
}

func (writer *aiCaptureHardLimitWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > writer.remaining {
		return 0, newAIContentDecodeError(
			aiDecodeLimit,
			"",
			fmt.Errorf("decoded AI capture exceeds the configured output limit"),
		)
	}
	written, err := writer.destination.Write(data)
	writer.remaining -= int64(written)
	return written, err
}

func decodeAICaptureFile(
	path,
	encoding string,
	destination io.Writer,
	limit int64,
) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	var reader io.Reader
	var closer io.Closer
	switch encoding {
	case "gzip", "x-gzip":
		decoded, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("decode gzip AI capture: %w", err)
		}
		reader, closer = decoded, decoded
	case "zlib":
		decoded, err := zlib.NewReader(file)
		if err != nil {
			return fmt.Errorf("decode zlib AI capture: %w", err)
		}
		reader, closer = decoded, decoded
	case "deflate":
		decoded, err := zlib.NewReader(file)
		if err != nil {
			if _, seekErr := file.Seek(0, io.SeekStart); seekErr != nil {
				return fmt.Errorf("decode deflate AI capture: %w", err)
			}
			reader = flate.NewReader(file)
			break
		}
		reader, closer = decoded, decoded
	case "zstd":
		decoded, err := zstd.NewReader(
			file,
			zstd.WithDecoderMaxMemory(64<<20),
			zstd.WithDecoderConcurrency(1),
		)
		if err != nil {
			return fmt.Errorf("decode zstd AI capture: %w", err)
		}
		reader, closer = decoded, decoded.IOReadCloser()
	default:
		return fmt.Errorf("unsupported AI capture encoding %q", encoding)
	}
	if closer != nil {
		defer closer.Close()
	}
	limited := &aiCaptureHardLimitWriter{
		destination: destination,
		remaining:   limit,
	}
	if _, err := io.Copy(limited, reader); err != nil {
		var decodeErr *aiContentDecodeError
		if errors.As(err, &decodeErr) {
			return newAIContentDecodeError(
				aiDecodeLimit,
				encoding,
				decodeErr.cause,
			)
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("AI capture compression ended before EOF: %w", err)
		}
		return fmt.Errorf("decode %s AI capture: %w", encoding, err)
	}
	return nil
}
