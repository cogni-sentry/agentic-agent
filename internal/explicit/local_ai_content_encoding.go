package explicit

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

type aiContentDecodeFailureKind string

const (
	aiDecodeUnsupported aiContentDecodeFailureKind = "unsupported"
	aiDecodeLimit       aiContentDecodeFailureKind = "limit"
	aiDecodeIncomplete  aiContentDecodeFailureKind = "incomplete"
	aiDecodeFailed      aiContentDecodeFailureKind = "failed"
)

type aiContentDecodeError struct {
	kind     aiContentDecodeFailureKind
	encoding string
	cause    error
}

func (failure *aiContentDecodeError) Error() string {
	if failure.encoding != "" {
		return fmt.Sprintf(
			"decode AI content encoding %q (%s): %v",
			failure.encoding, failure.kind, failure.cause,
		)
	}
	return fmt.Sprintf("decode AI content (%s): %v", failure.kind, failure.cause)
}

func (failure *aiContentDecodeError) Unwrap() error {
	return failure.cause
}

func newAIContentDecodeError(
	kind aiContentDecodeFailureKind,
	encoding string,
	cause error,
) error {
	return &aiContentDecodeError{
		kind: kind, encoding: encoding, cause: cause,
	}
}

func aiContentReadFailureKind(err error) aiContentDecodeFailureKind {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return aiDecodeIncomplete
	}
	return aiDecodeFailed
}

func aiContentEncodingReader(
	raw []byte,
	encoding string,
) (io.Reader, func() error, error) {
	switch encoding {
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, nil, newAIContentDecodeError(
				aiContentReadFailureKind(err), encoding, err,
			)
		}
		return reader, reader.Close, nil
	case "deflate":
		reader, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			return reader, reader.Close, nil
		}
		rawReader := flate.NewReader(bytes.NewReader(raw))
		return rawReader, func() error {
			rawReader.Close()
			return nil
		}, nil
	case "zstd":
		reader, err := zstd.NewReader(
			bytes.NewReader(raw),
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(64<<20),
		)
		if err != nil {
			return nil, nil, newAIContentDecodeError(
				aiContentReadFailureKind(err), encoding, err,
			)
		}
		return reader, func() error {
			reader.Close()
			return nil
		}, nil
	default:
		return nil, nil, newAIContentDecodeError(
			aiDecodeUnsupported,
			encoding,
			fmt.Errorf("unsupported Content-Encoding"),
		)
	}
}

// decodeAIContentBody applies all Content-Encoding layers in reverse order.
// Classification, complete capture and deterministic rule checks must share
// this decoder so a body cannot be classified successfully but then fail the
// local coverage check because a second decoder has a narrower format list.
func decodeAIContentBody(
	raw []byte,
	contentEncoding string,
	limit int64,
) ([]byte, bool, error) {
	decoded := raw
	truncated := false
	if len(raw) == 0 {
		return decoded, false, nil
	}
	if limit <= 0 {
		return nil, false, newAIContentDecodeError(
			aiDecodeLimit, "", fmt.Errorf("decoded body limit must be positive"),
		)
	}
	encodings := strings.Split(
		strings.ToLower(strings.TrimSpace(contentEncoding)), ",",
	)
	for index := len(encodings) - 1; index >= 0; index-- {
		encoding := strings.TrimSpace(encodings[index])
		if encoding == "" || encoding == "identity" {
			continue
		}
		reader, closeReader, err := aiContentEncodingReader(decoded, encoding)
		if err != nil {
			return nil, false, err
		}
		next, readErr := io.ReadAll(io.LimitReader(reader, limit+1))
		closeErr := closeReader()
		if readErr != nil {
			return nil, false, newAIContentDecodeError(
				aiContentReadFailureKind(readErr), encoding, readErr,
			)
		}
		if closeErr != nil {
			return nil, false, newAIContentDecodeError(
				aiDecodeFailed, encoding, closeErr,
			)
		}
		if int64(len(next)) > limit {
			decoded = next[:limit]
			truncated = true
			// A truncated inner layer cannot feed another outer decoder. Its
			// bounded prefix remains useful for classification only.
			break
		}
		decoded = next
	}
	return decoded, truncated, nil
}

func decodeLocalAIReportBody(
	body []byte,
	headers map[string][]string,
) ([]byte, error) {
	return decodeLocalAIReportBodyWithLimit(
		body, headers, localAIReportInlineLimit,
	)
}

func decodeLocalAIReportBodyWithLimit(
	body []byte,
	headers map[string][]string,
	limit int64,
) ([]byte, error) {
	encoding := headerValueFold(headers, "Content-Encoding")
	decoded, truncated, err := decodeAIContentBody(
		body, encoding, limit,
	)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, newAIContentDecodeError(
			aiDecodeLimit,
			strings.TrimSpace(encoding),
			fmt.Errorf("decoded body exceeds %d bytes", limit),
		)
	}
	return decoded, nil
}

func decodeCapturedAIResponse(
	raw []byte,
	contentEncoding string,
) ([]byte, bool, bool) {
	return decodeCapturedAIResponseWithLimit(
		raw, contentEncoding, localMITMResponseDecodeBytes,
	)
}

// decodeCapturedAIResponseWithLimit decodes an already received body copy.
// Classification uses the small prefix limit, while complete capture and
// analysis may use the larger bounded limit once a request is known to be AI.
func decodeCapturedAIResponseWithLimit(
	raw []byte,
	contentEncoding string,
	limit int64,
) ([]byte, bool, bool) {
	decoded, truncated, err := decodeAIContentBody(
		raw, contentEncoding, limit,
	)
	if err != nil {
		return nil, false, false
	}
	return decoded, truncated, len(decoded) > 0
}

func localAIDecodeFailureReason(direction string, err error) string {
	prefix := strings.TrimSpace(direction) + "_decode"
	if prefix == "_decode" {
		prefix = "content_decode"
	}
	var failure *aiContentDecodeError
	if !errors.As(err, &failure) {
		return prefix + "_unavailable"
	}
	switch failure.kind {
	case aiDecodeUnsupported:
		return prefix + "_encoding_unsupported"
	case aiDecodeLimit:
		return prefix + "_limit_exceeded"
	case aiDecodeIncomplete:
		return prefix + "_incomplete"
	default:
		return prefix + "_failed"
	}
}
