package aimatch

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type normalizedContentFile struct {
	path             string
	units            []normalizedContentUnit
	metadata         map[string]string
	incompleteReason string
}

type normalizedContentUnit struct {
	id         string
	kind       UnitKind
	role       string
	sourceKey  string
	path       string
	start, end int64
}

func (file *normalizedContentFile) close() {
	if file != nil && file.path != "" {
		_ = os.Remove(file.path)
	}
}

func fileStartsJSON(path string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	if bom, err := reader.Peek(3); err == nil && bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = reader.Discard(3)
	}
	for {
		character, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		switch character {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[', '"':
			return true, nil
		default:
			return false, nil
		}
	}
}

type jsonContentStream struct {
	reader       *bufio.Reader
	pending      byte
	hasPending   bool
	output       *os.File
	writer       *bufio.Writer
	outputOffset int64
	units        []normalizedContentUnit
	metadata     map[string]string
	stack        []jsonContentFrame
}

type jsonContentFrame struct {
	kind       byte
	phase      int
	pendingKey string
	path       string
	nextIndex  int
	include    bool
	kindHint   UnitKind
	role       string
}

func normalizeJSONContent(path string) (*normalizedContentFile, error) {
	source, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	output, err := os.CreateTemp(filepath.Dir(path), ".ai-normalized-*.tmp")
	if err != nil {
		return nil, err
	}
	normalized := &normalizedContentFile{path: output.Name()}
	cleanup := true
	defer func() {
		_ = output.Close()
		if cleanup {
			_ = os.Remove(output.Name())
		}
	}()
	_ = output.Chmod(0o600)
	stream := &jsonContentStream{
		reader: bufio.NewReaderSize(source, 64*1024), output: output,
		writer: bufio.NewWriterSize(output, 64*1024),
	}
	if err := stream.parse(); err != nil {
		return nil, err
	}
	if err := stream.writer.Flush(); err != nil {
		return nil, err
	}
	if err := output.Sync(); err != nil {
		return nil, err
	}
	stream.applyMetadataRoles()
	normalized.units = append(normalized.units, stream.units...)
	normalized.metadata = stream.metadata
	cleanup = false
	return normalized, nil
}

func (stream *jsonContentStream) applyMetadataRoles() {
	if stream == nil || len(stream.metadata) == 0 {
		return
	}
	for index := range stream.units {
		if strings.TrimSpace(stream.units[index].role) != "" {
			continue
		}
		stream.units[index].role = metadataRoleForPath(
			stream.units[index].path, stream.metadata,
		)
	}
}

func metadataRoleForPath(path string, metadata map[string]string) string {
	current := path
	for {
		separator := strings.LastIndex(current, ".")
		if separator <= 0 {
			return ""
		}
		current = current[:separator]
		if role := strings.TrimSpace(metadata[current+".role"]); role != "" {
			return strings.ToLower(role)
		}
		if current == "$" {
			return ""
		}
	}
}

func (stream *jsonContentStream) parse() error {
	if bom, err := stream.reader.Peek(3); err == nil &&
		bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = stream.reader.Discard(3)
	}
	first, err := stream.nextNonSpace()
	if err != nil {
		return err
	}
	switch first {
	case '{', '[':
		stream.push(first, false, UnitText, "", "$")
	case '"':
		unit, err := stream.readContentString(
			"", UnitText, "", "content", "$",
		)
		if err != nil {
			return err
		}
		_ = unit
	default:
		return fmt.Errorf("unsupported root JSON value %q", first)
	}
	for len(stream.stack) > 0 {
		frame := &stream.stack[len(stream.stack)-1]
		character, err := stream.nextNonSpace()
		if err != nil {
			return err
		}
		switch frame.kind {
		case '{':
			if err := stream.parseObjectToken(frame, character); err != nil {
				return err
			}
		case '[':
			if err := stream.parseArrayToken(frame, character); err != nil {
				return err
			}
		}
	}
	if _, err := stream.nextNonSpace(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected data after root JSON value")
		}
		return err
	}
	return nil
}

func (stream *jsonContentStream) parseObjectToken(frame *jsonContentFrame, character byte) error {
	switch frame.phase {
	case 0:
		if character == '}' {
			stream.popFrame()
			return nil
		}
		if character != '"' {
			return fmt.Errorf("expected JSON object key, got %q", character)
		}
		key, err := stream.readKey()
		if err != nil {
			return err
		}
		frame.pendingKey = strings.ToLower(strings.TrimSpace(key))
		frame.phase = 1
	case 1:
		if character != ':' {
			return errors.New("expected colon after JSON object key")
		}
		frame.phase = 2
	case 2:
		return stream.parseValue(frame, character)
	case 3:
		if character == ',' {
			frame.phase = 4
			frame.pendingKey = ""
			return nil
		}
		if character == '}' {
			stream.popFrame()
			return nil
		}
		return fmt.Errorf("expected comma or object end, got %q", character)
	case 4:
		if character != '"' {
			return fmt.Errorf("expected JSON object key after comma, got %q", character)
		}
		key, err := stream.readKey()
		if err != nil {
			return err
		}
		frame.pendingKey = strings.ToLower(strings.TrimSpace(key))
		frame.phase = 1
	}
	return nil
}

func (stream *jsonContentStream) parseArrayToken(frame *jsonContentFrame, character byte) error {
	switch frame.phase {
	case 0:
		if character == ']' {
			stream.popFrame()
			return nil
		}
		return stream.parseValue(frame, character)
	case 1:
		if character == ',' {
			frame.phase = 4
			return nil
		}
		if character == ']' {
			stream.popFrame()
			return nil
		}
		return fmt.Errorf("expected comma or array end, got %q", character)
	case 4:
		return stream.parseValue(frame, character)
	}
	return nil
}

func (stream *jsonContentStream) parseValue(frame *jsonContentFrame, character byte) error {
	key := frame.pendingKey
	valuePath := jsonObjectChildPath(frame.path, key)
	sourceKey := key
	if frame.kind == '[' {
		index := frame.nextIndex
		frame.nextIndex++
		key = ""
		sourceKey = "content"
		valuePath = jsonArrayChildPath(frame.path, index)
	}
	include := frame.include || contentField(key)
	if protocolStructuralField(key) && frame.kindHint != UnitToolArguments {
		include = false
	}
	kind := frame.kindHint
	if kind == "" || kind == UnitText {
		kind = contentKind(key)
	}
	switch character {
	case '{', '[':
		stream.push(character, include, kind, frame.role, valuePath)
		return nil
	case '"':
		if include || contentField(key) {
			if _, err := stream.readContentString(
				key, kind, frame.role, sourceKey, valuePath,
			); err != nil {
				return err
			}
		} else if metadataField(key) {
			if err := stream.readMetadataString(valuePath); err != nil {
				return err
			}
		} else if err := stream.decodeString(func([]byte) error { return nil }); err != nil {
			return err
		}
		stream.markValueComplete()
		return nil
	default:
		stream.setPending(character)
		token, err := stream.readPrimitive()
		if err != nil {
			return err
		}
		if metadataField(key) && !include {
			if stream.metadata == nil {
				stream.metadata = make(map[string]string)
			}
			stream.metadata[valuePath] = token
		}
		stream.markValueComplete()
		return nil
	}
}

func (stream *jsonContentStream) push(
	kind byte,
	include bool,
	hint UnitKind,
	role string,
	path string,
) {
	stream.stack = append(stream.stack, jsonContentFrame{
		kind: kind, include: include, kindHint: hint, role: role,
		path: path,
	})
}

func (stream *jsonContentStream) popFrame() {
	stream.stack = stream.stack[:len(stream.stack)-1]
	stream.markValueComplete()
}

func (stream *jsonContentStream) markValueComplete() {
	if len(stream.stack) == 0 {
		return
	}
	frame := &stream.stack[len(stream.stack)-1]
	if frame.kind == '{' {
		frame.phase = 3
	} else {
		frame.phase = 1
	}
}

func contentField(key string) bool {
	switch key {
	case "content", "text", "delta", "arguments", "partial_json",
		"input_json", "input", "output", "result", "prompt", "query",
		"question", "reasoning", "reasoning_content", "reasoning_text":
		return true
	default:
		return false
	}
}

func contentKind(key string) UnitKind {
	switch key {
	case "arguments", "input_json", "partial_json":
		return UnitToolArguments
	case "reasoning", "reasoning_content", "reasoning_text":
		return UnitReasoning
	default:
		return UnitText
	}
}

func protocolStructuralField(key string) bool {
	switch key {
	case "type", "role", "model", "id", "item_id", "call_id", "name",
		"status", "finish_reason", "index", "output_index", "content_index",
		"object", "created", "sequence_number":
		return true
	default:
		return false
	}
}

func metadataField(key string) bool {
	switch key {
	case "type", "role", "status", "finish_reason", "index", "output_index",
		"content_index", "item_id", "call_id", "id", "response_id", "event":
		return true
	default:
		return false
	}
}

func jsonObjectChildPath(parent, key string) string {
	if parent == "" || parent == "$" {
		return "$." + key
	}
	return parent + "." + key
}

func jsonArrayChildPath(parent string, index int) string {
	return fmt.Sprintf("%s[%d]", parent, index)
}

func (stream *jsonContentStream) readKey() (string, error) {
	var builder strings.Builder
	if err := stream.decodeString(func(value []byte) error {
		if builder.Len()+len(value) > 4096 {
			return errors.New("JSON key exceeds 4 KiB")
		}
		_, _ = builder.Write(value)
		return nil
	}); err != nil {
		return "", err
	}
	return builder.String(), nil
}

func (stream *jsonContentStream) readContentString(
	key string,
	kind UnitKind,
	role string,
	sourceKey string,
	path string,
) (normalizedContentUnit, error) {
	start := stream.outputOffset
	if err := stream.decodeString(func(value []byte) error {
		written, err := stream.writer.Write(value)
		if err != nil {
			return err
		}
		if written != len(value) {
			return io.ErrShortWrite
		}
		stream.outputOffset += int64(written)
		return nil
	}); err != nil {
		_ = stream.writer.Flush()
		_ = stream.output.Truncate(start)
		stream.outputOffset = start
		return normalizedContentUnit{}, err
	}
	if stream.outputOffset == start {
		return normalizedContentUnit{}, nil
	}
	unit := normalizedContentUnit{
		id:   fmt.Sprintf("streamed-unit-%d", len(stream.units)+1),
		kind: kind, role: role, sourceKey: sourceKey, path: path,
		start: start, end: stream.outputOffset,
	}
	stream.units = append(stream.units, unit)
	return unit, nil
}

func (stream *jsonContentStream) readMetadataString(path string) error {
	const maxMetadataBytes = 512
	var builder strings.Builder
	truncated := false
	err := stream.decodeString(func(value []byte) error {
		if builder.Len()+len(value) > maxMetadataBytes {
			truncated = true
			return nil
		}
		_, _ = builder.Write(value)
		return nil
	})
	if err != nil {
		return err
	}
	if !truncated {
		if stream.metadata == nil {
			stream.metadata = make(map[string]string)
		}
		stream.metadata[path] = builder.String()
	}
	return nil
}

func (stream *jsonContentStream) decodeString(write func([]byte) error) error {
	for {
		character, err := stream.readByte()
		if err != nil {
			return err
		}
		if character == '"' {
			return nil
		}
		if character < 0x20 {
			return errors.New("unescaped control character in JSON string")
		}
		if character != '\\' {
			if character >= utf8.RuneSelf {
				sequence := [4]byte{character}
				size := utf8SequenceSize(character)
				if size == 0 {
					return errors.New("invalid UTF-8 in JSON string")
				}
				for index := 1; index < size; index++ {
					continuation, err := stream.readByte()
					if err != nil {
						return err
					}
					sequence[index] = continuation
				}
				if !utf8.Valid(sequence[:size]) {
					return errors.New("invalid UTF-8 in JSON string")
				}
				if err := write(sequence[:size]); err != nil {
					return err
				}
				continue
			}
			if err := write([]byte{character}); err != nil {
				return err
			}
			continue
		}
		escaped, err := stream.readByte()
		if err != nil {
			return err
		}
		switch escaped {
		case '"', '\\', '/':
			if err := write([]byte{escaped}); err != nil {
				return err
			}
		case 'b':
			if err := write([]byte{'\b'}); err != nil {
				return err
			}
		case 'f':
			if err := write([]byte{'\f'}); err != nil {
				return err
			}
		case 'n':
			if err := write([]byte{'\n'}); err != nil {
				return err
			}
		case 'r':
			if err := write([]byte{'\r'}); err != nil {
				return err
			}
		case 't':
			if err := write([]byte{'\t'}); err != nil {
				return err
			}
		case 'u':
			value, err := stream.readUnicodeEscape()
			if err != nil {
				return err
			}
			buffer := make([]byte, utf8.RuneLen(value))
			utf8.EncodeRune(buffer, value)
			if err := write(buffer); err != nil {
				return err
			}
		default:
			return fmt.Errorf("invalid JSON escape %q", escaped)
		}
	}
}

func utf8SequenceSize(lead byte) int {
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		return 2
	case lead >= 0xe0 && lead <= 0xef:
		return 3
	case lead >= 0xf0 && lead <= 0xf4:
		return 4
	default:
		return 0
	}
}

func (stream *jsonContentStream) readUnicodeEscape() (rune, error) {
	first, err := stream.readHex4()
	if err != nil {
		return 0, err
	}
	value := rune(first)
	if value >= 0xd800 && value <= 0xdbff {
		slash, err := stream.readByte()
		if err != nil || slash != '\\' {
			return 0, errors.New("JSON high surrogate has no low surrogate")
		}
		letter, err := stream.readByte()
		if err != nil || letter != 'u' {
			return 0, errors.New("JSON high surrogate has no low surrogate")
		}
		second, err := stream.readHex4()
		if err != nil {
			return 0, err
		}
		low := rune(second)
		if low < 0xdc00 || low > 0xdfff {
			return 0, errors.New("JSON low surrogate is invalid")
		}
		return utf16.DecodeRune(value, low), nil
	}
	if value >= 0xdc00 && value <= 0xdfff {
		return 0, errors.New("JSON low surrogate has no high surrogate")
	}
	return value, nil
}

func (stream *jsonContentStream) readHex4() (uint16, error) {
	buffer := make([]byte, 4)
	for index := range buffer {
		value, err := stream.readByte()
		if err != nil {
			return 0, err
		}
		buffer[index] = value
	}
	decoded, err := hex.DecodeString(string(buffer))
	if err != nil || len(decoded) != 2 {
		return 0, errors.New("invalid JSON unicode escape")
	}
	parsed, err := strconv.ParseUint(string(buffer), 16, 16)
	if err != nil {
		return 0, err
	}
	return uint16(parsed), nil
}

func (stream *jsonContentStream) readPrimitive() (string, error) {
	const maxPrimitiveBytes = 128
	var builder strings.Builder
	truncated := false
	for {
		character, err := stream.readByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", err
		}
		if isJSONDelimiter(character) {
			stream.setPending(character)
			break
		}
		if builder.Len() < maxPrimitiveBytes {
			_ = builder.WriteByte(character)
		} else {
			truncated = true
		}
	}
	token := builder.String()
	if truncated || !validJSONPrimitive(token) {
		if token == "" {
			return "", errors.New("empty JSON value")
		}
		return "", fmt.Errorf("invalid JSON primitive %q", token)
	}
	return token, nil
}

func validJSONPrimitive(value string) bool {
	switch value {
	case "true", "false", "null":
		return true
	}
	if value == "" {
		return false
	}
	index := 0
	if value[index] == '-' {
		index++
		if index == len(value) {
			return false
		}
	}
	if value[index] == '0' {
		index++
		if index < len(value) && value[index] >= '0' && value[index] <= '9' {
			return false
		}
	} else {
		if value[index] < '1' || value[index] > '9' {
			return false
		}
		for index < len(value) && value[index] >= '0' && value[index] <= '9' {
			index++
		}
	}
	if index < len(value) && value[index] == '.' {
		index++
		start := index
		for index < len(value) && value[index] >= '0' && value[index] <= '9' {
			index++
		}
		if index == start {
			return false
		}
	}
	if index < len(value) && (value[index] == 'e' || value[index] == 'E') {
		index++
		if index < len(value) && (value[index] == '+' || value[index] == '-') {
			index++
		}
		start := index
		for index < len(value) && value[index] >= '0' && value[index] <= '9' {
			index++
		}
		if index == start {
			return false
		}
	}
	return index == len(value)
}

func isJSONDelimiter(character byte) bool {
	switch character {
	case ' ', '\t', '\r', '\n', ',', ']', '}':
		return true
	default:
		return false
	}
}

func (stream *jsonContentStream) nextNonSpace() (byte, error) {
	for {
		character, err := stream.readByte()
		if err != nil {
			return 0, err
		}
		switch character {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return character, nil
		}
	}
}

func (stream *jsonContentStream) readByte() (byte, error) {
	if stream.hasPending {
		stream.hasPending = false
		return stream.pending, nil
	}
	return stream.reader.ReadByte()
}

func (stream *jsonContentStream) setPending(character byte) {
	stream.pending = character
	stream.hasPending = true
}
