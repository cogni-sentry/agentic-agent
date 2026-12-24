package aimatch

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type sseLineKind int

const (
	sseLineOther sseLineKind = iota
	sseLineData
	sseLineEvent
	sseLineMetadata
	sseLineComment
	sseLineBoundary
)

type sseSegment struct {
	offset int64
	length int64
}

type sseAccumulator struct {
	kind     UnitKind
	id       string
	path     string
	segments []sseSegment
	size     int64
}

type sseAccumulation struct {
	spool       *os.File
	spoolOffset int64
	order       []string
	units       map[string]*sseAccumulator
}

func newSSEAccumulation(directory string) (*sseAccumulation, error) {
	spool, err := os.CreateTemp(directory, ".ai-sse-spool-*.tmp")
	if err != nil {
		return nil, err
	}
	_ = spool.Chmod(0o600)
	return &sseAccumulation{
		spool: spool, units: make(map[string]*sseAccumulator),
	}, nil
}

func (accumulation *sseAccumulation) close() {
	if accumulation == nil || accumulation.spool == nil {
		return
	}
	name := accumulation.spool.Name()
	_ = accumulation.spool.Close()
	_ = os.Remove(name)
}

func fileStartsSSE(path string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	first := true
	for {
		kind, _, readErr := copySSELine(reader, io.Discard, first)
		first = false
		switch kind {
		case sseLineData, sseLineEvent:
			return true, nil
		case sseLineComment, sseLineBoundary, sseLineMetadata:
			// SSE streams may begin with a BOM, comments, heartbeats, or
			// metadata before the first data/event field.
		default:
			return false, nil
		}
		if errors.Is(readErr, io.EOF) {
			return false, nil
		}
		if readErr != nil {
			return false, readErr
		}
	}
}

func normalizeSSEContent(path string) (*normalizedContentFile, error) {
	source, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	eventFile, err := os.CreateTemp(filepath.Dir(path), ".ai-sse-event-*.tmp")
	if err != nil {
		return nil, err
	}
	eventPath := eventFile.Name()
	defer func() {
		_ = eventFile.Close()
		_ = os.Remove(eventPath)
	}()
	_ = eventFile.Chmod(0o600)
	accumulation, err := newSSEAccumulation(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer accumulation.close()

	reader := bufio.NewReaderSize(source, 64*1024)
	eventName := ""
	hasEventData := false
	firstLine := true
	completionSeen := false
	failureReason := ""
	invalidReason := ""

	resetEvent := func() {
		_ = eventFile.Truncate(0)
		_, _ = eventFile.Seek(0, io.SeekStart)
		eventName = ""
		hasEventData = false
	}
	flushEvent := func() error {
		if !hasEventData {
			resetEvent()
			return nil
		}
		info, statErr := eventFile.Stat()
		if statErr != nil {
			return statErr
		}
		if info.Size() <= 64 {
			raw, readErr := readFilePrefix(eventFile, 64)
			if readErr != nil {
				return readErr
			}
			if strings.TrimSpace(string(raw)) == "[DONE]" {
				completionSeen = true
				resetEvent()
				return nil
			}
			if strings.TrimSpace(string(raw)) == "" {
				resetEvent()
				return nil
			}
		}
		completedBeforeEvent := completionSeen
		normalized, normalizeErr := normalizeJSONContent(eventPath)
		if normalizeErr != nil {
			invalidReason = "sse_event_malformed"
			resetEvent()
			return nil
		}
		defer normalized.close()
		eventType := sseMetadataValue(normalized.metadata, "type")
		complete, failed, reason := sseEventDisposition(eventName, normalized.metadata)
		if failed {
			failureReason = reason
		} else if complete {
			completionSeen = true
		}
		if len(normalized.units) > 0 {
			if completedBeforeEvent {
				invalidReason = "sse_content_after_completion"
			}
			normalizedFile, openErr := os.Open(normalized.path)
			if openErr != nil {
				return openErr
			}
			defer normalizedFile.Close()
			for _, unit := range normalized.units {
				kind := sseUnitKind(unit, eventType)
				appendValue := sseUnitAppends(unit, eventType)
				if err := accumulation.writeUnit(
					normalizedFile, unit, kind, appendValue,
					normalized.metadata,
				); err != nil {
					return err
				}
			}
		}
		resetEvent()
		return nil
	}

	for {
		lineKind, lineEvent, readErr := copySSELine(reader, eventFile, firstLine)
		firstLine = false
		switch lineKind {
		case sseLineData:
			hasEventData = true
			if _, writeErr := eventFile.WriteString("\n"); writeErr != nil {
				return nil, writeErr
			}
		case sseLineEvent:
			if lineEvent != "" {
				eventName = lineEvent
			}
		case sseLineBoundary:
			if flushErr := flushEvent(); flushErr != nil {
				return nil, flushErr
			}
		}
		if errors.Is(readErr, io.EOF) {
			if hasEventData {
				if flushErr := flushEvent(); flushErr != nil {
					return nil, flushErr
				}
			}
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}

	if failureReason != "" {
		return &normalizedContentFile{incompleteReason: failureReason}, nil
	}
	if invalidReason != "" {
		return &normalizedContentFile{incompleteReason: invalidReason}, nil
	}
	if !completionSeen {
		return &normalizedContentFile{
			incompleteReason: "stream_completion_not_observed",
		}, nil
	}
	if len(accumulation.order) == 0 {
		return &normalizedContentFile{incompleteReason: "no_complete_content_units"}, nil
	}
	output, err := os.CreateTemp(filepath.Dir(path), ".ai-sse-normalized-*.tmp")
	if err != nil {
		return nil, err
	}
	_ = output.Chmod(0o600)
	normalized := &normalizedContentFile{path: output.Name()}
	cleanup := true
	defer func() {
		_ = output.Close()
		if cleanup {
			_ = os.Remove(output.Name())
		}
	}()
	for _, key := range accumulation.order {
		accumulator := accumulation.units[key]
		if accumulator == nil || accumulator.size == 0 {
			continue
		}
		start, seekErr := output.Seek(0, io.SeekEnd)
		if seekErr != nil {
			return nil, seekErr
		}
		for _, segment := range accumulator.segments {
			if _, seekErr := accumulation.spool.Seek(segment.offset, io.SeekStart); seekErr != nil {
				return nil, seekErr
			}
			if _, copyErr := io.CopyN(output, accumulation.spool, segment.length); copyErr != nil {
				return nil, copyErr
			}
		}
		normalized.units = append(normalized.units, normalizedContentUnit{
			id: accumulator.id, kind: accumulator.kind, path: accumulator.path,
			start: start, end: start + accumulator.size,
		})
	}
	if err := output.Sync(); err != nil {
		return nil, err
	}
	if err := output.Close(); err != nil {
		return nil, err
	}
	cleanup = false
	return normalized, nil
}

func (accumulation *sseAccumulation) writeUnit(
	source *os.File,
	unit normalizedContentUnit,
	kind UnitKind,
	appendValue bool,
	metadata map[string]string,
) error {
	length := unit.end - unit.start
	if length <= 0 {
		return nil
	}
	key := sseLogicalUnitKey(unit, kind, metadata)
	accumulator := accumulation.units[key]
	if accumulator == nil {
		sum := sha256.Sum256([]byte(key))
		accumulator = &sseAccumulator{
			kind: kind, id: "sse-" + hex.EncodeToString(sum[:6]),
			path: unit.path,
		}
		accumulation.units[key] = accumulator
		accumulation.order = append(accumulation.order, key)
	}
	if !appendValue {
		accumulator.segments = accumulator.segments[:0]
		accumulator.size = 0
	}
	if _, err := accumulation.spool.Seek(accumulation.spoolOffset, io.SeekStart); err != nil {
		return err
	}
	copied, err := io.Copy(
		accumulation.spool,
		io.NewSectionReader(source, unit.start, length),
	)
	if err != nil {
		return err
	}
	if copied != length {
		return io.ErrShortWrite
	}
	accumulator.segments = append(accumulator.segments, sseSegment{
		offset: accumulation.spoolOffset, length: copied,
	})
	accumulator.size += copied
	accumulation.spoolOffset += copied
	return nil
}

func sseEventDisposition(
	eventName string,
	metadata map[string]string,
) (complete, failed bool, reason string) {
	name := strings.ToLower(strings.TrimSpace(eventName))
	eventType := sseMetadataValue(metadata, "type")
	switch eventType {
	case "response.failed", "response.incomplete", "error":
		return false, true, "sse_" + strings.ReplaceAll(eventType, ".", "_")
	}
	switch name {
	case "response.failed", "response.incomplete", "error", "stream_error":
		return false, true, "sse_" + name
	}
	for _, status := range sseMetadataValues(metadata, "status") {
		switch status {
		case "failed", "error", "incomplete":
			return false, true, "sse_status_" + status
		}
	}
	switch eventType {
	case "response.completed", "response.done", "message_stop", "complete":
		return true, false, ""
	}
	switch name {
	case "response.completed", "response.done", "message_stop", "full_msg_notify",
		"complete", "sse_reply_end", "stream_msg_end":
		return true, false, ""
	}
	for _, finish := range sseMetadataValues(metadata, "finish_reason") {
		if finish != "" && finish != "null" {
			return true, false, ""
		}
	}
	for _, status := range sseMetadataValues(metadata, "status") {
		switch status {
		case "complete", "completed", "done", "success":
			return true, false, ""
		}
	}
	return false, false, ""
}

func sseUnitKind(unit normalizedContentUnit, eventType string) UnitKind {
	if strings.Contains(eventType, "function_call_arguments") ||
		strings.Contains(eventType, "custom_tool_call_input") ||
		strings.Contains(unit.path, ".arguments") ||
		strings.Contains(unit.path, ".partial_json") ||
		strings.Contains(unit.path, ".input_json") {
		return UnitToolArguments
	}
	if strings.Contains(eventType, "reasoning") ||
		strings.Contains(unit.path, ".reasoning") {
		return UnitReasoning
	}
	return unit.kind
}

func sseUnitAppends(unit normalizedContentUnit, eventType string) bool {
	path := strings.ToLower(unit.path)
	sourceKey := strings.ToLower(unit.sourceKey)
	eventType = strings.ToLower(eventType)
	if strings.HasSuffix(eventType, ".done") ||
		strings.HasSuffix(eventType, ".completed") {
		return false
	}
	if strings.Contains(eventType, ".delta") ||
		strings.HasSuffix(eventType, "_delta") ||
		strings.HasSuffix(eventType, "_fragment") {
		return true
	}
	if sourceKey == "partial_json" || sourceKey == "input_json" {
		return true
	}
	return strings.Contains(path, ".delta.") || strings.HasSuffix(path, ".delta")
}

func sseLogicalUnitKey(
	unit normalizedContentUnit,
	kind UnitKind,
	metadata map[string]string,
) string {
	dimensions := ssePathDimensions(unit.path)
	setDimension := func(name, value string) {
		value = strings.TrimSpace(strings.ToLower(value))
		if value == "" || value == "null" {
			return
		}
		if _, exists := dimensions[name]; exists {
			return
		}
		dimensions[name] = value
	}
	setDimension("choice", sseMetadataValue(metadata, "choice_index"))
	setDimension("output", sseMetadataValue(metadata, "output_index"))
	setDimension("content", sseMetadataValue(metadata, "content_index"))
	if kind == UnitToolArguments &&
		strings.Contains(strings.ToLower(unit.path), "tool_calls") {
		if index := sseMetadataValue(metadata, "index"); index != "" {
			dimensions["tool"] = index
		}
	}
	if _, hasChoice := dimensions["choice"]; !hasChoice {
		if _, hasOutput := dimensions["output"]; !hasOutput {
			if _, hasCandidate := dimensions["candidate"]; !hasCandidate {
				setDimension("content", sseMetadataValue(metadata, "index"))
			}
		}
	}
	if kind == UnitToolArguments {
		if _, hasOutput := dimensions["output"]; !hasOutput {
			if _, hasTool := dimensions["tool"]; !hasTool {
				setDimension(
					"tool", firstNonEmptySSE(
						sseMetadataValue(metadata, "call_id"),
						sseMetadataValue(metadata, "item_id"),
					),
				)
			}
		}
	}
	keys := make([]string, 0, len(dimensions))
	for key := range dimensions {
		keys = append(keys, key)
	}
	// The dimension set is small and fixed. Sorting avoids map iteration
	// affecting the stable unit identity.
	sortStrings(keys)
	var builder strings.Builder
	builder.WriteString(string(kind))
	for _, key := range keys {
		builder.WriteByte('|')
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(dimensions[key])
	}
	return builder.String()
}

func ssePathDimensions(path string) map[string]string {
	dimensions := make(map[string]string)
	path = strings.ToLower(path)
	for index := 0; index < len(path); index++ {
		if path[index] != '[' {
			continue
		}
		end := strings.IndexByte(path[index+1:], ']')
		if end < 0 {
			break
		}
		end += index + 1
		value := path[index+1 : end]
		if !allDigits(value) {
			index = end
			continue
		}
		prefix := path[:index]
		dot := strings.LastIndexByte(prefix, '.')
		name := prefix[dot+1:]
		if name == "" {
			name = "array"
		}
		switch name {
		case "choices":
			name = "choice"
		case "candidates":
			name = "candidate"
		case "parts":
			name = "part"
		case "tool_calls", "tool_use", "function_calls":
			name = "tool"
		}
		if _, exists := dimensions[name]; !exists {
			dimensions[name] = value
		}
		index = end
	}
	return dimensions
}

func sseMetadataValue(metadata map[string]string, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if value, ok := metadata["$."+name]; ok {
		return strings.ToLower(strings.TrimSpace(value))
	}
	values := sseMetadataValues(metadata, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func sseMetadataValues(metadata map[string]string, name string) []string {
	name = strings.ToLower(strings.TrimSpace(name))
	values := make([]string, 0, 4)
	for path, value := range metadata {
		base := path
		if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
			base = base[dot+1:]
		}
		if bracket := strings.IndexByte(base, '['); bracket >= 0 {
			base = base[:bracket]
		}
		if strings.ToLower(base) != name {
			continue
		}
		normalized := strings.ToLower(strings.TrimSpace(value))
		if normalized != "" {
			values = append(values, normalized)
		}
	}
	return values
}

func firstNonEmptySSE(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func sortStrings(values []string) {
	for index := 1; index < len(values); index++ {
		for cursor := index; cursor > 0 && values[cursor] < values[cursor-1]; cursor-- {
			values[cursor], values[cursor-1] = values[cursor-1], values[cursor]
		}
	}
}

func readFilePrefix(file *os.File, limit int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() < limit {
		limit = info.Size()
	}
	buffer := make([]byte, limit)
	if limit == 0 {
		return buffer, nil
	}
	read, err := file.ReadAt(buffer, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buffer[:read], nil
}

// copySSELine copies the payload of one data field without holding an
// arbitrarily long line in memory. The returned event value is bounded
// because only bounded protocol names are relevant to completion detection.
func copySSELine(
	reader *bufio.Reader,
	destination io.Writer,
	firstLine bool,
) (sseLineKind, string, error) {
	state := sseLineOther
	firstChunk := true
	var eventValue strings.Builder
	appendEventValue := func(value []byte) {
		const maxEventNameBytes = 256
		remaining := maxEventNameBytes - eventValue.Len()
		if remaining <= 0 {
			return
		}
		if len(value) > remaining {
			value = value[:remaining]
		}
		_, _ = eventValue.Write(value)
	}
	for {
		part, err := reader.ReadSlice('\n')
		if firstChunk {
			if firstLine {
				part = bytes.TrimPrefix(part, []byte{0xef, 0xbb, 0xbf})
			}
			line := bytes.TrimSuffix(part, []byte{'\n'})
			line = bytes.TrimSuffix(line, []byte{'\r'})
			switch {
			case len(line) == 0:
				state = sseLineBoundary
			case bytes.HasPrefix(line, []byte("data:")):
				state = sseLineData
				payload := part[5:]
				if len(payload) > 0 && payload[0] == ' ' {
					payload = payload[1:]
				}
				if _, writeErr := destination.Write(payload); writeErr != nil {
					return state, "", writeErr
				}
			case bytes.HasPrefix(line, []byte("event:")):
				state = sseLineEvent
				appendEventValue(part[len("event:"):])
			case bytes.HasPrefix(line, []byte("id:")) ||
				bytes.HasPrefix(line, []byte("retry:")):
				state = sseLineMetadata
			case len(line) > 0 && line[0] == ':':
				state = sseLineComment
			default:
				state = sseLineOther
			}
			firstChunk = false
		} else if state == sseLineData {
			if _, writeErr := destination.Write(part); writeErr != nil {
				return state, "", writeErr
			}
		} else if state == sseLineEvent {
			appendEventValue(part)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return state, strings.TrimSpace(eventValue.String()), err
		}
	}
}
