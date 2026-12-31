package streamparse

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
)

// EventStreamComplete reports whether a bounded SSE body contains one of the
// provider completion signals recognized by the session parser. It consumes a
// stream incrementally so large byte-complete captures can be checked without
// materializing the whole response in memory.
func EventStreamComplete(reader io.Reader) bool {
	if reader == nil {
		return false
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), maxDecodedFrameBytes)
	eventName := "message"
	var dataLines []string
	flush := func() bool {
		if len(dataLines) == 0 {
			eventName = "message"
			return false
		}
		data := strings.Join(dataLines, "\n")
		complete := sseCompletionEvent(eventName, data) != ""
		if !complete {
			var event map[string]any
			complete = json.Unmarshal([]byte(data), &event) == nil &&
				qianwenSSEComplete(event)
		}
		dataLines = nil
		eventName = "message"
		return complete
	}
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if flush() {
				return true
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			value := strings.TrimPrefix(line, "data:")
			if strings.HasPrefix(value, " ") {
				value = value[1:]
			}
			dataLines = append(dataLines, value)
		}
	}
	return flush()
}
