package explicit

import "strings"

func isLocalMITMSSEContentType(value string) bool {
	return strings.Contains(strings.ToLower(value), "text/event-stream")
}
