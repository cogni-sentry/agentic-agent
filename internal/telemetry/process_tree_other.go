//go:build !linux

package telemetry

func liveProcessDescendants(map[int]ProcessInfo) []ProcessInfo {
	return nil
}
