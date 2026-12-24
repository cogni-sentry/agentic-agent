//go:build !darwin && !linux && !windows

package telemetry

func readResidentMemoryBytes() (uint64, error) {
	return 0, nil
}
