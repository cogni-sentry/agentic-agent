//go:build linux

package telemetry

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func readResidentMemoryBytes() (uint64, error) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, fmt.Errorf("read self memory statistics: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, fmt.Errorf("self memory statistics are incomplete")
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse resident pages: %w", err)
	}
	return pages * uint64(os.Getpagesize()), nil
}
