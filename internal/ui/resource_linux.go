//go:build linux

package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// readProcessUsage samples cumulative CPU runtime and resident memory from
// procfs. schedstat provides nanoseconds and avoids depending on USER_HZ.
func readProcessUsage(pid int) (processUsage, error) {
	if pid <= 0 {
		return processUsage{}, errors.New("invalid process ID")
	}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	schedstat, err := os.ReadFile(filepath.Join(base, "schedstat"))
	if err != nil {
		return processUsage{}, fmt.Errorf("read process scheduler statistics: %w", err)
	}
	fields := strings.Fields(string(schedstat))
	if len(fields) == 0 {
		return processUsage{}, errors.New("process scheduler statistics are empty")
	}
	runtimeNS, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return processUsage{}, fmt.Errorf("parse process CPU runtime: %w", err)
	}
	statm, err := os.ReadFile(filepath.Join(base, "statm"))
	if err != nil {
		return processUsage{}, fmt.Errorf("read process memory statistics: %w", err)
	}
	memoryFields := strings.Fields(string(statm))
	if len(memoryFields) < 2 {
		return processUsage{}, errors.New("process memory statistics are incomplete")
	}
	residentPages, err := strconv.ParseUint(memoryFields[1], 10, 64)
	if err != nil {
		return processUsage{}, fmt.Errorf("parse process resident memory: %w", err)
	}
	return processUsage{
		CPUTime:       time.Duration(runtimeNS),
		ResidentBytes: residentPages * uint64(os.Getpagesize()),
	}, nil
}
