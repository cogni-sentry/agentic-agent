//go:build darwin

package ui

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// readProcessUsage samples cumulative CPU time and resident memory from ps(1).
func readProcessUsage(pid int) (processUsage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/bin/ps", "-o", "time=", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return processUsage{}, err
	}
	fields := strings.Fields(string(output))
	if len(fields) < 2 {
		return processUsage{}, strconv.ErrSyntax
	}
	cpuTime, err := parsePSTime(fields[0])
	if err != nil {
		return processUsage{}, err
	}
	rssKB, _ := strconv.ParseUint(fields[1], 10, 64)
	return processUsage{CPUTime: cpuTime, ResidentBytes: rssKB * 1024}, nil
}

// parsePSTime parses the cumulative CPU time emitted by macOS ps(1). Accepted
// examples include 01:02.34, 1:02:03.45, and 2-01:02:03.45.
func parsePSTime(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, strconv.ErrSyntax
	}
	var days int64
	if dash := strings.IndexByte(value, '-'); dash >= 0 {
		parsedDays, err := strconv.ParseInt(value[:dash], 10, 64)
		if err != nil {
			return 0, err
		}
		days = parsedDays
		value = value[dash+1:]
	}
	parts := strings.Split(value, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, strconv.ErrSyntax
	}
	var hours int64
	if len(parts) == 3 {
		parsedHours, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return 0, err
		}
		hours = parsedHours
		parts = parts[1:]
	}
	minutes, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, err
	}
	seconds, err := strconv.ParseFloat(parts[1], 64)
	if err != nil {
		return 0, err
	}
	totalSeconds := float64(days*24*60*60+hours*60*60+minutes*60) + seconds
	return time.Duration(totalSeconds * float64(time.Second)), nil
}
