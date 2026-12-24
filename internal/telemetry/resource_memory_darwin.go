//go:build darwin

package telemetry

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func readResidentMemoryBytes() (uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(
		ctx,
		"/bin/ps",
		"-o", "rss=",
		"-p", strconv.Itoa(os.Getpid()),
	).Output()
	if err != nil {
		return 0, fmt.Errorf("sample resident memory: %w", err)
	}
	value := strings.TrimSpace(string(output))
	rssKiB, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse resident memory %q: %w", value, err)
	}
	return rssKiB * 1024, nil
}
