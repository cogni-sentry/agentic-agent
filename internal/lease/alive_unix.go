//go:build unix

package lease

import (
	"fmt"
	"os"
	"syscall"
)

// processAlive probes the lease owner with signal 0, which performs the
// permission and existence checks without delivering a signal.
func processAlive(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("lease process ID %d is invalid", pid)
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("find guard process: %w", err)
	}
	if err := process.Signal(syscall.Signal(0)); err != nil {
		return fmt.Errorf("guard process is not running: %w", err)
	}
	return nil
}
