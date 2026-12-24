//go:build windows

package lease

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// stillActive is the value GetExitCodeProcess reports for a running process.
const stillActive = 259

// processAlive verifies liveness by opening the process with the smallest
// useful access right and checking its exit code. Windows has no signal 0.
func processAlive(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("lease process ID %d is invalid", pid)
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open guard process: %w", err)
	}
	defer windows.CloseHandle(handle)
	var exitCode uint32
	if err := windows.GetExitCodeProcess(handle, &exitCode); err != nil {
		return fmt.Errorf("query guard process state: %w", err)
	}
	if exitCode != stillActive {
		return errors.New("guard process is not running")
	}
	return nil
}
