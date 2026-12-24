//go:build windows

package assets

import "golang.org/x/sys/windows"

func processCPUSeconds() (float64, error) {
	var creation, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(
		windows.CurrentProcess(),
		&creation,
		&exited,
		&kernel,
		&user,
	); err != nil {
		return 0, err
	}
	total := (uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)) +
		(uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime))
	return float64(total) * 100e-9, nil
}

// ProcessCPUSeconds returns cumulative CPU time consumed by the current
// process.
func ProcessCPUSeconds() (float64, error) {
	return processCPUSeconds()
}
