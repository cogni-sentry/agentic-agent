//go:build darwin || linux

package assets

import "syscall"

func processCPUSeconds() (float64, error) {
	var self, children syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &self); err != nil {
		return 0, err
	}
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &children); err != nil {
		return 0, err
	}
	return rusageCPUSeconds(self) + rusageCPUSeconds(children), nil
}

// ProcessCPUSeconds returns cumulative CPU time consumed by the current
// process and its reaped children.
func ProcessCPUSeconds() (float64, error) {
	return processCPUSeconds()
}

func rusageCPUSeconds(usage syscall.Rusage) float64 {
	return float64(usage.Utime.Sec+usage.Stime.Sec) +
		float64(usage.Utime.Usec+usage.Stime.Usec)/1_000_000
}
