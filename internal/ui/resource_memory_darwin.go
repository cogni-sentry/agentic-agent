//go:build darwin

package ui

import "golang.org/x/sys/unix"

func readHostMemoryTotal() uint64 {
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return total
}
