//go:build windows

package ui

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	psapiDLL                 = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemoryInfo = psapiDLL.NewProc("GetProcessMemoryInfo")
)

// processMemoryCounters mirrors PROCESS_MEMORY_COUNTERS from psapi.h.
type processMemoryCounters struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// readProcessUsage samples cumulative kernel+user CPU time and the working set
// size of the guard process itself.
func readProcessUsage(pid int) (processUsage, error) {
	if pid <= 0 {
		return processUsage{}, errors.New("invalid process ID")
	}
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_VM_READ
	handle, err := windows.OpenProcess(access, false, uint32(pid))
	if err != nil {
		// Elevated processes can refuse PROCESS_VM_READ; CPU time is still
		// available through the limited-info handle.
		handle, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			return processUsage{}, fmt.Errorf("open process %d: %w", pid, err)
		}
	}
	defer windows.CloseHandle(handle)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return processUsage{}, fmt.Errorf("read process times: %w", err)
	}
	usage := processUsage{CPUTime: time.Duration(kernel.Nanoseconds() + user.Nanoseconds())}

	var counters processMemoryCounters
	counters.Cb = uint32(unsafe.Sizeof(counters))
	result, _, callErr := procGetProcessMemoryInfo.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&counters)),
		uintptr(counters.Cb),
	)
	if result == 0 {
		return usage, fmt.Errorf("read process memory counters: %w", callErr)
	}
	usage.ResidentBytes = uint64(counters.WorkingSetSize)
	return usage, nil
}
