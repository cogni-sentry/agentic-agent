//go:build windows

package runtimecapture

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Runtime CPU rates are percentages of one core. Guard, Desktop and
	// Sysmon receive independent hard caps of 0.2, 0.1 and 0.1 cores.
	RuntimeCPURatePercent = 10
	GuardRuntimeCPURate   = 20
	processCPUInfoClass   = 15
	cpuRateHardCap        = 0x1 | 0x4
)

var (
	procSetProcessInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessInformation")
	procIsProcessInJob        = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
)

type processCPURateControlInformation struct {
	ControlMask uint32
	Rate        uint32
}

type jobCPURateControlInformation struct {
	ControlFlags uint32
	CPURate      uint32
}

// CPUGroup is a Windows Job Object with a hard shared CPU rate-control limit.
// Every process assigned to the job, and every descendant it subsequently
// creates, is accounted against the same quota.
type CPUGroup struct {
	handle windows.Handle
}

// NewCPUGroup creates a shared hard CPU quota for a product process group.
func NewCPUGroup(ratePercent uint32) (*CPUGroup, error) {
	if err := validateCPURate(ratePercent); err != nil {
		return nil, err
	}
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create product CPU job: %w", err)
	}
	// JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.CpuRate uses hundredths of a
	// percent (1000 == 10%), unlike the per-process Rate field.
	information := jobCPURateControlInformation{
		ControlFlags: cpuRateHardCap,
		CPURate:      ratePercent * 100,
	}
	result, err := windows.SetInformationJobObject(
		handle,
		windows.JobObjectCpuRateControlInformation,
		uintptr(unsafe.Pointer(&information)),
		uint32(unsafe.Sizeof(information)),
	)
	if result == 0 {
		_ = windows.CloseHandle(handle)
		if err != nil {
			return nil, fmt.Errorf("set product CPU job rate: %w", err)
		}
		return nil, fmt.Errorf("set product CPU job rate failed")
	}
	return &CPUGroup{handle: handle}, nil
}

// Assign adds a process to the shared CPU quota job and reports whether it was
// newly assigned.
func (group *CPUGroup) Assign(pid int) (bool, error) {
	if group == nil || group.handle == 0 {
		return false, fmt.Errorf("product CPU job is unavailable")
	}
	if pid <= 0 {
		return false, fmt.Errorf("invalid process pid %d", pid)
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		uint32(pid),
	)
	if err != nil {
		return false, fmt.Errorf("open process %d for product CPU job: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	if err := procIsProcessInJob.Find(); err != nil {
		return false, fmt.Errorf("IsProcessInJob is unavailable: %w", err)
	}
	var inJob uint32
	result, _, callErr := procIsProcessInJob.Call(
		uintptr(process),
		uintptr(group.handle),
		uintptr(unsafe.Pointer(&inJob)),
	)
	if result == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return false, fmt.Errorf("query product CPU job membership for pid %d: %w", pid, callErr)
		}
		return false, fmt.Errorf("query product CPU job membership for pid %d failed", pid)
	}
	if inJob != 0 {
		return false, nil
	}
	if err := windows.AssignProcessToJobObject(group.handle, process); err != nil {
		return false, fmt.Errorf("assign pid %d to product CPU job: %w", pid, err)
	}
	return true, nil
}

// Close releases the Job Object handle. Assigned processes are not terminated.
func (group *CPUGroup) Close() error {
	if group == nil || group.handle == 0 {
		return nil
	}
	handle := group.handle
	group.handle = 0
	return windows.CloseHandle(handle)
}

// LimitProcessCPU applies Windows hard CPU rate control to one process.
func LimitProcessCPU(pid int, ratePercent uint32) error {
	if pid <= 0 {
		return fmt.Errorf("invalid process pid %d", pid)
	}
	if err := validateCPURate(ratePercent); err != nil {
		return err
	}
	if err := procSetProcessInformation.Find(); err != nil {
		return fmt.Errorf("SetProcessInformation is unavailable: %w", err)
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		uint32(pid),
	)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	information := processCPURateControlInformation{
		ControlMask: cpuRateHardCap,
		Rate:        ratePercent,
	}
	result, _, callErr := procSetProcessInformation.Call(
		uintptr(process),
		uintptr(processCPUInfoClass),
		uintptr(unsafe.Pointer(&information)),
		unsafe.Sizeof(information),
	)
	if result == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("set CPU rate for pid %d: %w", pid, callErr)
		}
		return fmt.Errorf("set CPU rate for pid %d failed", pid)
	}
	return nil
}

func validateCPURate(ratePercent uint32) error {
	if ratePercent == 0 || ratePercent > 100 || ratePercent%5 != 0 {
		return fmt.Errorf("invalid CPU rate %d", ratePercent)
	}
	return nil
}
