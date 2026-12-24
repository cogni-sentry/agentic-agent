//go:build windows

package netstat

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessInfo is the Windows view of a process image.
type ProcessInfo struct {
	PID       int
	ParentPID int
	Name      string
	Path      string
	// CreateTime distinguishes a live process from a reused PID. Process policy
	// and network-service recycling must never operate on a PID alone.
	CreateTime int64
}

// AppEnumerator keeps image paths for PIDs that were already resolved. A
// high-frequency launch watcher still needs a cheap Toolhelp snapshot, but it
// should not open and query every process on every scan.
type AppEnumerator struct {
	process func(int) (ProcessInfo, error)
	cache   map[int]ProcessInfo
}

var (
	procQueryFullProcessImageNameW = kernel32DLL.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes            = kernel32DLL.NewProc("GetProcessTimes")
)

func NewAppEnumerator() *AppEnumerator {
	return newAppEnumerator(processByPID)
}

// LookupProcess resolves one PID without enumerating the process table.
func LookupProcess(pid int) (ProcessInfo, error) {
	return processByPID(pid)
}

func newAppEnumerator(process func(int) (ProcessInfo, error)) *AppEnumerator {
	return &AppEnumerator{
		process: process,
		cache:   make(map[int]ProcessInfo),
	}
}

// processByPID returns the image name and full path for a process. Access to
// protected processes is reported as an error; callers treat that as "unknown".
func processByPID(pid int) (ProcessInfo, error) {
	if pid <= 0 {
		return ProcessInfo{}, errors.New("invalid process ID")
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	buffer := make([]uint16, 1024)
	size := uint32(len(buffer))
	result, _, callErr := procQueryFullProcessImageNameW.Call(
		uintptr(handle),
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if result == 0 {
		return ProcessInfo{}, fmt.Errorf("query image name for process %d: %w", pid, callErr)
	}
	path := windows.UTF16ToString(buffer[:size])
	return ProcessInfo{
		PID:        pid,
		Name:       imageName(path),
		Path:       path,
		ParentPID:  parentProcessID(handle),
		CreateTime: creationTime(handle),
	}, nil
}

type processBasicInformation struct {
	ExitStatus                   uint32
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 int32
	UniqueProcessID              uintptr
	InheritedFromUniqueProcessID uintptr
}

func parentProcessID(process windows.Handle) int {
	var information processBasicInformation
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(process),
		0,
		uintptr(unsafe.Pointer(&information)),
		uintptr(unsafe.Sizeof(information)),
		0,
	)
	if status != 0 {
		return 0
	}
	return int(information.InheritedFromUniqueProcessID)
}

func creationTime(process windows.Handle) int64 {
	if err := procGetProcessTimes.Find(); err != nil {
		return 0
	}
	var created, exited, kernel, user windows.Filetime
	result, _, _ := procGetProcessTimes.Call(
		uintptr(process),
		uintptr(unsafe.Pointer(&created)),
		uintptr(unsafe.Pointer(&exited)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if result == 0 {
		return 0
	}
	return int64(uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime))
}

// imageName returns the executable base name without its extension, matching
// the ergonomics of the macOS process name policy.
func imageName(path string) string {
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) {
		return ""
	}
	if extension := filepath.Ext(base); strings.EqualFold(extension, ".exe") {
		base = base[:len(base)-len(extension)]
	}
	return base
}

// RunningApps enumerates processes through a toolhelp snapshot. Processes whose
// image path is not readable (System, protected services) are returned with an
// empty path so the UI can still show them by name.
func RunningApps() ([]ProcessInfo, error) {
	return NewAppEnumerator().RunningApps()
}

// RunningParents returns the current PID-to-parent mapping without resolving
// image paths. Policy inheritance needs the tree for every connection, while
// the mapping itself can be refreshed cheaply alongside the TCP table.
func RunningParents() (map[int]int, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("read first process: %w", err)
	}
	parents := make(map[int]int, 256)
	for {
		pid := int(entry.ProcessID)
		if pid > 4 {
			parents[pid] = int(entry.ParentProcessID)
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return parents, nil
}

// RunningApps is the incremental form used by the launch supervisor.
func (enumerator *AppEnumerator) RunningApps() ([]ProcessInfo, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("read first process: %w", err)
	}
	seen := make(map[int]struct{}, 256)
	nextCache := make(map[int]ProcessInfo, 256)
	result := make([]ProcessInfo, 0, 256)
	for {
		pid := int(entry.ProcessID)
		parentPID := int(entry.ParentProcessID)
		if pid > 4 {
			if _, duplicate := seen[pid]; !duplicate {
				seen[pid] = struct{}{}
				image := imageName(windows.UTF16ToString(entry.ExeFile[:]))
				info, cached := enumerator.cache[pid]
				if !cached || !strings.EqualFold(info.Name, image) {
					info, err = enumerator.process(pid)
					if err != nil {
						info = ProcessInfo{PID: pid, Name: image}
					}
				}
				info.ParentPID = parentPID
				nextCache[pid] = info
				result = append(result, info)
			}
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	enumerator.cache = nextCache
	return result, nil
}

// dependencies resolved through the kernel32 handle declared in resolver.go.
var kernel32DLL = windows.NewLazySystemDLL("kernel32.dll")

var (
	ntdllDLL                      = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProcess = ntdllDLL.NewProc("NtQueryInformationProcess")
)

const processCommandLineInformation = 60

// CommandLine returns the command line of a process. Chromium helpers all share
// the browser image name, so the command line is the only reliable way to tell
// the network service apart from a renderer.
func CommandLine(pid int) (string, error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	// The UNICODE_STRING header is written first, followed by the string itself in
	// the same buffer.
	buffer := make([]byte, 4096)
	var returned uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(process), processCommandLineInformation,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if status != 0 {
		return "", fmt.Errorf("query command line for %d: status 0x%x", pid, status)
	}
	if len(buffer) < 16 {
		return "", errors.New("empty command line buffer")
	}
	length := *(*uint16)(unsafe.Pointer(&buffer[0]))
	pointer := *(*uintptr)(unsafe.Pointer(&buffer[8]))
	if length == 0 || pointer == 0 || int(length) > len(buffer) {
		return "", errors.New("invalid command line")
	}
	start := pointer - uintptr(unsafe.Pointer(&buffer[0]))
	if int(start)+int(length) > len(buffer) {
		return "", errors.New("command line pointer outside the buffer")
	}
	text := unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[start])), length/2)
	return windows.UTF16ToString(text), nil
}
