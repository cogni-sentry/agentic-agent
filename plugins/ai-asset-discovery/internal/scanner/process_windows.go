// Package scanner - Windows process listing through native APIs with a
// tasklist.exe fallback for systems where process handles are unavailable.
package scanner

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"github.com/ai-asset-discovery/internal/model"
	"golang.org/x/sys/windows"
)

func (ps *ProcessScanner) listProcesses(ctx context.Context) ([]model.ProcessInfo, error) {
	ps.paceScan(ctx)
	if procs, err := listProcessesNative(); err == nil && len(procs) > 0 {
		return procs, nil
	}
	// Fallback: tasklist.exe (PID and name only). Never spawn PowerShell or run
	// GetOwner for every process: that made a nominal 15-second refresh take
	// longer than its interval on Windows and kept the guard busy continuously.
	procs, err := listProcessesTasklist()
	if err != nil {
		return nil, err
	}
	ps.addDiagnostic(model.ScanIssue{
		Surface: "processes", Status: "degraded",
		Reason: "native process metadata unavailable; tasklist fallback has no command line or executable path",
	})
	return procs, nil
}

func (ps *ProcessScanner) enrichCandidateProcesses(context.Context, []model.ProcessInfo, map[int]struct{}) {
}

var (
	kernel32DLL                    = windows.NewLazySystemDLL("kernel32.dll")
	ntdllDLL                       = windows.NewLazySystemDLL("ntdll.dll")
	procQueryFullProcessImageNameW = kernel32DLL.NewProc("QueryFullProcessImageNameW")
	procNtQueryInformationProcess  = ntdllDLL.NewProc("NtQueryInformationProcess")
)

const processCommandLineInformation = 60

func listProcessesNative() ([]model.ProcessInfo, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("read first process: %w", err)
	}
	processes := make([]model.ProcessInfo, 0, 256)
	for {
		pid := int(entry.ProcessID)
		if pid > 0 {
			process := model.ProcessInfo{
				PID:  pid,
				PPID: int(entry.ParentProcessID),
				Name: trimExecutableSuffix(windows.UTF16ToString(entry.ExeFile[:])),
			}
			if detail, err := processDetails(pid); err == nil {
				process.CmdLine = detail.commandLine
				process.Executable = detail.executable
				if process.Executable != "" {
					process.CWD = executableDirectory(process.Executable)
				}
			}
			if process.CmdLine == "" {
				process.CmdLine = process.Name
			}
			processes = append(processes, process)
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return processes, nil
}

type nativeProcessDetails struct {
	commandLine string
	executable  string
}

func processDetails(pid int) (nativeProcessDetails, error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nativeProcessDetails{}, err
	}
	defer windows.CloseHandle(process)
	return nativeProcessDetails{
		commandLine: queryCommandLine(process),
		executable:  queryImagePath(process),
	}, nil
}

func queryImagePath(process windows.Handle) string {
	if err := procQueryFullProcessImageNameW.Find(); err != nil {
		return ""
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buffer))
	result, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(process),
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if result == 0 || size == 0 || size >= uint32(len(buffer)) {
		return ""
	}
	return windows.UTF16ToString(buffer[:size])
}

func queryCommandLine(process windows.Handle) string {
	if err := procNtQueryInformationProcess.Find(); err != nil {
		return ""
	}
	// A single bounded query per process. Windows returns a UNICODE_STRING
	// followed by the command-line characters in the caller's buffer.
	buffer := make([]byte, 64*1024)
	var returned uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(process),
		processCommandLineInformation,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if status != 0 {
		return ""
	}
	length := *(*uint16)(unsafe.Pointer(&buffer[0]))
	if length == 0 || length > 32*1024 {
		return ""
	}
	pointer := *(*uintptr)(unsafe.Pointer(&buffer[8]))
	base := uintptr(unsafe.Pointer(&buffer[0]))
	if pointer < base || pointer+uintptr(length) > base+uintptr(len(buffer)) {
		return ""
	}
	start := pointer - base
	text := unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[start])), length/2)
	return windows.UTF16ToString(text)
}

func trimExecutableSuffix(name string) string {
	if strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name[:len(name)-len(".exe")]
	}
	return name
}

func executableDirectory(path string) string {
	separator := strings.LastIndexAny(path, `\/`)
	if separator < 0 {
		return ""
	}
	return path[:separator]
}

// listProcessesTasklist is a fallback using tasklist.exe (bundled with Windows).
// Output format: CSV with PID, Name (no PPID, no full command line).
func listProcessesTasklist() ([]model.ProcessInfo, error) {
	out, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		return nil, fmt.Errorf("tasklist: %w", err)
	}
	return parseTasklistCSV(string(out)), nil
}

func parseTasklistCSV(output string) []model.ProcessInfo {
	var procs []model.ProcessInfo
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format: "ImageName","PID","SessionName","Session#","Mem Usage"
		fields := strings.Split(line, `","`)
		if len(fields) < 2 {
			continue
		}
		name := strings.Trim(fields[0], `"`)
		// Strip .exe suffix for consistency
		name = strings.TrimSuffix(name, ".exe")
		pidStr := strings.Trim(fields[1], `"`)
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}
		procs = append(procs, model.ProcessInfo{
			PID: pid, Name: name, EvidenceQuality: model.ProcessEvidenceNameOnly,
		})
	}
	return procs
}
