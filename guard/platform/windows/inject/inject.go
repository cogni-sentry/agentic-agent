//go:build windows

// Package inject loads the AgenticGuard hook DLL into another process.
//
// The technique matches ProxyLane: OpenProcess, VirtualAllocEx,
// WriteProcessMemory with the UTF-16 DLL path, then CreateRemoteThread calling
// LoadLibraryW. No kernel driver and no code signing is required, but the target
// must be writable by the caller (same user and equal-or-lower integrity).
package inject

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	hook64Name = "agenticguard_hook64.dll"
	hook32Name = "agenticguard_hook32.dll"

	imageFileMachineUnknown = 0x0000
	imageFileMachineI386    = 0x014c
	imageFileMachineAMD64   = 0x8664
	imageFileMachineARM64   = 0xaa64

	injectTimeout = 10 * time.Second
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procVirtualAllocEx    = kernel32.NewProc("VirtualAllocEx")
	procWriteProcessMem   = kernel32.NewProc("WriteProcessMemory")
	procCreateRemoteThr   = kernel32.NewProc("CreateRemoteThread")
	procVirtualFreeEx     = kernel32.NewProc("VirtualFreeEx")
	procIsWow64Process2   = kernel32.NewProc("IsWow64Process2")
	procLoadLibraryW      = kernel32.NewProc("LoadLibraryW")
	procGetExitCodeThread = kernel32.NewProc("GetExitCodeThread")
	procMitigationPolicy  = kernel32.NewProc("GetProcessMitigationPolicy")
	procGetProcessTimes   = kernel32.NewProc("GetProcessTimes")
)

const (
	securityMandatoryMediumRid   = 0x2000
	tokenIntegrityLevel          = 25
	processDynamicCodePolicy     = 2
	processSignaturePolicy       = 8
	mitigationSignatureBitMask   = 0x7 // MicrosoftSignedOnly | StoreSignedOnly | MitigationOptIn
	mitigationDynamicCodeBitMask = 0x1 // ProhibitDynamicCode
)

// Architecture is the machine type of a target process.
type Architecture int

const (
	ArchUnknown Architecture = iota
	ArchX86
	ArchX64
	ArchARM64
)

func (arch Architecture) String() string {
	switch arch {
	case ArchX86:
		return "x86"
	case ArchX64:
		return "x64"
	case ArchARM64:
		return "arm64"
	default:
		return "unknown"
	}
}

// DLLName returns the hook DLL that matches the architecture.
func DLLName(arch Architecture) (string, error) {
	switch arch {
	case ArchX86:
		return hook32Name, nil
	case ArchX64:
		return hook64Name, nil
	case ArchARM64:
		return "", errors.New("arm64 hook DLL is not built")
	default:
		return "", errors.New("unknown target architecture")
	}
}

// ArchitectureOf inspects the target process without injecting anything.
func ArchitectureOf(pid uint32) (Architecture, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ArchUnknown, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	return architectureOf(handle)
}

func architectureOf(handle windows.Handle) (Architecture, error) {
	var processMachine, nativeMachine uint16
	if err := procIsWow64Process2.Find(); err != nil {
		return ArchUnknown, fmt.Errorf("IsWow64Process2 unavailable: %w", err)
	}
	result, _, callErr := procIsWow64Process2.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&processMachine)),
		uintptr(unsafe.Pointer(&nativeMachine)),
	)
	if result == 0 {
		return ArchUnknown, fmt.Errorf("IsWow64Process2: %w", callErr)
	}
	machine := processMachine
	if machine == imageFileMachineUnknown {
		// Native process: same architecture as the machine.
		machine = nativeMachine
	}
	switch machine {
	case imageFileMachineI386:
		return ArchX86, nil
	case imageFileMachineAMD64:
		return ArchX64, nil
	case imageFileMachineARM64:
		return ArchARM64, nil
	default:
		return ArchUnknown, fmt.Errorf("unsupported machine type 0x%04x", machine)
	}
}

// ResolveDLL picks and verifies the DLL for a target process.
func ResolveDLL(pid uint32, directory string) (string, error) {
	arch, err := ArchitectureOf(pid)
	if err != nil {
		return "", err
	}
	name, err := DLLName(arch)
	if err != nil {
		return "", fmt.Errorf("process %d (%s): %w", pid, arch, err)
	}
	path := filepath.Join(directory, name)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("hook DLL for %s not found: %w", arch, err)
	}
	return path, nil
}

// Error describes an injection failure with a stable classification so callers
// can decide to retry, skip or report.
type Error struct {
	PID    uint32
	Stage  string
	Code   error
	Detail string
}

func (failure *Error) Error() string {
	if failure.Code != nil {
		return fmt.Sprintf("inject pid %d at %s: %v", failure.PID, failure.Stage, failure.Code)
	}
	return fmt.Sprintf("inject pid %d at %s: %s", failure.PID, failure.Stage, failure.Detail)
}

func (failure *Error) Unwrap() error { return failure.Code }

// IsSkippable reports failures that will not succeed on retry without a change
// in the environment (elevation, process protection, architecture).
func (failure *Error) IsSkippable() bool {
	return errors.Is(failure.Code, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(failure.Code, windows.ERROR_INVALID_PARAMETER) ||
		errors.Is(failure.Code, windows.ERROR_PARTIAL_COPY) ||
		failure.Stage == "target"
}

// ProcessMitigation reports the sandbox policies that make a post-hoc
// LoadLibrary injection impossible.
type ProcessMitigation struct {
	// SignaturePolicy is set when the process only loads Microsoft/Store signed
	// images, which rejects the unsigned hook DLL.
	SignaturePolicy bool
	// DynamicCode is set when the process forbids generating new executable code.
	DynamicCode bool
}

// Sandboxed reports whether the process rejects an externally injected DLL.
func (mitigation ProcessMitigation) Sandboxed() bool {
	return mitigation.SignaturePolicy || mitigation.DynamicCode
}

// MitigationOf reads the process mitigation policies. Zero values mean "no
// policy", which is the normal case for ordinary applications.
func MitigationOf(pid uint32) (ProcessMitigation, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ProcessMitigation{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	if err := procMitigationPolicy.Find(); err != nil {
		return ProcessMitigation{}, fmt.Errorf("GetProcessMitigationPolicy unavailable: %w", err)
	}
	var signature struct{ Flags uint32 }
	var dynamic struct{ Flags uint32 }
	var mitigation ProcessMitigation
	if result, _, _ := procMitigationPolicy.Call(
		uintptr(handle), processSignaturePolicy,
		uintptr(unsafe.Pointer(&signature)), unsafe.Sizeof(signature),
	); result != 0 {
		mitigation.SignaturePolicy = signature.Flags&mitigationSignatureBitMask != 0
	}
	if result, _, _ := procMitigationPolicy.Call(
		uintptr(handle), processDynamicCodePolicy,
		uintptr(unsafe.Pointer(&dynamic)), unsafe.Sizeof(dynamic),
	); result != 0 {
		mitigation.DynamicCode = dynamic.Flags&mitigationDynamicCodeBitMask != 0
	}
	return mitigation, nil
}

// IsHookLoaded reports whether the hook DLL is already mapped into the process,
// which is how children injected at creation time appear to a later scan.
func IsHookLoaded(pid uint32) bool {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ModuleEntry32{Size: uint32(unsafe.Sizeof(windows.ModuleEntry32{}))}
	if err := windows.Module32First(snapshot, &entry); err != nil {
		return false
	}
	for {
		name := strings.ToLower(windows.UTF16ToString(entry.Module[:]))
		if name == hook64Name || name == hook32Name {
			return true
		}
		if err := windows.Module32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return false
}

// IsLowIntegrity reports whether the process runs at a lower integrity level than
// the injecting user. Chromium's sandboxed helpers (network service, renderers)
// run that way; loading an unsigned DLL into them from outside destabilises them,
// so only the creation-time hook in the parent may inject them.
func IsLowIntegrity(pid uint32) bool {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	var size uint32
	_ = windows.GetTokenInformation(token, tokenIntegrityLevel, nil, 0, &size)
	if size == 0 {
		return false
	}
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, tokenIntegrityLevel, &buffer[0], size, &size); err != nil {
		return false
	}
	label := (*windows.SIDAndAttributes)(unsafe.Pointer(&buffer[0]))
	if label.Sid == nil {
		return false
	}
	count := label.Sid.SubAuthorityCount()
	if count == 0 {
		return false
	}
	return label.Sid.SubAuthority(uint32(count-1)) < securityMandatoryMediumRid
}

// Terminate ends the exact process lifetime observed by the caller. It is used
// to recycle Chromium's network service so the browser recreates it through the
// injected parent. Checking creation time on the same handle prevents a PID
// reuse race from terminating an unrelated process.
func Terminate(pid uint32, expectedCreationTime int64) error {
	if pid == 0 || expectedCreationTime == 0 {
		return errors.New("process id and creation time are required")
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		pid,
	)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	actualCreationTime, err := processCreationTime(process)
	if err != nil {
		return fmt.Errorf("verify process %d lifetime: %w", pid, err)
	}
	if actualCreationTime != expectedCreationTime {
		return fmt.Errorf("process %d was replaced (creation time %d, expected %d)", pid, actualCreationTime, expectedCreationTime)
	}
	if err := windows.TerminateProcess(process, 1); err != nil {
		return fmt.Errorf("terminate process %d: %w", pid, err)
	}
	return nil
}

func processCreationTime(process windows.Handle) (int64, error) {
	if err := procGetProcessTimes.Find(); err != nil {
		return 0, err
	}
	var created, exited, kernel, user windows.Filetime
	result, _, callErr := procGetProcessTimes.Call(
		uintptr(process),
		uintptr(unsafe.Pointer(&created)),
		uintptr(unsafe.Pointer(&exited)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if result == 0 {
		return 0, callErr
	}
	return int64(uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)), nil
}

// hookReadyEventName mirrors the event the hook DLL signals after its hooks are
// installed (InstallThread). A caller can wait for it instead of guessing.
func hookReadyEventName(pid uint32) string {
	return fmt.Sprintf(`Local\AgenticGuardHookReady-%d`, pid)
}

// WaitHookReady blocks until the hook reported that it is installed. The DLL is
// loaded during process creation but installs its Winsock hooks on a worker
// thread, so a browser is only ready to re-create an injected helper after this
// event fired.
func WaitHookReady(pid uint32, timeout time.Duration) bool {
	if pid == 0 {
		return false
	}
	name, err := windows.UTF16PtrFromString(hookReadyEventName(pid))
	if err != nil {
		return false
	}
	handle, err := windows.OpenEvent(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	event, err := windows.WaitForSingleObject(handle, uint32(timeout/time.Millisecond))
	return err == nil && event == windows.WAIT_OBJECT_0
}

// IsHookReady reports whether the hook already signalled readiness.
func IsHookReady(pid uint32) bool {
	return WaitHookReady(pid, 0)
}

// Inject loads dllPath into the target process.
func Inject(pid uint32, dllPath string) error {
	if pid == 0 {
		return &Error{PID: pid, Stage: "validate", Detail: "process id is required"}
	}
	if dllPath == "" {
		return &Error{PID: pid, Stage: "validate", Detail: "DLL path is required"}
	}
	if _, err := os.Stat(dllPath); err != nil {
		return &Error{PID: pid, Stage: "validate", Code: err}
	}

	const access = windows.PROCESS_CREATE_THREAD |
		windows.PROCESS_QUERY_INFORMATION |
		windows.PROCESS_VM_OPERATION |
		windows.PROCESS_VM_WRITE |
		windows.PROCESS_VM_READ |
		windows.PROCESS_SUSPEND_RESUME
	process, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return &Error{PID: pid, Stage: "open", Code: err, Detail: explain(err)}
	}
	defer windows.CloseHandle(process)

	arch, err := architectureOf(process)
	if err != nil {
		return &Error{PID: pid, Stage: "arch", Code: err}
	}
	expected, err := DLLName(arch)
	if err != nil {
		return &Error{PID: pid, Stage: "arch", Code: err}
	}
	if filepath.Base(dllPath) != expected {
		return &Error{PID: pid, Stage: "arch", Detail: fmt.Sprintf("DLL %s does not match target (%s needs %s)", filepath.Base(dllPath), arch, expected)}
	}

	pathUTF16, err := windows.UTF16FromString(dllPath)
	if err != nil {
		return &Error{PID: pid, Stage: "encode", Code: err}
	}
	size := uintptr(len(pathUTF16) * 2)
	remote, _, callErr := procVirtualAllocEx.Call(
		uintptr(process), 0, size,
		uintptr(windows.MEM_COMMIT|windows.MEM_RESERVE), uintptr(windows.PAGE_READWRITE),
	)
	if remote == 0 {
		return &Error{PID: pid, Stage: "alloc", Code: callErr}
	}
	defer procVirtualFreeEx.Call(uintptr(process), remote, 0, uintptr(windows.MEM_RELEASE))

	var written uintptr
	ok, _, callErr := procWriteProcessMem.Call(
		uintptr(process), remote,
		uintptr(unsafe.Pointer(&pathUTF16[0])), size,
		uintptr(unsafe.Pointer(&written)),
	)
	if ok == 0 {
		return &Error{PID: pid, Stage: "write", Code: callErr}
	}

	if err := procLoadLibraryW.Find(); err != nil {
		return &Error{PID: pid, Stage: "resolve", Code: err}
	}
	loadLibrary := procLoadLibraryW.Addr()
	var threadID uint32
	thread, _, callErr := procCreateRemoteThr.Call(
		uintptr(process), 0, 0, loadLibrary, remote, 0,
		uintptr(unsafe.Pointer(&threadID)),
	)
	if thread == 0 {
		return &Error{PID: pid, Stage: "thread", Code: callErr}
	}
	threadHandle := windows.Handle(thread)
	defer windows.CloseHandle(threadHandle)

	event, err := windows.WaitForSingleObject(threadHandle, uint32(injectTimeout/time.Millisecond))
	if err != nil {
		return &Error{PID: pid, Stage: "wait", Code: err}
	}
	if event != windows.WAIT_OBJECT_0 {
		return &Error{PID: pid, Stage: "wait", Detail: "remote thread did not finish in time"}
	}
	var exitCode uint32
	ok, _, callErr = procGetExitCodeThread.Call(
		uintptr(threadHandle),
		uintptr(unsafe.Pointer(&exitCode)),
	)
	if ok == 0 {
		return &Error{PID: pid, Stage: "result", Code: callErr}
	}
	if exitCode == 0 {
		return &Error{PID: pid, Stage: "target", Detail: "LoadLibraryW failed inside the target (blocked DLL or loader error)"}
	}
	return nil
}

func explain(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "access denied: the process is protected, runs at a higher integrity level, or is owned by another user"
	case errors.Is(err, windows.ERROR_INVALID_PARAMETER):
		return "the process exited before injection"
	case errors.Is(err, windows.ERROR_PARTIAL_COPY):
		return "the process is protected or already terminating"
	default:
		return err.Error()
	}
}
