package explicit

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func processStartEvidence(pid int) string {
	if pid <= 0 {
		return ""
	}
	switch runtime.GOOS {
	case "linux":
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return ""
		}
		value := string(raw)
		end := strings.LastIndex(value, ")")
		if end < 0 || end+2 >= len(value) {
			return ""
		}
		fields := strings.Fields(value[end+2:])
		if len(fields) <= 19 {
			return ""
		}
		return "linux:" + fields[19]
	case "darwin":
		return commandEvidence("1s", "ps", "-o", "lstart=", "-p", strconv.Itoa(pid))
	case "windows":
		script := fmt.Sprintf("(Get-Process -Id %d).StartTime.ToUniversalTime().ToString('o')", pid)
		return commandEvidence("2s", "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	default:
		return ""
	}
}

func systemBootEvidence() string {
	switch runtime.GOOS {
	case "linux":
		raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err == nil {
			return strings.TrimSpace(string(raw))
		}
	case "darwin":
		return commandEvidence("1s", "sysctl", "-n", "kern.boottime")
	case "windows":
		return commandEvidence("2s", "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')")
	}
	return ""
}

func commandEvidence(timeout, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), parseEvidenceTimeout(timeout))
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func parseEvidenceTimeout(value string) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return time.Second
	}
	return parsed
}
