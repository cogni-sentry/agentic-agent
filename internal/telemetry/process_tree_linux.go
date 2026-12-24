//go:build linux

package telemetry

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const liveProcessScanLimit = 4096

type liveProcessNode struct {
	info ProcessInfo
	ppid int
}

// liveProcessDescendants reconciles currently live children beneath selected
// AI Agent roots. It reads only /proc stat and executable links, and bounds the
// scan so a pathological PID namespace cannot consume unbounded memory.
func liveProcessDescendants(roots map[int]ProcessInfo) []ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := make(map[int][]liveProcessNode)
	for _, entry := range entries {
		if len(children) >= liveProcessScanLimit {
			break
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		ppid, name, err := readLiveProcessStat(pid)
		if err != nil || ppid <= 0 {
			continue
		}
		children[ppid] = append(children[ppid], liveProcessNode{
			info: ProcessInfo{PID: pid, Name: name},
			ppid: ppid,
		})
	}
	return liveProcessDescendantsFromTree(roots, children, func(pid int) string {
		executable, _ := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
		return strings.TrimSpace(executable)
	})
}

func liveProcessDescendantsFromTree(
	roots map[int]ProcessInfo,
	children map[int][]liveProcessNode,
	resolveExecutable func(int) string,
) []ProcessInfo {
	result := make([]ProcessInfo, 0)
	queue := make([]int, 0, len(roots))
	rootForPID := make(map[int]int, len(roots))
	lineageForPID := make(map[int][]ProcessInfo, len(roots))
	for pid, root := range roots {
		queue = append(queue, pid)
		rootForPID[pid] = pid
		root.Ancestors = append([]ProcessInfo(nil), root.Ancestors...)
		lineageForPID[pid] = append([]ProcessInfo{root}, root.Ancestors...)
	}
	seen := make(map[int]struct{})
	for len(queue) > 0 && len(result) < liveProcessScanLimit {
		parent := queue[0]
		queue = queue[1:]
		rootPID := rootForPID[parent]
		root, ok := roots[rootPID]
		if !ok {
			continue
		}
		parentLineage := lineageForPID[parent]
		for _, child := range children[parent] {
			if _, exists := seen[child.info.PID]; exists {
				continue
			}
			seen[child.info.PID] = struct{}{}
			queue = append(queue, child.info.PID)
			rootForPID[child.info.PID] = rootPID
			info := child.info
			if resolveExecutable != nil {
				info.Executable = strings.TrimSpace(resolveExecutable(info.PID))
			}
			info.AppID = root.AppID
			info.TeamID = root.TeamID
			info.Ancestors = append([]ProcessInfo(nil), parentLineage...)
			lineageForPID[info.PID] = append([]ProcessInfo{info}, info.Ancestors...)
			result = append(result, info)
		}
	}
	return result
}

func readLiveProcessStat(pid int) (int, string, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, "", err
	}
	line := string(data)
	closeParen := strings.LastIndexByte(line, ')')
	openParen := strings.IndexByte(line, '(')
	if openParen < 0 || closeParen <= openParen {
		return 0, "", os.ErrInvalid
	}
	name := line[openParen+1 : closeParen]
	fields := strings.Fields(line[closeParen+1:])
	if len(fields) < 2 {
		return 0, "", os.ErrInvalid
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, "", err
	}
	return ppid, name, nil
}
