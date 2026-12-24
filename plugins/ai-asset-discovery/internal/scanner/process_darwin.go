// Package scanner — macOS process listing via ps(1) + lsof(8) enrichment.
package scanner

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/ai-asset-discovery/internal/model"
	"golang.org/x/sys/unix"
)

func (ps *ProcessScanner) listProcesses(ctx context.Context) ([]model.ProcessInfo, error) {
	ps.paceScan(ctx)
	// BSD ps truncates non-final columns to their display width. Give comm a
	// PATH_MAX-wide header so paths (including spaces) and arguments both survive.
	header := strings.Repeat("X", unix.PathMax)
	out, err := exec.CommandContext(ctx, "/bin/ps", "-Aww", "-o", "pid,ppid,user", "-o", "comm="+header, "-o", "args").Output()
	if err != nil {
		return nil, fmt.Errorf("ps: %w", err)
	}
	// The table command itself can consume most of a short refresh's budget.
	// Account for it before parsing or starting any enrichment subprocess.
	ps.paceScan(ctx)
	return parseDarwinProcessTable(string(out), header)
}

// parseDarwinProcessTable reads paths by column boundaries, not by splitting on spaces.
func parseDarwinProcessTable(output, pathHeader string) ([]model.ProcessInfo, error) {
	headings, rows, ok := strings.Cut(output, "\n")
	start := strings.Index(headings, pathHeader)
	end := start + len(pathHeader)
	if !ok || start < 0 || !strings.HasPrefix(headings[end:], " ARGS") {
		return nil, fmt.Errorf("unexpected ps column layout")
	}
	var procs []model.ProcessInfo
	for _, line := range strings.Split(rows, "\n") {
		// BSD ps may expand the user column for long account names. Locate the
		// image after the first three fields rather than at the header's byte offset.
		pidText, rest, _ := strings.Cut(strings.TrimLeft(line, " "), " ")
		ppidText, rest, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
		user, rest, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
		imageAndArgs := strings.TrimLeft(rest, " ")
		if len(imageAndArgs) < len(pathHeader) {
			continue
		}
		pid, err := strconv.Atoi(pidText)
		ppid, parentErr := strconv.Atoi(ppidText)
		if err != nil || parentErr != nil {
			continue
		}
		executable := strings.TrimSpace(imageAndArgs[:len(pathHeader)])
		name := filepath.Base(executable)
		procs = append(procs, model.ProcessInfo{
			PID: pid, PPID: ppid, User: user, Name: name, Executable: executable,
			CmdLine: strings.TrimSpace(imageAndArgs[len(pathHeader):]),
		})
	}
	return procs, nil
}

// enrichCandidateProcesses fills CWD and Executable only for processes that
// can still match a rule after cheap name/cmdline filtering.
func (ps *ProcessScanner) enrichCandidateProcesses(ctx context.Context, procs []model.ProcessInfo, candidates map[int]struct{}) {
	if len(procs) == 0 || len(candidates) == 0 {
		return
	}

	type result struct {
		idx int
		cwd string
		exe string
	}

	var wg sync.WaitGroup
	// Keep the subprocess budget deliberately small. Each item launches lsof,
	// so high concurrency turns a routine refresh into a fork storm. Guard's
	// low-impact mode uses one probe at a time to protect foreground workloads.
	concurrency := 4
	if ps.lowImpact {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	ch := make(chan result, len(candidates))

	for i := range procs {
		if _, ok := candidates[procs[i].PID]; !ok {
			continue
		}
		if procs[i].PID <= 1 {
			continue // skip kernel / launchd
		}
		wg.Add(1)
		go func(idx, pid int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ps.paceScan(ctx)
			cwd, exe := lsofProcInfo(ctx, pid)
			// lsof can spend a meaningful fraction of a second in kernel
			// traversal. Pace the next candidate using the CPU time including
			// this reaped child instead of enforcing only the initial ps call.
			ps.paceScan(ctx)
			ch <- result{idx: idx, cwd: cwd, exe: exe}
		}(i, procs[i].PID)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	for r := range ch {
		if r.cwd != "" {
			procs[r.idx].CWD = r.cwd
		}
		if r.exe != "" {
			procs[r.idx].Executable = r.exe
		}
	}
}

// lsofProcInfo returns (cwd, exe) for a single pid via lsof.
// lsof -Fn output uses field-identifier prefixes:
//
//	p<PID>
//	f<cwd|txt|...>
//	n<path>
func lsofProcInfo(ctx context.Context, pid int) (cwd, exe string) {
	out, err := exec.CommandContext(ctx, "lsof", "-a", "-p", strconv.Itoa(pid), "-d", "cwd,txt", "-Fn").Output()
	if err != nil {
		return "", ""
	}
	var curType string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "fcwd"):
			curType = "cwd"
		case strings.HasPrefix(line, "ftxt"):
			curType = "txt"
		case strings.HasPrefix(line, "n") && curType != "":
			val := line[1:]
			switch curType {
			case "cwd":
				cwd = val
			case "txt":
				// lsof reports the executable image first, followed by opened
				// dylibs and data files. Keep the first text image instead of
				// overwriting it with /usr/lib/dyld.
				if exe == "" {
					exe = val
				}
			}
			curType = ""
		default:
			curType = ""
		}
	}
	return cwd, exe
}
