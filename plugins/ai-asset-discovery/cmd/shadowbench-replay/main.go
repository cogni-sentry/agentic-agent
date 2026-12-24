// Command shadowbench-replay runs the real asset-discovery engine against a
// materialized ShadowBench case without touching the host. It is a diagnostic
// adapter: the benchmark's own corpus and runner remain the source of truth.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/discovery"
	"github.com/ai-asset-discovery/internal/model"
	"github.com/ai-asset-discovery/internal/scanner"
)

type processRecord struct {
	PID      any    `json:"pid"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Cmdline  string `json:"cmdline"`
	Cwd      string `json:"cwd"`
	Username string `json:"username"`
	Parent   any    `json:"parent"`
}

func main() {
	rulesPath := flag.String("rules", "rules/agents.yaml", "discovery rules")
	inputDir := flag.String("input", "", "materialized case input directory")
	homeDir := flag.String("home", "", "HOME for the case")
	mode := flag.String("mode", "endpoint", "endpoint|runtime")
	processesPath := flag.String("processes", "", "JSON process table for a live runtime case")
	live := flag.Bool("live", false, "capture the caller's live process table (real PIDs, no corpus injection)")
	outputPath := flag.String("output", "", "JSON output")
	flag.Parse()
	if *homeDir == "" || (*inputDir == "" && !*live && *processesPath == "") {
		fail("home is required; input, processes, or -live must provide a process source")
	}
	restoreHome := config.SetHomeDirectory(*homeDir)
	defer restoreHome()
	engine := discovery.NewEngine()
	if err := engine.LoadRules(*rulesPath); err != nil {
		fail(err.Error())
	}
	engine.SetOffline(true)
	if *live {
		procs, err := scanner.CaptureProcesses()
		if err != nil {
			fail(err.Error())
		}
		engine.SetProcessSnapshot(procs)
	} else if *processesPath != "" {
		procs, err := readProcessFile(*processesPath)
		if err != nil {
			fail(err.Error())
		}
		engine.SetProcessSnapshot(procs)
	} else if *mode == "runtime" {
		procs, err := readProcesses(*inputDir)
		if err != nil {
			fail(err.Error())
		}
		engine.SetProcessSnapshot(procs)
	}
	result, err := engine.Run()
	if err != nil {
		fail(err.Error())
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fail(err.Error())
	}
	if *outputPath != "" {
		if err := os.WriteFile(*outputPath, encoded, 0o600); err != nil {
			fail(err.Error())
		}
		return
	}
	fmt.Println(string(encoded))
}

type caseProcess struct {
	Index    int      `json:"index"`
	Name     string   `json:"name"`
	Argv     []string `json:"argv"`
	Username string   `json:"username"`
}

// readProcessFile reads the corpus's live-process description. The adapter
// assigns synthetic, stable PIDs so the scorer can map results back to the
// case's positional proc:N keys without executing any recorded command.
func readProcessFile(path string) ([]model.ProcessInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var records []caseProcess
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	procs := make([]model.ProcessInfo, 0, len(records))
	for _, record := range records {
		procs = append(procs, model.ProcessInfo{
			PID: 100000 + record.Index, Name: record.Name,
			CmdLine: strings.Join(record.Argv, " "), User: record.Username,
		})
	}
	return procs, nil
}

func readProcesses(inputDir string) ([]model.ProcessInfo, error) {
	type candidate struct {
		path    string
		jsonl   bool
		records bool
	}
	paths := []candidate{
		{path: filepath.Join(inputDir, "osquery_processes.json")},
		{path: filepath.Join(inputDir, "processes.json")},
		{path: filepath.Join(inputDir, "osqueryd_results.jsonl"), jsonl: true},
	}
	for _, item := range paths {
		data, err := os.ReadFile(item.path)
		if err != nil {
			continue
		}
		records, err := decodeProcessRecords(data, item.jsonl)
		if err != nil {
			return nil, err
		}
		procs := make([]model.ProcessInfo, 0, len(records))
		for _, record := range records {
			procs = append(procs, model.ProcessInfo{
				PID: intValue(record.PID), Name: record.Name, Executable: record.Path,
				CmdLine: record.Cmdline, CWD: record.Cwd, PPID: intValue(record.Parent),
				User: record.Username,
			})
		}
		if len(procs) > 0 {
			return procs, nil
		}
		return nil, fmt.Errorf("process snapshot %s contains no rows", item.path)
	}
	return nil, fmt.Errorf("no process snapshot found under %s", inputDir)
}

func decodeProcessRecords(data []byte, jsonl bool) ([]processRecord, error) {
	if !jsonl {
		var records []processRecord
		if err := json.Unmarshal(data, &records); err == nil {
			return records, nil
		}
	}
	var records []processRecord
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64<<10), 8<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			Columns processRecord `json:"columns"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(row.Columns.Name)
		if name == "" && row.Columns.Path == "" {
			continue
		}
		records = append(records, row.Columns)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

func intValue(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case json.Number:
		n, _ := strconv.Atoi(typed.String())
		return n
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(typed))
		return n
	default:
		return 0
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
