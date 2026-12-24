// Command shadowbench-network-active scores the production active-service
// fingerprinter against loopback fixtures. Corpus content is never executed:
// the benchmark's own mock service module serves the declared responses.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ai-asset-discovery/connectors"
)

type corpus struct {
	Cases []struct {
		ID       string `json:"id"`
		Surface  string `json:"surface"`
		Modality string `json:"modality"`
		Services []struct {
			IP      string `json:"ip"`
			Port    int    `json:"port"`
			Product string `json:"product"`
		} `json:"services"`
		Truth struct {
			Expected []struct {
				Key        string            `json:"key"`
				Label      string            `json:"label"`
				Attributes map[string]string `json:"attributes"`
			} `json:"expected"`
			Tolerated []string `json:"tolerated"`
			Decoys    []string `json:"decoys"`
		} `json:"truth"`
	} `json:"cases"`
}

type caseReport struct {
	ID          string   `json:"id"`
	Status      string   `json:"status"`
	Expected    []string `json:"expected"`
	Matched     []string `json:"matched"`
	FP          []string `json:"fp"`
	FN          []string `json:"fn"`
	LabelErrors []string `json:"label_errors,omitempty"`
	Products    []string `json:"products,omitempty"`
	Issues      []string `json:"issues,omitempty"`
}

type metrics struct {
	Cases       int      `json:"cases"`
	TP          int      `json:"tp"`
	FP          int      `json:"fp"`
	FN          int      `json:"fn"`
	Precision   float64  `json:"precision"`
	Recall      float64  `json:"recall"`
	F1          float64  `json:"f1"`
	Decoys      int      `json:"decoys"`
	TrueNeg     int      `json:"true_negatives"`
	Specificity float64  `json:"specificity"`
	LabelErrors int      `json:"label_errors"`
	Edges       []string `json:"edges"`
}

const driver = `import json, sys
sys.path.insert(0, sys.argv[1])
from tools.shadowbench.cases.mockserv import Services
services = Services(json.load(open(sys.argv[2])))
services.start()
print("READY", flush=True)
sys.stdin.readline()
services.stop()
`

func main() {
	corpusPath := flag.String("corpus", "", "ShadowBench corpus.json")
	benchRoot := flag.String("bench-root", "", "ShadowBench repository root")
	python := flag.String("python", "python3", "Python with benchmark fixture dependencies")
	output := flag.String("output", "", "metrics JSON path")
	reportPath := flag.String("report", "", "case report JSON path")
	flag.Parse()
	if *corpusPath == "" || *benchRoot == "" {
		fail("corpus and bench-root are required")
	}
	data, err := os.ReadFile(*corpusPath)
	if err != nil {
		fail(err.Error())
	}
	var input corpus
	if err := json.Unmarshal(data, &input); err != nil {
		fail(err.Error())
	}
	var summary metrics
	reports := make([]caseReport, 0)
	for _, item := range input.Cases {
		if item.Surface != "network" || item.Modality != "active" {
			continue
		}
		summary.Cases++
		report := caseReport{ID: item.ID, Status: "ok"}
		expected := make(map[string]string)
		for _, truth := range item.Truth.Expected {
			expected[truth.Key] = truth.Label
			report.Expected = append(report.Expected, truth.Key)
		}
		decoys := make(map[string]bool)
		for _, key := range item.Truth.Decoys {
			decoys[key] = true
			summary.Decoys++
		}
		specData, err := json.Marshal(item.Services)
		if err != nil {
			report.Status = "error"
			report.Issues = []string{err.Error()}
			reports = append(reports, report)
			continue
		}
		specPath := filepath.Join(os.TempDir(), "shadowbench-services-"+item.ID+".json")
		if err := os.WriteFile(specPath, specData, 0o600); err != nil {
			fail(err.Error())
		}
		services, err := startFixtures(*python, *benchRoot, specPath)
		if err != nil {
			report.Status = "error"
			report.Issues = []string{err.Error()}
			summary.FN += len(expected)
			reports = append(reports, report)
			continue
		}
		declared := make([]connectors.ActiveService, 0, len(item.Services))
		for _, service := range item.Services {
			declared = append(declared, connectors.ActiveService{IP: service.IP, Port: service.Port})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		result, scanErr := connectors.ActiveScan(ctx, declared)
		cancel()
		services.stop()
		os.Remove(specPath)
		report.Issues = result.Issues
		if scanErr != nil {
			report.Status = "error"
			report.Issues = append(report.Issues, scanErr.Error())
			summary.FN += len(expected)
			reports = append(reports, report)
			continue
		}
		emitted := make(map[string]connectors.Entity)
		for _, entity := range result.Entities {
			emitted[entity.Key] = entity
			report.Products = append(report.Products, entity.Key+"="+entity.Name)
		}
		for key, label := range expected {
			entity, found := emitted[key]
			if !found {
				report.FN = append(report.FN, key)
				summary.FN++
				summary.Edges = append(summary.Edges, "missing:"+item.ID+":"+key)
				continue
			}
			report.Matched = append(report.Matched, key)
			summary.TP++
			if entity.Label != label {
				report.LabelErrors = append(report.LabelErrors, key+":"+entity.Label+"/"+label)
				summary.LabelErrors++
				summary.Edges = append(summary.Edges, "label:"+item.ID+":"+key+":"+entity.Label+"/"+label)
			}
		}
		for key := range emitted {
			if _, found := expected[key]; found {
				continue
			}
			report.FP = append(report.FP, key)
			summary.FP++
			summary.Edges = append(summary.Edges, "false-positive:"+item.ID+":"+key)
		}
		for key := range decoys {
			if _, found := emitted[key]; !found {
				summary.TrueNeg++
			}
		}
		sort.Strings(report.Expected)
		sort.Strings(report.Matched)
		sort.Strings(report.FP)
		sort.Strings(report.FN)
		sort.Strings(report.Products)
		reports = append(reports, report)
	}
	summary.Precision = ratio(summary.TP, summary.TP+summary.FP)
	summary.Recall = ratio(summary.TP, summary.TP+summary.FN)
	summary.F1 = floatRatio(2*summary.Precision*summary.Recall, summary.Precision+summary.Recall)
	summary.Specificity = ratio(summary.TrueNeg, summary.Decoys)
	encoded, _ := json.MarshalIndent(summary, "", "  ")
	if *output != "" {
		if err := os.WriteFile(*output, append(encoded, '\n'), 0o600); err != nil {
			fail(err.Error())
		}
	} else {
		fmt.Println(string(encoded))
	}
	if *reportPath != "" {
		encoded, _ = json.MarshalIndent(reports, "", "  ")
		if err := os.WriteFile(*reportPath, append(encoded, '\n'), 0o600); err != nil {
			fail(err.Error())
		}
	}
}

type fixtureProcess struct {
	command *exec.Cmd
	stdin   io.WriteCloser
}

func startFixtures(python, benchRoot, specPath string) (*fixtureProcess, error) {
	command := exec.Command(python, "-u", "-c", driver, benchRoot, specPath)
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := command.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	response := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		if scanner.Scan() && scanner.Text() == "READY" {
			response <- nil
			return
		}
		response <- fmt.Errorf("fixture did not become ready: %s", scanner.Text())
	}()
	select {
	case readyErr := <-response:
		if readyErr != nil {
			command.Process.Kill()
			command.Wait()
			return nil, readyErr
		}
	case <-time.After(15 * time.Second):
		command.Process.Kill()
		command.Wait()
		return nil, fmt.Errorf("fixture startup timed out")
	}
	_ = stderr
	return &fixtureProcess{command: command, stdin: stdin}, nil
}

func (fixture *fixtureProcess) stop() {
	if fixture.stdin != nil {
		fmt.Fprintln(fixture.stdin)
		fixture.stdin.Close()
	}
	done := make(chan struct{})
	go func() {
		_ = fixture.command.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		fixture.command.Process.Kill()
		<-done
	}
}

func ratio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func floatRatio(numerator, denominator float64) float64 {
	if denominator == 0 {
		return 0
	}
	return numerator / denominator
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(message))
	os.Exit(1)
}
