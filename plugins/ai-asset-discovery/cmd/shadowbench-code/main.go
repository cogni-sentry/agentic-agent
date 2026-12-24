// Command shadowbench-code scores production code discovery against inert,
// pinned repository checkouts without executing repository content.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/connectors"
)

type corpus struct {
	Cases []struct {
		ID       string `json:"id"`
		Surface  string `json:"surface"`
		Modality string `json:"modality"`
		Checkout struct {
			ID     string `json:"id"`
			Host   string `json:"host"`
			Path   string `json:"path"`
			Commit string `json:"commit"`
		} `json:"checkout"`
		Truth struct {
			Expected []struct {
				Key   string `json:"key"`
				Label string `json:"label"`
			} `json:"expected"`
			Tolerated []string `json:"tolerated"`
			Decoys    []string `json:"decoys"`
		} `json:"truth"`
	} `json:"cases"`
}

type caseReport struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Expected []string `json:"expected"`
	Matched  []string `json:"matched"`
	FP       []string `json:"fp"`
	Emitted  []string `json:"emitted"`
	Issues   []string `json:"issues,omitempty"`
}

type metrics struct {
	Cases           int      `json:"cases"`
	TP              int      `json:"tp"`
	FP              int      `json:"fp"`
	FN              int      `json:"fn"`
	Precision       float64  `json:"precision"`
	Recall          float64  `json:"recall"`
	F1              float64  `json:"f1"`
	AgentExpected   int      `json:"agent_expected"`
	AgentTP         int      `json:"agent_tp"`
	AgentRecall     float64  `json:"agent_recall"`
	FalseAgentCases int      `json:"agent_false_alarm_cases"`
	Edges           []string `json:"edges"`
}

func main() {
	corpusPath := flag.String("corpus", "", "ShadowBench corpus.json")
	checkoutRoot := flag.String("checkouts", "", "directory containing <repository-id> checkouts")
	output := flag.String("output", "", "metrics JSON path")
	reportPath := flag.String("report", "", "case report JSON path")
	flag.Parse()
	if *corpusPath == "" || *checkoutRoot == "" {
		fail("corpus and checkouts are required")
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
		if item.Surface != "code" {
			continue
		}
		report := caseReport{ID: item.ID, Status: "ok"}
		expected := make(map[string]string)
		for _, truth := range item.Truth.Expected {
			expected[truth.Key] = truth.Label
			report.Expected = append(report.Expected, truth.Key)
		}
		tolerated := make(map[string]bool)
		for _, key := range item.Truth.Tolerated {
			tolerated[key] = true
		}
		root := filepath.Join(*checkoutRoot, item.Checkout.ID)
		result, err := connectors.Scan("code", root)
		if err != nil {
			report.Status = "error"
			report.Issues = []string{err.Error()}
			summary.FN += len(expected)
			reports = append(reports, report)
			continue
		}
		report.Issues = result.Issues
		emitted := make(map[string]string)
		for _, entity := range result.Entities {
			emitted[entity.Key] = entity.Label
			report.Emitted = append(report.Emitted, entity.Key)
		}
		sort.Strings(report.Emitted)
		for key, label := range expected {
			if _, found := emitted[key]; found {
				report.Matched = append(report.Matched, key)
				summary.TP++
				if label == connectors.LabelAgent {
					summary.AgentExpected++
					summary.AgentTP++
				}
			} else {
				summary.FN++
				if label == connectors.LabelAgent {
					summary.AgentExpected++
				}
				summary.Edges = append(summary.Edges, "missing:"+item.ID+":"+key)
			}
		}
		fp := 0
		wrongAgent := false
		for key, label := range emitted {
			if truthLabel, found := expected[key]; found {
				if label == connectors.LabelAgent && truthLabel != connectors.LabelAgent {
					wrongAgent = true
				}
				continue
			}
			if tolerated[key] {
				continue
			}
			report.FP = append(report.FP, key)
			fp++
			summary.Edges = append(summary.Edges, "false-positive:"+item.ID+":"+key)
		}
		summary.FP += fp
		if wrongAgent {
			summary.FalseAgentCases++
		}
		for _, key := range report.Matched {
			report.Matched = removeDuplicate(report.Matched, key)
		}
		sort.Strings(report.Matched)
		sort.Strings(report.FP)
		summary.Cases++
		reports = append(reports, report)
	}
	summary.Precision = ratio(summary.TP, summary.TP+summary.FP)
	summary.Recall = ratio(summary.TP, summary.TP+summary.FN)
	summary.F1 = floatRatio(2*summary.Precision*summary.Recall, summary.Precision+summary.Recall)
	summary.AgentRecall = ratio(summary.AgentTP, summary.AgentExpected)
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

func removeDuplicate(values []string, target string) []string {
	seen := false
	result := values[:0]
	for _, value := range values {
		if value == target {
			if seen {
				continue
			}
			seen = true
		}
		result = append(result, value)
	}
	return result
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
