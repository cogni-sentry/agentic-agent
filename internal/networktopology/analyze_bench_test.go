package networktopology

import (
	"sync"
	"testing"
	"time"
)

func BenchmarkAnalyzeA2A(b *testing.B) {
	exchange := benchmarkA2AExchange()
	b.ReportAllocs()
	for b.Loop() {
		_ = Analyze(exchange)
	}
}

func BenchmarkAnalyzeMCP(b *testing.B) {
	exchange := benchmarkMCPExchange()
	b.ReportAllocs()
	for b.Loop() {
		_ = Analyze(exchange)
	}
}

func TestAnalyzeConcurrentIsolation(t *testing.T) {
	const workers = 32
	const iterations = 100
	var group sync.WaitGroup
	group.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer group.Done()
			for index := 0; index < iterations; index++ {
				a2a := Analyze(benchmarkA2AExchange())
				mcp := Analyze(benchmarkMCPExchange())
				if len(a2a.Calls) != 1 || a2a.Calls[0].TaskID != "AT-BENCH" ||
					len(mcp.Calls) != 1 || mcp.Calls[0].ToolName != "search_issues" {
					t.Errorf("concurrent analysis mismatch: a2a=%#v mcp=%#v", a2a, mcp)
					return
				}
			}
		}()
	}
	group.Wait()
}

func TestAnalyzeSustainsFiveHundredMixedCallsPerSecond(t *testing.T) {
	started := time.Now()
	for index := 0; index < 500; index++ {
		a2a := benchmarkA2AExchange()
		a2a.ExchangeID = "a2a-" + time.Unix(int64(index), 0).Format("150405")
		mcp := benchmarkMCPExchange()
		mcp.ExchangeID = "mcp-" + time.Unix(int64(index), 0).Format("150405")
		if len(Analyze(a2a).Calls) != 1 || len(Analyze(mcp).Calls) != 1 {
			t.Fatalf("mixed analysis failed at iteration %d", index)
		}
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("1000 protocol analyses took %s; exceeded bounded CPU smoke budget", elapsed)
	}
}

func benchmarkA2AExchange() Exchange {
	return Exchange{
		ExchangeID: "exchange-bench-a2a", FlowID: "flow-bench-a2a",
		TerminalID: "T-A", ChatSessionID: "S-A1",
		Method: "POST", Host: "agent-b.example", Path: "/a2a",
		StatusCode: 200, ObservedAt: time.Unix(1_800_000_000, 0).UTC(),
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"jsonrpc":"2.0","id":"RPC-A","method":"message/send","params":{"message":{"messageId":"AM-BENCH","contextId":"AC-BENCH","taskId":"AT-BENCH"}}}`),
		ResponseBody:    []byte(`{"jsonrpc":"2.0","id":"RPC-A","result":{"id":"AT-BENCH","contextId":"AC-BENCH","status":{"state":"completed"}}}`),
	}
}

func benchmarkMCPExchange() Exchange {
	return Exchange{
		ExchangeID: "exchange-bench-mcp", FlowID: "flow-bench-mcp",
		TerminalID: "T-B", ChatSessionID: "S-B1",
		Method: "POST", Host: "mcp.example", Path: "/mcp",
		StatusCode: 200, ObservedAt: time.Unix(1_800_000_001, 0).UTC(),
		RequestHeaders: map[string][]string{
			"Content-Type":   {"application/json"},
			"Mcp-Session-Id": {"MCP-BENCH"},
		},
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		RequestBody:     []byte(`{"jsonrpc":"2.0","id":"RPC-M","method":"tools/call","params":{"name":"search_issues"}}`),
		ResponseBody:    []byte(`{"jsonrpc":"2.0","id":"RPC-M","result":{"content":[]}}`),
	}
}
