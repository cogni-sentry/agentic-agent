package aitraffic

import "testing"

func TestMCPSamplingRequestIsClassifiedAsMCP(t *testing.T) {
	body := []byte(`{
		"jsonrpc":"2.0",
		"id":"sampling-1",
		"method":"sampling/createMessage",
		"params":{
			"messages":[{
				"role":"user",
				"content":{"type":"text","text":"synthetic sampling prompt"}
			}],
			"maxTokens":64
		}
	}`)
	for _, path := range []string{"/mcp", "/rpc"} {
		result := Classify(Request{
			Method:      "POST",
			Host:        "mcp.example.test",
			Path:        path,
			ContentType: "application/json",
			Body:        body,
		})
		if result.Class != ClassAI || result.Protocol != "mcp" {
			t.Fatalf("sampling at %s classified as class=%q protocol=%q reason=%q",
				path, result.Class, result.Protocol, result.Reason)
		}
	}
}
