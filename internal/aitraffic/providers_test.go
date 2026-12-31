package aitraffic

import "testing"

func TestClassifyBlockConversationByContentRegardlessOfHost(t *testing.T) {
	requestBody := []byte(`{
		"client_meta":{"conversation_id":"conversation-example"},
		"messages":[{"content_block":[{"block_type":10000,"content":{"text_block":{"text":"hello"}}}]}],
		"option":{"model_config":{"model_item_key":"model-example"}}
	}`)
	for _, host := range []string{
		"api.example.test",
		"one.example.test",
		"two.example.test",
	} {
		result := Classify(Request{
			Method: "POST", Host: host, Path: "/chat/completion",
			ContentType: "application/json",
			Body:        requestBody,
		})
		if result.Class != ClassAI ||
			result.Reason != "block conversation schema" ||
			result.Protocol != "llm_http" ||
			result.Provider != host {
			t.Fatalf("classification for %q = %#v", host, result)
		}
	}
}

func TestClassifyBlockConversationRequiresConversationStructure(t *testing.T) {
	for _, request := range []Request{
		{
			Method: "POST", Host: "api.example.test",
			Path: "/accounts/status", Body: []byte(`{"status":"ok"}`),
		},
		{
			Method: "GET", Host: "api.example.test",
			Path: "/chat/completion",
		},
		{
			Method: "POST", Host: "api.example.test",
			Path: "/chat/completion", Body: []byte(`opaque-host-request`),
		},
	} {
		if result := Classify(request); result.Class != ClassNonAI {
			t.Fatalf("non-conversation traffic was classified AI: %#v => %#v", request, result)
		}
	}
}

func TestClassifyModelStreamByContentRegardlessOfHost(t *testing.T) {
	for _, host := range []string{
		"api.example.test",
		"rotated.example.test",
	} {
		result := Classify(Request{
			Method: "POST", Host: host, Path: "/v2/chat/completions",
			ContentType: "application/json",
			Body:        []byte(`{"model":"model-example","messages":[],"stream":true}`),
		})
		if result.Class != ClassAI ||
			result.Confidence != ConfidenceConfirmed ||
			result.Protocol != "llm_http" ||
			result.Provider != host ||
			result.Reason != "LLM streaming request schema" {
			t.Fatalf("classification for %q = %#v", host, result)
		}
	}
}

func TestClassifyPromptConversationByContentRegardlessOfHost(t *testing.T) {
	for _, host := range []string{
		"api.example.test",
		"rotated.example.test",
	} {
		result := Classify(Request{
			Method: "POST", Host: host, Path: "/completion",
			ContentType: "application/json",
			Body:        []byte(`{"prompt":"hello","chat_session_id":"conversation-example"}`),
		})
		if result.Class != ClassAI ||
			result.Confidence != ConfidenceConfirmed ||
			result.Protocol != "llm_http" ||
			result.Provider != host ||
			result.Reason != "LLM prompt conversation schema" {
			t.Fatalf("classification for %q = %#v", host, result)
		}
	}
}

func TestClassifyStaticHostAndWebSocketHintsAreNotAIEvidence(t *testing.T) {
	for _, request := range []Request{
		{
			Method: "POST", Host: "chat.ai-provider.example.test",
			Path: "/api/v0/chat/completion",
			Body: []byte(`{"private_envelope":"opaque"}`),
		},
		{
			Method: "POST", Host: "www.ai-provider.example.test",
			Path: "/v2/chat/completions",
			Body: []byte(`{"model":"model-example","status":"ready"}`),
		},
		{
			Method: "GET", Host: "socket.ai-provider.example.test",
			Path: "/ws/v2", WebSocket: true,
		},
	} {
		result := Classify(request)
		if result.Class != ClassNonAI || result.Provider != "" {
			t.Fatalf("hostname or transport hint was treated as AI evidence: %#v => %#v", request, result)
		}
	}
}
