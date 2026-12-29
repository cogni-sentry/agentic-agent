package aitraffic

import "testing"

func TestClassifyRegisteredBrowserAIConversations(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		request Request
	}{
		{
			name: "deepseek web completion",
			request: Request{
				Method: "POST", Host: "chat.deepseek.com",
				Path: "/api/v0/chat/completion",
				Body: []byte(`{"private_envelope":"opaque"} `),
			},
		},
		{
			name: "doubao web completion",
			request: Request{
				Method: "POST", Host: "www.doubao.com",
				Path: "/chat/completion",
				Body: []byte("opaque-browser-request"),
			},
		},
		{
			name: "qwen web chat",
			request: Request{
				Method: "POST", Host: "chat2.qianwen.com",
				Path: "/api/v2/chat",
				Body: []byte(`{"encrypted_payload":"opaque"}`),
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := Classify(testCase.request)
			if result.Class != ClassAI || result.Confidence != ConfidenceConfirmed ||
				result.Protocol != "llm_http" ||
				result.Provider != testCase.request.Host {
				t.Fatalf("classification = %#v", result)
			}
		})
	}
}

func TestClassifyDoubaoDesktopModelEndpoint(t *testing.T) {
	for _, host := range []string{
		"api3-pc-lq.doubao.com",
		"api5-pc-lq.doubao.com",
		"api5-normal-lq.doubao.com",
		"api5-normal.doubao.com",
	} {
		result := Classify(Request{
			Method: "POST", Host: host, Path: "/chat/completion",
			ContentType: "application/octet-stream",
			Body:        []byte(`opaque-protobuf-envelope`),
		})
		if result.Class != ClassAI ||
			result.Reason != "Doubao desktop model generation endpoint" ||
			result.Protocol != "llm_http" {
			t.Fatalf("Doubao classification for %q = %#v", host, result)
		}
	}
	for _, request := range []Request{
		{
			Method: "POST", Host: "api3-pc-lq.doubao.com",
			Path: "/im/conversation/info", Body: []byte("state"),
		},
		{
			Method: "GET", Host: "api3-pc-lq.doubao.com",
			Path: "/chat/completion",
		},
		{
			Method: "POST", Host: "api3-pc-lq.doubao.com",
			Path: "/chat/completion",
		},
	} {
		if result := Classify(request); result.Class != ClassNonAI {
			t.Fatalf("non-generation Doubao traffic was classified AI: %#v => %#v", request, result)
		}
	}
}

func TestRegisteredProviderHeuristicRejectsNonConversationTraffic(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		request Request
	}{
		{
			name: "empty generation request",
			request: Request{
				Method: "POST", Host: "chat.deepseek.com",
				Path: "/api/v0/chat/completion",
			},
		},
		{
			name: "accounts endpoint",
			request: Request{
				Method: "POST", Host: "www.doubao.com",
				Path: "/accounts/status/heartbeat",
				Body: []byte(`{"status":"ok"}`),
			},
		},
		{
			name: "session metadata",
			request: Request{
				Method: "POST", Host: "chat.deepseek.com",
				Path: "/api/v0/chat_session/create",
				Body: []byte(`{"client":"web"}`),
			},
		},
		{
			name: "static asset",
			request: Request{
				Method: "POST", Host: "www.qianwen.com",
				Path: "/static/chat/completion.js",
				Body: []byte(`not a conversation`),
			},
		},
		{
			name: "provider lookalike",
			request: Request{
				Method: "POST", Host: "chat.deepseek.com.example.net",
				Path: "/api/v0/chat/completion",
				Body: []byte(`{"private_envelope":"opaque"}`),
			},
		},
		{
			name: "registered domain on unrelated websocket",
			request: Request{
				Method: "GET", Host: "telemetry.doubao.com",
				Path: "/events", WebSocket: true,
			},
		},
		{
			name: "doubao IM synchronization websocket is not model traffic",
			request: Request{
				Method: "GET", Host: "wss100-normal.doubao.com",
				Path: "/ws/v2", WebSocket: true,
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := Classify(testCase.request)
			if result.Class != ClassNonAI || result.Provider != "" {
				t.Fatalf("classification = %#v", result)
			}
		})
	}
}

func TestClassifyWorkBuddyOfficialModelEndpoint(t *testing.T) {
	for _, host := range []string{
		"www.workbuddy.cn",
		"wb.tencentbuddy.com",
		"copilot.tencent.com",
	} {
		result := Classify(Request{
			Method: "POST", Host: host, Path: "/v2/chat/completions",
			ContentType: "application/json",
			Body:        []byte(`{"model":"hy4flash-free","messages":[],"stream":true}`),
		})
		if result.Class != ClassAI ||
			result.Confidence != ConfidenceConfirmed ||
			result.Protocol != "llm_http" ||
			result.Provider != host ||
			result.Reason != "WorkBuddy model generation endpoint" {
			t.Fatalf("WorkBuddy classification for %q = %#v", host, result)
		}
	}

	for _, request := range []Request{
		{
			Method: "GET", Host: "www.workbuddy.cn", Path: "/v2/chat/completions",
			Body: []byte(`{"model":"hy4flash-free"}`),
		},
		{
			Method: "POST", Host: "www.workbuddy.cn", Path: "/v3/config",
			Body: []byte(`{"model":"hy4flash-free"}`),
		},
		{
			Method: "POST", Host: "www.workbuddy.cn", Path: "/v2/chat/completions",
		},
		{
			Method: "POST", Host: "www.workbuddy.cn.example.net", Path: "/v2/chat/completions",
			Body: []byte(`{"model":"hy4flash-free"}`),
		},
	} {
		result := Classify(request)
		if result.Class != ClassNonAI {
			t.Fatalf("unexpected WorkBuddy endpoint match: %#v -> %#v", request, result)
		}
	}
}

func TestBrowserAIProviderOwnershipBoundaries(t *testing.T) {
	for host, want := range map[string]string{
		"chat.deepseek.com":             "deepseek",
		"www.doubao.com":                "doubao",
		"wss100-normal.doubao.com":      "",
		"chat2-api.qianwen.com":         "qwen",
		"qwen.ai":                       "qwen",
		"chatgpt.com":                   "openai",
		"api.deepseek.com":              "",
		"chat.deepseek.com.example.net": "",
	} {
		provider, ok := browserAIProviderForHost(host)
		if got := provider.ID; got != want || ok != (want != "") {
			t.Errorf("provider for %q = %q, %t; want %q, %t", host, got, ok, want, want != "")
		}
	}
}
