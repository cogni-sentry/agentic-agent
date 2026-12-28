package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMParsesMCPAndA2AJSONRPC(t *testing.T) {
	tests := []struct {
		name, host, path    string
		requestBody         string
		responseBody        string
		responseContentType string
		wantAPI             sessionproto.API
		wantMethod          string
		wantResponse        string
		wantStop            string
		wantFile            bool
		wantData            bool
	}{
		{
			name: "MCP tool call over ordinary TLS",
			host: "mcp.example.test", path: "/mcp",
			requestBody:         `{"jsonrpc":"2.0","id":"rpc-1","method":"tools/call","params":{"name":"read_file","arguments":{"path":"placeholder.txt"}}}`,
			responseBody:        `{"jsonrpc":"2.0","id":"rpc-1","result":{"content":[{"type":"text","text":"mcp tool result"}]}}`,
			responseContentType: "application/json",
			wantAPI:             sessionproto.APIMCP,
			wantMethod:          "read_file",
			wantResponse:        "mcp tool result",
		},
		{
			name: "A2A message send over ordinary TLS",
			host: "a2a.example.test", path: "/rpc",
			requestBody:         `{"jsonrpc":"2.0","id":"a2a-1","method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello a2a"}]}}}`,
			responseBody:        `{"jsonrpc":"2.0","id":"a2a-1","result":{"id":"task-1","status":{"state":"completed"},"artifacts":[{"parts":[{"kind":"text","text":"a2a answer"}]}]}}`,
			responseContentType: "application/json",
			wantAPI:             sessionproto.APIA2A,
			wantMethod:          "message/send",
			wantResponse:        "a2a answer",
			wantStop:            "stop",
		},
		{
			name: "A2A direct Message over ordinary TLS",
			host: "a2a.example.test", path: "/rpc",
			requestBody:         `{"jsonrpc":"2.0","id":"a2a-direct","method":"message/send","params":{"message":{"role":"user","messageId":"m1","parts":[{"kind":"text","text":"hello direct a2a"}]}}}`,
			responseBody:        `{"jsonrpc":"2.0","id":"a2a-direct","result":{"role":"agent","messageId":"m2","parts":[{"kind":"text","text":"direct a2a answer"},{"kind":"file","file":{"name":"report.txt","mimeType":"text/plain","fileWithUri":"https://example.test/report.txt"}},{"kind":"data","data":{"status":"ok"}}]}}`,
			responseContentType: "application/json",
			wantAPI:             sessionproto.APIA2A,
			wantMethod:          "message/send",
			wantResponse:        "direct a2a answer",
			wantStop:            "stop",
			wantFile:            true,
			wantData:            true,
		},
		{
			name: "A2A message stream over SSE",
			host: "a2a.example.test", path: "/rpc",
			requestBody: `{"jsonrpc":"2.0","id":"a2a-2","method":"message/stream","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello a2a stream"}]}}}`,
			responseBody: "event: artifact\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-2\",\"result\":{\"artifact\":{\"parts\":[{\"kind\":\"text\",\"text\":\"a2a stream answer\"}]}}}\n\n" +
				"event: status\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-2\",\"result\":{\"final\":true,\"status\":{\"state\":\"completed\"}}}\n\n",
			responseContentType: "text/event-stream",
			wantAPI:             sessionproto.APIA2A,
			wantMethod:          "message/stream",
			wantResponse:        "a2a stream answer",
			wantStop:            "stop",
		},
		{
			name: "A2A direct Message stream over SSE",
			host: "a2a.example.test", path: "/rpc",
			requestBody: `{"jsonrpc":"2.0","id":"a2a-direct-stream","method":"message/stream","params":{"message":{"role":"user","messageId":"m3","parts":[{"kind":"text","text":"hello direct stream"}]}}}`,
			responseBody: "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-direct-stream\",\"result\":{\"role\":\"agent\",\"messageId\":\"m4\",\"parts\":[{\"kind\":\"text\",\"text\":\"direct stream answer\"}]}}\n\n" +
				"event: status\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a2a-direct-stream\",\"result\":{\"final\":true,\"status\":{\"state\":\"completed\"}}}\n\n",
			responseContentType: "text/event-stream",
			wantAPI:             sessionproto.APIA2A,
			wantMethod:          "message/stream",
			wantResponse:        "direct stream answer",
			wantStop:            "stop",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			requestPayload := []byte(testCase.requestBody)
			responsePayload := []byte(testCase.responseBody)
			origin := httptest.NewTLSServer(http.HandlerFunc(func(
				writer http.ResponseWriter,
				request *http.Request,
			) {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Errorf("read origin request: %v", err)
				}
				if !bytes.Equal(body, requestPayload) {
					t.Errorf("JSON-RPC request wire bytes changed: got %q", body)
				}
				if request.Host != testCase.host {
					t.Errorf("origin host = %q, want %q", request.Host, testCase.host)
				}
				writer.Header().Set("Content-Type", testCase.responseContentType)
				_, _ = writer.Write(responsePayload)
			}))
			defer origin.Close()

			direct := &http.Transport{
				ForceAttemptHTTP2: false,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
					return dialTLSTestServer(origin.Listener.Addr().String())
				},
			}
			store := telemetry.NewStore(1, time.Now(), "", "", "", "", nil)
			proxy := &Proxy{
				config:              Config{Telemetry: store},
				directHTTPTransport: direct,
			}
			request, err := http.NewRequest(
				http.MethodPost,
				"https://"+testCase.host+testCase.path,
				bytes.NewReader(requestPayload),
			)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			response, _, err := proxy.forwardLocalMITMRequest(
				request, "https", localMITMConnection{
					target:     testCase.host + ":443",
					source:     "127.0.0.1:53002",
					classifier: &localMITMSessionClassifier{},
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			wireResponse, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(wireResponse, responsePayload) {
				t.Fatalf("JSON-RPC response wire bytes changed: got %q", wireResponse)
			}

			sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
			if len(sessions) != 1 || sessions[0].TrafficClass != "ai" {
				t.Fatalf("sessions = %#v", sessions)
			}
			session, found := store.SessionByID(sessions[0].ID)
			if !found || session.AIContent == nil {
				t.Fatalf("captured session = %#v found=%v", session, found)
			}
			content := session.AIContent
			if content.RequestStructure == nil || content.RequestStructure.Protocol == nil ||
				content.RequestStructure.Protocol.API != testCase.wantAPI {
				t.Fatalf("request protocol = %#v", content.RequestStructure)
			}
			if content.ResponseStructure == nil || content.ResponseStructure.Protocol == nil ||
				content.ResponseStructure.Protocol.API != testCase.wantAPI {
				t.Fatalf("response protocol = %#v", content.ResponseStructure)
			}
			if !providerMessagesEqual(content.ResponseStructure.Messages, testCase.wantResponse) {
				t.Fatalf("response messages = %#v", content.ResponseStructure)
			}
			if testCase.wantStop != "" &&
				content.ResponseStructure.Protocol.StopReason != testCase.wantStop {
				t.Fatalf("stop reason = %q, want %q",
					content.ResponseStructure.Protocol.StopReason, testCase.wantStop)
			}
			if content.RequestMatch == nil || content.RequestMatch.Status != aimatch.CoverageComplete ||
				content.ResponseMatch == nil || content.ResponseMatch.Status != aimatch.CoverageComplete {
				t.Fatalf("rule coverage request=%#v response=%#v",
					content.RequestMatch, content.ResponseMatch)
			}
			if testCase.wantAPI == sessionproto.APIMCP {
				foundToolCall := false
				for _, block := range content.RequestStructure.Protocol.Blocks {
					if block.Kind == sessionproto.BlockToolCall && block.Name == testCase.wantMethod {
						foundToolCall = true
					}
				}
				if !foundToolCall {
					t.Fatalf("MCP tool block missing: %#v", content.RequestStructure.Protocol.Blocks)
				}
			}
			if testCase.wantAPI == sessionproto.APIA2A {
				foundAssistantText := false
				foundFile, foundData := false, false
				for _, block := range content.ResponseStructure.Protocol.Blocks {
					if block.Direction == "response" && block.Role == "assistant" &&
						block.Kind == sessionproto.BlockText && block.Bytes > 0 {
						foundAssistantText = true
					}
					if block.Direction == "response" && block.Role == "assistant" &&
						block.Kind == sessionproto.BlockFile && block.Name == "report.txt" {
						foundFile = true
					}
					if block.Direction == "response" && block.Role == "assistant" &&
						block.Kind == sessionproto.BlockUnknown && block.Name == "data" {
						foundData = true
					}
				}
				if !foundAssistantText {
					t.Fatalf("A2A assistant text block missing: %#v",
						content.ResponseStructure.Protocol.Blocks)
				}
				if testCase.wantFile != foundFile || testCase.wantData != foundData {
					t.Fatalf("A2A richer part blocks file=%v data=%v: %#v",
						foundFile, foundData, content.ResponseStructure.Protocol.Blocks)
				}
			}
		})
	}
}
