package explicit

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/telemetry"
)

func TestLocalMITMParsesRepresentativeProviderProtocols(t *testing.T) {
	tests := []struct {
		name                string
		host                string
		path                string
		model               string
		requestBody         string
		requestEncoding     string
		responseBody        string
		responseContentType string
		wantRequestText     string
		wantResponseText    string
		wantRequestAPI      sessionproto.API
		wantResponseAPI     sessionproto.API
	}{
		{
			name: "OpenAI Chat Completions",
			host: "api.openai.com", path: "/v1/chat/completions", model: "gpt-4.1-mini",
			requestBody:     `{"model":"gpt-4.1-mini","messages":[{"role":"system","content":"rules"},{"role":"user","content":"hello openai chat"}]}`,
			requestEncoding: "deflate",
			responseBody: "data: {\"id\":\"chat-1\",\"model\":\"gpt-4.1-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"openai \"}}]}\n\n" +
				"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello openai chat", wantResponseText: "openai answer",
			wantRequestAPI:  sessionproto.APIOpenAIChat,
			wantResponseAPI: sessionproto.APIOpenAIChat,
		},
		{
			name: "OpenAI Responses",
			host: "api.openai.com", path: "/v1/responses", model: "gpt-5-codex",
			requestBody:     `{"model":"gpt-5-codex","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"hello openai responses"}]}]}`,
			requestEncoding: "zstd",
			responseBody: "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"responses answer\"}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"model\":\"gpt-5-codex\",\"status\":\"completed\"}}\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello openai responses", wantResponseText: "responses answer",
			wantRequestAPI:  sessionproto.APIOpenAIResponses,
			wantResponseAPI: sessionproto.APIOpenAIResponses,
		},
		{
			name: "Anthropic Messages",
			host: "api.anthropic.com", path: "/v1/messages", model: "claude-test",
			requestBody:     `{"model":"claude-test","max_tokens":128,"messages":[{"role":"user","content":[{"type":"text","text":"hello anthropic"}]}]}`,
			requestEncoding: "gzip",
			responseBody: "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg-1\",\"model\":\"claude-test\",\"role\":\"assistant\"}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"anthropic answer\"}}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello anthropic", wantResponseText: "anthropic answer",
			wantRequestAPI:  sessionproto.APIAnthropicMessage,
			wantResponseAPI: sessionproto.APIAnthropicMessage,
		},
		{
			name: "DeepSeek Chat Completions",
			host: "api.deepseek.com", path: "/chat/completions", model: "deepseek-chat",
			requestBody:     `{"model":"deepseek-chat","stream":true,"messages":[{"role":"user","content":"hello deepseek"}]}`,
			requestEncoding: "gzip",
			responseBody: "data: {\"id\":\"deepseek-1\",\"model\":\"deepseek-chat\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"deepseek \"}}]}\n\n" +
				"data: {\"id\":\"deepseek-1\",\"model\":\"deepseek-chat\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: [DONE]\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello deepseek",
			wantResponseText:    "deepseek answer",
			wantRequestAPI:      sessionproto.APIOpenAIChat,
			wantResponseAPI:     sessionproto.APIOpenAIChat,
		},
		{
			name: "Gemini GenerateContent",
			host: "generativelanguage.googleapis.com",
			path: "/v1beta/models/gemini-test:streamGenerateContent?alt=sse", model: "gemini-test",
			requestBody:         `{"contents":[{"role":"user","parts":[{"text":"hello gemini"}]}]}`,
			responseBody:        "data: {\"responseId\":\"g-1\",\"modelVersion\":\"gemini-test\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"gemini answer\"}]},\"finishReason\":\"STOP\"}]}\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello gemini", wantResponseText: "gemini answer",
			wantRequestAPI:  sessionproto.APIGeminiGenerate,
			wantResponseAPI: sessionproto.APIGeminiGenerate,
		},
		{
			name: "Block conversation proprietary stream",
			host: "model-service.example.test", path: "/chat/completion", model: "model-example",
			requestBody: `{"client_meta":{"conversation_id":"conversation-example"},"messages":[{"content_block":[{"block_type":10000,"content":{"text_block":{"text":"hello model"}}}]}],"option":{"model_config":{"model_item_key":"model-example"}}}`,
			responseBody: "id: 1\nevent: SSE_ACK\ndata: {\"ack_client_meta\":{\"conversation_id\":\"conversation-example\"}}\n\n" +
				"id: 4\nevent: STREAM_MSG_NOTIFY\ndata: {\"content\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"我是\"}}}]}}\n\n" +
				"id: 6\nevent: STREAM_CHUNK\ndata: {\"patch_op\":[{\"patch_value\":{\"content_block\":[{\"content\":{\"text_block\":{\"text\":\"模型。\"}}}]}}]}\n\n" +
				"id: 8\nevent: SSE_REPLY_END\ndata: {\"model\":\"model-example\"}\n\n",
			responseContentType: "text/event-stream",
			wantRequestText:     "hello model", wantResponseText: "我是模型。",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			requestPayload := []byte(testCase.requestBody)
			wireRequest := append([]byte(nil), requestPayload...)
			switch testCase.requestEncoding {
			case "gzip":
				wireRequest = gzipFixture(t, requestPayload)
			case "deflate":
				wireRequest = rawDeflateFixture(t, requestPayload)
			case "zstd":
				wireRequest = zstdFixture(t, requestPayload)
			}

			origin := httptest.NewTLSServer(http.HandlerFunc(func(
				writer http.ResponseWriter,
				request *http.Request,
			) {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Errorf("read origin request: %v", err)
				}
				if !bytes.Equal(body, wireRequest) {
					t.Errorf("origin wire body changed: got %d bytes", len(body))
				}
				if request.Host != testCase.host {
					t.Errorf("origin host = %q, want %q", request.Host, testCase.host)
				}
				writer.Header().Set("Content-Type", testCase.responseContentType)
				_, _ = io.WriteString(writer, testCase.responseBody)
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
				bytes.NewReader(wireRequest),
			)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			if testCase.requestEncoding != "" {
				request.Header.Set("Content-Encoding", testCase.requestEncoding)
			}
			response, _, err := proxy.forwardLocalMITMRequest(
				request, "https", localMITMConnection{
					target:     testCase.host + ":443",
					source:     "127.0.0.1:53001",
					classifier: &localMITMSessionClassifier{},
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(response.Body); err != nil {
				t.Fatal(err)
			}
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}

			sessions := store.Snapshot(telemetry.ResourceSnapshot{}).Sessions
			if len(sessions) != 1 || sessions[0].TrafficClass != "ai" {
				t.Fatalf("%s sessions = %#v", testCase.name, sessions)
			}
			session, found := store.SessionByID(sessions[0].ID)
			if !found || session.AIContent == nil {
				t.Fatalf("%s captured session = %#v found=%v", testCase.name, session, found)
			}
			content := session.AIContent
			if content.Model != testCase.model {
				t.Fatalf("%s model = %q, want %q", testCase.name, content.Model, testCase.model)
			}
			if content.RequestStructure == nil ||
				!providerMessagesContain(content.RequestStructure.Messages, testCase.wantRequestText) {
				t.Fatalf("%s request structure = %#v", testCase.name, content.RequestStructure)
			}
			if content.ResponseStructure == nil ||
				!providerMessagesEqual(content.ResponseStructure.Messages, testCase.wantResponseText) {
				t.Fatalf("%s response structure = %#v", testCase.name, content.ResponseStructure)
			}
			if testCase.wantRequestAPI != "" &&
				(content.RequestStructure.Protocol == nil ||
					content.RequestStructure.Protocol.API != testCase.wantRequestAPI) {
				t.Fatalf("%s request protocol = %#v", testCase.name, content.RequestStructure.Protocol)
			}
			if testCase.wantResponseAPI != "" &&
				(content.ResponseStructure.Protocol == nil ||
					content.ResponseStructure.Protocol.API != testCase.wantResponseAPI) {
				t.Fatalf("%s response protocol = %#v", testCase.name, content.ResponseStructure.Protocol)
			}
			if content.RequestMatch == nil ||
				content.RequestMatch.Status != aimatch.CoverageComplete {
				t.Fatalf("%s request match = %#v", testCase.name, content.RequestMatch)
			}
			if content.ResponseMatch == nil ||
				content.ResponseMatch.Status != aimatch.CoverageComplete {
				t.Fatalf("%s response match = %#v", testCase.name, content.ResponseMatch)
			}
		})
	}
}

func providerMessagesEqual(
	messages []telemetry.AIMessagePreview,
	want string,
) bool {
	for _, message := range messages {
		if message.Content == want {
			return true
		}
	}
	return false
}

func providerMessagesContain(
	messages []telemetry.AIMessagePreview,
	want string,
) bool {
	for _, message := range messages {
		if strings.Contains(message.Content, want) {
			return true
		}
	}
	return false
}
