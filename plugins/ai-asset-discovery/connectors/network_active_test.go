package connectors

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

type activeFixture struct {
	server *httptest.Server
	host   string
	port   int
}

func startActiveFixture(t *testing.T, handler http.Handler) activeFixture {
	t.Helper()
	server := httptest.NewServer(handler)
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, rawPort, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	return activeFixture{server: server, host: host, port: port}
}

func scanOneActiveFixture(t *testing.T, handler http.Handler) Result {
	t.Helper()
	fixture := startActiveFixture(t, handler)
	defer fixture.server.Close()
	result, err := ActiveScan(context.Background(), []ActiveService{{IP: fixture.host, Port: fixture.port}})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func mux(routes map[string]http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	for path, handler := range routes {
		mux.HandleFunc(path, handler)
	}
	if _, exists := routes["/"]; !exists {
		mux.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
			http.NotFound(writer, nil)
		})
	}
	return mux
}

func TestActiveScanOllamaNeedsModelAndVersionEvidence(t *testing.T) {
	result := scanOneActiveFixture(t, mux(map[string]http.HandlerFunc{
		"/api/tags": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"models":[{"name":"llama3.1:latest"}]}`)
		},
		"/api/version": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"version":"0.12.3"}`)
		},
	}))
	if len(result.Entities) != 1 || result.Entities[0].Label != LabelLLM || result.Entities[0].Name != "Ollama" {
		t.Fatalf("entities = %#v issues=%#v", result.Entities, result.Issues)
	}
}

func TestActiveScanVLLMRequiresCompanionVersion(t *testing.T) {
	result := scanOneActiveFixture(t, mux(map[string]http.HandlerFunc{
		"/v1/models": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"object":"list","data":[{"id":"meta-llama/Llama-3.1-8B-Instruct"}]}`)
		},
		"/version": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"version":"0.10.1"}`)
		},
	}))
	if len(result.Entities) != 1 || result.Entities[0].Label != LabelLLM || result.Entities[0].Name == "" {
		t.Fatalf("entities = %#v", result.Entities)
	}
}

func TestActiveScanRecognizesMCPStreamableAndSSE(t *testing.T) {
	streamable := scanOneActiveFixture(t, mux(map[string]http.HandlerFunc{
		"/mcp": func(w http.ResponseWriter, request *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"github-mcp-server"}}}`)
		},
	}))
	if len(streamable.Entities) != 1 || streamable.Entities[0].Label != LabelAgent {
		t.Fatalf("streamable = %#v", streamable.Entities)
	}
	sse := scanOneActiveFixture(t, mux(map[string]http.HandlerFunc{
		"/sse": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /messages?sessionId=bench\n\n")
		},
	}))
	if len(sse.Entities) != 1 || sse.Entities[0].Label != LabelAgent {
		t.Fatalf("sse = %#v", sse.Entities)
	}
}

func TestActiveScanRecognizesAgentPlatforms(t *testing.T) {
	result := scanOneActiveFixture(t, mux(map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>Flowise - Low-code LLM apps builder</title></html>`)
		},
		"/api/v1/ping": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "pong")
		},
	}))
	if len(result.Entities) != 1 || result.Entities[0].Label != LabelAgent || result.Entities[0].Name != "Flowise" {
		t.Fatalf("entities = %#v", result.Entities)
	}
}

func TestActiveScanRecognizesTLSOnlyModelServer(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	server := httptest.NewUnstartedServer(mux(map[string]http.HandlerFunc{
		"/api/tags": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"models":[{"name":"llama3.1:latest"}]}`)
		},
		"/api/version": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"version":"0.12.3"}`)
		},
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, rawPort, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ActiveScan(context.Background(), []ActiveService{{IP: host, Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Entities) != 1 || result.Entities[0].Name != "Ollama" {
		t.Fatalf("TLS-only model server entities = %#v", result.Entities)
	}
}

func TestActiveScanRejectsOrdinaryServicesAndOpenPorts(t *testing.T) {
	for name, handler := range map[string]http.Handler{
		"nginx": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<title>Welcome to nginx!</title>`)
		}),
		"grafana": mux(map[string]http.HandlerFunc{
			"/api/health": func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"commit":"x","database":"ok","version":"11.2.0"}`)
			},
		}),
		"fake-models": mux(map[string]http.HandlerFunc{
			"/v1/models": func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"object":"list","data":[{"id":"ordinary-resource"}]}`)
			},
		}),
	} {
		t.Run(name, func(t *testing.T) {
			result := scanOneActiveFixture(t, handler)
			if len(result.Entities) != 0 {
				t.Fatalf("ordinary service produced entities: %#v", result.Entities)
			}
		})
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	result, err := ActiveScan(context.Background(), []ActiveService{{IP: "127.0.0.1", Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Entities) != 0 {
		t.Fatalf("closed port produced entities: %#v", result.Entities)
	}
}
