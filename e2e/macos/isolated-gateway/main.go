// Command isolated-gateway is a minimal mTLS management-gateway fixture for
// the macOS isolated E2E scripts. It deliberately keeps all state in memory
// and listens only on a caller-provided loopback address.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"agentic-agent/internal/protocol"
)

type capture struct {
	data []byte
}

type gateway struct {
	mu       sync.Mutex
	captures map[string]*capture
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "loopback address to listen on")
	certificate := flag.String("cert", "", "PEM server certificate")
	key := flag.String("key", "", "PEM server private key")
	clientCA := flag.String("client-ca", "", "PEM CA used to verify the Guard mTLS client")
	flag.Parse()
	if *certificate == "" || *key == "" || *clientCA == "" {
		log.Fatal("--cert, --key, and --client-ca are required")
	}
	pair, err := tls.LoadX509KeyPair(*certificate, *key)
	if err != nil {
		log.Fatalf("load server key pair: %v", err)
	}
	clientPEM, err := os.ReadFile(*clientCA)
	if err != nil {
		log.Fatalf("read client CA: %v", err)
	}
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(clientPEM) {
		log.Fatal("client CA file contains no certificate")
	}
	service := &gateway{captures: make(map[string]*capture)}
	server := &http.Server{
		Handler:           service,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clients,
			NextProtos:   []string{http2.NextProtoTLS, "http/1.1"},
		},
	}
	if err := http2.ConfigureServer(server, &http2.Server{}); err != nil {
		log.Fatalf("configure HTTP/2: %v", err)
	}
	listener, err := tls.Listen("tcp", *listen, server.TLSConfig)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	fmt.Printf("GATEWAY_READY %s\n", listener.Addr())
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func (service *gateway) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	switch request.URL.Path {
	case "/healthz":
		writeJSON(writer, http.StatusOK, map[string]any{"status": "ok", "http2": request.ProtoMajor == 2})
	case protocol.PathAIMatchRules:
		// The built-in Guard rule bundle is sufficient for this transport E2E.
		http.NotFound(writer, request)
	case protocol.PathAICapture:
		service.handleCapture(writer, request)
	case protocol.PathAIAudit:
		service.handleAudit(writer, request)
	case protocol.PathPlatformAuditResults:
		writeJSON(writer, http.StatusOK, protocol.PlatformAuditResultsResponse{
			GeneratedAt: time.Now().UTC(),
			Items:       []protocol.PlatformAuditResult{},
		})
	case protocol.PathSkillScanPolicy:
		writeJSON(writer, http.StatusOK, protocol.SkillScanPolicy{
			TerminalID:       request.Header.Get(protocol.HeaderTerminalID),
			AutoScan:         false,
			SyncIntervalSecs: 300,
			Revision:         "macos-isolated-e2e",
		})
	case protocol.PathSkillScanCommands:
		writeJSON(writer, http.StatusOK, struct {
			Items []protocol.SkillScanCommand `json:"items"`
		}{Items: []protocol.SkillScanCommand{}})
	default:
		http.NotFound(writer, request)
	}
	if !strings.HasPrefix(request.URL.Path, "/internal/guard/ai-") &&
		!strings.HasPrefix(request.URL.Path, "/agenticguard/api/") {
		fmt.Printf("REQUEST %s %s HTTP/%d.%d\n", request.Method, request.URL.Path, request.ProtoMajor, request.ProtoMinor)
	}
}

func (service *gateway) handleCapture(writer http.ResponseWriter, request *http.Request) {
	if request.ProtoMajor != 2 {
		http.Error(writer, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
		return
	}
	headers := request.Header
	id := headers.Get(protocol.HeaderAICaptureID)
	direction := headers.Get(protocol.HeaderAICaptureDirection)
	wantSHA := strings.ToLower(headers.Get(protocol.HeaderAICaptureSHA256))
	total, totalOK := headerInt64(headers.Get(protocol.HeaderAICaptureTotal))
	offset, offsetOK := headerInt64(headers.Get(protocol.HeaderAICaptureOffset))
	if id == "" || direction == "" || wantSHA == "" || !totalOK || !offsetOK ||
		total < 0 || offset < 0 || offset > total {
		http.Error(writer, "invalid capture headers", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, total-offset+1))
	if err != nil || int64(len(body)) > total-offset {
		http.Error(writer, "invalid capture body", http.StatusBadRequest)
		return
	}
	service.mu.Lock()
	item := service.captures[id]
	if item == nil {
		item = &capture{}
		service.captures[id] = item
	}
	if offset != int64(len(item.data)) {
		service.mu.Unlock()
		http.Error(writer, "capture offset gap", http.StatusConflict)
		return
	}
	item.data = append(item.data, body...)
	complete := int64(len(item.data)) == total
	sum := ""
	if complete {
		digest := sha256.Sum256(item.data)
		sum = hex.EncodeToString(digest[:])
		if !strings.EqualFold(sum, wantSHA) {
			delete(service.captures, id)
			service.mu.Unlock()
			http.Error(writer, "capture digest mismatch", http.StatusBadRequest)
			return
		}
	}
	stored := int64(len(item.data))
	service.mu.Unlock()
	status := http.StatusAccepted
	if complete {
		status = http.StatusCreated
	}
	writeJSON(writer, status, protocol.AICaptureReceipt{
		CaptureID: id,
		Direction: direction,
		Bytes:     stored,
		Offset:    stored,
		Total:     total,
		Complete:  complete,
		SHA256:    sum,
	})
	fmt.Printf("CAPTURE direction=%s bytes=%d complete=%t\n", direction, stored, complete)
}

func (service *gateway) handleAudit(writer http.ResponseWriter, request *http.Request) {
	if request.ProtoMajor != 2 {
		http.Error(writer, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
		return
	}
	var report struct {
		ReportID string `json:"report_id"`
		Phase    string `json:"phase"`
	}
	if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
		http.Error(writer, "decode audit report", http.StatusBadRequest)
		return
	}
	if report.ReportID == "" || report.Phase == "" {
		http.Error(writer, "incomplete audit report", http.StatusBadRequest)
		return
	}
	writeJSON(writer, http.StatusOK, protocol.AIAuditDecisionResponse{
		Decision: protocol.AIAuditDecisionAllow,
		Mode:     "protect",
		ReportID: report.ReportID,
	})
	fmt.Printf("AUDIT phase=%s report=%s\n", report.Phase, report.ReportID)
}

func headerInt64(value string) (int64, bool) {
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
