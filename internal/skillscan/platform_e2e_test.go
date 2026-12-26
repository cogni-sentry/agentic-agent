package skillscan_test

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentic-agent/internal/explicit"
	"agentic-agent/internal/pki"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/skillscan"
	"agentic-agent/internal/telemetry"
)

func TestManagementPlatformSkillScanEndToEnd(t *testing.T) {
	bundle, err := pki.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	transportCAs, err := bundle.TransportCertPool()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "review-helper")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(root, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte(
		"---\nname: review-helper\ndescription: review selected text\n---\n\nReview selected text without running commands.\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	type uploadRecord struct {
		skillID    string
		terminalID string
		files      []string
		active     string
		count      int
	}
	var mu sync.Mutex
	var upload uploadRecord
	now := time.Now().UTC()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case protocol.PathSkillScanPolicy:
			_ = json.NewEncoder(writer).Encode(protocol.SkillScanPolicy{
				TerminalID: "terminal-platform-e2e", AutoScan: true,
			})
		case protocol.PathSkillScanCommands:
			_ = json.NewEncoder(writer).Encode(map[string]any{"items": []protocol.SkillScanCommand{}})
		case protocol.PathSkillScanUpload:
			if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/gzip" {
				http.Error(writer, "expected management archive upload", http.StatusBadRequest)
				return
			}
			gzipReader, err := gzip.NewReader(request.Body)
			if err != nil {
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			tarReader := tar.NewReader(gzipReader)
			var names []string
			for {
				header, nextErr := tarReader.Next()
				if nextErr == io.EOF {
					break
				}
				if nextErr != nil {
					http.Error(writer, nextErr.Error(), http.StatusBadRequest)
					return
				}
				names = append(names, header.Name)
			}
			_ = gzipReader.Close()
			mu.Lock()
			upload = uploadRecord{
				skillID:    request.Header.Get(protocol.HeaderSkillID),
				terminalID: request.Header.Get(protocol.HeaderTerminalID),
				files:      names,
				active:     request.Header.Get(protocol.HeaderSkillActive),
				count:      upload.count + 1,
			}
			mu.Unlock()
			result := protocol.SkillScanResult{
				SkillID:    request.Header.Get(protocol.HeaderSkillID),
				TerminalID: request.Header.Get(protocol.HeaderTerminalID),
				AgentID:    request.Header.Get(protocol.HeaderSkillAgentID),
				AgentName:  request.Header.Get(protocol.HeaderSkillAgent),
				Name:       request.Header.Get(protocol.HeaderSkillName),
				FilePath:   request.Header.Get(protocol.HeaderSkillPath),
				Digest:     request.Header.Get(protocol.HeaderSkillDigest),
				Status:     "completed", RiskLevel: "medium", RiskScore: 55,
				Summary: "管理平台发现需要复核的行为",
				Findings: []protocol.SkillScanFinding{{
					Title: "宽泛的文件读取范围", Severity: "medium",
					Evidence:       []string{"SKILL.md:2 review selected text"},
					Recommendation: "限制为明确目录和文件类型。",
				}},
				ScannedAt: &now, UpdatedAt: now,
			}
			_ = json.NewEncoder(writer).Encode(result)
		case protocol.PathSkillScanStatus:
			_ = json.NewEncoder(writer).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(writer, request)
		}
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{bundle.GatewayTLSCertificate()},
	})
	go func() { _ = server.Serve(tlsListener) }()
	t.Cleanup(func() { _ = server.Close() })

	store := telemetry.NewStore(1, time.Now(), listener.Addr().String(), "gateway", "", "", nil)
	store.ReplaceAssets([]telemetry.AssetSummary{{
		ID: "managed-agent", DisplayName: "Managed Agent", SkillCount: 1,
		Skills: []telemetry.AssetSkill{{Name: "review-helper", FilePath: skillPath}},
	}}, time.Now())
	gateway, err := explicit.NewProxy(explicit.Config{
		GatewayAddress: listener.Addr().String(), GatewayServerName: "gateway",
		GatewayCAs: transportCAs, ClientCertificate: bundle.GuardTLSCertificate(),
		AppID: "com.example.platform-e2e", TerminalID: "terminal-platform-e2e",
		Telemetry: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !gateway.ManagementConfigured() {
		t.Fatal("terminal proxy did not select the management scan flow")
	}
	manager, err := skillscan.NewManager(
		store, gateway, "terminal-platform-e2e",
		filepath.Join(t.TempDir(), "skill-state.jsonl"), time.Minute, 10<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.Sync(context.Background())
	snapshot := store.Snapshot(telemetry.ResourceSnapshot{}).SkillScan
	if snapshot.Total != 1 || snapshot.Scanned != 1 || snapshot.Errors != 0 ||
		!snapshot.Engine.ManagementConfigured || snapshot.Engine.Configured {
		t.Fatalf("management end-to-end snapshot = %#v", snapshot)
	}
	item := snapshot.Items[0]
	if item.Status != "completed" || item.RiskLevel != "medium" || item.RiskScore != 55 ||
		item.Engine != "management_platform" || len(item.Alerts) != 1 ||
		item.Alerts[0].Description != "宽泛的文件读取范围" ||
		!strings.Contains(item.Alerts[0].Evidence, "SKILL.md:2") {
		t.Fatalf("management end-to-end result = %#v", item)
	}
	manager.Sync(context.Background())
	mu.Lock()
	gotUpload := upload
	mu.Unlock()
	if gotUpload.terminalID != "terminal-platform-e2e" || gotUpload.skillID == "" ||
		gotUpload.active != "false" || len(gotUpload.files) != 1 || gotUpload.files[0] != "SKILL.md" ||
		gotUpload.count != 1 {
		t.Fatalf("management upload = %#v", gotUpload)
	}
	if _, err := manager.ConfigureEngine("scanner.example:8080"); err == nil {
		t.Fatal("management-connected terminal accepted a third-party engine")
	}
}
