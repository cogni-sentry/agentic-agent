package explicit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
)

const (
	aiAuditOutboxKind = "ai-audit"
	aiAuditOutboxTTL  = 7 * 24 * time.Hour
)

type aiAuditOutboxEntry struct {
	CreatedAt             time.Time              `json:"created_at"`
	Report                protocol.AIAuditReport `json:"report"`
	LocalMetadata         map[string][]string    `json:"local_metadata,omitempty"`
	LocalStateKey         string                 `json:"local_state_key,omitempty"`
	LocalMessageIDs       []string               `json:"local_message_ids,omitempty"`
	RequestCaptureFile    string                 `json:"request_capture_file,omitempty"`
	RequestCaptureSHA256  string                 `json:"request_capture_sha256,omitempty"`
	RequestCaptureBytes   int64                  `json:"request_capture_bytes,omitempty"`
	ResponseCaptureFile   string                 `json:"response_capture_file,omitempty"`
	ResponseCaptureSHA256 string                 `json:"response_capture_sha256,omitempty"`
	ResponseCaptureBytes  int64                  `json:"response_capture_bytes,omitempty"`
}

func aiAuditOutboxKey(report protocol.AIAuditReport) string {
	return strings.Join([]string{
		strings.TrimSpace(report.ReportID),
		strings.TrimSpace(report.FlowID),
		strings.TrimSpace(report.RequestID),
		strings.TrimSpace(report.Phase),
	}, "\x00")
}

func (p *Proxy) persistAIAuditOutbox(report protocol.AIAuditReport) error {
	store, err := p.localAICaptureStore()
	if err != nil {
		return err
	}
	entry := aiAuditOutboxEntry{
		CreatedAt:             time.Now().UTC(),
		Report:                report,
		LocalMetadata:         cloneAIAuditMetadata(report.LocalMetadata),
		LocalStateKey:         report.LocalStateKey,
		LocalMessageIDs:       append([]string(nil), report.LocalMessageIDs...),
		RequestCaptureFile:    report.RequestCaptureFile,
		RequestCaptureSHA256:  report.RequestCaptureSHA256,
		RequestCaptureBytes:   report.RequestCaptureBytes,
		ResponseCaptureFile:   report.ResponseCaptureFile,
		ResponseCaptureSHA256: report.ResponseCaptureSHA256,
		ResponseCaptureBytes:  report.ResponseCaptureBytes,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return store.WritePending(aiAuditOutboxKind, aiAuditOutboxKey(report), encoded)
}

func (p *Proxy) removeAIAuditOutbox(report protocol.AIAuditReport) error {
	store, err := p.localAICaptureStore()
	if err != nil {
		return err
	}
	return store.RemovePendingKey(aiAuditOutboxKind, aiAuditOutboxKey(report))
}

func (p *Proxy) recoverAIAuditOutbox() {
	if p == nil || p.config.Telemetry == nil ||
		strings.TrimSpace(p.config.Telemetry.StoragePath()) == "" ||
		!p.Ready() || p.aiAuditOutboxRunning.Swap(true) {
		return
	}
	defer p.aiAuditOutboxRunning.Store(false)
	store, err := p.localAICaptureStore()
	if err != nil {
		log.Printf("open AI audit outbox failed: %v", err)
		return
	}
	documents, err := store.ListPending(aiAuditOutboxKind)
	if err != nil {
		log.Printf("list AI audit outbox failed: %v", err)
		return
	}
	for _, document := range documents {
		var entry aiAuditOutboxEntry
		if err := json.Unmarshal(document.Data, &entry); err != nil {
			log.Printf("discard invalid AI audit outbox entry: %v", err)
			_ = store.RemovePending(aiAuditOutboxKind, document.Key)
			continue
		}
		createdAt := entry.CreatedAt
		if createdAt.IsZero() {
			createdAt = document.ModTime
		}
		if time.Since(createdAt) > aiAuditOutboxTTL {
			log.Printf(
				"discard expired AI audit outbox report=%q age=%s",
				entry.Report.ReportID, time.Since(createdAt).Round(time.Second),
			)
			_ = store.RemovePending(aiAuditOutboxKind, document.Key)
			continue
		}
		if missingCapturePath(entry) != "" {
			log.Printf(
				"discard AI audit outbox report=%q because its retained capture no longer exists",
				entry.Report.ReportID,
			)
			_ = store.RemovePending(aiAuditOutboxKind, document.Key)
			continue
		}
		if err := hydrateLegacyCaptureSizes(&entry); err != nil {
			// Keep the entry so a transient permission/stat error does not turn
			// into permanent audit loss. A successful later scan will retry it.
			log.Printf(
				"inspect AI audit outbox report=%q captures failed: %v",
				entry.Report.ReportID,
				err,
			)
			continue
		}
		report := entry.Report
		report.OutboxRecovery = true
		report.LocalMetadata = cloneAIAuditMetadata(entry.LocalMetadata)
		report.LocalStateKey = entry.LocalStateKey
		report.LocalMessageIDs = append([]string(nil), entry.LocalMessageIDs...)
		report.RequestCaptureFile = entry.RequestCaptureFile
		report.RequestCaptureSHA256 = entry.RequestCaptureSHA256
		report.RequestCaptureBytes = entry.RequestCaptureBytes
		report.ResponseCaptureFile = entry.ResponseCaptureFile
		report.ResponseCaptureSHA256 = entry.ResponseCaptureSHA256
		report.ResponseCaptureBytes = entry.ResponseCaptureBytes
		if !p.Ready() {
			return
		}
		outcome := p.submitLocalAIAudit(context.Background(), nil, report)
		if outcome.delivered() {
			p.acknowledgeAIAuditMessages(report, true)
			if err := store.RemovePending(aiAuditOutboxKind, document.Key); err != nil {
				log.Printf("remove delivered AI audit outbox entry failed: %v", err)
			}
		} else if outcome.TransportErr != nil {
			log.Printf(
				"retry AI audit outbox report=%q failed: %v",
				report.ReportID, outcome.TransportErr,
			)
		}
	}
}

func hydrateLegacyCaptureSizes(entry *aiAuditOutboxEntry) error {
	if entry == nil {
		return nil
	}
	for _, capture := range []struct {
		path *string
		size *int64
	}{
		{path: &entry.RequestCaptureFile, size: &entry.RequestCaptureBytes},
		{path: &entry.ResponseCaptureFile, size: &entry.ResponseCaptureBytes},
	} {
		if strings.TrimSpace(*capture.path) == "" || *capture.size > 0 {
			continue
		}
		info, err := os.Stat(*capture.path)
		if err != nil {
			return fmt.Errorf("stat retained capture %q: %w", *capture.path, err)
		}
		if info.Size() <= 0 {
			return fmt.Errorf("retained capture %q is empty", *capture.path)
		}
		*capture.size = info.Size()
	}
	return nil
}

func missingCapturePath(entry aiAuditOutboxEntry) string {
	for _, path := range []string{
		entry.RequestCaptureFile, entry.ResponseCaptureFile,
	} {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return path
		}
	}
	return ""
}

func cloneAIAuditMetadata(metadata map[string][]string) map[string][]string {
	if len(metadata) == 0 {
		return nil
	}
	result := make(map[string][]string, len(metadata))
	for name, values := range metadata {
		result[name] = append([]string(nil), values...)
	}
	return result
}
