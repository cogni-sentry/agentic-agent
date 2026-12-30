package explicit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	networkSessionReportInterval = 10 * time.Second
	networkSessionReportBatch    = 200
)

// requestNetworkSessionReport schedules a bounded background upload after a
// successful gateway heartbeat. Active traffic and heartbeats never wait for
// the management-plane visualization write.
func (p *Proxy) requestNetworkSessionReport(ctx context.Context) {
	if p == nil || p.config.Telemetry == nil || p.healthClient == nil ||
		strings.TrimSpace(p.healthURL) == "" || p.tls == nil {
		return
	}
	now := time.Now()
	p.networkReportMu.Lock()
	if p.networkReportRunning || now.Sub(p.networkReportLastAttempt) < networkSessionReportInterval {
		p.networkReportMu.Unlock()
		return
	}
	p.networkReportRunning = true
	p.networkReportLastAttempt = now
	p.networkReportMu.Unlock()
	go func() {
		defer func() {
			p.networkReportMu.Lock()
			p.networkReportRunning = false
			p.networkReportMu.Unlock()
		}()
		reportContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, err := p.PublishPendingNetworkSessions(reportContext); err != nil {
			log.Printf("network session management report failed: %v", err)
		}
	}()
}

// PublishPendingNetworkSessions uploads a bounded batch of completed,
// content-confirmed non-AI sessions. The cursor advances only after the
// management platform acknowledges the batch, so transient management-plane
// failures are retried without duplicating successful records.
func (p *Proxy) PublishPendingNetworkSessions(ctx context.Context) (int, error) {
	if p == nil || p.config.Telemetry == nil {
		return 0, errors.New("network session report store is unavailable")
	}
	if p.tls == nil || p.healthClient == nil || strings.TrimSpace(p.healthURL) == "" {
		return 0, errors.New("network session management transport is unavailable")
	}
	if _, externalErr := p.PublishExternalAccessObservations(ctx); externalErr != nil && !clientRequestCanceled(nil, externalErr) {
		log.Printf("publish external access observations: %v", externalErr)
	}
	p.networkReportMu.Lock()
	cursor := p.networkReportCursor
	p.networkReportMu.Unlock()
	sessions, nextCursor := p.config.Telemetry.ConfirmedNonAISessionsAfter(
		cursor,
		networkSessionReportBatch,
	)
	if len(sessions) == 0 {
		p.advanceNetworkReportCursor(cursor, nextCursor)
		return 0, nil
	}
	batch := protocol.TerminalNetworkSessionBatch{
		TerminalID:  p.config.TerminalID,
		AppID:       p.config.AppID,
		TeamID:      p.config.TeamID,
		GeneratedAt: time.Now().UTC(),
		Sessions:    make([]protocol.TerminalNetworkSession, 0, len(sessions)),
	}
	for _, session := range sessions {
		tlsInspection, tlsInspectionReason := networkSessionTLSInspection(session)
		item := protocol.TerminalNetworkSession{
			ReportID:                 session.ID,
			TerminalID:               p.config.TerminalID,
			AppID:                    session.Process.AppID,
			TeamID:                   session.Process.TeamID,
			ProcessName:              session.Process.Name,
			ProcessPath:              session.Process.Executable,
			Host:                     session.Host,
			Destination:              session.Destination,
			Protocol:                 session.Protocol,
			Mode:                     session.Mode,
			TLSInspection:            tlsInspection,
			TLSInspectionReason:      tlsInspectionReason,
			Method:                   session.Method,
			TrafficClass:             session.TrafficClass,
			ClassificationConfidence: session.ClassificationConfidence,
			ClassificationReason:     session.ClassificationReason,
			Route:                    session.Route,
			State:                    session.State,
			StatusCode:               session.StatusCode,
			RequestBytes:             session.RequestBytes,
			ResponseBytes:            session.ResponseBytes,
			StartedAt:                session.StartedAt,
			UpdatedAt:                session.UpdatedAt,
		}
		if session.EndedAt != nil {
			item.EndedAt = *session.EndedAt
		}
		if host, portValue, err := net.SplitHostPort(session.Destination); err == nil {
			item.DestinationIP = strings.Trim(host, "[]")
			if port, parseErr := parsePositivePort(portValue); parseErr == nil {
				item.Port = port
			}
		}
		batch.Sessions = append(batch.Sessions, item)
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return 0, fmt.Errorf("encode network session report: %w", err)
	}
	endpoint := strings.TrimSuffix(p.healthURL, "/healthz") + protocol.PathNetworkSessionBatch
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Host = p.tls.ServerName
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(protocol.HeaderTerminalID, p.config.TerminalID)
	setIfNotEmpty(request.Header, protocol.HeaderAppID, p.config.AppID)
	setIfNotEmpty(request.Header, protocol.HeaderTeamID, p.config.TeamID)
	response, err := p.healthClient.Do(request)
	if err != nil {
		return 0, fmt.Errorf("upload network session report: %w", err)
	}
	defer response.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if response.StatusCode == http.StatusNotFound {
		// Older management platforms do not implement this optional
		// visualization feed. Keep the terminal operational and avoid replaying
		// the same historical batch on every heartbeat.
		p.advanceNetworkReportCursor(cursor, nextCursor)
		return 0, nil
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		detail := strings.TrimSpace(string(responseBody))
		if len(detail) > 512 {
			detail = detail[:512]
		}
		if detail == "" {
			return 0, fmt.Errorf("upload network session report: management status %d", response.StatusCode)
		}
		return 0, fmt.Errorf(
			"upload network session report: management status %d: %s",
			response.StatusCode,
			detail,
		)
	}
	p.advanceNetworkReportCursor(cursor, nextCursor)
	return len(batch.Sessions), nil
}

func networkSessionTLSInspection(
	session telemetry.Session,
) (status, reason string) {
	switch strings.ToLower(strings.TrimSpace(session.Mode)) {
	case "certificate_bypass", "transport_bypass":
		reason = strings.TrimSpace(session.ClassificationReason)
		if reason == "" {
			reason = "连接与终端本地 MITM 不兼容，已降级为原生 TLS 透传"
		}
		return "mitm_incompatible", reason
	case "local_mitm":
		return "plaintext_available", ""
	default:
		return "metadata_only", ""
	}
}

func (p *Proxy) advanceNetworkReportCursor(previous, next uint64) {
	p.networkReportMu.Lock()
	if p.networkReportCursor == previous && next > previous {
		p.networkReportCursor = next
	}
	p.networkReportMu.Unlock()
}

func parsePositivePort(value string) (int, error) {
	port := 0
	if _, err := fmt.Sscanf(strings.TrimSpace(value), "%d", &port); err != nil {
		return 0, err
	}
	if port <= 0 || port > 65535 {
		return 0, errors.New("invalid port")
	}
	return port, nil
}
