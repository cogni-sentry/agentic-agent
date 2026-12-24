package explicit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"agentic-agent/internal/protocol"
)

func (p *Proxy) SkillScanPolicy(ctx context.Context, terminalID string) (protocol.SkillScanPolicy, error) {
	var result protocol.SkillScanPolicy
	request, err := p.skillScanRequest(ctx, http.MethodGet, protocol.PathSkillScanPolicy, terminalID, nil)
	if err != nil {
		return result, err
	}
	response, err := p.healthClient.Do(request)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, gatewayResponseError(response)
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	return result, err
}

func (p *Proxy) SkillScanCommands(ctx context.Context, terminalID string) ([]protocol.SkillScanCommand, error) {
	request, err := p.skillScanRequest(ctx, http.MethodGet, protocol.PathSkillScanCommands, terminalID, nil)
	if err != nil {
		return nil, err
	}
	response, err := p.healthClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, gatewayResponseError(response)
	}
	var result struct {
		Items []protocol.SkillScanCommand `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&result); err != nil {
		return nil, err
	}
	return result.Items, nil
}

func (p *Proxy) UploadSkillArchive(ctx context.Context, metadata protocol.SkillScanResult, archivePath string) (protocol.SkillScanResult, error) {
	file, err := os.Open(archivePath)
	if err != nil {
		return metadata, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return metadata, err
	}
	request, err := p.skillScanRequest(ctx, http.MethodPost, protocol.PathSkillScanUpload, p.config.TerminalID, file)
	if err != nil {
		return metadata, err
	}
	request.ContentLength = info.Size()
	request.Header.Set("Content-Type", "application/gzip")
	request.Header.Set(protocol.HeaderSkillID, metadata.SkillID)
	request.Header.Set(protocol.HeaderSkillAgentID, metadata.AgentID)
	request.Header.Set(protocol.HeaderSkillAgent, metadata.AgentName)
	request.Header.Set(protocol.HeaderSkillName, metadata.Name)
	request.Header.Set(protocol.HeaderSkillPath, metadata.FilePath)
	request.Header.Set(protocol.HeaderSkillDigest, metadata.Digest)
	request.Header.Set(protocol.HeaderSkillType, metadata.SkillType)
	request.Header.Set(protocol.HeaderSkillActive, strconv.FormatBool(!metadata.AutoScan))
	request.Header.Set(protocol.HeaderSkillFetchOnly, strconv.FormatBool(metadata.RequestMode == protocol.SkillCommandFetch))
	response, err := p.healthClient.Do(request)
	if err != nil {
		return metadata, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return metadata, gatewayResponseError(response)
	}
	var result protocol.SkillScanResult
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&result); err != nil {
		return metadata, err
	}
	return result, nil
}

func (p *Proxy) ReportSkillScanStatus(ctx context.Context, update protocol.SkillScanStatusUpdate) error {
	body, err := json.Marshal(update)
	if err != nil {
		return err
	}
	request, err := p.skillScanRequest(ctx, http.MethodPost, protocol.PathSkillScanStatus, p.config.TerminalID, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := p.healthClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return gatewayResponseError(response)
	}
	return nil
}

func (p *Proxy) skillScanRequest(ctx context.Context, method, path, terminalID string, body io.Reader) (*http.Request, error) {
	if p == nil || p.tls == nil || p.healthClient == nil || strings.TrimSpace(p.healthURL) == "" {
		return nil, errors.New("management platform is not configured; terminal is running in local-only mode")
	}
	target := strings.TrimSuffix(p.healthURL, "/healthz") + path
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	request.Host = p.tls.ServerName
	request.Header.Set(protocol.HeaderTerminalID, terminalID)
	if p.config.AppID != "" {
		request.Header.Set(protocol.HeaderAppID, p.config.AppID)
	}
	if p.config.TeamID != "" {
		request.Header.Set(protocol.HeaderTeamID, p.config.TeamID)
	}
	return request, nil
}

func gatewayResponseError(response *http.Response) error {
	if response == nil {
		return fmt.Errorf("gateway returned no response")
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 8<<10))
	return fmt.Errorf("gateway status %s: %s", response.Status, strings.TrimSpace(string(body)))
}
