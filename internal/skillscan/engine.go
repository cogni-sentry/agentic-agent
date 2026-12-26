package skillscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/telemetry"
)

const (
	ThirdPartyMaxArchiveBytes int64 = 50 << 20
	DefaultEngineTimeout            = 10 * time.Minute
	defaultRateLimitDelay           = 30 * time.Second
	engineScanPath                  = "/api/v1/scans"
	maxEngineResponseBytes    int64 = 16 << 20
)

// EngineScan is the normalized subset used by the terminal. Unknown response
// fields are deliberately ignored so a scanner can add statistics without
// breaking local scans.
type EngineScan struct {
	ScanID          string
	BranchID        string
	Status          string
	Conclusion      string
	UnitDescription string
	Source          string
	CacheHit        bool
	RiskLevel       string
	Risk            bool
	Confidence      *float64
	Alerts          []telemetry.SkillScanAlert
	Stats           *telemetry.SkillScanStats
}

type engineScanner interface {
	Scan(context.Context, string, string) (EngineScan, error)
}

// RateLimitedError is a normal scheduler signal, not a failed scan. Guard must
// keep the Skill pending and retry no earlier than RetryAt.
type RateLimitedError struct {
	RetryAt    time.Time
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return "扫描引擎限速，正在等待自动重试"
}

type engineRequestError struct {
	StatusCode int
	Message    string
	Retryable  bool
}

func (e *engineRequestError) Error() string {
	return e.Message
}

type engineClient struct {
	scanURL string
	client  *http.Client
}

// NormalizeEngineEndpoint accepts only a hostname or IP literal with an
// optional port. HTTPS and the API path are fixed and cannot be overridden.
func NormalizeEngineEndpoint(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if strings.Contains(value, "://") {
		return "", errors.New("只填写域名或 IP，不要包含 https://")
	}
	if strings.ContainsAny(value, "/?#@") || strings.ContainsAny(value, " \t\r\n") {
		return "", errors.New("扫描引擎地址只支持域名或 IP，可附加端口")
	}

	host, port := value, "443"
	if ip := net.ParseIP(value); ip == nil {
		if parsedHost, parsedPort, err := net.SplitHostPort(value); err == nil {
			host, port = parsedHost, parsedPort
		} else if strings.Count(value, ":") == 1 {
			return "", errors.New("扫描引擎端口必须是 1-65535 的数字")
		}
	}
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	ip := net.ParseIP(host)
	if ip == nil && !validEngineHostname(host) {
		return "", errors.New("扫描引擎域名或 IP 无效")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", errors.New("扫描引擎端口必须是 1-65535 的数字")
	}
	if ip != nil {
		host = ip.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(portNumber)), nil
}

func validEngineHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' ||
				character >= 'A' && character <= 'Z' ||
				character >= '0' && character <= '9' ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func newEngineClient(endpoint string) (*engineClient, error) {
	canonical, err := NormalizeEngineEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if canonical == "" {
		return nil, errors.New("扫描引擎地址不能为空")
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: DefaultEngineTimeout,
	}
	return newEngineClientWithHTTPClient(canonical, &http.Client{
		Transport: transport,
		Timeout:   DefaultEngineTimeout,
	})
}

func newEngineClientWithHTTPClient(endpoint string, client *http.Client) (*engineClient, error) {
	canonical, err := NormalizeEngineEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if canonical == "" {
		return nil, errors.New("扫描引擎地址不能为空")
	}
	if client == nil {
		return nil, errors.New("扫描引擎 HTTP 客户端不能为空")
	}
	return &engineClient{
		scanURL: "https://" + canonical + engineScanPath,
		client:  client,
	}, nil
}

func (c *engineClient) Scan(ctx context.Context, archivePath, skillName string) (EngineScan, error) {
	if c == nil || c.client == nil || c.scanURL == "" {
		return EngineScan{}, errors.New("扫描引擎未配置")
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return EngineScan{}, fmt.Errorf("读取 Skill 压缩包: %w", err)
	}
	if info.Size() > ThirdPartyMaxArchiveBytes {
		return EngineScan{}, ErrArchiveTooLarge
	}

	requestCtx, cancel := context.WithTimeout(ctx, DefaultEngineTimeout)
	defer cancel()
	body, contentType := multipartScanRequest(archivePath, info, skillName)
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, c.scanURL, body)
	if err != nil {
		_ = body.Close()
		return EngineScan{}, err
	}
	request.Header.Set("Content-Type", contentType)

	response, err := c.client.Do(request)
	if err != nil {
		_ = body.Close()
		if ctx.Err() != nil {
			return EngineScan{}, &engineRequestError{
				Message:   "Skill 扫描已取消",
				Retryable: true,
			}
		}
		return EngineScan{}, &engineRequestError{
			Message:   "无法连接第三方扫描引擎，请检查地址、网络和服务状态",
			Retryable: true,
		}
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, maxEngineResponseBytes+1))
	if readErr != nil {
		return EngineScan{}, &engineRequestError{
			Message:   "读取扫描引擎响应失败",
			Retryable: true,
		}
	}
	if int64(len(responseBody)) > maxEngineResponseBytes {
		return EngineScan{}, &engineRequestError{
			Message: "扫描引擎响应超过 16 MiB 安全上限",
		}
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return EngineScan{}, rateLimitError(response.Header.Get("Retry-After"), time.Now().UTC())
	}
	if response.StatusCode != http.StatusOK {
		message := engineErrorMessage(responseBody)
		if message == "" {
			message = fmt.Sprintf("扫描引擎返回 HTTP %d", response.StatusCode)
		}
		return EngineScan{}, &engineRequestError{
			StatusCode: response.StatusCode,
			Message:    message,
			Retryable:  response.StatusCode >= 500,
		}
	}

	var payload engineResponse
	if err := json.Unmarshal(responseBody, &payload); err != nil {
		return EngineScan{}, &engineRequestError{
			Message: "扫描引擎返回了无法识别的结果，请确认服务实现了 DeepSkills 扫描 API",
		}
	}
	return normalizeEngineResponse(payload)
}

func multipartScanRequest(archivePath string, info os.FileInfo, skillName string) (io.ReadCloser, string) {
	reader, writer := io.Pipe()
	form := multipart.NewWriter(writer)
	go func() {
		file, err := os.Open(archivePath)
		if err != nil {
			_ = writer.CloseWithError(err)
			return
		}
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", fmt.Sprintf(
			`form-data; name="file"; filename="%s"`, safeEngineFilename(skillName),
		))
		header.Set("Content-Type", "application/zip")
		part, err := form.CreatePart(header)
		if err == nil {
			_, err = io.Copy(part, io.LimitReader(file, info.Size()+1))
		}
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = form.WriteField("use_cache", "true")
		}
		if closeErr := form.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = writer.CloseWithError(err)
			return
		}
		_ = writer.Close()
	}()
	return reader, form.FormDataContentType()
}

func safeEngineFilename(skillName string) string {
	name := strings.TrimSpace(filepath.Base(skillName))
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "skill"
	}
	var cleaned strings.Builder
	for _, character := range name {
		if character < 32 || character == '"' || character == '\\' || character == '/' {
			cleaned.WriteByte('-')
		} else {
			cleaned.WriteRune(character)
		}
	}
	name = strings.TrimSpace(cleaned.String())
	if name == "" || name == "." {
		name = "skill"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".zip") {
		name += ".zip"
	}
	return name
}

func rateLimitError(retryAfter string, now time.Time) *RateLimitedError {
	delay := parseRetryAfter(retryAfter, now)
	return &RateLimitedError{
		RetryAfter: delay,
		RetryAt:    now.Add(delay),
	}
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		const maxRetryAfterSeconds = int64((1<<63 - 1) / int64(time.Second))
		if seconds > maxRetryAfterSeconds {
			seconds = maxRetryAfterSeconds
		}
		return time.Duration(seconds) * time.Second
	}
	if retryAt, err := http.ParseTime(value); err == nil {
		if delay := retryAt.Sub(now); delay > 0 {
			return delay
		}
		return 0
	}
	return defaultRateLimitDelay
}

func engineErrorMessage(body []byte) string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &payload) == nil {
		return strings.TrimSpace(payload.Error)
	}
	return ""
}

type engineResponse struct {
	ID          string                    `json:"id"`
	BranchID    string                    `json:"branch_id"`
	Status      string                    `json:"status"`
	Description string                    `json:"description"`
	Source      string                    `json:"source"`
	CacheHit    bool                      `json:"cache_hit"`
	Skills      []engineSkillResponse     `json:"skills"`
	Stats       *telemetry.SkillScanStats `json:"stats"`
}

type engineSkillResponse struct {
	ID                string                     `json:"id"`
	Name              string                     `json:"name"`
	Status            string                     `json:"status"`
	Risk              bool                       `json:"risk"`
	RiskLevel         string                     `json:"risk_level"`
	Description       string                     `json:"description"`
	PrimaryConfidence *float64                   `json:"primary_confidence"`
	Alerts            []telemetry.SkillScanAlert `json:"alerts"`
	Stats             *telemetry.SkillScanStats  `json:"stats"`
}

func normalizeEngineResponse(payload engineResponse) (EngineScan, error) {
	status := strings.ToLower(strings.TrimSpace(payload.Status))
	if status != "completed" && status != "partial" && status != "failed" {
		return EngineScan{}, &engineRequestError{
			Message: "扫描引擎返回的扫描状态无效",
		}
	}
	result := EngineScan{
		ScanID:     strings.TrimSpace(payload.ID),
		BranchID:   strings.TrimSpace(payload.BranchID),
		Status:     status,
		Conclusion: strings.TrimSpace(payload.Description),
		Source:     strings.TrimSpace(payload.Source),
		CacheHit:   payload.CacheHit,
		RiskLevel:  "unknown",
		Stats:      payload.Stats,
	}
	if status == "failed" {
		return result, nil
	}
	if len(payload.Skills) != 1 {
		return EngineScan{}, &engineRequestError{
			Message: fmt.Sprintf("扫描结果应只包含 1 个 Skill，实际返回 %d 个", len(payload.Skills)),
		}
	}
	skillResult := payload.Skills[0]
	result.Risk = skillResult.Risk
	result.Confidence = skillResult.PrimaryConfidence
	result.UnitDescription = strings.TrimSpace(skillResult.Description)
	switch strings.ToLower(strings.TrimSpace(skillResult.RiskLevel)) {
	case "normal", "suspicious", "malicious", "unknown":
		result.RiskLevel = strings.ToLower(strings.TrimSpace(skillResult.RiskLevel))
	}
	result.Alerts = make([]telemetry.SkillScanAlert, 0, len(skillResult.Alerts))
	for _, alert := range skillResult.Alerts {
		alert.ID = strings.TrimSpace(alert.ID)
		alert.Severity = strings.ToLower(strings.TrimSpace(alert.Severity))
		alert.Stage = strings.TrimSpace(alert.Stage)
		alert.File = strings.TrimSpace(alert.File)
		alert.Description = strings.TrimSpace(alert.Description)
		alert.Evidence = strings.TrimSpace(alert.Evidence)
		result.Alerts = append(result.Alerts, alert)
	}
	if skillResult.Stats != nil || payload.Stats != nil {
		stats := telemetry.SkillScanStats{}
		if payload.Stats != nil {
			stats = *payload.Stats
		}
		if skillResult.Stats != nil {
			stats.Files = skillResult.Stats.Files
			stats.Bytes = skillResult.Stats.Bytes
			stats.IOCs = skillResult.Stats.IOCs
			stats.LLMRequests = skillResult.Stats.LLMRequests
			stats.Segments = skillResult.Stats.Segments
			stats.SecondaryReviews = skillResult.Stats.SecondaryReviews
			stats.SecondaryAgentSteps = skillResult.Stats.SecondaryAgentSteps
		}
		result.Stats = &stats
	}
	return result, nil
}
