// Package platformfetch materializes explicitly authorized platform inventory
// APIs into the bounded JSON export layout consumed by connectors. The package
// is intentionally separate from offline parsing: credentials are loaded from
// a file or environment, never emitted, and every request is allowlisted.
package platformfetch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxPages    = 20
	DefaultPageSize    = 100
	DefaultMaxBody     = 16 << 20
	DefaultTotalBudget = 64 << 20
	DefaultTimeout     = 15 * time.Second
	MaxTokenBytes      = 64 << 10
	MaxSourceBytes     = 1 << 20
)

// Resource describes one API endpoint and the relative export path that its
// normalized JSON should occupy. RelativePath must stay below the temporary
// materialization root.
type Resource struct {
	Path         string `json:"path"`
	RelativePath string `json:"relative_path"`
}

// Source is one authorized API origin. Hosts is an explicit allowlist; an
// empty or wildcard host is rejected. TokenEnv and TokenFile name credential
// sources read at request time; values are never included in errors or output.
// TokenEnvs can name multiple credentials; a 401, 403 or 429 rotates to the
// next credential before failing the request.
type Source struct {
	Surface      string     `json:"surface"`
	BaseURL      string     `json:"base_url"`
	Hosts        []string   `json:"hosts"`
	TokenEnv     string     `json:"token_env,omitempty"`
	TokenEnvs    []string   `json:"token_envs,omitempty"`
	TokenFile    string     `json:"token_file,omitempty"`
	TokenPrefix  string     `json:"token_prefix,omitempty"`
	Header       string     `json:"header,omitempty"`
	Resources    []Resource `json:"resources"`
	PageParam    string     `json:"page_param,omitempty"`
	PageSize     int        `json:"page_size,omitempty"`
	MaxPages     int        `json:"max_pages,omitempty"`
	MaxBodyBytes int64      `json:"max_body_bytes,omitempty"`
	Timeout      string     `json:"timeout,omitempty"`
	AllowHTTP    bool       `json:"allow_http,omitempty"`
}

// Result reports only bounded metadata. Raw responses are materialized below
// Root and must be removed by the caller after the connector has consumed them.
type Result struct {
	Root      string   `json:"root"`
	Surface   string   `json:"surface"`
	Files     []string `json:"files"`
	Pages     int      `json:"pages"`
	Bytes     int64    `json:"bytes"`
	Truncated bool     `json:"truncated,omitempty"`
	Issues    []string `json:"issues,omitempty"`
}

// Fetcher is testable without changing production transport policy.
type Fetcher struct {
	Client *http.Client
}

func NewFetcher() *Fetcher {
	return &Fetcher{Client: &http.Client{
		Timeout: DefaultTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed for inventory APIs")
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns:          8,
			MaxIdleConnsPerHost:   2,
			ForceAttemptHTTP2:     true,
		},
	}}
}

// Materialize validates an authorized source, fetches each resource with
// bounded pagination, and writes normalized JSON under root. No request is
// issued until scheme, host allowlist and resource path have all been checked.
func (f *Fetcher) Materialize(ctx context.Context, root string, source Source) (Result, error) {
	result := Result{Surface: strings.TrimSpace(source.Surface)}
	base, err := url.Parse(strings.TrimSpace(source.BaseURL))
	if err != nil {
		return result, fmt.Errorf("invalid base URL: %w", err)
	}
	if err := validateSource(base, source); err != nil {
		return result, err
	}
	if len(source.Resources) == 0 {
		return result, errors.New("source declares no resources")
	}
	if strings.TrimSpace(root) == "" {
		return result, errors.New("materialization root is required")
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return result, err
	}
	if err := os.MkdirAll(cleanRoot, 0o700); err != nil {
		return result, err
	}
	result.Root = cleanRoot
	tokens, err := loadTokens(source)
	if err != nil {
		return result, err
	}
	maxPages := source.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	pageSize := source.PageSize
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}
	maxBody := source.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	client := f.Client
	if client == nil {
		client = NewFetcher().Client
	}
	if source.Timeout != "" {
		timeout, err := time.ParseDuration(source.Timeout)
		if err != nil || timeout <= 0 || timeout > 2*time.Minute {
			return result, errors.New("invalid source timeout")
		}
		copied := *client
		copied.Timeout = timeout
		client = &copied
	}
	budget := &byteBudget{remaining: DefaultTotalBudget}
	var pages atomic.Int64
	var wg sync.WaitGroup
	var resultMu sync.Mutex
	for _, resource := range source.Resources {
		resource := resource
		if err := validateRelativePath(resource.RelativePath); err != nil {
			return result, fmt.Errorf("resource %q: %w", resource.Path, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			stats, err := f.fetchResource(ctx, client, cleanRoot, base, source, resource, tokens, pageSize, maxPages, maxBody, budget)
			resultMu.Lock()
			defer resultMu.Unlock()
			pages.Add(int64(stats.Pages))
			result.Bytes += stats.Bytes
			result.Truncated = result.Truncated || stats.Truncated
			if stats.Written != "" {
				result.Files = append(result.Files, stats.Written)
			}
			if err != nil {
				result.Issues = append(result.Issues, fmt.Sprintf("%s: %v", resource.Path, err))
			}
		}()
	}
	wg.Wait()
	sort.Strings(result.Files)
	result.Pages = int(pages.Load())
	if len(result.Files) == 0 {
		return result, fmt.Errorf("no authorized asset API resource was materialized: %s", strings.Join(result.Issues, "; "))
	}
	return result, nil
}

// MaterializeFromFile reads and size-limits a JSON Source before fetching it.
// This is the Guard-facing entry point; a malformed or oversized source is a
// coverage error rather than an empty successful scan.
func (f *Fetcher) MaterializeFromFile(ctx context.Context, root, sourcePath string) (Result, error) {
	info, err := os.Stat(sourcePath)
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxSourceBytes {
		return Result{}, errors.New("asset API source must be a regular file below 1 MiB")
	}
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		return Result{}, err
	}
	var source Source
	if err := json.Unmarshal(data, &source); err != nil {
		return Result{}, fmt.Errorf("decode asset API source: %w", err)
	}
	return f.Materialize(ctx, root, source)
}

func validateSource(base *url.URL, source Source) error {
	if strings.TrimSpace(source.Surface) == "" {
		return errors.New("source surface is required")
	}
	if base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("base URL must not contain credentials, query or fragment")
	}
	if base.Scheme != "https" && !(source.AllowHTTP && base.Scheme == "http" && loopbackHost(base.Hostname())) {
		return errors.New("asset API requires HTTPS; plain HTTP is limited to explicit loopback testing")
	}
	if len(source.Hosts) == 0 {
		return errors.New("asset API host allowlist is required")
	}
	allowed := false
	for _, host := range source.Hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || host == "*" || strings.Contains(host, "/") {
			return errors.New("asset API host allowlist contains an invalid entry")
		}
		if strings.EqualFold(base.Hostname(), host) {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("base URL host %q is not allowlisted", base.Hostname())
	}
	if strings.TrimSpace(source.Header) != "" {
		header := strings.ToLower(strings.TrimSpace(source.Header))
		if header == "host" || header == "cookie" || header == "content-length" {
			return errors.New("asset API credential header is not allowed")
		}
	}
	return nil
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func loadTokens(source Source) ([]string, error) {
	names := append([]string(nil), source.TokenEnvs...)
	if source.TokenEnv != "" {
		names = append(names, source.TokenEnv)
	}
	var tokens []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			if len(value) > MaxTokenBytes {
				return nil, errors.New("credential from environment exceeds size limit")
			}
			tokens = append(tokens, value)
		}
	}
	if source.TokenFile != "" {
		info, err := os.Stat(source.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("read credential file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > MaxTokenBytes {
			return nil, errors.New("credential file must be a regular file below 64 KiB")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("credential file must not be readable by group or others")
		}
		data, err := os.ReadFile(source.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("read credential file: %w", err)
		}
		if value := strings.TrimSpace(string(data)); value != "" {
			tokens = append(tokens, value)
		}
	}
	if len(tokens) == 0 && (len(names) > 0 || source.TokenFile != "") {
		return nil, errors.New("configured credential source is empty")
	}
	return tokens, nil
}

func validateRelativePath(relative string) error {
	relative = strings.TrimSpace(relative)
	if relative == "" || strings.ContainsRune(relative, 0) {
		return errors.New("relative export path is required")
	}
	if filepath.IsAbs(relative) || strings.HasPrefix(relative, "/") || strings.HasPrefix(relative, `\`) {
		return errors.New("relative export path must not be absolute")
	}
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("relative export path escapes the materialization root")
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".json") {
		return errors.New("normalized export path must end in .json")
	}
	return nil
}

type resourceStats struct {
	Pages     int
	Bytes     int64
	Truncated bool
	Written   string
}

type byteBudget struct {
	mu        sync.Mutex
	remaining int64
}

func (budget *byteBudget) take(size int64) error {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if size < 0 || size > budget.remaining {
		return errors.New("asset API total response budget exceeded")
	}
	budget.remaining -= size
	return nil
}

func (f *Fetcher) fetchResource(
	ctx context.Context,
	client *http.Client,
	root string,
	base *url.URL,
	source Source,
	resource Resource,
	tokens []string,
	pageSize, maxPages int,
	maxBody int64,
	budget *byteBudget,
) (resourceStats, error) {
	var stats resourceStats
	endpoint, err := resolveEndpoint(base, resource.Path)
	if err != nil {
		return stats, err
	}
	var pages []json.RawMessage
	collectionKey := ""
	objectTemplate := map[string]any(nil)
	requested := 1
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		requestURL := *endpoint
		query := requestURL.Query()
		if strings.TrimSpace(source.PageParam) != "" {
			if page > 1 {
				query.Set(source.PageParam, strconv.Itoa(page))
			}
			// Send the declared page size on the first request as well; otherwise
			// a server-side default smaller than pageSize would be mistaken for
			// the final page and silently truncate the inventory.
			query.Set("page_size", strconv.Itoa(pageSize))
		}
		requestURL.RawQuery = query.Encode()
		body, status, err := f.request(ctx, client, requestURL.String(), source, tokens, requested)
		if err != nil {
			return stats, err
		}
		stats.Pages++
		stats.Bytes += int64(len(body))
		if int64(len(body)) > maxBody {
			return stats, errors.New("asset API response exceeds per-response size limit")
		}
		if err := budget.take(int64(len(body))); err != nil {
			return stats, err
		}
		if status == http.StatusNoContent || len(strings.TrimSpace(string(body))) == 0 {
			if len(pages) > 0 {
				break
			}
			return stats, errors.New("asset API returned an empty first page")
		}
		extracted, key, object, itemCount, err := extractCollection(body)
		if err != nil {
			return stats, err
		}
		if key == "" {
			if page > 1 {
				return stats, errors.New("paginated response is not a recognized collection")
			}
			collectionKey = ""
			objectTemplate = object
			pages = []json.RawMessage{json.RawMessage(body)}
			break
		}
		if collectionKey == "" {
			collectionKey = key
			objectTemplate = object
		} else if key != collectionKey {
			return stats, errors.New("pagination response collection key changed")
		}
		pages = append(pages, extracted)
		if itemCount < pageSize || strings.TrimSpace(source.PageParam) == "" {
			break
		}
		requested++
		if page == maxPages {
			stats.Truncated = true
		}
	}
	if len(pages) == 0 {
		return stats, errors.New("asset API returned no usable JSON body")
	}
	target, err := safeWritePath(root, resource.RelativePath)
	if err != nil {
		return stats, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return stats, err
	}
	output, err := combinePages(collectionKey, objectTemplate, pages)
	if err != nil {
		return stats, err
	}
	if err := os.WriteFile(target, output, 0o600); err != nil {
		return stats, err
	}
	stats.Written = filepath.ToSlash(resource.RelativePath)
	return stats, nil
}

func resolveEndpoint(base *url.URL, resourcePath string) (*url.URL, error) {
	resourcePath = strings.TrimSpace(resourcePath)
	if resourcePath == "" || strings.ContainsRune(resourcePath, 0) {
		return nil, errors.New("resource path is required")
	}
	parsed, err := url.Parse(resourcePath)
	if err != nil {
		return nil, fmt.Errorf("invalid resource path: %w", err)
	}
	if parsed.IsAbs() || parsed.Host != "" || parsed.User != nil {
		return nil, errors.New("resource path must be relative to the authorized base origin")
	}
	resolved := *base
	if strings.HasPrefix(resourcePath, "/") {
		resolved.Path = parsed.Path
	} else {
		resolved.Path = strings.TrimSuffix(base.Path, "/") + "/" + parsed.Path
	}
	resolved.RawQuery = parsed.RawQuery
	resolved.Fragment = ""
	return &resolved, nil
}

func (f *Fetcher) request(ctx context.Context, client *http.Client, target string, source Source, tokens []string, sequence int) ([]byte, int, error) {
	attempts := 1
	if len(tokens) > 1 {
		attempts = len(tokens)
	}
	for attempt := 0; attempt < attempts; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, 0, err
		}
		request.Header.Set("Accept", "application/json")
		if len(tokens) > 0 {
			token := tokens[(sequence-1+attempt)%len(tokens)]
			prefix := strings.TrimSpace(source.TokenPrefix)
			if prefix == "" {
				prefix = "Bearer"
			}
			header := strings.TrimSpace(source.Header)
			if header == "" {
				header = "Authorization"
			}
			request.Header.Set(header, prefix+" "+token)
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, 0, fmt.Errorf("asset API request failed: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, DefaultMaxBody+1))
		closeErr := response.Body.Close()
		if readErr != nil {
			return nil, response.StatusCode, errors.New("read asset API response failed")
		}
		if closeErr != nil {
			return nil, response.StatusCode, errors.New("close asset API response failed")
		}
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests {
			if attempt+1 < attempts {
				continue
			}
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return nil, response.StatusCode, fmt.Errorf("asset API returned HTTP %d", response.StatusCode)
		}
		if int64(len(body)) > DefaultMaxBody {
			return nil, response.StatusCode, errors.New("asset API response exceeds hard size limit")
		}
		return body, response.StatusCode, nil
	}
	return nil, 0, errors.New("asset API request failed after credential rotation")
}

func extractCollection(body []byte) (json.RawMessage, string, map[string]any, int, error) {
	var array []json.RawMessage
	if err := json.Unmarshal(body, &array); err == nil {
		return body, "[]", nil, len(array), nil
	}
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		return nil, "", nil, 0, errors.New("asset API response is not a JSON object or array")
	}
	for _, key := range []string{"value", "data", "items", "results", "records", "approved_apps", "apps", "installations", "workflows", "functions", "endpoints", "entities"} {
		raw, exists := object[key]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			continue
		}
		encoded, err := json.Marshal(items)
		if err != nil {
			return nil, "", nil, 0, err
		}
		return encoded, key, object, len(items), nil
	}
	return nil, "", object, 0, nil
}

func combinePages(key string, template map[string]any, pages []json.RawMessage) ([]byte, error) {
	if key == "" {
		return []byte(pages[0]), nil
	}
	if key == "[]" {
		var combined []json.RawMessage
		for _, page := range pages {
			var items []json.RawMessage
			if err := json.Unmarshal(page, &items); err != nil {
				return nil, err
			}
			combined = append(combined, items...)
		}
		return json.Marshal(combined)
	}
	var combined []json.RawMessage
	for _, page := range pages {
		var items []json.RawMessage
		if err := json.Unmarshal(page, &items); err != nil {
			return nil, err
		}
		combined = append(combined, items...)
	}
	output := make(map[string]any, len(template)+1)
	for itemKey, value := range template {
		output[itemKey] = value
	}
	output[key] = combined
	return json.Marshal(output)
}

func safeWritePath(root, relative string) (string, error) {
	path := filepath.Join(root, filepath.FromSlash(relative))
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if absolute != root && !strings.HasPrefix(absolute, root+string(filepath.Separator)) {
		return "", errors.New("materialized export path escapes the root")
	}
	return absolute, nil
}
