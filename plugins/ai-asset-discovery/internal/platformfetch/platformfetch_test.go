package platformfetch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func testFetcher(server *httptest.Server) *Fetcher {
	client := server.Client()
	return &Fetcher{Client: client}
}

func TestMaterializePaginatesAndRotatesCredential(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		auth := r.Header.Get("Authorization")
		switch requests.Load() {
		case 1:
			if auth != "Bearer first-token" {
				t.Errorf("first token = %q", auth)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		case 2:
			if auth != "Bearer second-token" {
				t.Errorf("rotated token = %q", auth)
			}
			json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{"id": "one"}}})
		case 3:
			json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{"id": "two"}}})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	t.Setenv("AG_TEST_TOKEN_1", "first-token")
	t.Setenv("AG_TEST_TOKEN_2", "second-token")
	root := t.TempDir()
	result, err := testFetcher(server).Materialize(context.Background(), root, Source{
		Surface: "identity", BaseURL: server.URL, Hosts: []string{"127.0.0.1"},
		TokenEnvs: []string{"AG_TEST_TOKEN_1", "AG_TEST_TOKEN_2"},
		Resources: []Resource{{Path: "/apps", RelativePath: "okta/apps.json"}},
		PageParam: "page", MaxPages: 4, PageSize: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 1 || len(result.Issues) != 0 {
		t.Fatalf("result = %#v", result)
	}
	data, err := os.ReadFile(filepath.Join(root, "okta", "apps.json"))
	if err != nil {
		t.Fatal(err)
	}
	var collection struct {
		Value []map[string]any `json:"value"`
	}
	if err := json.Unmarshal(data, &collection); err != nil {
		t.Fatal(err)
	}
	if len(collection.Value) != 2 {
		t.Fatalf("collection = %#v", collection)
	}
	if strings.Contains(string(data), "first-token") || strings.Contains(string(data), "second-token") {
		t.Fatal("credential leaked into materialized export")
	}
}

func TestMaterializeSendsPageSizeOnFirstRequest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.URL.Query().Get("page_size"); got != "2" {
			t.Errorf("page_size = %q, want 2", got)
		}
		items := []any{map[string]any{"id": "one"}, map[string]any{"id": "two"}}
		if page := r.URL.Query().Get("page"); page != "" {
			if page != "2" {
				t.Errorf("unexpected page = %q", page)
			}
			items = []any{map[string]any{"id": "three"}}
		}
		json.NewEncoder(w).Encode(map[string]any{"value": items})
	}))
	defer server.Close()
	result, err := testFetcher(server).Materialize(context.Background(), t.TempDir(), Source{
		Surface: "identity", BaseURL: server.URL, Hosts: []string{"127.0.0.1"},
		Resources: []Resource{{Path: "/apps", RelativePath: "okta/apps.json"}},
		PageParam: "page", PageSize: 2, MaxPages: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Pages != 2 || requests.Load() != 2 {
		t.Fatalf("result=%#v requests=%d", result, requests.Load())
	}
}

func TestMaterializeRejectsUnlistedHostAndRedirect(t *testing.T) {
	var followed atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			followed.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer server.Close()
	source := Source{
		Surface: "cloud", BaseURL: server.URL, Hosts: []string{"other.example"},
		Resources: []Resource{{Path: "/items", RelativePath: "cloud/items.json"}},
	}
	if _, err := testFetcher(server).Materialize(context.Background(), t.TempDir(), source); err == nil {
		t.Fatal("unlisted host was accepted")
	}
	source.Hosts = []string{"127.0.0.1"}
	plain := &http.Client{
		Transport: server.Client().Transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	result, err := (&Fetcher{Client: plain}).Materialize(context.Background(), t.TempDir(), source)
	if err == nil {
		t.Fatalf("redirect was reported as success: %#v", result)
	}
	if followed.Load() {
		t.Fatal("redirect was followed")
	}
}

func TestMaterializeRespectsSizeAndPathLimits(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"value": []any{strings.Repeat("x", 2048)}})
	}))
	defer server.Close()
	source := Source{
		Surface: "gateway", BaseURL: server.URL, Hosts: []string{"127.0.0.1"},
		MaxBodyBytes: 512,
		Resources:    []Resource{{Path: "/logs", RelativePath: "gateway/logs.json"}},
	}
	if _, err := testFetcher(server).Materialize(context.Background(), t.TempDir(), source); err == nil {
		t.Fatal("oversized response was accepted")
	}
	source.Resources[0].RelativePath = "../escape.json"
	if _, err := testFetcher(server).Materialize(context.Background(), t.TempDir(), source); err == nil {
		t.Fatal("escaping relative path was accepted")
	}
}

func TestCredentialFileIsNeverEmittedAndMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs do not map 0644 and 0600 to POSIX group/other bits")
	}
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("secret-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadTokens(Source{TokenFile: path})
	if err == nil {
		t.Fatal("world-readable token file was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	tokens, err := loadTokens(Source{TokenFile: path})
	if err != nil || len(tokens) != 1 || tokens[0] != "secret-token" {
		t.Fatalf("tokens = %#v, err = %v", tokens, err)
	}
}

func TestExtractCollectionPrefersKnownEnvelope(t *testing.T) {
	items, key, _, count, err := extractCollection([]byte(`{"value":[{"id":"one"}],"nextLink":"ignored"}`))
	if err != nil || key != "value" || count != 1 || !strings.Contains(string(items), `"one"`) {
		t.Fatalf("items=%s key=%s count=%d err=%v", items, key, count, err)
	}
}

func TestLoopbackHTTPRequiresExplicitOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]any{map[string]any{"id": "one"}})
	}))
	defer server.Close()
	source := Source{
		Surface: "cloud", BaseURL: server.URL, Hosts: []string{"127.0.0.1"},
		Resources: []Resource{{Path: "/items", RelativePath: "cloud/items.json"}},
	}
	if _, err := NewFetcher().Materialize(context.Background(), t.TempDir(), source); err == nil {
		t.Fatal("plain HTTP was accepted without opt-in")
	}
	source.AllowHTTP = true
	if _, err := NewFetcher().Materialize(context.Background(), t.TempDir(), source); err != nil {
		t.Fatal(err)
	}
}

func TestSourceValidationRejectsWildcardAndUserInfo(t *testing.T) {
	if err := validateSource(mustURL("https://example.com"), Source{Surface: "cloud", Hosts: []string{"*"}}); err == nil {
		t.Fatal("wildcard host was accepted")
	}
	if err := validateSource(mustURL("https://user:pass@example.com"), Source{Surface: "cloud", Hosts: []string{"example.com"}}); err == nil {
		t.Fatal("URL userinfo was accepted")
	}
}

func mustURL(raw string) *url.URL {
	parsed, _ := url.Parse(raw)
	return parsed
}
