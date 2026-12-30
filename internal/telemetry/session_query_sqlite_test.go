package telemetry

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSQLiteReadsDoNotBlockPolicyPersistence(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	if err := database.SaveSession(&Session{
		ID: "reader-test", Mode: "local_direct", Route: "local_direct",
		Protocol: "http", State: "closed", StartedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	database.mu.Lock()
	type readResult struct {
		page SessionPage
		err  error
	}
	readDone := make(chan readResult, 1)
	go func() {
		page, err := database.QuerySessions(SessionQuery{PageSize: 1})
		readDone <- readResult{page: page, err: err}
	}()
	select {
	case result := <-readDone:
		if result.err != nil {
			database.mu.Unlock()
			t.Fatal(result.err)
		}
		if result.page.Total != 1 {
			database.mu.Unlock()
			t.Fatalf("page total = %d", result.page.Total)
		}
	case <-time.After(2 * time.Second):
		database.mu.Unlock()
		t.Fatal("read API waited for the writer mutex")
	}
	database.mu.Unlock()

	readTx, err := database.readDB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := readTx.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&count); err != nil {
		_ = readTx.Rollback()
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- database.SaveProcessObservation(
			"policy:test", ProcessInfo{Name: "test-agent"}, now,
		)
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			_ = readTx.Rollback()
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		_ = readTx.Rollback()
		t.Fatal("policy write waited for a read transaction")
	}
	if err := readTx.Commit(); err != nil {
		t.Fatal(err)
	}

	database.analytics.mu.Lock()
	analyticsDone := make(chan error, 1)
	go func() {
		_, err := database.analytics.Snapshot(24*time.Hour, now)
		analyticsDone <- err
	}()
	select {
	case err := <-analyticsDone:
		if err != nil {
			database.analytics.mu.Unlock()
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		database.analytics.mu.Unlock()
		t.Fatal("analytics snapshot waited for an analytics writer")
	}
	bestEffortDone := make(chan error, 1)
	go func() {
		bestEffortDone <- database.analytics.TryRecordResources(
			ResourceSnapshot{}, now,
		)
	}()
	select {
	case err := <-bestEffortDone:
		if err != nil {
			database.analytics.mu.Unlock()
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		database.analytics.mu.Unlock()
		t.Fatal("best-effort snapshot sample waited for an analytics writer")
	}
	database.analytics.mu.Unlock()
}

func TestSQLiteSessionPaginationIsNotLimitedByMemoryCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	classCounts := map[string]int{"ai": 0, "non_ai": 0}
	for index := 0; index < 515; index++ {
		class := []string{"ai", "non_ai"}[index%2]
		classCounts[class]++
		session := &Session{
			ID:            fmt.Sprintf("session-%04d", index),
			Mode:          "local_mitm",
			Route:         "local_direct",
			Protocol:      "https",
			State:         "closed",
			Host:          fmt.Sprintf("service-%03d.example", index),
			Path:          fmt.Sprintf("/request/%d", index),
			Process:       ProcessInfo{PID: 1000 + index, Name: fmt.Sprintf("process-%03d", index)},
			TrafficClass:  class,
			RequestBytes:  int64(100 + index),
			ResponseBytes: int64(index),
			StartedAt:     now.Add(-time.Duration(index+1) * time.Minute),
			UpdatedAt:     now.Add(-time.Duration(index+1) * time.Minute),
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(1, now, "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveSession(&Session{
		ID: "live-session", Mode: "local_mitm", Route: "local_direct",
		Protocol: "https", State: "active", TrafficClass: "ai",
		StartedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	classCounts["ai"]++
	first := store.QuerySessions(SessionQuery{Page: 1, PageSize: 100, Sort: "started", Order: "desc"})
	if first.Total != 516 || first.Pages != 6 || len(first.Items) != 100 || first.Items[0].ID != "live-session" {
		t.Fatalf("first page = total %d pages %d items %d", first.Total, first.Pages, len(first.Items))
	}
	last := store.QuerySessions(SessionQuery{Page: 6, PageSize: 100, Sort: "started", Order: "desc"})
	if last.Page != 6 || len(last.Items) != 16 {
		t.Fatalf("last page = page %d items %d", last.Page, len(last.Items))
	}
	for class, expected := range classCounts {
		page := store.QuerySessions(SessionQuery{Class: class, Page: 1, PageSize: 100})
		if page.Total != expected {
			t.Fatalf("class %s total=%d, want %d", class, page.Total, expected)
		}
		for _, item := range page.Items {
			if item.TrafficClass != class {
				t.Fatalf("class %s returned %#v", class, item)
			}
		}
	}
	byProcess := store.QuerySessions(SessionQuery{Search: "process-042", Page: 1, PageSize: 25})
	if byProcess.Total != 1 || byProcess.Items[0].ID != "session-0042" {
		t.Fatalf("search result = %#v", byProcess)
	}
	active := store.QuerySessions(SessionQuery{State: "active", Page: 1, PageSize: 25})
	if active.Total != 1 || active.Items[0].ID != "live-session" {
		t.Fatalf("active sessions = %#v", active)
	}
	analytics, err := database.analytics.Snapshot(24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if analytics.Traffic.Sessions != 516 {
		t.Fatalf("analytics sessions=%d, want 516", analytics.Traffic.Sessions)
	}
	total, ai, nonAI, err := database.SessionCounts()
	if err != nil || total != 516 || ai != 259 || nonAI != 257 {
		t.Fatalf("queryable session counts = total %d ai %d non_ai %d err %v", total, ai, nonAI, err)
	}

	// Capacity cleanup from older versions could leave an analytics fact
	// behind. Tabs must use the primary rows that their filters can actually
	// open, not the independently retained rollup.
	database.mu.Lock()
	_, err = database.db.Exec(`DELETE FROM sessions WHERE id='live-session'`)
	database.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot(ResourceSnapshot{})
	if snapshot.Analytics.Traffic.RetainedSessions != 515 ||
		snapshot.Analytics.Traffic.RetainedAI != 258 ||
		snapshot.Analytics.Traffic.RetainedNonAI != 257 {
		t.Fatalf("snapshot tab counts do not match queryable rows: %#v", snapshot.Analytics.Traffic)
	}
}

func TestSQLiteSessionQueryFiltersApplicationsAndBrowserHelpers(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 7 * 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	sessions := []*Session{
		{
			ID: "chrome-main", Mode: "local_mitm", Route: "local_ai_fallback",
			Protocol: "https", State: "closed", Host: "chat.deepseek.com",
			Process:      ProcessInfo{Name: "Google Chrome", AppID: "com.google.Chrome"},
			TrafficClass: "ai", StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "chrome-helper", Mode: "local_mitm", Route: "local_ai_fallback",
			Protocol: "https", State: "closed", Host: "chat.deepseek.com",
			Process: ProcessInfo{
				Name:  "Google Chrome Helper (Renderer)",
				AppID: "com.google.Chrome.helper",
			},
			TrafficClass: "ai", StartedAt: now.Add(-time.Minute), UpdatedAt: now,
		},
		{
			ID: "safari", Mode: "local_mitm", Route: "local_ai_fallback",
			Protocol: "https", State: "closed", Host: "chat.deepseek.com",
			Process:      ProcessInfo{Name: "Safari", AppID: "com.apple.Safari"},
			TrafficClass: "ai", StartedAt: now.Add(-2 * time.Minute), UpdatedAt: now,
		},
		{
			ID: "named-process", Mode: "local_history", Route: "local_history",
			Protocol: "local-history", State: "closed", Host: "agent.local",
			Process:      ProcessInfo{Name: "local-agent"},
			TrafficClass: "ai", StartedAt: now.Add(-3 * time.Minute), UpdatedAt: now,
		},
		{
			ID: "executable-process", Mode: "local_mitm", Route: "local_ai_fallback",
			Protocol: "https", State: "closed", Host: "api.deepseek.com",
			Process: ProcessInfo{
				Name:       "unresolved-helper",
				Executable: "/Applications/Codex.app/Contents/MacOS/Codex",
			},
			TrafficClass: "ai", StartedAt: now.Add(-4 * time.Minute), UpdatedAt: now,
		},
	}
	for _, session := range sessions {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}

	chrome := database.QuerySessions
	page, err := chrome(SessionQuery{
		AppIDs: []string{"com.google.chrome"}, BrowserFamilies: []string{"com.google.chrome"},
		Page: 1, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("Chrome family sessions = %#v", page)
	}
	for _, item := range page.Items {
		if item.Process.AppID != "com.google.Chrome" &&
			item.Process.AppID != "com.google.Chrome.helper" {
			t.Fatalf("Chrome query admitted another app: %#v", item)
		}
	}

	grouped, err := chrome(SessionQuery{
		AppIDs: []string{"com.google.chrome"}, BrowserFamilies: []string{"com.google.chrome"},
		Summary: true, Page: 1, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if grouped.Total != 1 || len(grouped.Items) != 1 ||
		grouped.Items[0].Group == nil || grouped.Items[0].Group.Count != 2 {
		t.Fatalf("grouped Chrome sessions = %#v", grouped)
	}

	named, err := chrome(SessionQuery{
		ProcessNames: []string{"local-agent"}, Page: 1, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if named.Total != 1 || len(named.Items) != 1 || named.Items[0].ID != "named-process" {
		t.Fatalf("process-name fallback = %#v", named)
	}

	byExecutable, err := chrome(SessionQuery{
		ProcessExecutables: []string{"/applications/codex.app/contents/macos/codex"},
		Page:               1, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if byExecutable.Total != 1 || len(byExecutable.Items) != 1 ||
		byExecutable.Items[0].ID != "executable-process" {
		t.Fatalf("executable reverse attribution = %#v", byExecutable)
	}
}

func TestSQLiteSessionQueryCanExcludeConnectionOnlyAIClassification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	for _, session := range []*Session{
		{
			ID: "ai-websocket-only", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "wss100-normal.doubao.com",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationReason: "registered AI provider browser WebSocket",
			AIContent:            &AIContent{CapturedAt: now},
			StartedAt:            now, UpdatedAt: now,
		},
		{
			ID: "ai-browser-request-envelope-only", Mode: "local_mitm", Route: "local_ai_fallback",
			Protocol: "https", State: "closed", Host: "www.doubao.com",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationReason: "registered AI provider browser conversation endpoint",
			AIContent: &AIContent{
				RequestPreview: "e761f570-fe0e-11f1-aae6-0f353a96fa7d",
				RequestStructure: &AIContentStructure{
					Format: "messages",
				},
				CapturedAt: now,
			},
			StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "ai-model-message", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "api.deepseek.com",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationReason: "LLM model input request schema",
			AIContent:            &AIContent{Model: "deepseek-flash", RequestPreview: "hello", CapturedAt: now},
			StartedAt:            now.Add(time.Second), UpdatedAt: now.Add(time.Second),
		},
		{
			ID: "ai-mcp-initialize", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "www.workbuddy.cn",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationReason:   "JSON-RPC MCP method",
			ClassificationEvidence: []string{"method=initialize"},
			AIContent:              &AIContent{RequestPreview: "initialize\n2.0", CapturedAt: now},
			StartedAt:              now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second),
		},
		{
			ID: "ai-mcp-tool-call", Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed", Host: "www.workbuddy.cn",
			TrafficClass: "ai", ClassificationConfidence: "confirmed",
			ClassificationReason:   "JSON-RPC MCP method",
			ClassificationEvidence: []string{"method=tools/call"},
			AIContent:              &AIContent{RequestPreview: "tools/call\n2.0", CapturedAt: now},
			StartedAt:              now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second),
		},
	} {
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(1, now, "", "", "", "", nil)
	if err := store.AttachSQLite(database); err != nil {
		t.Fatal(err)
	}
	all := store.QuerySessions(SessionQuery{Class: "ai", PageSize: 20})
	if all.Total != 5 {
		t.Fatalf("all AI sessions total = %d, want 5", all.Total)
	}
	substantive := store.QuerySessions(SessionQuery{
		Class: "ai", ContentEvidence: "substantive", PageSize: 20,
	})
	if substantive.Total != 2 || len(substantive.Items) != 2 {
		t.Fatalf("substantive AI sessions = %#v", substantive)
	}
	for _, item := range substantive.Items {
		if item.ID == "ai-mcp-initialize" || item.ID == "ai-websocket-only" ||
			item.ID == "ai-browser-request-envelope-only" {
			t.Fatalf("discovery-only session appeared in substantive results: %#v", substantive)
		}
	}
}

func TestSQLiteSessionSummaryGroupsAIConnectionsBeforePagination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	for index := 0; index < 8; index++ {
		state := "closed"
		if index == 0 {
			state = "active"
		} else if index == 1 {
			state = "error"
		}
		session := &Session{
			ID:            fmt.Sprintf("ai-%d", index),
			Mode:          "local_mitm",
			Route:         "gateway",
			Protocol:      "https",
			State:         state,
			Process:       ProcessInfo{AppID: "com.openai.codex", Name: "Codex"},
			Method:        "POST",
			Host:          "api.openai.com",
			Path:          "/v1/responses",
			RequestBytes:  int64(100 + index),
			ResponseBytes: int64(200 + index),
			TrafficClass:  "ai",
			ChatSessionID: "one-conversation",
			StartedAt:     now.Add(-time.Duration(10-index) * time.Minute),
			UpdatedAt:     now.Add(-time.Duration(9-index) * time.Minute),
			DurationMS:    int64(100 + index),
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	for index := 0; index < 2; index++ {
		session := &Session{
			ID:           fmt.Sprintf("non-ai-%d", index),
			Mode:         "local_mitm",
			Route:        "local_direct",
			Protocol:     "https",
			State:        "closed",
			Process:      ProcessInfo{Name: "curl"},
			Method:       "GET",
			Host:         fmt.Sprintf("fixture-%d.example", index),
			TrafficClass: "non_ai",
			StartedAt:    now.Add(-time.Duration(index+1) * time.Hour),
			UpdatedAt:    now.Add(-time.Duration(index+1) * time.Hour),
		}
		if err := database.SaveSession(session); err != nil {
			t.Fatal(err)
		}
	}
	page, err := database.QuerySessions(SessionQuery{Page: 1, PageSize: 2, Sort: "target", Order: "asc", Summary: true})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || page.Pages != 2 || len(page.Items) != 2 {
		t.Fatalf("grouped page = total %d pages %d items %d", page.Total, page.Pages, len(page.Items))
	}
	var grouped *Session
	for index := range page.Items {
		if page.Items[index].TrafficClass == "ai" {
			grouped = &page.Items[index]
			break
		}
	}
	if grouped == nil || grouped.Group == nil {
		t.Fatalf("AI summary missing from page: %#v", page.Items)
	}
	if grouped.Group.Count != 8 || grouped.Group.RequestBytes != 828 ||
		grouped.Group.ResponseBytes != 1628 || grouped.Group.State != "active" ||
		grouped.Group.ErrorCount != 1 {
		t.Fatalf("AI group summary = %#v", grouped.Group)
	}
	last, err := database.QuerySessions(SessionQuery{Page: 2, PageSize: 2, Sort: "target", Order: "asc", Summary: true})
	if err != nil {
		t.Fatal(err)
	}
	if last.Page != 2 || len(last.Items) != 1 || last.Items[0].TrafficClass == "ai" {
		t.Fatalf("last grouped page = %#v", last)
	}
}

func TestGroupedSessionsSortByTheirDisplayedLatestConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	group := func(id string, started time.Time) {
		t.Helper()
		if err := database.SaveSession(&Session{
			ID: id, Mode: "local_mitm", Route: "local_ai_gateway",
			Protocol: "https", State: "closed",
			Process: ProcessInfo{Name: "codex", Executable: "/usr/bin/codex"},
			Method:  "POST", Host: "api.deepseek.com", Path: "/responses",
			TrafficClass: "ai", ChatSessionID: "codex-days-long",
			StartedAt: started, UpdatedAt: started,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The Codex group has been active for days, but its latest connection is
	// newer than the independently recorded request below.
	group("codex-old", now.Add(-48*time.Hour))
	group("codex-latest", now.Add(-time.Minute))
	if err := database.SaveSession(&Session{
		ID: "older-single", Mode: "local_mitm", Route: "local_ai_gateway",
		Protocol: "https", State: "closed",
		Process: ProcessInfo{Name: "browser", Executable: "/usr/bin/browser"},
		Method:  "POST", Host: "other.example", Path: "/chat",
		TrafficClass: "ai", StartedAt: now.Add(-5 * time.Minute),
		UpdatedAt: now.Add(-5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	page, err := database.QuerySessions(SessionQuery{
		Page: 1, PageSize: 10, Sort: "started", Order: "desc", Summary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].ID != "codex-latest" ||
		page.Items[0].Group == nil || page.Items[0].Group.Count != 2 ||
		!page.Items[0].Group.StartedAt.Equal(now.Add(-48*time.Hour)) {
		t.Fatalf("grouped latest order = %#v", page.Items)
	}
}

func TestSessionListSummaryLoadsContentOnlyOnDemand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := OpenSQLite(path, SQLiteOptions{Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC()
	session := &Session{
		ID: "detail-only", State: "closed", TrafficClass: "ai",
		StartedAt: now, UpdatedAt: now, Process: ProcessInfo{Name: "agent"},
		AIContent: &AIContent{
			Model:          "plain-model",
			RequestPreview: strings.Repeat("请检查网络代理是否正常", 100),
			Truncated:      true,
			RequestStructure: &AIContentStructure{Messages: []AIMessagePreview{{
				Role: "user", Content: "请检查网络代理是否正常",
			}}},
		},
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	listed, err := database.QuerySessions(SessionQuery{PageSize: 100, Summary: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Items) != 1 || listed.Items[0].AIContent == nil ||
		utf8.RuneCountInString(listed.Items[0].AIContent.RequestPreview) != 240 ||
		listed.Items[0].AIContent.RequestStructure != nil {
		t.Fatalf("summary list = %#v", listed.Items)
	}
	detail, err := database.SessionByID(session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.AIContent == nil || detail.AIContent.RequestStructure == nil ||
		len(detail.AIContent.RequestStructure.Messages) != 1 ||
		len(detail.AIContent.RequestPreview) != len(session.AIContent.RequestPreview) {
		t.Fatalf("detail lost structured content = %#v", detail.AIContent)
	}
	loaded, err := database.LoadSessions(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].AIContent == nil ||
		loaded[0].AIContent.RequestPreview != session.AIContent.RequestPreview ||
		loaded[0].AIContent.RequestStructure != nil {
		t.Fatalf("startup session cache retained full structure = %#v", loaded)
	}
}
