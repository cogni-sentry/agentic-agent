package telemetry

import (
	"fmt"
	"testing"
	"time"
)

func TestQuerySessionsFiltersAndPaginates(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	for index := 0; index < 30; index++ {
		id := fmt.Sprintf("session-%02d", index)
		host := "other.example:443"
		if index%3 == 0 {
			host = "agent.example:443"
		}
		store.Begin(BeginOptions{
			ID:          id,
			Mode:        "pf_uid",
			Route:       "gateway",
			Source:      fmt.Sprintf("192.0.2.1:%d", 50000+index),
			Destination: "203.0.113.10:443",
			Host:        host,
			Process: ProcessInfo{
				PID:        100 + index,
				Name:       "codex",
				Executable: "/usr/local/bin/codex",
			},
		})
		store.End(id, EndOptions{State: "closed", Route: "gateway", StatusCode: 200})
	}
	store.Begin(BeginOptions{
		ID: "active-error", Mode: "pf_uid", Route: "gateway",
		Host: "agent.example:443",
	})
	store.End("active-error", EndOptions{State: "error", Route: "gateway", Error: "timeout"})

	page := store.QuerySessions(SessionQuery{
		Search:   "agent.example",
		State:    "closed",
		Page:     2,
		PageSize: 4,
	})
	if page.Total != 10 || page.Pages != 3 || page.Page != 2 || len(page.Items) != 4 {
		t.Fatalf("page = %#v", page)
	}
	for _, session := range page.Items {
		if session.Host != "agent.example:443" || session.State != "closed" {
			t.Fatalf("unexpected item = %#v", session)
		}
	}
	errorPage := store.QuerySessions(SessionQuery{Search: "timeout", Page: 1, PageSize: 10})
	if errorPage.Total != 1 || errorPage.Items[0].ID != "active-error" {
		t.Fatalf("error page = %#v", errorPage)
	}
	ascending := store.QuerySessions(SessionQuery{State: "closed", Page: 1, PageSize: 10, Sort: "target", Order: "asc"})
	if len(ascending.Items) != 10 || ascending.Items[0].Host != "agent.example:443" {
		t.Fatalf("target-sorted sessions = %#v", ascending)
	}
	descending := store.QuerySessions(SessionQuery{State: "closed", Page: 1, PageSize: 10, Sort: "target", Order: "desc"})
	if len(descending.Items) != 10 || descending.Items[0].Host != "other.example:443" {
		t.Fatalf("descending sessions = %#v", descending)
	}
}

func TestQuerySessionsApplicationFilterFallsBackToProcessIdentity(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.Begin(BeginOptions{
		ID: "browser-helper", Mode: "local_mitm", Route: "local_ai_fallback",
		Host: "chat.deepseek.com",
		Process: ProcessInfo{
			Name: "Google Chrome Helper (Renderer)", AppID: "com.google.Chrome.helper",
		},
	})
	store.Begin(BeginOptions{
		ID: "unresolved", Mode: "local_history", Route: "local_history",
		Host: "agent.local", Process: ProcessInfo{Name: "named-agent"},
	})
	store.Begin(BeginOptions{
		ID: "unrelated", Mode: "local_mitm", Route: "local_ai_fallback",
		Host:    "chat.deepseek.com",
		Process: ProcessInfo{Name: "Safari", AppID: "com.apple.Safari"},
	})

	chrome := store.QuerySessions(SessionQuery{
		AppIDs: []string{"com.google.Chrome"}, BrowserFamilies: []string{"com.google.Chrome"},
		Page: 1, PageSize: 10,
	})
	if chrome.Total != 1 || chrome.Items[0].ID != "browser-helper" {
		t.Fatalf("browser helper attribution = %#v", chrome)
	}
	named := store.QuerySessions(SessionQuery{
		ProcessNames: []string{"named-agent"}, Page: 1, PageSize: 10,
	})
	if named.Total != 1 || named.Items[0].ID != "unresolved" {
		t.Fatalf("unknown-process attribution = %#v", named)
	}
}

func TestSessionHasSubstantiveAIContent(t *testing.T) {
	now := time.Now()
	if sessionHasSubstantiveAIContent(&Session{AIContent: &AIContent{CapturedAt: now}}) {
		t.Fatal("connection timestamp alone was treated as AI message content")
	}
	if !sessionHasSubstantiveAIContent(&Session{AIContent: &AIContent{Model: "deepseek-flash"}}) {
		t.Fatal("model evidence was not treated as substantive AI content")
	}
	mcpInitialize := &Session{
		ClassificationReason:   "JSON-RPC MCP method",
		ClassificationEvidence: []string{"method=initialize"},
		AIContent:              &AIContent{RequestPreview: "initialize\n2.0"},
	}
	if sessionHasSubstantiveAIContent(mcpInitialize) {
		t.Fatal("MCP capability discovery was treated as substantive AI content")
	}
	mcpInitialize.ClassificationEvidence = []string{"method=tools/call"}
	if !sessionHasSubstantiveAIContent(mcpInitialize) {
		t.Fatal("MCP tool call was not treated as substantive protocol content")
	}
	browserRequestEnvelope := &Session{
		ClassificationReason: "registered AI provider browser conversation endpoint",
		AIContent: &AIContent{
			RequestPreview: "e761f570-fe0e-11f1-aae6-0f353a96fa7d",
		},
	}
	if sessionHasSubstantiveAIContent(browserRequestEnvelope) {
		t.Fatal("registered browser request envelope was treated as captured conversation content")
	}
	browserRequestEnvelope.AIContent.ResponsePreview = "完整模型回答"
	if !sessionHasSubstantiveAIContent(browserRequestEnvelope) {
		t.Fatal("registered browser response content was not treated as substantive")
	}
}
