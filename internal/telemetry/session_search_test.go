package telemetry

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteSessionSearchIndexTracksUpsertAndDelete(t *testing.T) {
	database, err := OpenSQLite(
		filepath.Join(t.TempDir(), "guard.db"),
		SQLiteOptions{Retention: 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	now := time.Now().UTC()
	session := &Session{
		ID: "search-session", Mode: "local_mitm", Route: "local_direct",
		Protocol: "http", State: "closed", Method: "GET",
		Host: "alpha.example", Path: "/first",
		Process:   ProcessInfo{Name: "search-agent", Executable: "/usr/bin/search-agent"},
		StartedAt: now, UpdatedAt: now,
	}
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	assertSearchTotal := func(search string, want int) {
		t.Helper()
		page, queryErr := database.QuerySessions(SessionQuery{
			Search: search, PageSize: 20, Summary: true,
		})
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if page.Total != want {
			t.Fatalf("search %q total = %d, want %d: %#v", search, page.Total, want, page.Items)
		}
	}
	assertSearchTotal("alpha.example", 1)
	assertSearchTotal("search-agent", 1)

	session.Host = "beta.example"
	session.Path = "/second"
	session.Process.Name = "renamed-agent"
	session.Process.Executable = "/usr/bin/renamed-agent"
	session.UpdatedAt = now.Add(time.Second)
	if err := database.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	assertSearchTotal("alpha.example", 0)
	assertSearchTotal("search-agent", 0)
	assertSearchTotal("beta.example", 1)
	assertSearchTotal("renamed", 1)

	if err := database.DeleteSession(session.ID); err != nil {
		t.Fatal(err)
	}
	assertSearchTotal("beta.example", 0)
	assertSearchTotal("renamed", 0)
}
