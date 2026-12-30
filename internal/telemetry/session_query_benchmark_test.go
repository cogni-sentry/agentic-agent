package telemetry

import (
	"database/sql"
	"os"
	"testing"
)

// BenchmarkQuerySessionsLargeHistory benchmarks a read-only copy of an
// existing production database without opening or migrating it. Set
// AGENTICGUARD_QUERY_BENCH_DB to the path of a representative guard.db copy.
func BenchmarkQuerySessionsLargeHistory(b *testing.B) {
	path := os.Getenv("AGENTICGUARD_QUERY_BENCH_DB")
	if path == "" {
		b.Skip("set AGENTICGUARD_QUERY_BENCH_DB to a representative guard.db")
	}
	database, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		b.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	store := &SQLiteDB{db: database}
	run := func(b *testing.B, query SessionQuery) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			page, err := store.QuerySessions(query)
			if err != nil {
				b.Fatal(err)
			}
			if len(page.Items) == 0 {
				b.Fatal("query returned no sessions")
			}
		}
	}
	b.Run("all", func(b *testing.B) {
		run(b, SessionQuery{Page: 1, PageSize: 20, Summary: true})
	})
	b.Run("ai_substantive", func(b *testing.B) {
		run(b, SessionQuery{
			Class: "ai", ContentEvidence: "substantive",
			Page: 1, PageSize: 10, Summary: true,
			Sort: "started", Order: "desc",
		})
	})
	b.Run("search_httpbin", func(b *testing.B) {
		run(b, SessionQuery{
			Search: "httpbin.org",
			Page:   1, PageSize: 20, Summary: true,
		})
	})
	b.Run("recent_ai_snapshot", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := store.LoadRecentAISessions(20); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("recent_security_snapshot", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := store.LoadRecentSecuritySessions(60); err != nil {
				b.Fatal(err)
			}
		}
	})
}
