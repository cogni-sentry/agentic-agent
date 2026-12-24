package telemetry

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

func sessionSearchTextSQL(prefix string) string {
	process := prefix + "process_json"
	classification := prefix + "classification_json"
	processValue := func(path string) string {
		return `COALESCE(CASE WHEN json_valid(` + process + `) THEN json_extract(` + process + `, '` + path + `') END, '')`
	}
	classificationValue := func(path string) string {
		return `COALESCE(CASE WHEN json_valid(` + classification + `) THEN json_extract(` + classification + `, '` + path + `') END, '')`
	}
	return `LOWER(` +
		prefix + `id || ' ' || ` +
		prefix + `mode || ' ' || ` +
		prefix + `route || ' ' || ` +
		prefix + `protocol || ' ' || ` +
		prefix + `state || ' ' || ` +
		prefix + `source || ' ' || ` +
		prefix + `destination || ' ' || ` +
		prefix + `guard_endpoint || ' ' || ` +
		prefix + `method || ' ' || ` +
		prefix + `host || ' ' || ` +
		prefix + `path || ' ' || ` +
		prefix + `error || ' ' || ` +
		processValue("$.app_id") + ` || ' ' || ` +
		processValue("$.name") + ` || ' ' || ` +
		processValue("$.executable") + ` || ' ' || ` +
		classificationValue("$.traffic_class") + ` || ' ' || ` +
		classificationValue("$.reason") +
		`)`
}

func sessionSearchMatchQuery(search string) (string, bool) {
	search = strings.ToLower(strings.TrimSpace(search))
	if search == "" {
		return "", false
	}
	hasIndexedCharacter := false
	for _, character := range search {
		if unicode.IsLetter(character) || unicode.IsNumber(character) {
			hasIndexedCharacter = true
			break
		}
	}
	if !hasIndexedCharacter {
		return "", false
	}
	return `"` + strings.ReplaceAll(search, `"`, `""`) + `"*`, true
}

func (store *SQLiteDB) initializeSessionSearch() error {
	statements := []string{
		`CREATE VIRTUAL TABLE IF NOT EXISTS session_search_fts USING fts5(
			search_text,
			tokenize='unicode61'
		)`,
		`CREATE TRIGGER IF NOT EXISTS sessions_search_ai
		AFTER INSERT ON sessions BEGIN
			DELETE FROM session_search_fts WHERE rowid=NEW.rowid;
			INSERT INTO session_search_fts(rowid, search_text)
			VALUES(NEW.rowid, ` + sessionSearchTextSQL("NEW.") + `);
		END`,
		`CREATE TRIGGER IF NOT EXISTS sessions_search_au
		AFTER UPDATE ON sessions BEGIN
			DELETE FROM session_search_fts WHERE rowid=OLD.rowid;
			INSERT INTO session_search_fts(rowid, search_text)
			VALUES(NEW.rowid, ` + sessionSearchTextSQL("NEW.") + `);
		END`,
		`CREATE TRIGGER IF NOT EXISTS sessions_search_ad
		AFTER DELETE ON sessions BEGIN
			DELETE FROM session_search_fts WHERE rowid=OLD.rowid;
		END`,
	}
	for _, statement := range statements {
		if _, err := store.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize session search index: %w", err)
		}
	}

	var migrated string
	migrationErr := store.db.QueryRow(
		`SELECT value FROM migration_state WHERE key='session_search_fts_v1'`,
	).Scan(&migrated)
	if migrationErr == nil && migrated == "complete" {
		var indexed, total int
		if err := store.db.QueryRow(`SELECT COUNT(*) FROM session_search_fts`).Scan(&indexed); err != nil {
			return fmt.Errorf("count session search index: %w", err)
		}
		if err := store.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&total); err != nil {
			return fmt.Errorf("count sessions for search index: %w", err)
		}
		if total == 0 || indexed > 0 {
			return nil
		}
	} else if migrationErr != nil && !errors.Is(migrationErr, sql.ErrNoRows) {
		return fmt.Errorf("read session search migration state: %w", migrationErr)
	}

	transaction, err := store.db.Begin()
	if err != nil {
		return fmt.Errorf("begin session search migration: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM session_search_fts`); err != nil {
		return fmt.Errorf("reset session search index: %w", err)
	}
	if _, err := transaction.Exec(
		`INSERT INTO session_search_fts(rowid, search_text)
		 SELECT rowid, ` + sessionSearchTextSQL("") + ` FROM sessions`,
	); err != nil {
		return fmt.Errorf("backfill session search index: %w", err)
	}
	if _, err := transaction.Exec(`
		INSERT INTO migration_state(key, value) VALUES('session_search_fts_v1', 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value
	`); err != nil {
		return fmt.Errorf("save session search migration state: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit session search migration: %w", err)
	}
	return nil
}
