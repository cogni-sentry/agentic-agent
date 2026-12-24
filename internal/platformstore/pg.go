package platformstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// database isolates the placeholder adapter from PostgreSQL's native $n
// parameters. Existing queries use "?" because it keeps long INSERT/SELECT
// statements readable; every call is rewritten at the storage boundary.
type database interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
	QueryRowContext(context.Context, string, ...any) *sql.Row
	Prepare(string) (*sql.Stmt, error)
	Begin() (*platformTx, error)
	Close() error
	PingContext(context.Context) error
	Stats() sql.DBStats
}

type platformDB struct{ *sql.DB }

func (db *platformDB) Exec(query string, args ...any) (sql.Result, error) {
	return db.DB.Exec(rewritePlaceholders(query), args...)
}

func (db *platformDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.DB.ExecContext(ctx, rewritePlaceholders(query), args...)
}

func (db *platformDB) Query(query string, args ...any) (*sql.Rows, error) {
	return db.DB.Query(rewritePlaceholders(query), args...)
}

func (db *platformDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.DB.QueryContext(ctx, rewritePlaceholders(query), args...)
}

func (db *platformDB) QueryRow(query string, args ...any) *sql.Row {
	return db.DB.QueryRow(rewritePlaceholders(query), args...)
}

func (db *platformDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.DB.QueryRowContext(ctx, rewritePlaceholders(query), args...)
}

func (db *platformDB) Prepare(query string) (*sql.Stmt, error) {
	return db.DB.Prepare(rewritePlaceholders(query))
}

func (db *platformDB) Begin() (*platformTx, error) {
	transaction, err := db.DB.Begin()
	if err != nil {
		return nil, err
	}
	return &platformTx{Tx: transaction}, nil
}

type platformTx struct{ *sql.Tx }

func (tx *platformTx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.Tx.Exec(rewritePlaceholders(query), args...)
}

func (tx *platformTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.Tx.ExecContext(ctx, rewritePlaceholders(query), args...)
}

func (tx *platformTx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.Query(rewritePlaceholders(query), args...)
}

func (tx *platformTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.QueryContext(ctx, rewritePlaceholders(query), args...)
}

func (tx *platformTx) QueryRow(query string, args ...any) *sql.Row {
	return tx.Tx.QueryRow(rewritePlaceholders(query), args...)
}

func (tx *platformTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.Tx.QueryRowContext(ctx, rewritePlaceholders(query), args...)
}

func (tx *platformTx) Prepare(query string) (*sql.Stmt, error) {
	return tx.Tx.Prepare(rewritePlaceholders(query))
}

// rewritePlaceholders replaces real "?" markers while leaving string literals,
// quoted identifiers, comments and PostgreSQL $n parameters untouched.
func rewritePlaceholders(query string) string {
	if !strings.Contains(query, "?") {
		return query
	}
	next := 1
	var builder strings.Builder
	builder.Grow(len(query) + 8)
	inSingle, inDouble, inLineComment := false, false, false
	for index := 0; index < len(query); index++ {
		character := query[index]
		if inLineComment {
			builder.WriteByte(character)
			if character == '\n' {
				inLineComment = false
			}
			continue
		}
		if index+1 < len(query) && query[index] == '-' && query[index+1] == '-' {
			inLineComment = true
			builder.WriteString("--")
			index++
			continue
		}
		if !inSingle && !inDouble && index+1 < len(query) && query[index] == '/' && query[index+1] == '*' {
			end := strings.Index(query[index+2:], "*/")
			if end < 0 {
				builder.WriteString(query[index:])
				break
			}
			end += index + 4
			builder.WriteString(query[index:end])
			index = end - 1
			continue
		}
		switch character {
		case '\'':
			if !inDouble {
				if inSingle && index+1 < len(query) && query[index+1] == '\'' {
					builder.WriteString("''")
					index++
					continue
				}
				inSingle = !inSingle
			}
			builder.WriteByte(character)
		case '"':
			if !inSingle {
				if inDouble && index+1 < len(query) && query[index+1] == '"' {
					builder.WriteString(`""`)
					index++
					continue
				}
				inDouble = !inDouble
			}
			builder.WriteByte(character)
		case '?':
			if inSingle || inDouble {
				builder.WriteByte(character)
				continue
			}
			fmt.Fprintf(&builder, "$%d", next)
			next++
		default:
			builder.WriteByte(character)
		}
	}
	return builder.String()
}

func (s *Store) backendName() string {
	if s == nil || s.backend == "" {
		return "postgresql"
	}
	return s.backend
}

// DatabaseBackend reports the configured durable backend for management APIs.
func (s *Store) DatabaseBackend() string {
	return s.backendName()
}

func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("platform store is closed")
	}
	return s.db.PingContext(ctx)
}
