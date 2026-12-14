package pgbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Row counts at T (F-014 T-26; design §3.11, AC-38): a base backup counts
// every permanent table's rows at its target T, and a restore compares the
// recovered database with them before anything writes to it.
//
// The counts and T are taken in one transaction holding SHARE locks on every
// table: no transaction that writes a counted table commits between the
// counts and the target position (pg_current_wal_insert_lsn), so recovery
// to that position, exclusive, holds exactly the counted rows. The locks
// are held while the tables are counted (writers wait that long).
const (
	// ComponentRowCounts is the base set's second component, KindRowCounts
	// its kind (JSON RowCounts).
	ComponentRowCounts = "postgres/row-counts"
	KindRowCounts      = "pg-row-counts"
	// RowCountsFormat is RowCounts' format.
	RowCountsFormat = "fair.backup.pg-row-counts.v1"
)

// RowCounts are the rows of every permanent table at T, by
// schema-qualified name (quoted as format('%I.%I') quotes it).
type RowCounts struct {
	Format string           `json:"format"`
	Tables map[string]int64 `json:"tables"`
}

// Encode is the counts' JSON.
func (r RowCounts) Encode() ([]byte, error) {
	r.Format = RowCountsFormat
	return json.Marshal(r)
}

// DecodeRowCounts reads counts, refusing another format.
func DecodeRowCounts(b []byte) (*RowCounts, error) {
	var r RowCounts
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return nil, fmt.Errorf("pgbackup: the row counts: %w", err)
	}
	if r.Format != RowCountsFormat || r.Tables == nil {
		return nil, fmt.Errorf("pgbackup: the row counts are not %s", RowCountsFormat)
	}
	return &r, nil
}

// tablesSQL lists every permanent table outside the system schemas;
// partitioned parents are locked (their partitions too) but hold no rows.
const tablesSQL = `SELECT format('%I.%I', n.nspname, c.relname), c.relkind = 'r'
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p') AND c.relpersistence = 'p'
    AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'
  ORDER BY 1`

// Querier is a connection or transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func tables(ctx context.Context, q Querier) (all, counted []string, err error) {
	rows, err := q.Query(ctx, tablesSQL)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var leaf bool
		if err := rows.Scan(&name, &leaf); err != nil {
			return nil, nil, err
		}
		all = append(all, name)
		if leaf {
			counted = append(counted, name)
		}
	}
	return all, counted, rows.Err()
}

// CountRows counts the rows of each named table (one statement per table,
// in the caller's snapshot).
func CountRows(ctx context.Context, q Querier, names []string) (map[string]int64, error) {
	out := make(map[string]int64, len(names))
	for _, n := range names {
		var c int64
		// n is format('%I.%I') of a catalog name: quoted, not a value.
		if err := q.QueryRow(ctx, "SELECT count(*) FROM "+n).Scan(&c); err != nil { // #nosec G202 -- identifiers quoted by format('%I.%I')
			return nil, fmt.Errorf("pgbackup: counting %s: %w", n, err)
		}
		out[n] = c
	}
	return out, nil
}

// Tables lists the permanent tables a count covers.
func Tables(ctx context.Context, q Querier) ([]string, error) {
	_, counted, err := tables(ctx, q)
	return counted, err
}

// RowCountsAt counts every table at T and returns the counts, T and the
// target position, retrying when a lock is not granted in time (a writer
// holding one) or the attempt loses a deadlock.
func RowCountsAt(ctx context.Context, c *pgx.Conn, log *slog.Logger) (*RowCounts, time.Time, string, error) {
	var last error
	for attempt := range 20 {
		rc, t, lsn, err := rowCountsOnce(ctx, c)
		if err == nil {
			return rc, t, lsn, nil
		}
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || (pe.Code != "55P03" && pe.Code != "40P01") {
			return nil, time.Time{}, "", err
		}
		last = err
		if log != nil {
			log.Info("row counts: a table's lock was not granted; retrying", "attempt", attempt+1, "code", pe.Code)
		}
		select {
		case <-ctx.Done():
			return nil, time.Time{}, "", ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
		}
	}
	return nil, time.Time{}, "", fmt.Errorf("pgbackup: the tables could not be locked to count them at T: %w", last)
}

func rowCountsOnce(ctx context.Context, c *pgx.Conn) (*RowCounts, time.Time, string, error) {
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, time.Time{}, "", err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
		return nil, time.Time{}, "", err
	}
	// Read committed: each count sees what committed before it, and once
	// every table is locked nothing more commits to any of them until the
	// target position is taken. A table created after the listing is
	// neither locked nor counted (the restore compares the listed ones).
	all, counted, err := tables(ctx, tx)
	if err != nil {
		return nil, time.Time{}, "", err
	}
	for chunk := range slices.Chunk(all, 200) {
		if _, err := tx.Exec(ctx, "LOCK TABLE "+strings.Join(chunk, ", ")+" IN SHARE MODE"); err != nil { // #nosec G202 -- quoted identifiers
			return nil, time.Time{}, "", err
		}
	}
	counts, err := CountRows(ctx, tx, counted)
	if err != nil {
		return nil, time.Time{}, "", err
	}
	var t time.Time
	var lsn string
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp(), pg_current_wal_insert_lsn()::text").Scan(&t, &lsn); err != nil {
		return nil, time.Time{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, time.Time{}, "", err
	}
	return &RowCounts{Format: RowCountsFormat, Tables: counts}, t.UTC(), lsn, nil
}
