package db

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DBLog is one persisted backend log row from the server_logs table.
type DBLog struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

// InsertLog appends one log line and returns its auto-assigned id.
func (d *DB) InsertLog(level, tag, text string) (int64, error) {
	return d.InsertLogContext(context.Background(), level, tag, text)
}

// InsertLogContext is InsertLog with a caller-provided context.
func (d *DB) InsertLogContext(ctx context.Context, level, tag, text string) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx,
		"INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
		level, tag, text,
	).Scan(&id)
	return id, err
}

// InsertLogsContext appends several log lines in ONE multi-row INSERT and
// returns the auto-assigned ids in input order (ids[i] belongs to lines[i]).
// An empty input is a no-op.
//
// A single statement is one round trip and one commit for the whole batch. The
// ids are BIGSERIAL values handed out as the rows are produced, so they ascend
// in input order; they are sorted ascending before they are returned, so the
// pairing with the input does not depend on the order RETURNING emits them.
// The caller bounds the batch (persistLogs uses logBatchMax = 200 rows, 600
// parameters, far under the protocol limit of 65535).
// Author: Suhail Akhtar — perf: batch persistLogs (one INSERT per drained batch
// instead of one round trip per log line).
func (d *DB) InsertLogsContext(ctx context.Context, lines []DBLog) ([]int64, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	var q strings.Builder
	q.WriteString("INSERT INTO server_logs(level,tag,text) VALUES ")
	args := make([]any, 0, len(lines)*3)
	for i, l := range lines {
		if i > 0 {
			q.WriteByte(',')
		}
		fmt.Fprintf(&q, "($%d,$%d,$%d)", i*3+1, i*3+2, i*3+3)
		args = append(args, l.Level, l.Tag, l.Text)
	}
	q.WriteString(" RETURNING id")
	ids, err := queryListContext(ctx, d, func(rows *sql.Rows) (int64, error) {
		var id int64
		err := rows.Scan(&id)
		return id, err
	}, q.String(), args...)
	if err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return ids, nil
}

// RecentLogs returns the most recent limit rows, oldest-first.
func (d *DB) RecentLogs(limit int) ([]*DBLog, error) {
	return d.RecentLogsContext(context.Background(), limit)
}

// RecentLogsContext is RecentLogs with a caller-provided context.
func (d *DB) RecentLogsContext(ctx context.Context, limit int) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT $1`, limit)
}

// ListLogsBefore returns up to limit rows with id < beforeID, oldest-first.
func (d *DB) ListLogsBefore(beforeID int64, limit int) ([]*DBLog, error) {
	return d.ListLogsBeforeContext(context.Background(), beforeID, limit)
}

// ListLogsBeforeContext is ListLogsBefore with a caller-provided context.
func (d *DB) ListLogsBeforeContext(ctx context.Context, beforeID int64, limit int) ([]*DBLog, error) {
	return d.logsOldestFirst(ctx, `SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		  ORDER BY id DESC
		  LIMIT $2`, beforeID, limit)
}

func (d *DB) logsOldestFirst(ctx context.Context, q string, args ...any) ([]*DBLog, error) {
	out, err := queryListContext(ctx, d, func(rows *sql.Rows) (*DBLog, error) {
		l := &DBLog{}
		err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text)
		return l, err
	}, q, args...)
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}
