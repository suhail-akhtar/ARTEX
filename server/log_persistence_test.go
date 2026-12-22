package server

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestLogSinkRestoreTimeoutKeepsStartupLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pg := logHistoryDB(t)
		conn, err := pg.Conn(t.Context()) // hold the only connection
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var diagnostics bytes.Buffer
		s := &logSinkT{cap: 3, out: &diagnostics}
		ready := make(chan struct{})
		go func() {
			s.SetDB(ctx, pg)
			close(ready)
		}()
		synctest.Wait()
		s.add(LogLine{Text: "startup"})
		time.Sleep(5 * time.Second)
		synctest.Wait()
		select {
		case <-ready:
		default:
			t.Fatal("startup blocked on log history after five seconds")
		}
		if got := diagnostics.String(); got != "[logsink] db restore: timeout\n" {
			t.Fatalf("unexpected diagnostics: %q", got)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		lines, _ := s.recent(0, 0)
		if len(lines) != 1 || lines[0].Text != "startup" || lines[0].DBID == 0 {
			t.Fatalf("missing queued startup log after recovery: %+v", lines)
		}
	})
}

func TestLogSinkWriteTimeoutAndRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pg := logHistoryDB(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var diagnostics bytes.Buffer
		s := &logSinkT{cap: 3, out: &diagnostics}
		s.SetDB(ctx, pg)
		conn, err := pg.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		s.add(LogLine{Text: "delayed"})
		_, delayed := s.recent(0, 0)
		// Author: Suhail Akhtar — perf: persistLogs now writes lines that are queued
		// together as one batch. Let the "delayed" write get in flight first, so
		// "next" arrives while it waits and is written separately afterwards, which
		// is the sequence this test is about (a timed-out write does not lose later lines).
		synctest.Wait()
		s.add(LogLine{Text: "next"})
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if want := fmt.Sprintf("[logsink] db write: timeout seq=%d\n", delayed); diagnostics.String() != want {
			t.Fatalf("unexpected diagnostics: %q", diagnostics.String())
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		lines, _ := s.recent(delayed-1, 0)
		if len(lines) != 2 || lines[0].DBID != 0 || lines[1].DBID == 0 {
			t.Fatalf("unexpected persistence after timeout: %+v", lines)
		}
		cancel()
		synctest.Wait()
		restarted := &logSinkT{cap: 3, out: &diagnostics}
		ctx2, stop := context.WithCancel(t.Context())
		defer stop()
		restarted.SetDB(ctx2, pg)
		restored, _ := restarted.recent(0, 0)
		if len(restored) != 3 || restored[1].Text != "history" || restored[2].Text != "next" || restored[2].DBID != lines[1].DBID {
			t.Fatalf("unexpected history after restart: %+v", restored)
		}
	})
}

func TestLogSinkShutdownCancelsWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pg := logHistoryDB(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var diagnostics bytes.Buffer
		s := &logSinkT{cap: 3, out: &diagnostics}
		s.SetDB(ctx, pg)
		conn, err := pg.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		s.add(LogLine{Text: "in flight"})
		synctest.Wait()
		if pg.Stats().WaitCount != 1 {
			t.Fatal("log insert did not wait for a connection")
		}
		cancel()
		synctest.Wait()
		if s.dbCh != nil || diagnostics.Len() != 0 {
			t.Fatalf("shutdown left a queue or reported a spurious error: %q", diagnostics.String())
		}
		s.add(LogLine{Text: "shutdown"})
		lines, _ := s.recent(0, 1)
		if len(lines) != 1 || lines[0].Text != "shutdown" {
			t.Fatalf("live log lost after shutdown: %+v", lines)
		}
	})
}

func TestLogSinkWriteErrorOmitsPrivateData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pg := logHistoryDB(t)
		if _, err := pg.Exec(`CREATE TRIGGER reject_log BEFORE INSERT ON server_logs
			BEGIN SELECT RAISE(FAIL, 'private database detail'); END;`); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var diagnostics bytes.Buffer
		s := &logSinkT{cap: 3, out: &diagnostics}
		s.SetDB(ctx, pg)
		s.add(LogLine{Text: "private log text"})
		synctest.Wait()
		lines, seq := s.recent(0, 1)
		if len(lines) != 1 || lines[0].DBID != 0 {
			t.Fatalf("unexpected persistence after error: %+v", lines)
		}
		if want := fmt.Sprintf("[logsink] db write: failed seq=%d\n", seq); diagnostics.String() != want {
			t.Fatalf("unexpected diagnostics: %q", diagnostics.String())
		}
	})
}

// Author: Suhail Akhtar — perf: a batch is one INSERT, every line gets its own
// database id in order, and the stored rows match the lines.
func TestLogSinkWriteBatchStampsEachLine(t *testing.T) {
	pg := logHistoryDB(t)
	var diagnostics bytes.Buffer
	s := &logSinkT{cap: 10, out: &diagnostics}
	for _, text := range []string{"one", "two", "three"} {
		s.add(LogLine{Level: "warn", Tag: "t", Text: text})
	}
	batch, _ := s.recent(0, 0)

	s.writeLogBatch(t.Context(), pg, batch)

	if diagnostics.Len() != 0 {
		t.Fatalf("unexpected diagnostics: %q", diagnostics.String())
	}
	lines, _ := s.recent(0, 0)
	for i, l := range lines {
		if l.DBID == 0 || (i > 0 && l.DBID <= lines[i-1].DBID) {
			t.Fatalf("line %d has db id %d after %+v, want ascending non-zero ids", i, l.DBID, lines)
		}
		rows, err := pg.ListLogsBefore(l.DBID+1, 1)
		if err != nil || len(rows) != 1 || rows[0].ID != l.DBID || rows[0].Text != l.Text || rows[0].Level != "warn" || rows[0].Tag != "t" {
			t.Fatalf("stored row for %q = %+v, err %v", l.Text, rows, err)
		}
	}
}
