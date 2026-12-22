package db

import (
	"context"
	"strings"
	"testing"
)

// Author: Suhail Akhtar — perf: the scheduler's cheap max-id watermark queries
// agree with the row queries they replace, and NewToolCallsSince cuts huge
// details in SQL while still reporting the original length.
func TestSchedulerMaxIDQueriesMatchRowQueries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	var startAct, startTask int64
	if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM activity`).Scan(&startAct); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM tasks`).Scan(&startTask); err != nil {
		t.Fatal(err)
	}

	// Nothing new above the current maximum: the query returns the input.
	if got, err := d.MaxToolCallIDSince(startAct); err != nil || got != startAct {
		t.Fatalf("MaxToolCallIDSince(%d) = %d, %v; want the input back", startAct, got, err)
	}
	if got, err := d.MaxTaskIDSince(startTask); err != nil || got != startTask {
		t.Fatalf("MaxTaskIDSince(%d) = %d, %v; want the input back", startTask, got, err)
	}

	task, err := d.CreateTaskWithOptions("max id", "watermark", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	huge := strings.Repeat("é", 10000) // multi-byte: left() counts characters
	s := d.Exploration(task.ExplorationID)
	if _, err := s.AppendActivity(Activity{Worker: "w", Kind: "tool_use", Tool: "Bash", ToolUseID: "t0", Detail: huge}); err != nil {
		t.Fatal(err)
	}
	resultID, err := s.AppendActivity(Activity{Worker: "w", Kind: "tool_result", Tool: "Bash", ToolUseID: "t0", Detail: huge + "tail"})
	if err != nil {
		t.Fatal(err)
	}

	if got, err := d.MaxToolCallIDSince(startAct); err != nil || got != resultID {
		t.Fatalf("MaxToolCallIDSince = %d, %v; want the new tool_result id %d", got, err, resultID)
	}
	if got, err := d.MaxTaskIDSince(startTask); err != nil || got < task.ID {
		t.Fatalf("MaxTaskIDSince = %d, %v; want >= new task id %d", got, err, task.ID)
	}
	if _, err := d.MaxFindingIDSince(0); err != nil {
		t.Fatalf("MaxFindingIDSince: %v", err)
	}

	events, err := d.NewToolCallsSince(startAct)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range events {
		if e.TaskID != task.ID {
			continue
		}
		found = true
		if n := len([]rune(e.ToolInput)); n != 4000 {
			t.Errorf("tool input cut to %d chars, want 4000", n)
		}
		if n := len([]rune(e.ToolOutput)); n != 4000 {
			t.Errorf("tool output cut to %d chars, want 4000", n)
		}
		if e.ToolInputLen != 10000 || e.ToolOutputLen != 10004 {
			t.Errorf("original lengths = %d/%d, want 10000/10004", e.ToolInputLen, e.ToolOutputLen)
		}
	}
	if !found {
		t.Fatal("tool call of the new task missing from NewToolCallsSince")
	}
}

// Author: Suhail Akhtar — perf: one multi-row INSERT returns one id per line, in
// input order, and the rows read back as written.
func TestInsertLogsContextBatch(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if ids, err := d.InsertLogsContext(context.Background(), nil); err != nil || ids != nil {
		t.Fatalf("empty batch = %v, %v; want nil, nil", ids, err)
	}
	batch := make([]DBLog, 250)
	for i := range batch {
		batch[i] = DBLog{Level: "info", Tag: "batchtest", Text: "line " + strings.Repeat("x", i%7) + string(rune('A'+i%26))}
	}
	ids, err := d.InsertLogsContext(context.Background(), batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != len(batch) {
		t.Fatalf("got %d ids for %d lines", len(ids), len(batch))
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM server_logs WHERE tag='batchtest'`) })
	rows, err := d.ListLogsBefore(ids[len(ids)-1]+1, len(batch))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(batch) {
		t.Fatalf("read back %d rows, want %d", len(rows), len(batch))
	}
	for i, r := range rows {
		if r.ID != ids[i] || r.Text != batch[i].Text || r.Tag != "batchtest" {
			t.Fatalf("row %d = %+v, want id %d text %q", i, r, ids[i], batch[i].Text)
		}
	}
}
