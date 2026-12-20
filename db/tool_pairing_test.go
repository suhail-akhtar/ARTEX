package db

import (
	"testing"
)

// Tool calls are paired with their results by exploration, worker and order,
// not by tool_use_id alone: generated ids such as "tool_0" repeat in every
// turn of every task.
func TestToolHistoryPairsRepeatedToolUseIDs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	var startID int64
	if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM activity`).Scan(&startID); err != nil {
		t.Fatal(err)
	}
	newTask := func(name string) *Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions(name, "pair tool calls", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	a, b := newTask("tool pairing a"), newTask("tool pairing b")
	call := func(task *Task, input, output string) {
		t.Helper()
		s := d.Exploration(task.ExplorationID)
		if _, err := s.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", ToolUseID: "tool_0", Detail: input}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_result", Tool: "Bash", ToolUseID: "tool_0", Detail: output}); err != nil {
			t.Fatal(err)
		}
	}
	call(a, "id", "uid=0")
	call(a, "whoami", "root")
	call(b, "hostname", "box-b")

	recs, total, err := d.ListCommands(&a.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range recs {
		got[r.Command] = r.Output
	}
	if total != 2 || len(recs) != 2 || got["id"] != "uid=0" || got["whoami"] != "root" {
		t.Fatalf("ListCommands: total=%d rows=%+v, want 2 rows id→uid=0 and whoami→root", total, got)
	}
	stats, err := d.ToolStats(&a.ExplorationID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Total != 2 {
		t.Fatalf("ToolStats = %+v, want Bash total 2", stats)
	}

	events, err := d.NewToolCallsSince(startID)
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]string{}
	n := 0
	for _, e := range events {
		if e.TaskID != a.ID && e.TaskID != b.ID {
			continue
		}
		n++
		fired[e.ToolOutput] = e.ToolInput
	}
	if n != 3 || fired["uid=0"] != "id" || fired["root"] != "whoami" || fired["box-b"] != "hostname" {
		t.Fatalf("tool-call trigger events = %d %+v, want 3, each with its own input", n, fired)
	}
}
