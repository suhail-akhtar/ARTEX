package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A goal-met verdict from a planner round that was in flight when the task timed
// out must not overwrite the timeout. A live task still settles done.
func TestSettleGoalsMetKeepsEarlierTerminalStatus(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	status := func(task *Task) string {
		t.Helper()
		n, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		row, err := m.pg.GetTask(n)
		if err != nil || row == nil {
			t.Fatalf("read task %s: %v", task.ID, err)
		}
		return row.Status
	}
	newTask := func(name string) *Task {
		t.Helper()
		task, err := m.CreateTaskWithOptions(name, "Audit http://goal-met.example.test", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		return task
	}

	timedOut := newTask("goal met after timeout")
	if won, err := m.SetTaskStatusGuarded(timedOut.ID, "timeout", ""); err != nil || !won {
		t.Fatalf("set timeout: won=%v err=%v", won, err)
	}
	s.engine.settleGoalsMet(timedOut)
	if got := status(timedOut); got != "timeout" {
		t.Fatalf("goal-met verdict overwrote the timeout: status=%q", got)
	}
	if got := timedOut.lifecycleSnapshot().Status; got != "timeout" {
		t.Fatalf("live handle status=%q, want timeout", got)
	}

	live := newTask("goal met on a live task")
	s.engine.settleGoalsMet(live)
	if got := status(live); got != "done" {
		t.Fatalf("live task status=%q after goal-met verdict, want done", got)
	}
}
