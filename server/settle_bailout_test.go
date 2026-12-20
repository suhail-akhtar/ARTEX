package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// A settle sequence that cannot write the terminal state, here because a
// delete holds the task and then aborts, must not leave the task settling for
// good: the coordinator settles it once the delete is gone.
func TestSettleInterruptedByAbortedDeleteStillTimesOut(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg
	task, err := m.CreateTask("settle bail-out", "verify an aborted delete does not wedge the settle", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(id) })
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var past time.Time
	if err := pg.QueryRow(`UPDATE tasks SET deadline_at=now()-interval '1 minute' WHERE id=$1 RETURNING deadline_at`, id).Scan(&past); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.DeadlineAt = past.Unix() })
	s.engine.refreshTaskDeadline(task)
	provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningText("Time is up; the goal is not met."), "end_turn", nil
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })

	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete refused")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.engine.deadlineCoordinator(ctx, task)
	}()
	t.Cleanup(func() { cancel(); <-done })

	time.Sleep(time.Second) // the settle sequence runs into the delete and stops short
	s.engine.AbortDelete(task.ID, false)

	until := time.Now().Add(10 * time.Second)
	for taskDBStatus(t, s, id) != "timeout" {
		if time.Now().After(until) {
			t.Fatalf("task is still %q, settling=%v, after the delete aborted", taskDBStatus(t, s, id), s.engine.isSettling(task.ID))
		}
		time.Sleep(100 * time.Millisecond)
	}
}
