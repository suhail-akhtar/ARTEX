package server

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// A task that finished (done/failed) and is then revived must be held to its
// time limit again: the coordinator that saw the task finished gives up its
// marker, so the revive starts a new one.
func TestRevivedTaskTimeLimitIsEnforcedAgain(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg
	task, err := m.CreateTask("revive deadline", "verify a revived task still times out", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(id) })
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	countPlannerResolves(s)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.engine.StopTask(task.ID) })

	// The run finishes (goal met) and its coordinator sees it.
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.engine.startDeadlineCoordinator(ctx, task)
	time.Sleep(300 * time.Millisecond)

	// The operator adds a goal: the task runs again with its original
	// deadline, which has passed by now.
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var past time.Time
	if err := pg.QueryRow(`UPDATE tasks SET deadline_at=now()-interval '1 minute' WHERE id=$1 RETURNING deadline_at`, id).Scan(&past); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.DeadlineAt = past.Unix() })
	s.engine.refreshTaskDeadline(task)
	s.engine.resetSettledRun(task.ID)
	s.engine.startDeadlineCoordinator(ctx, task)

	until := time.Now().Add(5 * time.Second)
	for !s.engine.isSettling(task.ID) && taskDBStatus(t, s, id) != "timeout" {
		if time.Now().After(until) {
			t.Fatal("the revived task ran past its deadline: no coordinator enforces its time limit")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
