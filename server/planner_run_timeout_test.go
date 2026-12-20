package server

import (
	"testing"
	"time"
)

// The planner agent's run_seconds bounds a planning round the way the
// worker's bounds an intent.
func TestPlannerGetsItsRunTimeout(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	var prev int
	if err := s.m.pg.QueryRow(`SELECT run_seconds FROM agents WHERE key='planner'`).Scan(&prev); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`UPDATE agents SET run_seconds=$1 WHERE key='planner'`, prev) })
	if _, err := s.m.pg.Exec(`UPDATE agents SET run_seconds=900 WHERE key='planner'`); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("planner timeout", "check the planner run budget", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if got := s.agentsForTask(task).pl.RunTimeout(); got != 900*time.Second {
		t.Fatalf("planner run timeout = %v, want the planner agent's 900s", got)
	}
}
