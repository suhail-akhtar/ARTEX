package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// A task whose goal decomposition was cut short by a shutdown has no goals and
// no intents. Restoring it must finish the decomposition, not run a planner
// loop whose first round sees nothing open and settles the task as done.
func TestRestoredTaskMidDecompositionIsNotSettledDone(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.engine.debounce = time.Millisecond
	task, err := s.m.CreateTaskWithOptions("restart during decomposition", "Find the admin panel", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
	if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningText("Nothing to dispatch yet."), "end_turn", nil
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })

	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	stopAll := func() {
		cancel()
		for _, task := range s.m.List() {
			s.engine.StopTask(task.ID)
		}
	}
	t.Cleanup(stopAll)
	s.restoreTaskRuntimes()

	time.Sleep(2 * time.Second)
	if status := taskDBStatus(t, s, id); status == "done" {
		t.Fatal("the restored task was settled as done before its goals existed")
	}
	restored, ok := s.m.Task(task.ID)
	if !ok {
		t.Fatal("task was not restored")
	}
	goals, err := restored.Store.ListByKind(db.KindGoal, 10)
	if err != nil || len(goals) == 0 {
		t.Fatalf("goals after restore = %d (%v), want the decomposition to have finished", len(goals), err)
	}
	stopAll()
}
