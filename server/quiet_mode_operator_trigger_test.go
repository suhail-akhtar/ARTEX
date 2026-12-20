package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Quiet mode skips an edge round while work is in flight and the open goals
// are unchanged. It must not swallow what the operator said: a goal edit keeps
// the same goal ids, and the planner must still be told about it.
func TestQuietModeKeepsOperatorTriggers(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	task.updateLifecycle(func(state *taskLifecycleState) { state.PlanQuietMode = true })
	if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"text": "probe the login form"}, 0, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	fp, err := task.Store.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	e.goalFP.Store(task.ID, fp) // as after a completed round

	var mu sync.Mutex
	var seen []string
	provider := &planningLoopProvider{response: func(_ int, r llm.CompletionRequest) (llm.Message, string, error) {
		raw, _ := json.Marshal(r.Messages)
		mu.Lock()
		seen = append(seen, string(raw))
		mu.Unlock()
		return planningText("Noted."), "end_turn", nil
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)

	task.NotifyGoalEdited("Compare fixture A and B", "Compare fixture A, B and C")
	waitPlanning(t, 3*time.Second, func() bool { return provider.calls.Load() > 0 })
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || !strings.Contains(strings.Join(seen, "\n"), "fixture A, B and C") {
		t.Fatalf("the planner was not told about the goal edit: %d rounds, last input %q", len(seen), strings.Join(seen, "\n"))
	}
}
