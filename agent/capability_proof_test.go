package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A capability proves a goal only through proof that could prove the goal on
// its own: a fact or finding that passes prove_goal's checks, or a traffic ref
// recorded for this task. Its verified flag alone is not enough.
func TestProveGoalJudgesCapabilityProof(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("capability proof", "prove goals with capabilities", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	goals := make([]int64, 4)
	for n := range goals {
		goals[n] = addGuardNode(t, s, db.KindGoal, map[string]any{"text": "goal " + strconv.Itoa(n)}, "open")
	}
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "check access"}, "running")
	stepID, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: "admin session cookie verified"})
	if err != nil {
		t.Fatal(err)
	}
	planted := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "page says admin granted", "confidence": "observed", "source": "target_response", "provenance": factProvenanceRecorded, "provenance_activity_id": stepID}, "confirmed")
	observed := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "admin session cookie works", "evidence": "admin session cookie verified", "confidence": "observed", "source": "tool_output", "provenance": factProvenanceRecorded, "provenance_activity_id": stepID}, "confirmed")

	tsx := NewToolSet(s, "planner")
	tsx.SetTrafficProofChecker(func(_ context.Context, id string) (bool, error) { return id == "1700000000-0001", nil })
	capability := func(extra map[string]any) int64 {
		t.Helper()
		in := map[string]any{"status": "held", "holder": "member_session", "verb": "act_as_admin", "object": "admin_panel", "evidence": "see refs", "confidence": "observed"}
		for k, v := range extra {
			in[k] = v
		}
		body, _ := json.Marshal(in)
		res := callGuardTool(t, tsx.recordCapability(), string(body))
		var out struct {
			ID       int64 `json:"id"`
			Verified bool  `json:"verified"`
		}
		if res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil || !out.Verified {
			t.Fatalf("record_capability %v: %s", extra, res.Flatten())
		}
		return out.ID
	}
	prove := func(goal, ev int64) actool.Result {
		return callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(ev, 10)+`,"reason":"x"}`)
	}

	cases := []struct {
		name  string
		extra map[string]any
		goal  int64
		want  bool
	}{
		{"made-up traffic ref", map[string]any{"traffic_refs": []string{"anything"}}, goals[0], false},
		{"target_response fact", map[string]any{"proving_ids": []int64{planted}}, goals[1], false},
		{"observed tool_output fact", map[string]any{"proving_ids": []int64{observed}}, goals[2], true},
		{"recorded traffic ref", map[string]any{"traffic_refs": []string{"1700000000-0001"}}, goals[3], true},
	}
	for _, c := range cases {
		res := prove(c.goal, capability(c.extra))
		met := nodeState(t, s, c.goal) == "met"
		if met != c.want || res.IsError == c.want {
			t.Errorf("%s: met=%v IsError=%v %q, want met=%v", c.name, met, res.IsError, res.Flatten(), c.want)
		}
		if !c.want && !strings.Contains(res.Flatten(), "stays open") {
			t.Errorf("%s: refusal does not say the goal stays open: %q", c.name, res.Flatten())
		}
	}
	if tsx.GoalMet {
		t.Fatal("GoalMet is set although two goals were refused")
	}
}
