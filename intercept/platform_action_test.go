package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func platformAsk(pattern string) db.InterceptRule {
	return db.InterceptRule{
		ID: 7, Name: "[built-in] Platform action: start an engagement", Enabled: true, Priority: 95,
		MatchTarget: "tool_name", MatchType: "regex", Pattern: pattern,
		Action: "ask", Message: "approve the engagement",
	}
}

func TestPlatformActionToolsAreNamed(t *testing.T) {
	for _, name := range []string{"spawn_task", "delete_assets_by_host"} {
		if !IsPlatformActionTool(name) {
			t.Fatalf("%s not recognised", name)
		}
	}
	for _, name := range []string{"pause_task", "list_tasks", "Bash"} {
		if IsPlatformActionTool(name) {
			t.Fatalf("%s is not a platform action", name)
		}
	}
}

// The approval is human-only: Turbo never accepts it, and a broad user allow
// rule does not skip it.
func TestPlatformActionNeedsAHuman(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 2, Name: "user allow all", Enabled: true, Priority: 500,
			MatchTarget: "tool_name", MatchType: "regex", Pattern: `.*`, Action: "allow"},
		platformAsk(`^spawn_task$`),
	})
	dec, ok := ic.MatchPlatformAction("spawn_task", []byte(`{"goal":"test app.example.test"}`))
	if !ok || dec.Action != "ask" || !dec.HumanOnly {
		t.Fatalf("got %+v ok=%v, want a human-only ask", dec, ok)
	}
	if _, ok := ic.MatchPlatformAction("list_tasks", nil); ok {
		t.Fatal("a tool outside PlatformActionTools must not be answered here")
	}
}

// A user deny that matches still wins over the built-in approval.
func TestPlatformActionDenyWins(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 3, Name: "user deny deletes", Enabled: true, Priority: 10,
			MatchTarget: "tool_name", MatchType: "regex", Pattern: `^delete_assets_by_host$`, Action: "deny"},
		platformAsk(`^delete_assets_by_host$`),
	})
	dec, ok := ic.MatchPlatformAction("delete_assets_by_host", []byte(`{"host":"app.example.test"}`))
	if !ok || dec.Action != "deny" {
		t.Fatalf("got %+v ok=%v, want the deny", dec, ok)
	}
}
