package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func assistantTool(t *testing.T, s *Server, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range s.assistantTools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("no assistant tool %s", name)
	return nil
}

func TestAssistantToolsAreSeededForAuto(t *testing.T) {
	g := newGateServer(t)
	for _, tool := range g.s.assistantTools() {
		row, err := g.m.pg.GetTool(tool.Name())
		if err != nil || row == nil {
			t.Fatalf("tool %s not seeded: %v", tool.Name(), err)
		}
		if !slices.Contains(row.Agents, "auto") {
			t.Fatalf("tool %s bound to %v, want auto", tool.Name(), row.Agents)
		}
	}
	// Proposing tools are read-only to the agent loop: they never act.
	for _, tool := range g.s.assistantTools() {
		if strings.HasPrefix(tool.Name(), "propose_") && !tool.IsReadOnly(nil) {
			t.Fatalf("%s is not read-only", tool.Name())
		}
	}
}

func TestAssistantToolsDeclareNoTargets(t *testing.T) {
	s := &Server{}
	in := []byte(`{"goal":"test https://shop.example.com/login for auth bypass","value":"api.example.com","path":"/inbox","query":"10.0.0.5"}`)
	for _, tool := range s.assistantTools() {
		if got := intercept.ExtractTargets(tool.Name(), in); len(got) != 0 {
			t.Fatalf("%s declares targets %+v: the target gate would hold a call that connects nowhere", tool.Name(), got)
		}
	}
}

func TestProposeScopeOnlyStoresAProposal(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	host := fmt.Sprintf("propose-%d.test", time.Now().UnixNano())
	conv, err := g.m.pg.CreateConversation("auto", "assistant test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	ctx := intercept.WithConvID(context.Background(), conv.ID)

	out, isErr := callTool(t, assistantTool(t, g.s, "propose_scope"), ctx,
		`{"task_id":"`+task.ID+`","kind":"subdomain","value":"`+host+`","why":"the worker found it linked from the login page"}`, nil)
	if isErr {
		t.Fatalf("propose_scope failed: %s", out)
	}
	var card struct {
		Card       string `json:"card"`
		ProposalID int64  `json:"proposal_id"`
	}
	if err := json.Unmarshal([]byte(out), &card); err != nil || card.Card != "proposal" || card.ProposalID == 0 {
		t.Fatalf("card = %s (%v)", out, err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM assistant_proposals WHERE id=$1`, card.ProposalID) })
	if !strings.HasPrefix(out, `{"card":"proposal","proposal_id":`) {
		t.Fatalf("card does not lead with its id (the transcript reads it from the summary): %s", out)
	}
	p, _ := g.m.pg.GetProposal(card.ProposalID)
	if p == nil || p.Status != "open" || p.ConversationID == nil || *p.ConversationID != conv.ID || p.TaskID == nil || *p.TaskID != taskID {
		t.Fatalf("stored proposal = %+v", p)
	}
	rows, _ := g.m.pg.Assets().ListTaskScope(taskID)
	for _, r := range rows {
		if r.Domain == host {
			t.Fatalf("proposing added scope before any click: %+v", r)
		}
	}
}

func TestProposingToolsCheckTheirArguments(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	cases := []struct{ tool, input, want string }{
		{"propose_start_engagement", `{"name":"x","goal":"test it","why":"asked"}`, "goal"},
		{"propose_resume_task", `{"task_id":"` + task.ID + `","why":"x"}`, "not paused"},
		{"propose_resume_task", `{"task_id":"999999999","why":"x"}`, "task not found"},
		{"propose_extend_task", `{"task_id":"` + task.ID + `","minutes":10,"why":"x"}`, "no time limit"},
		{"propose_worker_reply", `{"task_id":"` + task.ID + `","intent_id":999999999,"message":"hi"}`, "not found"},
		{"propose_approval_decision", `{"approval_id":999999999,"decision":"allow","why":"x"}`, "not found"},
		{"propose_approval_decision", `{"approval_id":1,"decision":"maybe","why":"x"}`, "allow or deny"},
		{"propose_remember", `{"note":""}`, "characters"},
	}
	for _, tc := range cases {
		out, isErr := callTool(t, assistantTool(t, g.s, tc.tool), ctx, tc.input, nil)
		if !isErr || !strings.Contains(out, tc.want) {
			t.Fatalf("%s(%s) = %q (error %v), want an error with %q", tc.tool, tc.input, out, isErr, tc.want)
		}
	}
}

func TestProposeApprovalDecisionRefusesDecidedRequests(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	id, err := g.m.pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "Bash", []byte(`{"command":"id"}`), "")
	if err != nil {
		t.Fatal(err)
	}
	tool := assistantTool(t, g.s, "propose_approval_decision")
	out, isErr := callTool(t, tool, context.Background(), fmt.Sprintf(`{"approval_id":%d,"decision":"deny","why":"not in scope"}`, id), nil)
	if isErr || !strings.Contains(out, `"kind":"decide_approval"`) {
		t.Fatalf("open approval: %q", out)
	}
	var card struct {
		ProposalID int64 `json:"proposal_id"`
	}
	_ = json.Unmarshal([]byte(out), &card)
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM assistant_proposals WHERE id=$1`, card.ProposalID) })
	if err := g.m.interceptor.Decide(id, false, "ARTEX", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if out, isErr := callTool(t, tool, context.Background(), fmt.Sprintf(`{"approval_id":%d,"decision":"allow","why":"x"}`, id), nil); !isErr || !strings.Contains(out, "already") {
		t.Fatalf("decided approval: %q", out)
	}
}

func TestNavigateOffersConsolePagesOnly(t *testing.T) {
	s := &Server{}
	tool := assistantTool(t, s, "navigate")
	for _, path := range []string{"/inbox", "/function/tasks/detail?id=7", "/chat?c=3", "/system/settings"} {
		out, isErr := callTool(t, tool, context.Background(), `{"path":"`+path+`","label":"Open"}`, nil)
		if isErr || !strings.Contains(out, `"href":"`+path+`"`) {
			t.Fatalf("navigate %s = %q", path, out)
		}
	}
	for _, path := range []string{"https://evil.test/", "//evil.test", "/api/settings", "/function/../api/x", "javascript:alert(1)"} {
		if out, isErr := callTool(t, tool, context.Background(), `{"path":"`+path+`","label":"x"}`, nil); !isErr {
			t.Fatalf("navigate accepted %s: %q", path, out)
		}
	}
}

func TestAssistantTurnContext(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	conv, err := g.m.pg.CreateConversation("auto", "context test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	note, err := g.m.pg.AddAssistantNote("Staging lives at 10.0.5.0/24", "ARTEX")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.DeleteAssistantNote(note.ID) })

	g.s.assistantTurns.setPage(conv.ID, chatPageContext{Path: "/function/tasks/detail?id=" + task.ID, Title: "Engagement", TaskID: task.ID, Selection: "HTTP/1.1 500"})
	page, since := g.s.assistantTurns.begin(conv.ID)
	p, err := g.s.createProposal(intercept.WithConvID(context.Background(), conv.ID), "resume_task", "Resume engagement", "", 0,
		"/api/tasks/"+task.ID+"/control", map[string]string{"action": "resume"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM assistant_proposals WHERE id=$1`, p.ID) })
	if _, err := g.m.pg.DismissProposal(p.ID, "ARTEX"); err != nil {
		t.Fatal(err)
	}
	out := g.s.assistantTurnContext(context.Background(), conv.ID, page, since)
	for _, want := range []string{
		"ARTEX state at",
		"[" + strconv.FormatInt(note.ID, 10) + "] Staging lives at 10.0.5.0/24",
		"The operator has this console page open: /function/tasks/detail?id=" + task.ID,
		"- engagement #" + task.ID,
		"HTTP/1.1 500",
		fmt.Sprintf("- #%d Resume engagement: dismissed", p.ID),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("turn context misses %q:\n%s", want, out)
		}
	}
	// The page is used by one turn only.
	if again, _ := g.s.assistantTurns.begin(conv.ID); again.Path != "" {
		t.Fatalf("page context reused: %+v", again)
	}
}

func TestChatPageContextIsSanitized(t *testing.T) {
	p := chatPageContext{Path: "//evil.test/x", Title: strings.Repeat("t", 500), TaskID: "7; drop", Selection: strings.Repeat("s", 5000)}
	p.sanitize()
	if p.Path != "" || p.TaskID != "" {
		t.Fatalf("sanitize kept %+v", p)
	}
	if n := len([]rune(p.Title)); n > pageTitleMax+1 {
		t.Fatalf("title %d runes", n)
	}
	if n := len([]rune(p.Selection)); n > pageSelectionMax+1 {
		t.Fatalf("selection %d runes", n)
	}
}

func TestAssistantNotesAPI(t *testing.T) {
	g := newGateServer(t)
	code, body := g.doWith(t, "POST", "/api/assistant/notes", `{"text":"Always use the cheap model for recon"}`, nil)
	if code != 200 {
		t.Fatalf("add status=%d body=%s", code, body)
	}
	var note db.AssistantNote
	_ = json.Unmarshal(body, &note)
	t.Cleanup(func() { _, _ = g.m.pg.DeleteAssistantNote(note.ID) })
	if note.ID == 0 || note.CreatedBy == "" {
		t.Fatalf("note = %+v", note)
	}
	if code, _ := g.doWith(t, "POST", "/api/assistant/notes", `{"text":"`+strings.Repeat("x", db.MaxAssistantNoteRunes+1)+`"}`, nil); code != 400 {
		t.Fatalf("over-long note status=%d", code)
	}
	code, body = g.doWith(t, "GET", "/api/assistant/notes", "", nil)
	if code != 200 || !strings.Contains(string(body), "cheap model") {
		t.Fatalf("list status=%d body=%s", code, body)
	}
	if code, _ := g.doWith(t, "DELETE", fmt.Sprintf("/api/assistant/notes/%d", note.ID), "", nil); code != 200 {
		t.Fatalf("delete status=%d", code)
	}
	if code, _ := g.doWith(t, "DELETE", fmt.Sprintf("/api/assistant/notes/%d", note.ID), "", nil); code != 404 {
		t.Fatalf("second delete status=%d", code)
	}
}

func TestTaskMentionGivesTheAssistantASnapshot(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	msg, err := composeChatMentionMessage(g.m.pg, "how is @[task#"+task.ID+" Flag test] doing?")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "task #"+task.ID+":") || !strings.Contains(msg, `"intents_by_state"`) {
		t.Fatalf("mention snapshot missing:\n%s", msg)
	}
	if _, err := composeChatMentionMessage(g.m.pg, "@[task#999999999 gone]"); err == nil {
		t.Fatal("a missing task was accepted")
	}
}
