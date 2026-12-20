package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The operator action log answers "who changed what, when, from where". Every
// state-changing API request is recorded by recordOperatorActions; the
// assistant's own tool actions are recorded by recordAssistantAction (with an
// Undo where one exists); confirmed proposals arrive through the API like a
// click and are tagged "proposal".

// operatorActionRetention bounds the log; older entries are pruned daily.
const operatorActionRetention = 90 * 24 * time.Hour

// auditSkip lists route patterns that are not recorded: high-frequency input
// (the shared browser forwards every mouse move), requests that change no
// platform state, and chat messages.
var auditSkip = map[string]bool{
	"POST /api/browser/input": true,
	"POST /api/llm/test":      true,
	"POST /api/llm/models":    true, // lists a provider's models
	"POST /api/llm/policy":    true, // previews a policy
	// Chat input is recorded in its conversation; what the assistant then
	// changes is recorded on its own.
	"POST /api/conversations":               true,
	"POST /api/conversations/{id}/messages": true,
	"POST /api/chat/upload":                 true,
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var auditTaskPath = regexp.MustCompile(`^/api/tasks/([0-9]+)(?:/|$)`)

// recordOperatorActions records every POST, PUT, PATCH and DELETE that matches
// a route. It runs after requireAuth, so the actor is the session's user.
func (s *Server) recordOperatorActions(mux *apiMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fromProposal := isInternalDispatch(r) && r.Header.Get(proposalOriginHeader) == "1"
		r.Header.Del(proposalOriginHeader)
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		_, pattern := mux.Handler(r)
		if pattern == "" || auditSkip[pattern] || strings.HasPrefix(r.URL.Path, "/api/auth/") || s.m == nil || s.m.pg == nil {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.code == 0 {
			sw.code = 200
		}
		a := db.OperatorAction{
			Actor: s.approver(r), Source: "ui", Action: pattern, Target: r.URL.Path,
			Status: sw.code, OK: sw.code < 400,
		}
		if fromProposal {
			a.Source = "proposal"
		}
		if m := auditTaskPath.FindStringSubmatch(r.URL.Path); m != nil {
			if id, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				a.TaskID = &id
			}
		}
		if _, err := s.m.pg.RecordOperatorAction(a); err != nil {
			log.Printf("[audit] record %s %s: %v", r.Method, r.URL.Path, err)
		}
	})
}

// assistantUndo is the request that reverses one assistant action.
type assistantUndo struct {
	Label  string          `json:"label"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// undoAllowed lists the only requests an Undo may send.
var undoAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^POST /api/tasks/[0-9]+/control$`),
}

// assistantActionTools are the assistant tools that change platform state and
// are therefore recorded. Read tools and proposing tools are not: a proposal is
// recorded when an operator confirms it.
var assistantActionTools = map[string]string{
	"pause_task":        "Paused engagement",
	"add_task_hint":     "Added a hint to engagement",
	"set_goals":         "Changed the goals of engagement",
	"set_constraints":   "Changed the constraints of engagement",
	"insert_assets":     "Registered assets",
	"add_company_scope": "Added company scope",
	"forget_note":       "Forgot an operator note",
}

// recordAssistantAction logs one completed assistant tool call that changed
// state, with an Undo when the change has a clean reverse.
func (s *Server) recordAssistantAction(convID int64, tool string, input json.RawMessage, result string) {
	label, ok := assistantActionTools[tool]
	if !ok || s.m.pg == nil {
		return
	}
	var args struct {
		TaskID json.RawMessage `json:"task_id"`
	}
	_ = json.Unmarshal(input, &args)
	taskID := strings.Trim(string(args.TaskID), `" `)
	a := db.OperatorAction{
		Actor: assistantAgentKey, Source: "assistant", Action: tool, Target: taskID,
		Summary: label, OK: true, ConversationID: &convID,
	}
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
		a.TaskID = &id
		a.Summary = label + " #" + taskID
	}
	if tool == "pause_task" && a.TaskID != nil {
		undo, _ := json.Marshal(assistantUndo{
			Label: "Resume", Method: "POST", Path: "/api/tasks/" + taskID + "/control", Body: json.RawMessage(`{"action":"resume"}`),
		})
		a.Undo = undo
	}
	if line := firstLine(result, 160); line != "" && tool != "pause_task" {
		a.Summary += ": " + line
	}
	if _, err := s.m.pg.RecordOperatorAction(a); err != nil {
		log.Printf("[audit] assistant %s: %v", tool, err)
	}
}

// listOperatorActions serves GET /api/assistant/actions (?source=, ?before=, ?limit=).
func (s *Server) listOperatorActions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rows, err := pg.ListOperatorActions(q.Get("source"), before, atoiDefault(q.Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"actions": rows})
}

// undoOperatorAction serves POST /api/assistant/actions/{id}/undo: it sends the
// entry's undo request as the operator, once.
func (s *Server) undoOperatorAction(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad action id")
		return
	}
	a, err := pg.GetOperatorAction(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || len(a.Undo) == 0 {
		writeErr(w, 404, "this action has no undo")
		return
	}
	var u assistantUndo
	if err := json.Unmarshal(a.Undo, &u); err != nil {
		writeErr(w, 500, "invalid undo")
		return
	}
	allowed := false
	for _, re := range undoAllowed {
		if re.MatchString(u.Method + " " + u.Path) {
			allowed = true
			break
		}
	}
	if !allowed {
		writeErr(w, 400, "this undo is not allowed")
		return
	}
	if a.UndoneAt != nil {
		writeErr(w, 409, "This action was already undone")
		return
	}
	status, body := s.dispatchAsOperator(r, u.Method, u.Path, u.Body)
	if status >= 300 {
		writeErr(w, status, responseError(body, status))
		return
	}
	if _, err := pg.MarkOperatorActionUndone(id); err != nil {
		log.Printf("[audit] mark %d undone: %v", id, err)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// runOperatorActionPrune deletes old log entries once a day.
func (s *Server) runOperatorActionPrune(ctx context.Context) {
	if s.m.pg == nil {
		return
	}
	prune := func() {
		if n, err := s.m.pg.PruneOperatorActions(operatorActionRetention); err != nil {
			log.Printf("[audit] prune: %v", err)
		} else if n > 0 {
			log.Printf("[audit] pruned %d action log entries older than %s", n, operatorActionRetention)
		}
	}
	prune()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			prune()
		}
	}
}
