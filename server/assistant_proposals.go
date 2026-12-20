package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Assistant proposals are the "needs your click" risk class. A proposing tool
// never acts: it stores one allow-listed API call, built by the server from the
// tool's typed arguments, with a plain summary. The call runs only when an
// operator confirms the proposal card, through the full API handler chain and
// with the confirming operator's own session, so every check a click on the
// page would meet (auth, scope, sandbox readiness, validation) applies at that
// moment. Target content can therefore at most make the assistant suggest an
// action.

// proposalKind describes one kind of proposal: the only request it may make
// and the body fields an operator may edit on the card before confirming.
type proposalKind struct {
	Method   string
	Path     *regexp.Regexp
	Editable []string
}

var proposalKinds = map[string]proposalKind{
	// Starting work against a target.
	"start_task":     {Method: "POST", Path: regexp.MustCompile(`^/api/tasks$`), Editable: []string{"name", "goal", "description"}},
	"resume_task":    {Method: "POST", Path: regexp.MustCompile(`^/api/tasks/[0-9]+/control$`)},
	"rerun_intent":   {Method: "POST", Path: regexp.MustCompile(`^/api/tasks/[0-9]+/intents/[0-9]+/rerun$`)},
	"retest_finding": {Method: "POST", Path: regexp.MustCompile(`^/api/exploration/findings/[0-9]+/retests$`), Editable: []string{"notes"}},
	// Talking to a worker, including answering its question.
	"message_worker": {Method: "POST", Path: regexp.MustCompile(`^/api/tasks/[0-9]+/intents/[0-9]+/messages$`), Editable: []string{"message"}},
	// Decisions only an operator makes.
	"decide_approval":    {Method: "POST", Path: regexp.MustCompile(`^/api/intercept/pending/[0-9]+/decide$`)},
	"approve_scope":   {Method: "POST", Path: regexp.MustCompile(`^/api/tasks/[0-9]+/scope$`)},
	"extend_task":     {Method: "POST", Path: regexp.MustCompile(`^/api/tasks/[0-9]+/extend$`)},
	"remember":        {Method: "POST", Path: regexp.MustCompile(`^/api/assistant/notes$`), Editable: []string{"text"}},
}

// proposalOriginHeader marks a request replayed from a confirmed proposal, so
// the action log records where it came from. It is set only by the server on
// its own internal request; a browser that sends it is ignored (the header is
// stripped by recordOperatorActions before the chain sees it).
const proposalOriginHeader = "X-Artex-Proposal"

// createProposal validates and stores a proposal for the conversation of ctx.
func (s *Server) createProposal(ctx context.Context, kind, title, summary string, taskID int64, path string, body any) (*db.AssistantProposal, error) {
	spec, ok := proposalKinds[kind]
	if !ok {
		return nil, fmt.Errorf("unknown proposal kind %q", kind)
	}
	if !spec.Path.MatchString(path) {
		return nil, fmt.Errorf("proposal %s cannot call %s", kind, path)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	p := db.AssistantProposal{
		Kind: kind, Title: firstLine(title, 160), Summary: strings.TrimSpace(summary),
		Request: db.ProposalRequest{Method: spec.Method, Path: path, Body: raw},
	}
	if convID := intercept.ConvIDFromContext(ctx); convID > 0 {
		p.ConversationID = &convID
	}
	if taskID > 0 {
		p.TaskID = &taskID
	}
	return s.m.pg.CreateProposal(p)
}

// proposalCard is the tool result of a proposing tool. The chat renders it as
// a card with Confirm / Dismiss; the model reads the note. Card and id come
// first, so the one-line summary stored with the result carries them.
func proposalCard(p *db.AssistantProposal) string {
	b, _ := json.Marshal(struct {
		Card       string `json:"card"`
		ProposalID int64  `json:"proposal_id"`
		Kind       string `json:"kind"`
		Title      string `json:"title"`
		Summary    string `json:"summary,omitempty"`
		Note       string `json:"note"`
	}{"proposal", p.ID, p.Kind, p.Title, p.Summary,
		"Proposal created. Nothing has run: the operator sees a card and decides. Tell them briefly what you proposed and why; do not ask them to type a confirmation."})
	return string(b)
}

func (s *Server) listProposals(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	conv, _ := strconv.ParseInt(q.Get("conversation"), 10, 64)
	rows, err := pg.ListProposals(q.Get("status"), conv, atoiDefault(q.Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"proposals": rows})
}

func (s *Server) getProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proposal id")
		return
	}
	p, err := pg.GetProposal(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "proposal not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) dismissProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proposal id")
		return
	}
	done, err := pg.DismissProposal(id, s.approver(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !done {
		writeErr(w, 409, "This proposal was already decided")
		return
	}
	p, _ := pg.GetProposal(id)
	if p != nil {
		s.noteProposalOutcome(p, "dismissed it", "")
	}
	writeJSON(w, 200, p)
}

// confirmProposal runs a proposal's request as the confirming operator.
func (s *Server) confirmProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proposal id")
		return
	}
	var req struct {
		Edits map[string]string `json:"edits"`
	}
	if r.ContentLength != 0 {
		if !decodeConversationRequest(w, r, &req) {
			return
		}
	}
	p, claimed, err := pg.ClaimProposal(id, s.approver(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !claimed {
		writeErr(w, 409, "This proposal was already decided")
		return
	}
	finish := func(status string, result map[string]any) {
		if err := pg.FinishProposal(p.ID, status, result); err != nil {
			log.Printf("[proposal %d] record outcome: %v", p.ID, err)
		}
	}
	spec, known := proposalKinds[p.Kind]
	if !known || spec.Method != p.Request.Method || !spec.Path.MatchString(p.Request.Path) {
		finish("failed", map[string]any{"error": "this proposal's request is not allowed"})
		writeErr(w, 400, "this proposal's request is not allowed")
		return
	}
	body, err := applyProposalEdits(p.Request.Body, spec.Editable, req.Edits)
	if err != nil {
		finish("failed", map[string]any{"error": err.Error()})
		writeErr(w, 400, err.Error())
		return
	}
	status, respBody := s.dispatchAsOperator(r, p.Request.Method, p.Request.Path, body)
	result := map[string]any{"status": status}
	var parsed any
	if json.Unmarshal(respBody, &parsed) == nil {
		result["response"] = parsed
	} else {
		result["response"] = firstLine(string(respBody), 400)
	}
	outcome := "confirmed"
	if status >= 300 {
		outcome = "failed"
		result["error"] = responseError(respBody, status)
	}
	finish(outcome, result)
	updated, _ := pg.GetProposal(p.ID)
	if updated == nil {
		updated = p
	}
	if outcome == "confirmed" {
		s.noteProposalOutcome(updated, "confirmed it", proposalResultLine(updated.Kind, parsed))
	} else {
		s.noteProposalOutcome(updated, "confirmed it, but it failed", fmt.Sprint(result["error"]))
	}
	writeJSON(w, 200, updated)
}

// applyProposalEdits overwrites editable string fields of a JSON object body.
func applyProposalEdits(body json.RawMessage, editable []string, edits map[string]string) ([]byte, error) {
	if len(edits) == 0 {
		return body, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, errors.New("this proposal cannot be edited")
	}
	for k, v := range edits {
		allowed := false
		for _, e := range editable {
			if e == k {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("field %q of this proposal cannot be edited", k)
		}
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("field %q cannot be empty", k)
		}
		obj[k] = v
	}
	return json.Marshal(obj)
}

func responseError(body []byte, status int) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return fmt.Sprintf("HTTP %d", status)
}

// proposalResultLine says in a few words what a confirmed proposal did.
func proposalResultLine(kind string, resp any) string {
	m, _ := resp.(map[string]any)
	switch kind {
	case "start_task":
		if id, ok := m["id"].(string); ok {
			return "engagement #" + id + " started"
		}
	case "retest_finding":
		if c, ok := m["conversation_id"].(float64); ok {
			return fmt.Sprintf("retest running in conversation %d", int64(c))
		}
	}
	return ""
}

// noteProposalOutcome writes the operator's decision into the proposal's
// conversation, so the operator sees it in the thread and the assistant is
// told at its next turn (proposalDecisionsNote).
func (s *Server) noteProposalOutcome(p *db.AssistantProposal, verb, detail string) {
	if p.ConversationID == nil || s.m.pg == nil {
		return
	}
	text := fmt.Sprintf("Operator %s: %s", verb, p.Title)
	if detail != "" {
		text += " (" + detail + ")"
	}
	_, _ = s.m.pg.AppendConvActivity(*p.ConversationID, db.Activity{
		Worker: assistantAgentKey, Kind: "text", Summary: firstLine(text, 200), Detail: text,
	})
}

// proposalDecisionsNote tells the assistant what the operator did with its
// proposals since the previous turn of the conversation.
func (s *Server) proposalDecisionsNote(convID int64, since time.Time) string {
	if s.m.pg == nil || convID <= 0 {
		return ""
	}
	rows, err := s.m.pg.ProposalsDecidedSince(convID, since)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Since your last reply the operator decided these proposals:\n")
	for _, p := range rows {
		fmt.Fprintf(&b, "- #%d %s: %s", p.ID, p.Title, p.Status)
		if len(p.Result) > 0 {
			var res map[string]any
			if json.Unmarshal(p.Result, &res) == nil {
				if e, ok := res["error"].(string); ok && e != "" {
					b.WriteString(" (" + firstLine(e, 160) + ")")
				} else if line := proposalResultLine(p.Kind, res["response"]); line != "" {
					b.WriteString(" (" + line + ")")
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// ---------- internal dispatch ----------

// captureWriter records the status and (capped) body of an internal request.
type captureWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

const captureBodyLimit = 256 << 10

func (c *captureWriter) Header() http.Header { return c.header }

func (c *captureWriter) WriteHeader(code int) {
	if c.code == 0 {
		c.code = code
	}
}

func (c *captureWriter) Write(b []byte) (int, error) {
	if c.code == 0 {
		c.code = 200
	}
	if room := captureBodyLimit - c.body.Len(); room > 0 {
		if len(b) > room {
			c.body.Write(b[:room])
		} else {
			c.body.Write(b)
		}
	}
	return len(b), nil
}

// dispatchAsOperator sends one API request through the full handler chain with
// the credentials of the operator request r. It does not follow the client's
// cancellation: once confirmed, the action finishes even if the tab closes.
func (s *Server) dispatchAsOperator(r *http.Request, method, path string, body []byte) (int, []byte) {
	h, _ := s.internalAPI.Load().(http.Handler)
	if h == nil {
		return 503, []byte(`{"error":"internal API not ready"}`)
	}
	ctx := context.WithoutCancel(r.Context())
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return 500, []byte(`{"error":"build request"}`)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", r.Header.Get("Authorization"))
	req.Header.Set(proposalOriginHeader, "1")
	req.Header.Set("User-Agent", r.Header.Get("User-Agent"))
	req.RemoteAddr = r.RemoteAddr
	for _, k := range []string{"X-Forwarded-For", "X-Real-Ip"} {
		if v := r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	cw := &captureWriter{header: http.Header{}}
	h.ServeHTTP(cw, withInternalDispatch(req))
	if cw.code == 0 {
		cw.code = 200
	}
	return cw.code, cw.body.Bytes()
}

type internalDispatchKey struct{}

// withInternalDispatch marks a request as the server's own replay, so the
// proposal-origin header is trusted only on it.
func withInternalDispatch(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), internalDispatchKey{}, true))
}

func isInternalDispatch(r *http.Request) bool {
	v, _ := r.Context().Value(internalDispatchKey{}).(bool)
	return v
}
