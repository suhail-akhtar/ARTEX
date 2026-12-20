package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/stdlib"
)

// EventsChannel is the LISTEN/NOTIFY channel the live-event triggers of
// migration 0044 publish on.
const EventsChannel = "artex_events"

// ListenEvents holds one pooled connection in LISTEN on EventsChannel and calls
// fn with the payload of every notice until ctx ends or the connection fails.
// The connection is discarded afterwards instead of going back to the pool
// still listening. The caller reconnects; notices sent while no connection
// listens are lost, so a reconnect must be treated as "refetch everything".
func (d *DB) ListenEvents(ctx context.Context, ready func(), fn func(payload string)) error {
	conn, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(dc any) error {
		sc, ok := dc.(*stdlib.Conn)
		if !ok {
			return fmt.Errorf("listen: unexpected driver connection %T", dc)
		}
		pc := sc.Conn()
		if _, err := pc.Exec(ctx, "LISTEN "+EventsChannel); err != nil {
			return err
		}
		if ready != nil {
			ready()
		}
		for {
			n, err := pc.WaitForNotification(ctx)
			if err != nil {
				// Never hand a listening connection back to the pool.
				return errors.Join(err, driver.ErrBadConn)
			}
			fn(n.Payload)
		}
	})
}

// ---------- assistant proposals ----------

// ProposalRequest is the one API call a proposal makes when confirmed. It is
// built by the server from typed tool arguments, never taken from the model.
type ProposalRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// AssistantProposal is an action the assistant prepared for an operator.
type AssistantProposal struct {
	ID             int64           `json:"id"`
	ConversationID *int64          `json:"conversation_id,omitempty"`
	Kind           string          `json:"kind"`
	Title          string          `json:"title"`
	Summary        string          `json:"summary"`
	TaskID         *int64          `json:"task_id,omitempty"`
	Request        ProposalRequest `json:"request"`
	Status         string          `json:"status"` // open | running | confirmed | dismissed | failed
	Result         json.RawMessage `json:"result,omitempty"`
	DecidedBy      string          `json:"decided_by,omitempty"`
	DecidedAt      *time.Time      `json:"decided_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

const proposalCols = `id, conversation_id, kind, title, summary, task_id, request, status, result, decided_by, decided_at, created_at`

func scanProposal(row interface{ Scan(...any) error }) (*AssistantProposal, error) {
	var p AssistantProposal
	var req []byte
	var result []byte
	if err := row.Scan(&p.ID, &p.ConversationID, &p.Kind, &p.Title, &p.Summary, &p.TaskID, &req, &p.Status, &result, &p.DecidedBy, &p.DecidedAt, &p.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(req, &p.Request); err != nil {
		return nil, fmt.Errorf("proposal %d request: %w", p.ID, err)
	}
	if len(result) > 0 {
		p.Result = result
	}
	return &p, nil
}

// CreateProposal stores an open proposal and returns it.
func (d *DB) CreateProposal(p AssistantProposal) (*AssistantProposal, error) {
	req, err := json.Marshal(p.Request)
	if err != nil {
		return nil, err
	}
	return scanProposal(d.QueryRow(`INSERT INTO assistant_proposals(conversation_id, kind, title, summary, task_id, request)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+proposalCols, p.ConversationID, p.Kind, p.Title, p.Summary, p.TaskID, req))
}

// GetProposal returns one proposal (nil, nil if absent).
func (d *DB) GetProposal(id int64) (*AssistantProposal, error) {
	p, err := scanProposal(d.QueryRow(`SELECT `+proposalCols+` FROM assistant_proposals WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// ListProposals lists proposals newest first. status "" = any; convID 0 = any
// conversation. limit is clamped to 1..200.
func (d *DB) ListProposals(status string, convID int64, limit int) ([]*AssistantProposal, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := d.Query(`SELECT `+proposalCols+` FROM assistant_proposals
WHERE ($1 = '' OR status = $1) AND ($2 = 0 OR conversation_id = $2)
ORDER BY id DESC LIMIT $3`, status, convID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AssistantProposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ClaimProposal moves an open proposal to running for exactly one caller.
// It reports false when the proposal is no longer open (decided by someone
// else, or by an earlier click).
func (d *DB) ClaimProposal(id int64, by string) (*AssistantProposal, bool, error) {
	p, err := scanProposal(d.QueryRow(`UPDATE assistant_proposals SET status='running', decided_by=$2, decided_at=now()
WHERE id=$1 AND status='open' RETURNING `+proposalCols, id, by))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return p, true, nil
}

// FinishProposal records the outcome of a claimed proposal.
func (d *DB) FinishProposal(id int64, status string, result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE assistant_proposals SET status=$2, result=$3 WHERE id=$1 AND status='running'`, id, status, b)
	return err
}

// DismissProposal closes an open proposal without running it.
func (d *DB) DismissProposal(id int64, by string) (bool, error) {
	res, err := d.Exec(`UPDATE assistant_proposals SET status='dismissed', decided_by=$2, decided_at=now() WHERE id=$1 AND status='open'`, id, by)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ProposalsDecidedSince lists the proposals of a conversation decided after
// since, oldest first, so the assistant can be told what the operator did with
// them since its last turn.
func (d *DB) ProposalsDecidedSince(convID int64, since time.Time) ([]*AssistantProposal, error) {
	rows, err := d.Query(`SELECT `+proposalCols+` FROM assistant_proposals
WHERE conversation_id=$1 AND decided_at > $2 AND status <> 'open' ORDER BY decided_at LIMIT 20`, convID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AssistantProposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------- operator action log ----------

// OperatorAction is one entry of the operator action log.
type OperatorAction struct {
	ID             int64           `json:"id"`
	CreatedAt      time.Time       `json:"created_at"`
	Actor          string          `json:"actor"`
	Source         string          `json:"source"` // ui | assistant | proposal | telegram
	Action         string          `json:"action"`
	Target         string          `json:"target"`
	Summary        string          `json:"summary"`
	Status         int             `json:"status"`
	OK             bool            `json:"ok"`
	ConversationID *int64          `json:"conversation_id,omitempty"`
	TaskID         *int64          `json:"task_id,omitempty"`
	Undo           json.RawMessage `json:"undo,omitempty"`
	UndoneAt       *time.Time      `json:"undone_at,omitempty"`
}

const operatorActionCols = `id, created_at, actor, source, action, target, summary, status, ok, conversation_id, task_id, undo, undone_at`

func scanOperatorAction(row interface{ Scan(...any) error }) (*OperatorAction, error) {
	var a OperatorAction
	var undo []byte
	if err := row.Scan(&a.ID, &a.CreatedAt, &a.Actor, &a.Source, &a.Action, &a.Target, &a.Summary, &a.Status, &a.OK, &a.ConversationID, &a.TaskID, &undo, &a.UndoneAt); err != nil {
		return nil, err
	}
	if len(undo) > 0 {
		a.Undo = undo
	}
	return &a, nil
}

// RecordOperatorAction appends one entry to the log.
func (d *DB) RecordOperatorAction(a OperatorAction) (int64, error) {
	var undo any
	if len(a.Undo) > 0 {
		undo = []byte(a.Undo)
	}
	var id int64
	err := d.QueryRow(`INSERT INTO operator_actions(actor, source, action, target, summary, status, ok, conversation_id, task_id, undo)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		a.Actor, a.Source, a.Action, a.Target, a.Summary, a.Status, a.OK, a.ConversationID, a.TaskID, undo).Scan(&id)
	return id, err
}

// ListOperatorActions lists entries newest first. source "" = every source;
// before > 0 pages back from that id. limit is clamped to 1..200.
func (d *DB) ListOperatorActions(source string, before int64, limit int) ([]*OperatorAction, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+operatorActionCols+` FROM operator_actions
WHERE ($1 = '' OR source = $1) AND ($2 = 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, source, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*OperatorAction{}
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetOperatorAction returns one entry (nil, nil if absent).
func (d *DB) GetOperatorAction(id int64) (*OperatorAction, error) {
	a, err := scanOperatorAction(d.QueryRow(`SELECT `+operatorActionCols+` FROM operator_actions WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// MarkOperatorActionUndone stamps an entry as undone once. It reports false
// when the entry was already undone or has no undo.
func (d *DB) MarkOperatorActionUndone(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE operator_actions SET undone_at=now() WHERE id=$1 AND undone_at IS NULL AND undo IS NOT NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// PruneOperatorActions deletes entries older than keep.
func (d *DB) PruneOperatorActions(keep time.Duration) (int64, error) {
	res, err := d.Exec(`DELETE FROM operator_actions WHERE created_at < now() - make_interval(secs => $1)`, keep.Seconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------- attention ----------

// OperatorQuestion is a worker's open ask_operator question: the intent is
// paused and the newest user-kind turn of the intent is the question itself.
type OperatorQuestion struct {
	TaskID   int64     `json:"task_id"`
	TaskName string    `json:"task_name"`
	IntentID int64     `json:"intent_id"`
	Question string    `json:"question"`
	AskedAt  time.Time `json:"asked_at"`
}

// operatorQuestionPrefix is the text server/ask_operator.go starts a question with.
const operatorQuestionPrefix = "OPERATOR INPUT REQUESTED: "

// OpenOperatorQuestions lists open worker questions across all tasks, oldest
// first. limit is clamped to 1..100.
func (d *DB) OpenOperatorQuestions(ctx context.Context, limit int) ([]OperatorQuestion, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `
SELECT t.id, COALESCE(NULLIF(t.name, ''), t.description), n.id, a.summary, a.created_at
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id = n.exploration_id
JOIN LATERAL (
    SELECT summary, created_at FROM activity
    WHERE exploration_id = n.exploration_id AND node_id = n.id AND kind = 'user'
    ORDER BY id DESC LIMIT 1
) a ON true
WHERE n.kind = 'intent' AND n.state = 'paused' AND a.summary LIKE $1
ORDER BY a.created_at
LIMIT $2`, operatorQuestionPrefix+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperatorQuestion{}
	for rows.Next() {
		var q OperatorQuestion
		if err := rows.Scan(&q.TaskID, &q.TaskName, &q.IntentID, &q.Question, &q.AskedAt); err != nil {
			return nil, err
		}
		q.Question = trimQuestion(q.Question)
		out = append(out, q)
	}
	return out, rows.Err()
}

// trimQuestion strips the transcript framing ask_operator adds around the
// operator-facing question.
func trimQuestion(s string) string {
	s = strings.TrimPrefix(s, operatorQuestionPrefix)
	return strings.Replace(s, " (this intent is pausing; reply here to resume it with your answer)", "", 1)
}

// ScopeRequestCount is the number of agent-added scope rows of one task that
// no operator approved yet. It counts candidates: the task page applies the
// exact coverage rules (web/src/lib/scope-approval.ts), which may clear some.
type ScopeRequestCount struct {
	TaskID   int64  `json:"task_id"`
	TaskName string `json:"task_name"`
	Pending  int    `json:"pending"`
}

// ScopeRequestCandidates lists, per unfinished task, its unapproved agent
// scope rows that no approved row of the same task already covers by value.
func (d *DB) ScopeRequestCandidates(ctx context.Context) ([]ScopeRequestCount, error) {
	rows, err := d.QueryContext(ctx, `
SELECT t.id, COALESCE(NULLIF(t.name, ''), t.description), count(*)
FROM task_scope s
JOIN tasks t ON t.id = s.task_id
WHERE s.approved_by_operator = false AND s.source = 'agent' AND s.expanded = false
  AND t.status NOT IN ('done', 'failed', 'timeout')
  AND NOT EXISTS (
      SELECT 1 FROM task_scope a
      WHERE a.task_id = s.task_id AND a.approved_by_operator AND a.kind = s.kind
        AND COALESCE(a.domain, '') = COALESCE(s.domain, '')
        AND COALESCE(a.net::text, '') = COALESCE(s.net::text, '')
        AND COALESCE(a.value, '') = COALESCE(s.value, '')
        AND COALESCE(a.company_id, 0) = COALESCE(s.company_id, 0))
GROUP BY t.id, t.name, t.description
ORDER BY t.id DESC
LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScopeRequestCount{}
	for rows.Next() {
		var c ScopeRequestCount
		if err := rows.Scan(&c.TaskID, &c.TaskName, &c.Pending); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindingBrief is the short form of a finding the assistant digest lists.
type FindingBrief struct {
	ID       int64     `json:"id"`
	TaskID   *int64    `json:"task_id,omitempty"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created_at"`
}

// FindingsSince returns the severity counts and the newest findings since t.
func (d *DB) FindingsSince(ctx context.Context, since time.Time, newest int) (map[string]int, []FindingBrief, error) {
	counts := map[string]int{}
	rows, err := d.QueryContext(ctx, `SELECT lower(severity), count(*) FROM findings WHERE created_at > $1 GROUP BY 1`, since)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			rows.Close()
			return nil, nil, err
		}
		counts[sev] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if newest <= 0 {
		return counts, nil, nil
	}
	rows, err = d.QueryContext(ctx, `SELECT id, task_id, COALESCE(NULLIF(name, ''), vulnclass), lower(severity), status, created_at
FROM findings WHERE created_at > $1
ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id DESC
LIMIT $2`, since, newest)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var list []FindingBrief
	for rows.Next() {
		var f FindingBrief
		if err := rows.Scan(&f.ID, &f.TaskID, &f.Name, &f.Severity, &f.Status, &f.Created); err != nil {
			return nil, nil, err
		}
		list = append(list, f)
	}
	return counts, list, rows.Err()
}

// FindingStatusCounts counts every finding by triage status.
func (d *DB) FindingStatusCounts(ctx context.Context) (map[string]int, error) {
	rows, err := d.QueryContext(ctx, `SELECT status, count(*) FROM findings GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}

// TokensSince sums metered model tokens (input + output) since t.
func (d *DB) TokensSince(ctx context.Context, since time.Time) (int64, error) {
	var n int64
	err := d.QueryRowContext(ctx, `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM llm_usage WHERE ts >= $1`, since).Scan(&n)
	return n, err
}

// PendingApproval is an open intercept_pending row with what the console needs
// to show it in one place: its rule's timeout, its task and conversation
// names, and whether only a human may decide it.
type PendingApproval struct {
	InterceptPending
	RuleName       string  `json:"rule_name"`
	TimeoutEnabled bool    `json:"timeout_enabled"`
	TimeoutSeconds int     `json:"timeout_seconds"`
	TimeoutAction  string  `json:"timeout_action"`
	TargetKey      *string `json:"target_key,omitempty"`
	HumanOnly      bool    `json:"human_only"`
	TaskName       string  `json:"task_name"`
	ConvTitle      string  `json:"conv_title"`
	ConvAgentKey   string  `json:"conv_agent_key"`
}

// PendingApprovals lists open approval requests, oldest first (the one closest
// to timing out comes first). limit is clamped to 1..200.
func (d *DB) PendingApprovals(ctx context.Context, limit int) ([]PendingApproval, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `
SELECT p.id, p.rule_id, p.conversation_id, p.task_id, p.agent_name, p.tool_name, p.tool_input, p.status, p.reason,
       p.decided_at, p.created_at, p.decision_source, p.decided_by,
       COALESCE(r.name, ''), COALESCE(r.timeout_enabled, false), COALESCE(r.timeout_seconds, 0), COALESCE(r.timeout_action, ''),
       p.target_key, COALESCE((p.audit->>'human_only')::boolean, false),
       COALESCE(NULLIF(t.name, ''), t.description, ''), COALESCE(c.title, ''), COALESCE(c.agent_key, '')
FROM intercept_pending p
LEFT JOIN intercept_rules r ON r.id = p.rule_id
LEFT JOIN tasks t ON p.task_id ~ '^[0-9]+$' AND t.id = p.task_id::bigint
LEFT JOIN conversations c ON c.id = p.conversation_id
WHERE p.status = 'pending'
ORDER BY p.created_at
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingApproval{}
	for rows.Next() {
		var a PendingApproval
		p := &a.InterceptPending
		if err := rows.Scan(&p.ID, &p.RuleID, &p.ConversationID, &p.TaskID, &p.AgentName, &p.ToolName, &p.ToolInput, &p.Status, &p.Reason,
			&p.DecidedAt, &p.CreatedAt, &p.DecisionSource, &p.DecidedBy,
			&a.RuleName, &a.TimeoutEnabled, &a.TimeoutSeconds, &a.TimeoutAction,
			&a.TargetKey, &a.HumanOnly, &a.TaskName, &a.ConvTitle, &a.ConvAgentKey); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// IntentStateCounts counts the intents of each exploration by state, in one
// query for all of them.
func (d *DB) IntentStateCounts(ctx context.Context, expIDs []int64) (map[int64]map[string]int, error) {
	out := map[int64]map[string]int{}
	if len(expIDs) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT exploration_id, state, count(*) FROM exploration_nodes
WHERE kind='intent' AND exploration_id = ANY($1) GROUP BY 1, 2`, expIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var exp int64
		var state string
		var n int
		if err := rows.Scan(&exp, &state, &n); err != nil {
			return nil, err
		}
		if out[exp] == nil {
			out[exp] = map[string]int{}
		}
		out[exp][state] = n
	}
	return out, rows.Err()
}

// FindingCountsByTask counts the findings of each task, in one query.
func (d *DB) FindingCountsByTask(ctx context.Context, taskIDs []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT task_id, count(*) FROM findings WHERE task_id = ANY($1) GROUP BY 1`, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// SearchHit is one match of SearchPlatform.
type SearchHit struct {
	Kind     string `json:"kind"` // task | finding | conversation
	ID       int64  `json:"id"`
	TaskID   *int64 `json:"task_id,omitempty"`
	Title    string `json:"title"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// SearchPlatform finds engagements, findings and conversations whose name,
// description or title contains q (case-insensitive), newest first. A numeric
// q also matches that id of each kind.
func (d *DB) SearchPlatform(ctx context.Context, q string, limit int) ([]SearchHit, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return []SearchHit{}, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
	var id int64
	if n, err := strconv.ParseInt(q, 10, 64); err == nil {
		id = n
	}
	rows, err := d.QueryContext(ctx, `
(SELECT 'task', t.id, NULL::bigint, COALESCE(NULLIF(t.name, ''), t.description), t.status, '', t.created_at
   FROM tasks t WHERE t.id = $3 OR t.name ILIKE $1 OR t.description ILIKE $1 ORDER BY t.id DESC LIMIT $2)
UNION ALL
(SELECT 'finding', f.id, f.task_id, COALESCE(NULLIF(f.name, ''), f.vulnclass), f.status, lower(f.severity), f.created_at
   FROM findings f WHERE f.id = $3 OR f.name ILIKE $1 OR f.vulnclass ILIKE $1 ORDER BY f.id DESC LIMIT $2)
UNION ALL
(SELECT 'conversation', c.id, NULL::bigint, c.title, c.origin, '', c.created_at
   FROM conversations c WHERE c.id = $3 OR c.title ILIKE $1 ORDER BY c.id DESC LIMIT $2)`, like, limit, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SearchHit{}
	for rows.Next() {
		var h SearchHit
		var created time.Time
		if err := rows.Scan(&h.Kind, &h.ID, &h.TaskID, &h.Title, &h.Status, &h.Severity, &created); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// AssistantNote is one thing the operator asked the assistant to remember.
type AssistantNote struct {
	ID        int64     `json:"id"`
	Text      string    `json:"text"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// AssistantNotesKey is the settings key holding the operator's notes.
const AssistantNotesKey = "assistant_notes"

// MaxAssistantNotes and MaxAssistantNoteRunes bound what is given to the
// assistant on every turn.
const (
	MaxAssistantNotes     = 40
	MaxAssistantNoteRunes = 300
)

func (d *DB) AssistantNotes() ([]AssistantNote, error) {
	raw, ok, err := d.GetSetting(AssistantNotesKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return []AssistantNote{}, err
	}
	var notes []AssistantNote
	if err := json.Unmarshal([]byte(raw), &notes); err != nil {
		return []AssistantNote{}, nil
	}
	return notes, nil
}

// assistantNotesMu serialises read-modify-write of the notes setting.
var assistantNotesMu sync.Mutex

// AddAssistantNote stores a note, dropping the oldest past the cap.
func (d *DB) AddAssistantNote(text, by string) (AssistantNote, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return AssistantNote{}, errors.New("note is empty")
	}
	if utf8.RuneCountInString(text) > MaxAssistantNoteRunes {
		return AssistantNote{}, fmt.Errorf("note is longer than %d characters", MaxAssistantNoteRunes)
	}
	assistantNotesMu.Lock()
	defer assistantNotesMu.Unlock()
	notes, err := d.AssistantNotes()
	if err != nil {
		return AssistantNote{}, err
	}
	var next int64 = 1
	for _, n := range notes {
		if n.ID >= next {
			next = n.ID + 1
		}
	}
	note := AssistantNote{ID: next, Text: text, CreatedBy: by, CreatedAt: time.Now().UTC()}
	notes = append(notes, note)
	if len(notes) > MaxAssistantNotes {
		notes = notes[len(notes)-MaxAssistantNotes:]
	}
	raw, _ := json.Marshal(notes)
	return note, d.SetSetting(AssistantNotesKey, string(raw))
}

// DeleteAssistantNote removes a note; false when there is no such note.
func (d *DB) DeleteAssistantNote(id int64) (bool, error) {
	assistantNotesMu.Lock()
	defer assistantNotesMu.Unlock()
	notes, err := d.AssistantNotes()
	if err != nil {
		return false, err
	}
	kept := notes[:0]
	found := false
	for _, n := range notes {
		if n.ID == id {
			found = true
			continue
		}
		kept = append(kept, n)
	}
	if !found {
		return false, nil
	}
	raw, _ := json.Marshal(kept)
	return true, d.SetSetting(AssistantNotesKey, string(raw))
}

// LastConversationAnswer returns the last text the agent wrote in a
// conversation after activity afterID ("" when it wrote none).
func (d *DB) LastConversationAnswer(convID int64, worker string, afterID int64) (string, error) {
	var text sql.NullString
	err := d.QueryRow(`SELECT COALESCE(NULLIF(detail, ''), summary) FROM conversation_activities
WHERE conversation_id=$1 AND id>$2 AND kind='text' AND NOT is_error AND COALESCE(worker, '')=$3
ORDER BY id DESC LIMIT 1`, convID, afterID, worker).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return text.String, err
}

// TaskMention is what a @[task#id] reference gives the assistant.
type TaskMention struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Goal        string         `json:"goal"`
	Status      string         `json:"status"`
	Paused      bool           `json:"paused"`
	Turbo       bool           `json:"turbo"`
	TargetGate  bool           `json:"target_gate"`
	CreatedAt   time.Time      `json:"created_at"`
	Intents     map[string]int `json:"intents_by_state"`
	Findings    map[string]int `json:"findings_by_severity"`
}

// TaskMentionSnapshot reads one task for a mention (nil when absent).
func (d *DB) TaskMentionSnapshot(id int64) (*TaskMention, error) {
	var m TaskMention
	var expID int64
	err := d.QueryRow(`SELECT id, name, description, goal, status, paused, turbo, target_gate, created_at, exploration_id
FROM tasks WHERE id=$1`, id).Scan(&m.ID, &m.Name, &m.Description, &m.Goal, &m.Status, &m.Paused, &m.Turbo, &m.TargetGate, &m.CreatedAt, &expID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	intents, err := d.IntentStateCounts(context.Background(), []int64{expID})
	if err != nil {
		return nil, err
	}
	m.Intents = intents[expID]
	if m.Intents == nil {
		m.Intents = map[string]int{}
	}
	m.Findings = map[string]int{}
	rows, err := d.Query(`SELECT lower(severity), count(*) FROM findings WHERE task_id=$1 GROUP BY 1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		m.Findings[sev] = n
	}
	return &m, rows.Err()
}
