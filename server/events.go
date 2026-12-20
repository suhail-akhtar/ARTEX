package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Live events: one stream for the whole console (GET /api/events). Database
// triggers (migration 0044) send a notice for every change the console shows
// live (approvals, scope requests, worker questions, findings, task and intent
// status, conversation steps, assistant proposals); the server LISTENs on one
// connection and fans each notice out to every open stream. The server adds
// its own events for state that is not in the database (a conversation turn
// starting or ending). Events carry ids and states only: a browser refetches
// what it shows through the normal API, so the stream needs no per-row access
// check beyond a valid session.

// liveEvent is one event on the stream. Seq orders events within one server
// process; it restarts at 1 after a restart.
type liveEvent struct {
	Seq    int64  `json:"seq"`
	Type   string `json:"type"`
	TaskID string `json:"task,omitempty"`
	ConvID int64  `json:"conv,omitempty"`
	ID     int64  `json:"id,omitempty"`
	Status string `json:"status,omitempty"`
	State  string `json:"state,omitempty"`
	Kind   string `json:"kind,omitempty"`
	// Severity is set on finding events.
	Severity string `json:"severity,omitempty"`
}

// eventHubBuffer is how many events one slow stream may lag behind before it is
// dropped; the browser then reconnects and refetches.
const eventHubBuffer = 256

type eventHub struct {
	mu   sync.Mutex
	subs map[chan liveEvent]struct{}
	seq  atomic.Int64
}

func newEventHub() *eventHub {
	return &eventHub{subs: map[chan liveEvent]struct{}{}}
}

// subscribe returns a channel of future events and its cancel function. The
// channel is closed when the subscriber falls too far behind.
func (h *eventHub) subscribe() (<-chan liveEvent, func()) {
	ch := make(chan liveEvent, eventHubBuffer)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
}

// publish stamps ev with the next sequence number and hands it to every
// subscriber without blocking; a full subscriber is dropped.
func (h *eventHub) publish(ev liveEvent) {
	if h == nil {
		return
	}
	ev.Seq = h.seq.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

func (h *eventHub) subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// dbNotice is the payload of one artex_events notice.
type dbNotice struct {
	Type     string          `json:"type"`
	ID       int64           `json:"id"`
	Task     json.RawMessage `json:"task"` // text (intercept_pending.task_id) or null
	Conv     int64           `json:"conv"`
	Exp      int64           `json:"exp"`
	Status   string          `json:"status"`
	State    string          `json:"state"`
	Kind     string          `json:"kind"`
	Severity string          `json:"severity"`
}

// noticeEvent converts a database notice; exploration ids become task ids.
func (s *Server) noticeEvent(payload string) (liveEvent, bool) {
	var n dbNotice
	if err := json.Unmarshal([]byte(payload), &n); err != nil || n.Type == "" {
		return liveEvent{}, false
	}
	ev := liveEvent{Type: n.Type, ID: n.ID, ConvID: n.Conv, Status: n.Status, State: n.State, Kind: n.Kind, Severity: n.Severity}
	if len(n.Task) > 0 && string(n.Task) != "null" {
		var str string
		if json.Unmarshal(n.Task, &str) == nil {
			ev.TaskID = str
		} else {
			var num int64
			if json.Unmarshal(n.Task, &num) == nil && num > 0 {
				ev.TaskID = strconv.FormatInt(num, 10)
			}
		}
	}
	if n.Exp > 0 && ev.TaskID == "" {
		ev.TaskID = s.taskIDForExploration(n.Exp)
	}
	return ev, true
}

// taskIDForExploration maps an exploration id to the id of the task that owns
// it ("" when no loaded task does).
func (s *Server) taskIDForExploration(exp int64) string {
	for _, t := range s.m.List() {
		if t.ExpID == exp {
			return t.ID
		}
	}
	return ""
}

// runEventListener keeps one LISTEN connection open for the life of the
// server. After every (re)connect it publishes "resync": notices sent while no
// connection listened are lost, and the browsers refetch on resync.
func (s *Server) runEventListener(ctx context.Context) {
	if s.m.pg == nil {
		return
	}
	backoff := time.Second
	for ctx.Err() == nil {
		err := s.m.pg.ListenEvents(ctx, func() {
			backoff = time.Second
			s.events.publish(liveEvent{Type: "resync"})
		}, func(payload string) {
			if ev, ok := s.noticeEvent(payload); ok {
				s.events.publish(ev)
			}
		})
		if ctx.Err() != nil {
			return
		}
		log.Printf("[events] listener stopped, reconnecting in %s: %v", backoff, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// publishConversationStatus announces a conversation turn starting or ending.
// Busy state lives in memory (chatBusy), so no trigger can see it.
func (s *Server) publishConversationStatus(convID int64, running bool) {
	status := "idle"
	if running {
		status = "running"
	}
	s.events.publish(liveEvent{Type: "conversation.status", ConvID: convID, Status: status})
}

// streamEvents serves GET /api/events. The first event is "hello", so the
// browser knows the stream is up and refetches what it shows once.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	tok := extractToken(r) // checked again on every event and keep-alive
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := s.events.subscribe()
	defer unsub()
	send := func(ev liveEvent) {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	_, _ = io.WriteString(w, "retry: 3000\n\n")
	send(liveEvent{Type: "hello", Seq: s.events.seq.Load()})

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return // dropped for lagging; the browser reconnects and resyncs
			}
			if !s.sessionOK(tok) {
				return
			}
			send(ev)
		case <-ping.C:
			if !s.sessionOK(tok) {
				return
			}
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
