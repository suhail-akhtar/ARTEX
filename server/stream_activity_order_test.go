package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSentActivityIDs(t *testing.T) {
	s := newSentActivityIDs(10)
	if !s.has(10) || !s.has(3) {
		t.Fatal("ids at or below the client's cursor must count as sent")
	}
	s.add(12)
	if !s.has(12) || s.has(11) {
		t.Fatalf("after sending 12: has(12)=%v has(11)=%v, want true false", s.has(12), s.has(11))
	}
	s.add(11) // a lower id published after a higher one is still new
	if !s.has(11) {
		t.Fatal("11 was sent but is not recorded")
	}

	// The window stays bounded: the oldest ids are forgotten and raise the floor.
	w := newSentActivityIDs(0)
	for id := int64(1); id <= sentActivityWindow+10; id++ {
		w.add(id)
	}
	if len(w.seen) > sentActivityWindow || len(w.ring) > sentActivityWindow {
		t.Fatalf("window grew to %d/%d entries, want at most %d", len(w.seen), len(w.ring), sentActivityWindow)
	}
	if w.floor != 10 {
		t.Fatalf("floor = %d, want 10 after forgetting the first 10 ids", w.floor)
	}
	if !w.has(5) || !w.has(sentActivityWindow+10) || w.has(sentActivityWindow+11) {
		t.Fatal("window membership is wrong after wrapping")
	}
}

// The live tail must deliver a broadcast event whose id is lower than one it
// already sent (concurrent writers publish out of id order), and it must
// deliver the unsaved-record notice (id 0) without moving the reconnect cursor.
func TestStreamActivityDeliversOutOfOrderAndUnsavedEvents(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream order", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.requireAuth(http.HandlerFunc(s.streamActivity)))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/activity/stream?task="+task.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}

	type frame struct {
		id   string
		data string
	}
	frames := make(chan frame, 64)
	go func() {
		defer close(frames)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
		var f frame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if f.data != "" {
					frames <- f
				}
				f = frame{}
			case strings.HasPrefix(line, "id: "):
				f.id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "data: "):
				f.data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()

	// Ids far above anything the replay can return, published high then low,
	// then an unsaved notice.
	const hi, lo int64 = 1 << 40, 1<<40 - 1
	bc := s.engine.Broadcaster()
	// The stream subscribes before it writes anything, so publishing once the
	// replay has had time to run cannot be lost; give it a moment.
	time.Sleep(300 * time.Millisecond)
	bc.Publish(task.ID, db.Activity{ID: hi, Worker: "work#1", Kind: "text", Summary: "high"})
	bc.Publish(task.ID, db.Activity{ID: lo, Worker: "work#2", Kind: "text", Summary: "low"})
	bc.Publish(task.ID, db.Activity{ID: 0, Worker: "work#2", Kind: "tool_result", IsError: true, Summary: "x (not stored)"})
	bc.Publish(task.ID, db.Activity{ID: hi, Worker: "work#1", Kind: "text", Summary: "high again"})
	bc.Publish(task.ID, db.Activity{ID: hi + 1, Worker: "work#1", Kind: "text", Summary: "done"})

	want := map[string]string{"high": strconv.FormatInt(hi, 10), "low": strconv.FormatInt(lo, 10), "x (not stored)": ""}
	got := map[string]string{}
	deadline := time.After(10 * time.Second)
	for done := false; !done; {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatalf("stream ended early; got %v", got)
			}
			var a struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal([]byte(f.data), &a); err != nil {
				t.Fatalf("bad frame %q: %v", f.data, err)
			}
			if a.Summary == "high again" {
				t.Fatal("an id sent once was sent again")
			}
			if _, ok := want[a.Summary]; ok {
				got[a.Summary] = f.id
			}
			done = a.Summary == "done"
		case <-deadline:
			t.Fatalf("missing live events: got %v, want %v", got, want)
		}
	}
	for summary, id := range want {
		gotID, ok := got[summary]
		switch {
		case !ok:
			t.Errorf("event %q was never delivered", summary)
		case gotID != id:
			t.Errorf("event %q carried id %q, want %q", summary, gotID, id)
		}
	}
}
