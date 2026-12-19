package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A slow client that lets the live buffer overflow still receives every stored
// event exactly once: the stream notices it was dropped and fills the gap from
// the database instead of losing events.
func TestStreamActivityRecoversFromBufferOverflow(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	task, err := m.CreateTask("activity stream overflow", "goal", nil, 0, 0)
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

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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

	// The client does not read until every event is published. Large events
	// fill the socket, the handler blocks on write, and the live buffer
	// overflows.
	const events = 3 * 256 // three times the live buffer
	pad := strings.Repeat("x", 64<<10)
	gate := make(chan struct{})
	summaries := make(chan string, events)
	go func() {
		defer close(summaries)
		<-gate
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 128<<10), 8<<20)
		for sc.Scan() {
			line, ok := strings.CutPrefix(sc.Text(), "data: ")
			if !ok {
				continue
			}
			var a struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal([]byte(line), &a) == nil {
				summaries <- a.Summary
			}
		}
	}()

	time.Sleep(300 * time.Millisecond) // let the initial replay finish
	bc := s.engine.Broadcaster()
	for i := range events {
		a := db.Activity{Worker: "work#1", Kind: "text", Summary: fmt.Sprintf("evt-%04d %s", i, pad)}
		id, err := task.Store.AppendActivity(a)
		if err != nil {
			t.Fatal(err)
		}
		a.ID = id
		bc.Publish(task.ID, a)
	}
	close(gate)

	seen := map[string]int{}
	deadline := time.After(45 * time.Second)
	for len(seen) < events {
		select {
		case sm, ok := <-summaries:
			if !ok {
				t.Fatalf("stream ended after %d of %d events", len(seen), events)
			}
			key, _, _ := strings.Cut(sm, " ")
			seen[key]++
			if seen[key] > 1 {
				t.Fatalf("event %s delivered twice", key)
			}
		case <-deadline:
			t.Fatalf("got %d of %d events; the rest were lost", len(seen), events)
		}
	}
}
