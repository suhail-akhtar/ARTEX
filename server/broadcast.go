package server

import (
	"sync"

	"github.com/Autumn-27/artex/db"
)

// Broadcaster is a per-task in-process pub/sub for live activity events. The
// engine publishes each appended activity at its single emit point; SSE handlers
// subscribe per task. Storage (activity table) and the live stream come from the
// same Publish call, so they never diverge.
type Broadcaster struct {
	mu   sync.Mutex
	subs map[string]map[*subscriber]struct{} // task id -> set of subscribers
}

type subscriber struct {
	ch   chan db.Activity
	once sync.Once
}

func (s *subscriber) close() { s.once.Do(func() { close(s.ch) }) }

// subscriberBuffer is how many events a subscriber can fall behind before it is
// dropped.
const subscriberBuffer = 256

func NewBroadcaster() *Broadcaster {
	return &Broadcaster{subs: map[string]map[*subscriber]struct{}{}}
}

// Subscribe returns a buffered channel of activities for a task plus an
// unsubscribe func the caller must invoke (defer) to release it. The channel is
// closed when the subscriber falls too far behind (see Publish) as well as on
// unsubscribe.
func (b *Broadcaster) Subscribe(task string) (<-chan db.Activity, func()) {
	sub := &subscriber{ch: make(chan db.Activity, subscriberBuffer)}
	b.mu.Lock()
	if b.subs[task] == nil {
		b.subs[task] = map[*subscriber]struct{}{}
	}
	b.subs[task][sub] = struct{}{}
	b.mu.Unlock()

	return sub.ch, func() {
		b.mu.Lock()
		b.remove(task, sub)
		b.mu.Unlock()
		sub.close()
	}
}

// remove drops sub from the task's set. Caller holds b.mu.
func (b *Broadcaster) remove(task string, sub *subscriber) {
	if m := b.subs[task]; m != nil {
		delete(m, sub)
		if len(m) == 0 {
			delete(b.subs, task)
		}
	}
}

// Publish fans an activity out to all subscribers of a task. Non-blocking, so
// liveness never stalls the engine. A subscriber whose buffer is full is dropped
// and its channel closed instead of silently losing the event: the reader sees
// the close, knows it missed events and catches up from the DB, which is the
// source of truth.
func (b *Broadcaster) Publish(task string, a db.Activity) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for sub := range b.subs[task] {
		select {
		case sub.ch <- a:
		default:
			b.remove(task, sub)
			sub.close()
		}
	}
}
