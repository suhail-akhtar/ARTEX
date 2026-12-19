package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A subscriber that falls more than its buffer behind is dropped and its channel
// closed, so the reader can tell it missed events. Unsubscribing afterwards and
// publishing to the task again are both safe.
func TestBroadcasterClosesLaggingSubscriber(t *testing.T) {
	b := NewBroadcaster()
	slow, unsubSlow := b.Subscribe("1")
	fast, unsubFast := b.Subscribe("1")
	defer unsubFast()

	for i := 1; i <= subscriberBuffer+1; i++ {
		b.Publish("1", db.Activity{ID: int64(i)})
		<-fast // this one keeps up
	}
	n := 0
	for range slow {
		n++
	}
	if n != subscriberBuffer {
		t.Fatalf("lagging subscriber got %d events before close, want %d", n, subscriberBuffer)
	}
	unsubSlow()
	b.Publish("1", db.Activity{ID: 9999})

	b.mu.Lock()
	left := len(b.subs["1"])
	b.mu.Unlock()
	if left != 1 {
		t.Fatalf("subscribers left on task: %d, want only the one keeping up", left)
	}
}
