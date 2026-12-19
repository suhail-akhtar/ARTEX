package server

// sentActivityWindow is how many recently sent ids a stream remembers. A late
// broadcast event trails by a few concurrent writes at most; anything older
// than the window counts as sent.
const sentActivityWindow = 1024

// sentActivityIDs tracks which activity ids a stream has already sent, so the
// live tail can skip replayed or repeated events without assuming the
// broadcast arrives in id order.
//
// The planner and workers insert and publish concurrently, so a lower id can be
// published after a higher one. Comparing against the highest id sent drops
// that row for good, and a reconnect won't replay it either because
// Last-Event-ID is already past it.
type sentActivityIDs struct {
	floor int64              // every id at or below floor counts as sent
	seen  map[int64]struct{} // ids above floor sent so far
	ring  []int64            // the ids in seen, in the order they were sent
	next  int                // oldest ring slot once the ring is full
}

// newSentActivityIDs starts from the client's cursor; anything at or below it
// was delivered on an earlier connection.
func newSentActivityIDs(since int64) *sentActivityIDs {
	return &sentActivityIDs{floor: since, seen: make(map[int64]struct{})}
}

// has reports whether id was already sent on this stream.
func (s *sentActivityIDs) has(id int64) bool {
	if id <= s.floor {
		return true
	}
	_, ok := s.seen[id]
	return ok
}

// add records id as sent. When the window is full the oldest id is dropped
// and raises the floor, which keeps memory bounded.
func (s *sentActivityIDs) add(id int64) {
	if s.has(id) {
		return
	}
	if len(s.ring) < sentActivityWindow {
		s.ring = append(s.ring, id)
	} else {
		old := s.ring[s.next]
		delete(s.seen, old)
		s.floor = max(s.floor, old)
		s.ring[s.next] = id
		s.next = (s.next + 1) % sentActivityWindow
	}
	s.seen[id] = struct{}{}
}
