package server

import (
	"io"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
)

func TestLogSinkUnsubscribeDuringAddDoesNotPanic(t *testing.T) {
	s := &logSinkT{cap: 8, subs: map[chan LogLine]struct{}{}, out: io.Discard}
	var wg sync.WaitGroup
	for range 32 {
		_, unsub := s.subscribe()
		wg.Go(func() {
			unsub()
		})
		s.add(LogLine{Text: "line"})
	}
	wg.Wait()
	s.add(LogLine{Text: "after"})
}

func TestLogSinkRecentWindow(t *testing.T) {
	s := &logSinkT{cap: 3}
	if lines, cursor := s.recent(0, 1); lines != nil || cursor != 0 {
		t.Fatalf("empty sink = (%v, %d)", lines, cursor)
	}
	for range 5 {
		s.add(LogLine{Text: "original"})
	}
	last := s.seq
	for _, tc := range []struct {
		since int64
		limit int
		want  int
	}{
		{math.MinInt64, 0, 3},
		{0, -1, 3},
		{0, 1, 1},
		{last - 3, 10, 3},
		{last - 2, 1, 1},
		{last - 2, 3, 2},
		{last, 3, 0},
		{math.MaxInt64, 3, 0},
	} {
		lines, cursor := s.recent(tc.since, tc.limit)
		if len(lines) != tc.want || cursor != last {
			t.Fatalf("recent(%d, %d) = (%v, %d), want %d lines and cursor %d", tc.since, tc.limit, lines, cursor, tc.want, last)
		}
		for i, line := range lines {
			if line.Seq != last-int64(tc.want-1-i) || line.Text != "original" {
				t.Fatalf("recent(%d, %d)[%d] = %+v", tc.since, tc.limit, i, line)
			}
			lines[i].Text = "caller mutation"
		}
	}
}

func TestLogSinkConcurrentDBQueueFollowsSequence(t *testing.T) {
	const producers, entries = 16, 128
	s := &logSinkT{cap: 32, dbCh: make(chan LogLine, producers*entries)}
	var writers sync.WaitGroup
	for range producers {
		writers.Go(func() {
			for range entries {
				s.add(LogLine{})
			}
		})
	}
	writers.Wait()
	if len(s.dbCh) != producers*entries {
		t.Fatalf("unexpected queue size %d", len(s.dbCh))
	}
	for i := range producers * entries {
		line := <-s.dbCh
		if want := int64(logRestoreLimit + i + 1); line.Seq != want {
			t.Fatalf("queue entry %d has sequence %d, want %d", i, line.Seq, want)
		}
	}
}

func TestLogSinkStampDBIDAfterEviction(t *testing.T) {
	s := &logSinkT{cap: 3, dbCh: make(chan LogLine, 1)}
	s.stampDBID(0, 5)
	for range 4 {
		s.add(LogLine{})
	}
	// A full DB queue does not stop the ring from advancing.
	evicted := <-s.dbCh
	s.stampDBID(evicted.Seq, 7)
	s.stampDBID(s.seq+1, 8)
	s.stampDBID(s.seq-1, 9)
	s.stampDBID(s.seq, 10)
	lines, _ := s.recent(0, 0)
	if len(lines) != 3 || lines[0].DBID != 0 || lines[1].DBID != 9 || lines[2].DBID != 10 {
		t.Fatalf("unexpected IDs after delayed writes: %+v", lines)
	}
}

func TestLogSinkWrappedWindows(t *testing.T) {
	for _, capacity := range []int{0, 1, 7} {
		s := &logSinkT{cap: capacity}
		for i := 1; i <= 30; i++ {
			s.add(LogLine{})
			last := int64(logRestoreLimit + i)
			s.stampDBID(last, last+900)
			s.stampDBID(last-int64(capacity), -1) // retired slot, possibly reused
			for _, limit := range []int{0, 1, 3, 10} {
				for _, lag := range []int{0, 1, 4, 9} {
					lines, cursor := s.recent(last-int64(lag), limit)
					want := min(i, capacity, lag)
					if limit > 0 {
						want = min(want, limit)
					}
					if len(lines) != want || cursor != last {
						t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got count=%d cursor=%d, want %d and %d", capacity, i, lag, limit, len(lines), cursor, want, last)
					}
					for j, line := range lines {
						seq := last - int64(want-1-j)
						if line.Seq != seq || line.DBID != seq+900 {
							t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got %+v, want sequence %d with its own DBID", capacity, i, lag, limit, line, seq)
						}
					}
				}
			}
		}
	}
}

func TestLogSinkConcurrentSnapshots(t *testing.T) {
	const n = 2048
	s := &logSinkT{cap: 17, dbCh: make(chan LogLine, n)}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 1; i <= n; i++ {
			s.add(LogLine{Text: "original"})
		}
		close(s.dbCh)
	})
	wg.Go(func() {
		for l := range s.dbCh {
			s.stampDBID(l.Seq, l.Seq+1)
		}
	})
	for range 3 {
		wg.Go(func() {
			for range n {
				lines, cursor := s.recent(0, 0)
				for i, l := range lines {
					want := cursor - int64(len(lines)-1-i)
					if l.Seq != want || (l.DBID != 0 && l.DBID != want+1) || l.Text != "original" {
						t.Errorf("inconsistent snapshot at cursor %d: %+v", cursor, l)
						return
					}
					lines[i].Text = "reader copy"
				}
			}
		})
	}
	wg.Wait()
	lines, cursor := s.recent(0, 0)
	if len(lines) != s.cap || cursor != logRestoreLimit+n {
		t.Fatalf("final count=%d cursor=%d", len(lines), cursor)
	}
	for _, line := range lines {
		if line.DBID != line.Seq+1 || line.Text != "original" {
			t.Fatalf("inconsistent final line: %+v", line)
		}
	}
}

func BenchmarkLogSinkAddFull(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.add(LogLine{Text: "log entry"})
	}
}

func BenchmarkLogSinkStampDBID(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.stampDBID(s.seq, 10)
	}
}

func BenchmarkLogSinkRecentOne(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.recent(0, 1)
	}
}

// Author: Suhail Akhtar — perf: the batching rule of persistLogs. It takes only
// lines already queued (never waits), stops at max, keeps order, and reports a
// closed channel so the writer can flush and stop.
func TestDrainLogBatch(t *testing.T) {
	t.Run("takes queued lines up to max, in order, without waiting", func(t *testing.T) {
		ch := make(chan LogLine, 10)
		for i := 2; i <= 10; i++ {
			ch <- LogLine{Seq: int64(i)}
		}
		batch, open := drainLogBatch(ch, LogLine{Seq: 1}, 5)
		if !open || len(batch) != 5 {
			t.Fatalf("got %d lines open=%v, want 5", len(batch), open)
		}
		for i, l := range batch {
			if l.Seq != int64(i+1) {
				t.Fatalf("batch[%d].Seq = %d, order must be preserved", i, l.Seq)
			}
		}
		if len(ch) != 5 {
			t.Fatalf("%d lines left queued, want 5 untouched", len(ch))
		}
	})

	t.Run("idle queue gives a batch of one", func(t *testing.T) {
		batch, open := drainLogBatch(make(chan LogLine, 4), LogLine{Seq: 1}, 200)
		if !open || len(batch) != 1 {
			t.Fatalf("got %d lines open=%v, want just the first line", len(batch), open)
		}
	})

	t.Run("closed channel", func(t *testing.T) {
		ch := make(chan LogLine, 1)
		ch <- LogLine{Seq: 2}
		close(ch)
		batch, open := drainLogBatch(ch, LogLine{Seq: 1}, 200)
		if open || len(batch) != 2 {
			t.Fatalf("got %d lines open=%v, want 2 lines and open=false", len(batch), open)
		}
	})
}

// Author: Suhail Akhtar — ops: slog events already reach the sink. With no
// slog.SetDefault call, Go's default slog handler writes through the standard
// logger, which StartLogCapture points at logSink; this pins that behavior so
// the /logs ring keeps seeing slog.* events (with level and tag) and nobody
// "fixes" it with a second handler that would duplicate lines.
func TestSlogEventsReachLogSinkThroughStdLogger(t *testing.T) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.Default().Handler())) // keep whatever default another test left
	t.Cleanup(func() { slog.SetDefault(prev) })
	sink, _ := captureLogSink(t)

	slog.Warn("[llmpool] key cooling down", "key", "k1")
	lines, _ := sink.recent(0, 0)
	if len(lines) != 1 {
		t.Fatalf("sink holds %d lines after one slog.Warn, want 1", len(lines))
	}
	got := lines[0]
	if got.Level != "warn" || got.Tag != "llmpool" || !strings.Contains(got.Text, "key cooling down") || !strings.Contains(got.Text, "key=k1") {
		t.Fatalf("slog line captured as %+v", got)
	}
}
