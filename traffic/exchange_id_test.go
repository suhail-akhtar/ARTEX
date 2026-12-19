package traffic

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// More than 10000 exchanges in one second, or a clock stepping back, must not
// produce an id that was already handed out, and ids keep sorting in order.
func TestNewExchangeIDNeverRepeats(t *testing.T) {
	tr := &Traffic{}
	now := time.Unix(1_800_000_000, 0)
	seen := map[string]bool{}
	prev := ""
	for i := range 25_000 {
		at := now
		if i == 12_000 {
			at = now.Add(-time.Minute) // clock steps back
		}
		id := tr.newExchangeID(at)
		if seen[id] {
			t.Fatalf("id %s handed out twice (call %d)", id, i)
		}
		if id <= prev {
			t.Fatalf("id %s does not sort after %s (call %d)", id, prev, i)
		}
		seen[id], prev = true, id
	}
}

// Reopening the store in the same second continues after the stored ids
// instead of reusing one and overwriting the earlier exchange.
func TestExchangeIDsSurviveRestartInSameSecond(t *testing.T) {
	dir := t.TempDir()
	record := func(tr *Traffic, path string) {
		t.Helper()
		u, err := url.Parse("http://restart.example" + path)
		if err != nil {
			t.Fatal(err)
		}
		tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
			responseView{status: 200, header: http.Header{}}, nil, "", 1)
	}

	first, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	record(first, "/before-restart")
	// Push the stored id ahead of the wall clock, as if many exchanges were
	// recorded this second, so the reopened store sees the same second.
	ahead := time.Now().Add(time.Hour).Unix()
	if _, err := first.DB().Exec(`UPDATE exchanges SET id=? WHERE url LIKE '%/before-restart'`, formatTestID(ahead, 1)); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	record(second, "/after-restart")

	var n int
	if err := second.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("exchanges after restart: %d, want 2 (one was overwritten)", n)
	}
	var newest string
	if err := second.DB().QueryRow(`SELECT url FROM exchanges ORDER BY id DESC LIMIT 1`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if newest != "http://restart.example/after-restart" {
		t.Fatalf("newest exchange by id is %s, want the one recorded after the restart", newest)
	}
}

func formatTestID(sec int64, n int) string {
	tr := &Traffic{idSec: sec, idN: n - 1}
	return tr.newExchangeID(time.Unix(sec, 0))
}
