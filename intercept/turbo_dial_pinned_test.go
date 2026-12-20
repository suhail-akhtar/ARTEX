package intercept

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// rotatingResolver answers every lookup of a name with the next address of its
// list, the way a hostile name with a zero TTL can.
type rotatingResolver struct {
	mu   sync.Mutex
	ips  []string
	next int
}

func (r *rotatingResolver) Name() string { return "rotating" }

func (r *rotatingResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ip := r.ips[min(r.next, len(r.ips)-1)]
	r.next++
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

// pipeDialer records what the base dialer was asked to open.
type pipeDialer struct {
	mu    sync.Mutex
	addrs []string
}

func (d *pipeDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	c, s := net.Pipe()
	go func() { time.Sleep(time.Second); s.Close() }()
	return c, nil
}

func (d *pipeDialer) dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.addrs)
}

// The first connection of a Turbo task to a new name opens the addresses the
// Turbo pin holds, never the name itself.
func TestTurboFirstDialOpensPinnedAddress(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	rec := &pipeDialer{}
	ic.SetBaseDialer(rec.dial)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
	res.set("app.example.com", "203.0.113.7")

	conn, err := PinnedDialer("WebFetch", true)(ctx, "tcp", "app.example.com:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
	if got := rec.dialled(); !slices.Equal(got, []string{"203.0.113.7:443"}) {
		t.Fatalf("dialled %v, want only the pinned address 203.0.113.7:443", got)
	}
}

// A name that answers a new address on every lookup is never dialled by name:
// whatever Turbo pinned, the connection either opens a pinned address or fails.
func TestTurboRebindingNameIsNotDialledByName(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	ic.SetResolver(&rotatingResolver{ips: []string{"203.0.113.7", "203.0.113.8", "127.0.0.1"}})
	rec := &pipeDialer{}
	ic.SetBaseDialer(rec.dial)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)

	conn, err := PinnedDialer("WebFetch", true)(ctx, "tcp", "rebind.example.com:80")
	if conn != nil {
		conn.Close()
	}
	for _, a := range rec.dialled() {
		if strings.HasPrefix(a, "rebind.example.com") || strings.HasPrefix(a, "127.0.0.1") {
			t.Fatalf("dialled %q (err %v): the connection was opened by name or to an address no check compared", a, err)
		}
	}
	if err == nil && len(rec.dialled()) != 1 {
		t.Fatalf("dial passed but dialled %v", rec.dialled())
	}
}

// The UDP path ends too: a name that answers a new address on every lookup
// does not open a new request per lookup.
func TestTurboRebindingNameUDPEnds(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	ips := make([]string, 0, 64)
	for n := 1; n <= 60; n++ {
		ips = append(ips, netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}).String())
	}
	ic.SetResolver(&rotatingResolver{ips: ips})
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)

	type out struct {
		addr *net.UDPAddr
		err  error
	}
	done := make(chan out, 1)
	go func() {
		a, err := ic.ResolveUDP4(ctx, "rebind.example.com:53")
		done <- out{a, err}
	}()
	var got out
	select {
	case got = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("ResolveUDP4 is still resolving after 20s")
	}
	_ = got
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1`, scope.TaskID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows > 2 {
		t.Fatalf("%d requests were opened for one datagram, want at most 2", rows)
	}
}
