package sandbox

import (
	"context"
	"testing"
)

// Panel-side tools build their policy with no Never list. A wide scope CIDR
// must not open the panel's own loopback listeners; a scope entry that names
// loopback itself still does.
func TestWideScopeDoesNotOpenLoopback(t *testing.T) {
	cases := []struct {
		cidrs []string
		host  string
		want  bool
	}{
		{[]string{"0.0.0.0/0"}, "127.0.0.1", false},
		{[]string{"::/0"}, "::1", false},
		{[]string{"0.0.0.0/0", "::/0"}, "127.0.0.53", false},
		{[]string{"127.0.0.1/32"}, "127.0.0.1", true},
		{[]string{"127.0.0.0/8"}, "127.0.0.53", true},
		{[]string{"::1/128"}, "::1", true},
		{[]string{"0.0.0.0/0"}, "203.0.113.9", true},
	}
	for _, c := range cases {
		pol, err := NewEgressPolicy("t1", nil, c.cidrs, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pol.Check(context.Background(), c.host, 8787, "tcp")
		if got := err == nil; got != c.want {
			t.Errorf("scope %v, %s: allowed=%v (%v), want %v", c.cidrs, c.host, got, err, c.want)
		}
	}
}
