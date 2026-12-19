package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// Panel-side tools build their policy with no runner-supplied Never list. An
// operator scope covering cloud metadata or link-local space must still not
// open it for them, as it does not for a sandboxed worker. Loopback stays
// governed by scope on the panel (the runner's Never list closes it for
// workers).
func TestPolicyWithoutNeverListStillRefusesMetadataAndLinkLocal(t *testing.T) {
	pol, err := NewEgressPolicy("t1", nil, []string{
		"169.254.0.0/16", "168.63.129.16/32", "fe80::/10", "fd00:ec2::254/128", "0.0.0.0/8",
		"127.0.0.1/32", "203.0.113.7/32",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Never) != 0 {
		t.Fatalf("test needs a policy without a Never list, got %v", pol.Never)
	}
	ctx := context.Background()
	for _, host := range []string{"169.254.169.254", "168.63.129.16", "fe80::1", "fd00:ec2::254", "0.0.0.0"} {
		if _, err := pol.ResolveAndCheck(ctx, host); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed: scope must not open metadata, link-local or unspecified space", host)
		}
		if pol.HostInScope(host) {
			t.Errorf("HostInScope(%s) = true, want false", host)
		}
	}
	// NAT64 form of the metadata address.
	if pol.ipInScopeCIDR(netip.MustParseAddr("64:ff9b::a9fe:a9fe")) {
		t.Error("the NAT64 form of 169.254.169.254 is in scope")
	}
	for _, host := range []string{"127.0.0.1", "203.0.113.7"} {
		if _, err := pol.ResolveAndCheck(ctx, host); err != nil {
			t.Errorf("ResolveAndCheck(%s): %v, want allowed by scope", host, err)
		}
	}
}
