package agent

import (
	"context"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The panel-side egress policy (WebFetch, wire and custom HTTP tools) must not
// let a task scope open cloud metadata, whether the scope names the address
// itself or an in-scope name resolves to it.
func TestPanelEgressPolicyRefusesMetadataEvenInScope(t *testing.T) {
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"metadata.lab.example"},
		ScopeCIDRs:   []string{"169.254.169.254/32", "fd00:ec2::254/128"},
	})
	ctx = sandbox.WithResolver(ctx, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	})
	policy := SandboxEgressPolicy(ctx)
	for _, host := range []string{"169.254.169.254", "fd00:ec2::254", "metadata.lab.example"} {
		if ip, err := policy.ResolveAndCheck(ctx, host); err == nil {
			t.Errorf("ResolveAndCheck(%s) = %s, allowed; want refused", host, ip)
		}
	}
	if err := policy.CheckURL(ctx, "http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Error("CheckURL allowed the metadata endpoint")
	}
}
