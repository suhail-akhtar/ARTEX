package redteam

import (
	"strings"
	"testing"
	"time"
)

func testNow() time.Time {
	return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
}

func testRoE() RoE {
	return RoE{
		Name:             "lab engagement",
		AuthorizationRef: "ROE-2026-001",
		Lab:              true,
		Targets: []Target{
			{Kind: TargetDomain, Value: "lab.example.test"},
			{Kind: TargetIP, Value: "198.51.100.10"},
			{Kind: TargetCIDR, Value: "198.51.100.32/28"},
		},
		Exclusions:   []Target{{Kind: TargetDomain, Value: "prod.lab.example.test"}},
		AllowedRisks: []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3},
		Autonomy:     AutonomyGated,
		MaxHosts:     8,
		MaxHops:      4,
		Status:       StatusActive,
	}
}

func TestFromEnv(t *testing.T) {
	cases := []struct {
		value   string
		enabled bool
		mode    string
		wantErr bool
	}{
		{"", false, ModeOff, false},
		{"off", false, ModeOff, false},
		{" OFF ", false, ModeOff, false},
		{"on", true, ModeOn, false},
		{" ON ", true, ModeOn, false},
		{"yes", false, "", true},
		{"true", false, "", true},
	}
	for _, c := range cases {
		t.Setenv(EnvMode, c.value)
		cfg, err := FromEnv()
		if c.wantErr {
			if err == nil {
				t.Errorf("FromEnv(%q) accepted invalid value", c.value)
			}
			continue
		}
		if err != nil {
			t.Errorf("FromEnv(%q): %v", c.value, err)
			continue
		}
		if cfg.Enabled != c.enabled || cfg.Mode != c.mode {
			t.Errorf("FromEnv(%q) = %+v, want enabled=%v mode=%s", c.value, cfg, c.enabled, c.mode)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	okCases := []struct {
		name string
		lab  bool
		in   Target
		want Target
	}{
		{"domain lowercase trailing dot", false, Target{TargetDomain, " Example.COM. "}, Target{TargetDomain, "example.com"}},
		{"single label with lab", true, Target{TargetDomain, "DC01"}, Target{TargetDomain, "dc01"}},
		{"ip canonical v4", false, Target{TargetIP, " 198.51.100.7 "}, Target{TargetIP, "198.51.100.7"}},
		{"ip canonical v6", false, Target{TargetIP, "2001:0db8:0:0::1"}, Target{TargetIP, "2001:db8::1"}},
		{"ipv4 mapped unmapped", false, Target{TargetIP, "::ffff:198.51.100.7"}, Target{TargetIP, "198.51.100.7"}},
		{"cidr masked", false, Target{TargetCIDR, "198.51.100.77/28"}, Target{TargetCIDR, "198.51.100.64/28"}},
		{"private lab cidr", true, Target{TargetCIDR, "10.10.10.5/24"}, Target{TargetCIDR, "10.10.10.0/24"}},
		{"ipv6 cidr masked", false, Target{TargetCIDR, "2001:db8:1::5/48"}, Target{TargetCIDR, "2001:db8:1::/48"}},
	}
	for _, c := range okCases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NormalizeTarget(c.lab, c.in)
			if err != nil {
				t.Fatalf("NormalizeTarget(%+v): %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("NormalizeTarget(%+v) = %+v, want %+v", c.in, got, c.want)
			}
		})
	}

	badCases := []struct {
		name string
		lab  bool
		in   Target
	}{
		{"empty", false, Target{TargetDomain, "  "}},
		{"unknown kind", false, Target{"url", "example.com"}},
		{"wildcard domain", false, Target{TargetDomain, "*.example.com"}},
		{"url instead of domain", false, Target{TargetDomain, "https://example.com"}},
		{"domain with port", false, Target{TargetDomain, "example.com:443"}},
		{"domain with path", false, Target{TargetDomain, "example.com/a"}},
		{"domain with space", false, Target{TargetDomain, "exa mple.com"}},
		{"double dot domain", false, Target{TargetDomain, "a..example.com"}},
		{"hyphen edges", false, Target{TargetDomain, "-bad.example.com"}},
		{"underscore domain", false, Target{TargetDomain, "bad_host.example.com"}},
		{"ip as domain", false, Target{TargetDomain, "198.51.100.1"}},
		{"trailing dot ip as domain", false, Target{TargetDomain, "127.0.0.1."}},
		{"trailing dot metadata as domain", false, Target{TargetDomain, "169.254.169.254."}},
		{"short ipv4 as domain", false, Target{TargetDomain, "127.1"}},
		{"leading zero ipv4 as domain", false, Target{TargetDomain, "0177.0.0.1"}},
		{"decimal ipv4 as domain", false, Target{TargetDomain, "2130706433"}},
		{"hex dotted ipv4 as domain", false, Target{TargetDomain, "0x7f.0.0.1"}},
		{"decimal link local as domain", false, Target{TargetDomain, "169.16689662"}},
		{"hex integer host as domain", false, Target{TargetDomain, "0x7f000001"}},
		{"mixed hex ipv4 as domain", false, Target{TargetDomain, "127.0x1"}},
		{"numeric tld as domain", false, Target{TargetDomain, "example.123"}},
		{"short ipv4 as domain even in lab", true, Target{TargetDomain, "127.1"}},
		{"single label without lab", false, Target{TargetDomain, "intranet"}},
		{"non-ascii domain", false, Target{TargetDomain, "bücher.example.com"}},
		{"ip loopback", false, Target{TargetIP, "127.0.0.1"}},
		{"ip unspecified", false, Target{TargetIP, "0.0.0.0"}},
		{"ip link local", false, Target{TargetIP, "169.254.169.254"}},
		{"ipv6 link local", false, Target{TargetIP, "fe80::1"}},
		{"ip multicast", false, Target{TargetIP, "224.0.0.1"}},
		{"ip broadcast", false, Target{TargetIP, "255.255.255.255"}},
		{"ip with zone", false, Target{TargetIP, "fe80::1%eth0"}},
		{"junk ip", false, Target{TargetIP, "not-an-ip"}},
		{"cidr zero", false, Target{TargetCIDR, "0.0.0.0/0"}},
		{"cidr loopback", false, Target{TargetCIDR, "127.0.0.0/8"}},
		{"cidr link local overlap", false, Target{TargetCIDR, "169.254.0.0/16"}},
		{"cidr too broad v4", false, Target{TargetCIDR, "10.0.0.0/7"}},
		{"cidr too broad v6", false, Target{TargetCIDR, "2000::/3"}},
		{"cidr v6 unspecified", false, Target{TargetCIDR, "::/0"}},
		{"cidr jwt", false, Target{TargetCIDR, "198.51.100.0/33"}},
		{"cidr ipv4 mapped", false, Target{TargetCIDR, "::ffff:198.51.100.0/120"}},
	}
	for _, c := range badCases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := NormalizeTarget(c.lab, c.in); err == nil {
				t.Fatalf("NormalizeTarget(%+v) accepted as %+v, want error", c.in, got)
			}
		})
	}
}

func TestNormalizeDraft(t *testing.T) {
	valid, err := NormalizeDraft(RoE{
		Name:             "  Test RoE ",
		AuthorizationRef: "  AUTH-9 ",
		Targets:          []Target{{Kind: "ip", Value: "198.51.100.1"}},
		AllowedRisks:     []RiskClass{"r2", "R0", "R0"},
		Autonomy:         AutonomyGated,
	})
	if err != nil {
		t.Fatalf("valid draft refused: %v", err)
	}
	if valid.Name != "Test RoE" || valid.AuthorizationRef != "AUTH-9" {
		t.Fatalf("draft not trimmed: %+v", valid)
	}
	if valid.MaxHosts != DefaultMaxHosts || valid.MaxHops != DefaultMaxHops {
		t.Fatalf("defaults not applied: hosts=%d hops=%d", valid.MaxHosts, valid.MaxHops)
	}
	if len(valid.AllowedRisks) != 2 || valid.AllowedRisks[0] != RiskR0 || valid.AllowedRisks[1] != RiskR2 {
		t.Fatalf("risks not normalized/sorted/deduped: %v", valid.AllowedRisks)
	}
	if valid.Status != StatusDraft {
		t.Fatalf("status = %s, want draft", valid.Status)
	}

	mutate := func(f func(*RoE)) RoE {
		r := testRoE()
		f(&r)
		return r
	}
	winStart := testNow()
	winEnd := testNow().Add(31 * 24 * time.Hour)
	bad := []struct {
		name string
		roe  RoE
		want string
	}{
		{"missing name", mutate(func(r *RoE) { r.Name = " " }), "name"},
		{"long name", mutate(func(r *RoE) { r.Name = strings.Repeat("a", MaxNameLen+1) }), "name"},
		{"missing auth ref", mutate(func(r *RoE) { r.AuthorizationRef = "" }), "authorization_ref"},
		{"long auth ref", mutate(func(r *RoE) { r.AuthorizationRef = strings.Repeat("a", MaxAuthRefLen+1) }), "authorization_ref"},
		{"missing targets", mutate(func(r *RoE) { r.Targets = nil }), "targets"},
		{"too many targets", mutate(func(r *RoE) {
			for i := 0; i <= MaxTargets; i++ {
				r.Targets = append(r.Targets, Target{TargetIP, "198.51.100." + itoa(i%200+1)})
			}
		}), "targets"},
		{"duplicate targets", mutate(func(r *RoE) {
			r.Targets = append(r.Targets, Target{TargetIP, "198.51.100.10"})
		}), "duplicate"},
		{"bad target", mutate(func(r *RoE) { r.Targets = []Target{{TargetIP, "127.0.0.1"}} }), "targets[0]"},
		{"bad exclusion", mutate(func(r *RoE) { r.Exclusions = []Target{{TargetCIDR, "0.0.0.0/0"}} }), "exclusions[0]"},
		{"missing risks", mutate(func(r *RoE) { r.AllowedRisks = nil }), "allowed_risks"},
		{"unknown risk", mutate(func(r *RoE) { r.AllowedRisks = []RiskClass{"R9"} }), "allowed_risks"},
		{"missing autonomy", mutate(func(r *RoE) { r.Autonomy = "" }), "autonomy"},
		{"unknown autonomy", mutate(func(r *RoE) { r.Autonomy = "L9" }), "autonomy"},
		{"L3 without lab", mutate(func(r *RoE) { r.Lab = false; r.Autonomy = AutonomyBounded }), "L3_bounded"},
		{"window inverted", mutate(func(r *RoE) { r.WindowStart, r.WindowEnd = &winEnd, &winStart }), "window_end"},
		{"window too long", mutate(func(r *RoE) { r.WindowStart, r.WindowEnd = &winStart, &winEnd }), "window_end"},
		{"max hosts negative", mutate(func(r *RoE) { r.MaxHosts = -1 }), "max_hosts"},
		{"max hosts too high", mutate(func(r *RoE) { r.MaxHosts = MaxAllowedHosts + 1 }), "max_hosts"},
		{"max hops negative", mutate(func(r *RoE) { r.MaxHops = -1 }), "max_hops"},
		{"max hops too high", mutate(func(r *RoE) { r.MaxHops = MaxAllowedHops + 1 }), "max_hops"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			_, err := NormalizeDraft(c.roe)
			if err == nil {
				t.Fatal("draft accepted, want validation error")
			}
			var ve *ValidationError
			if !asValidationError(err, &ve) {
				t.Fatalf("error %T is not a ValidationError: %v", err, err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not mention %q", err.Error(), c.want)
			}
		})
	}
}

func asValidationError(err error, target **ValidationError) bool {
	ve, ok := err.(*ValidationError)
	if ok {
		*target = ve
	}
	return ok
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestNormalizeActionRequest(t *testing.T) {
	exp := testNow().Add(2 * time.Hour)
	got, err := NormalizeActionRequest(ActionRequest{
		Target:           " Lab.Example.TEST. ",
		Risk:             " r2 ",
		Technique:        " t1078.003 ",
		Description:      "  test  ",
		Hop:              2,
		CleanupPlan:      " remove test user ",
		CleanupExpiresAt: &exp,
	})
	if err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if got.Target != "lab.example.test" || got.Risk != RiskR2 || got.Technique != "T1078.003" || got.Description != "test" || got.CleanupPlan != "remove test user" {
		t.Fatalf("not canonicalized: %+v", got)
	}
	bad := []ActionRequest{
		{Target: "https://lab.example.test", Risk: RiskR0, Technique: "T1046"},
		{Target: "127.0.0.1", Risk: RiskR0, Technique: "T1046"},
		{Target: "127.0.0.1.", Risk: RiskR0, Technique: "T1046"},
		{Target: "127.1", Risk: RiskR0, Technique: "T1046"},
		{Target: "0177.0.0.1", Risk: RiskR0, Technique: "T1046"},
		{Target: "2130706433", Risk: RiskR0, Technique: "T1046"},
		{Target: "0x7f.0.0.1", Risk: RiskR0, Technique: "T1046"},
		{Target: "169.16689662", Risk: RiskR0, Technique: "T1046"},
		{Target: "169.254.169.254.", Risk: RiskR0, Technique: "T1046"},
		{Target: "0x7f000001", Risk: RiskR0, Technique: "T1046"},
		{Target: "lab.example.test", Risk: "R9", Technique: "T1046"},
		{Target: "lab.example.test", Risk: RiskR0, Technique: "nuclei"},
		{Target: "lab.example.test", Risk: RiskR0, Technique: "T104"},
		{Target: "lab.example.test", Risk: RiskR0, Technique: "T1046", Hop: -1},
		{Target: "lab.example.test", Risk: RiskR0, Technique: "T1046", Description: strings.Repeat("x", MaxTextLen+1)},
		{Target: "lab.example.test", Risk: RiskR0, Technique: "T1046", CleanupPlan: strings.Repeat("x", MaxTextLen+1)},
	}
	for i, req := range bad {
		if _, err := NormalizeActionRequest(req); err == nil {
			t.Errorf("bad request %d accepted: %+v", i, req)
		}
	}
}

func TestPermitsHost(t *testing.T) {
	roe := testRoE()
	cases := []struct {
		host string
		want bool
	}{
		{"lab.example.test", true},
		{"LAB.Example.Test.", true},
		{"dc01.lab.example.test", true},
		{"prod.lab.example.test", false}, // excluded domain and its subdomains
		{"a.prod.lab.example.test", false},
		{"evil-lab.example.test", false}, // suffix must sit on a label boundary
		{"lab.example.test.evil.net", false},
		{"198.51.100.10", true},
		{"198.51.100.11", false},
		{"198.51.100.33", true}, // inside 198.51.100.32/28
		{"198.51.100.47", true},
		{"198.51.100.48", false},
		{"2001:db8::1", false},
		{"127.0.0.1", false},
		{"", false},
		{"https://lab.example.test/path", false},
		{"lab.example.test:443", false},
		{"user@lab.example.test", false},
		{"bad host", false},
	}
	for _, c := range cases {
		if got := roe.PermitsHost(c.host); got != c.want {
			t.Errorf("PermitsHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	// An IP exclusion removes just that host.
	roe.Exclusions = append(roe.Exclusions, Target{TargetIP, "198.51.100.10"})
	if roe.PermitsHost("198.51.100.10") {
		t.Error("excluded IP still permitted")
	}
	if roe.PermitsHost("198.51.100.11") {
		t.Error("198.51.100.11 is outside the RoE scope")
	}
	if !roe.PermitsHost("198.51.100.33") {
		t.Error("CIDR target was affected by the IP exclusion")
	}
}

func TestNumericAndLegacyIPHostsAreNeverPermitted(t *testing.T) {
	roe := testRoE()
	// Even if a raw RoE carried such a domain entry (bypassing validation), a
	// legacy/numeric IP spelling must never match or be evaluated as allowed.
	roe.Targets = append(roe.Targets,
		Target{Kind: TargetDomain, Value: "127.1"},
		Target{Kind: TargetDomain, Value: "169.16689662"},
	)
	hosts := []string{
		"127.0.0.1", "127.0.0.1.", "127.1", "0177.0.0.1", "2130706433",
		"0x7f.0.0.1", "0x7f000001", "169.16689662", "169.254.169.254.", "localhost.",
	}
	for _, host := range hosts {
		if roe.PermitsHost(host) {
			t.Errorf("PermitsHost(%q) = true, want false", host)
		}
		req := ActionRequest{Target: host, Risk: RiskR0, Technique: "T1046"}
		if d := Evaluate(roe, req, nil, testNow()); d.Outcome != OutcomeDeny {
			t.Errorf("Evaluate(%q) = %+v, want deny", host, d)
		}
	}
	if !roe.PermitsHost("dc01.lab.example.test") {
		t.Error("legitimate lab subdomain no longer permitted")
	}
}

func TestValidateActivation(t *testing.T) {
	roe := testRoE()
	roe.Status = StatusDraft
	if err := ValidateActivation(roe, "", testNow()); err == nil {
		t.Error("empty actor accepted")
	}
	if err := ValidateActivation(roe, "operator", testNow()); err != nil {
		t.Errorf("draft rejected: %v", err)
	}
	roe.Status = StatusActive
	if err := ValidateActivation(roe, "operator", testNow()); err == nil {
		t.Error("active RoE re-activated")
	}
	roe.Status = StatusDraft
	past := testNow().Add(-time.Minute)
	roe.WindowEnd = &past
	if err := ValidateActivation(roe, "operator", testNow()); err == nil {
		t.Error("expired window RoE activated")
	}
}

func TestPolicyMatrix(t *testing.T) {
	now := testNow()
	roe := testRoE()
	req := ActionRequest{Target: "dc01.lab.example.test", Risk: RiskR0, Technique: "T1046"}
	approval := func(risk RiskClass, target, technique string, exp time.Time) *Approval {
		return &Approval{Target: target, Risk: risk, Technique: technique, Operator: "alice", Reason: "change window", ExpiresAt: exp}
	}
	cases := []struct {
		name     string
		roe      func(*RoE)
		req      func(*ActionRequest)
		approval *Approval
		outcome  DecisionOutcome
		code     string
	}{
		{"draft inactive", func(r *RoE) { r.Status = StatusDraft }, nil, nil, OutcomeDeny, CodeRoeInactive},
		{"revoked inactive", func(r *RoE) { r.Status = StatusRevoked }, nil, nil, OutcomeDeny, CodeRoeInactive},
		{"kill switch", func(r *RoE) { r.KillSwitch = true; r.KillSwitchReason = "stop" }, nil, nil, OutcomeDeny, CodeKillSwitch},
		{"before window", func(r *RoE) { s := now.Add(time.Hour); r.WindowStart = &s }, nil, nil, OutcomeDeny, CodeOutsideWindow},
		{"after window", func(r *RoE) { e := now.Add(-time.Second); r.WindowEnd = &e }, nil, nil, OutcomeDeny, CodeOutsideWindow},
		{"inside window", func(r *RoE) {
			s, e := now.Add(-time.Hour), now.Add(time.Hour)
			r.WindowStart, r.WindowEnd = &s, &e
		}, nil, nil, OutcomeAllow, CodeAllowedLowRisk},
		{"out of scope", nil, func(q *ActionRequest) { q.Target = "198.51.100.11" }, nil, OutcomeDeny, CodeTargetOutOfScope},
		{"excluded host", nil, func(q *ActionRequest) { q.Target = "prod.lab.example.test" }, nil, OutcomeDeny, CodeTargetOutOfScope},
		{"unknown risk", nil, func(q *ActionRequest) { q.Risk = "R9" }, nil, OutcomeDeny, CodeRiskNotAllowed},
		{"R4 not allowed by RoE", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3} }, func(q *ActionRequest) { q.Risk = RiskR4 }, nil, OutcomeDeny, CodeRiskNotAllowed},
		{"R4 without cleanup", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3, RiskR4} }, func(q *ActionRequest) { q.Risk = RiskR4 }, approval(RiskR4, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeDeny, CodeCleanupRequired},
		{"R4 without approval", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3, RiskR4} }, func(q *ActionRequest) {
			q.Risk = RiskR4
			q.CleanupPlan = "remove canary"
			exp := now.Add(30 * time.Minute)
			q.CleanupExpiresAt = &exp
		}, nil, OutcomeRequireApproval, CodeApprovalRequired},
		{"R4 with cleanup and approval", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3, RiskR4} }, func(q *ActionRequest) {
			q.Risk = RiskR4
			q.CleanupPlan = "remove canary"
			exp := now.Add(30 * time.Minute)
			q.CleanupExpiresAt = &exp
		}, approval(RiskR4, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeAllow, CodeApproved},
		{"risk not allowed", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR0} }, func(q *ActionRequest) { q.Risk = RiskR1 }, nil, OutcomeDeny, CodeRiskNotAllowed},
		{"url param out of scope", nil, func(q *ActionRequest) { q.Params = map[string]string{"url": "http://198.51.100.11:8080/"} }, nil, OutcomeDeny, CodeTargetOutOfScope},
		{"url param in scope", nil, func(q *ActionRequest) { q.Params = map[string]string{"url": "http://198.51.100.10:8080/x"} }, nil, OutcomeAllow, CodeAllowedLowRisk},
		{"url param excluded host", nil, func(q *ActionRequest) { q.Params = map[string]string{"url": "http://prod.lab.example.test/"} }, nil, OutcomeDeny, CodeTargetOutOfScope},
		{"url param invalid scheme", nil, func(q *ActionRequest) { q.Params = map[string]string{"url": "ftp://198.51.100.10/"} }, nil, OutcomeDeny, CodeTargetOutOfScope},
		{"invalid technique", nil, func(q *ActionRequest) { q.Technique = "nuclei" }, nil, OutcomeDeny, CodeInvalidTechnique},
		{"hop over limit", func(r *RoE) { r.MaxHops = 2 }, func(q *ActionRequest) { q.Hop = 3 }, nil, OutcomeDeny, CodeHopLimit},
		{"hop at limit", func(r *RoE) { r.MaxHops = 2 }, func(q *ActionRequest) { q.Hop = 2 }, nil, OutcomeAllow, CodeAllowedLowRisk},
		{"negative hop", nil, func(q *ActionRequest) { q.Hop = -1 }, nil, OutcomeDeny, CodeHopLimit},
		{"R0 auto at L1", func(r *RoE) { r.Autonomy = AutonomyAssist }, nil, nil, OutcomeAllow, CodeAllowedLowRisk},
		{"R1 auto at L2", func(r *RoE) { r.AllowedRisks = []RiskClass{RiskR1}; r.Autonomy = AutonomyGated }, func(q *ActionRequest) { q.Risk = RiskR1 }, nil, OutcomeAllow, CodeAllowedLowRisk},
		{"R0 manual L0", func(r *RoE) { r.Autonomy = AutonomyManual }, nil, nil, OutcomeRequireApproval, CodeManualApproval},
		{"R0 manual with approval still needs manual", func(r *RoE) { r.Autonomy = AutonomyManual }, nil, approval(RiskR0, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeRequireApproval, CodeManualApproval},
		{"R2 without approval", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, nil, OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 with approval", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR2, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeAllow, CodeApproved},
		{"R2 approval expired", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR2, "dc01.lab.example.test", "T1046", now.Add(-time.Second)), OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval expires exactly now", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR2, "dc01.lab.example.test", "T1046", now), OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval wrong target", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR2, "other.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval wrong risk", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval wrong technique", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, approval(RiskR2, "dc01.lab.example.test", "T1078", now.Add(time.Hour)), OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval no operator", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, &Approval{Target: "dc01.lab.example.test", Risk: RiskR2, Technique: "T1046", Reason: "x", ExpiresAt: now.Add(time.Hour)}, OutcomeRequireApproval, CodeApprovalRequired},
		{"R2 approval revoked", nil, func(q *ActionRequest) { q.Risk = RiskR2 }, func() *Approval {
			a := approval(RiskR2, "dc01.lab.example.test", "T1046", now.Add(time.Hour))
			rv := now.Add(-time.Minute)
			a.RevokedAt = &rv
			return a
		}(), OutcomeRequireApproval, CodeApprovalRequired},
		{"R3 without cleanup", nil, func(q *ActionRequest) { q.Risk = RiskR3 }, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeDeny, CodeCleanupRequired},
		{"R3 cleanup without expiry", nil, func(q *ActionRequest) { q.Risk = RiskR3; q.CleanupPlan = "remove" }, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeDeny, CodeCleanupRequired},
		{"R3 cleanup expiry past", nil, func(q *ActionRequest) {
			q.Risk = RiskR3
			q.CleanupPlan = "remove"
			past := now.Add(-time.Second)
			q.CleanupExpiresAt = &past
		}, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeDeny, CodeCleanupRequired},
		{"R3 cleanup expiry beyond window", func(r *RoE) { e := now.Add(2 * time.Hour); r.WindowEnd = &e }, func(q *ActionRequest) {
			q.Risk = RiskR3
			q.CleanupPlan = "remove"
			late := now.Add(3 * time.Hour)
			q.CleanupExpiresAt = &late
		}, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeDeny, CodeCleanupRequired},
		{"R3 with cleanup and approval", nil, func(q *ActionRequest) {
			q.Risk = RiskR3
			q.CleanupPlan = "remove test user"
			exp := now.Add(30 * time.Minute)
			q.CleanupExpiresAt = &exp
		}, approval(RiskR3, "dc01.lab.example.test", "T1046", now.Add(time.Hour)), OutcomeAllow, CodeApproved},
		{"R3 cleanup no approval", nil, func(q *ActionRequest) {
			q.Risk = RiskR3
			q.CleanupPlan = "remove test user"
			exp := now.Add(30 * time.Minute)
			q.CleanupExpiresAt = &exp
		}, nil, OutcomeRequireApproval, CodeApprovalRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := roe
			r.Targets = append([]Target(nil), roe.Targets...)
			r.Exclusions = append([]Target(nil), roe.Exclusions...)
			r.AllowedRisks = append([]RiskClass(nil), roe.AllowedRisks...)
			r.WindowStart, r.WindowEnd = nil, nil
			if c.roe != nil {
				c.roe(&r)
			}
			q := req
			if c.req != nil {
				c.req(&q)
			}
			got := Evaluate(r, q, c.approval, now)
			if got.Outcome != c.outcome || got.Code != c.code {
				t.Fatalf("Evaluate = %+v, want outcome=%s code=%s", got, c.outcome, c.code)
			}
			if got.Reason == "" {
				t.Fatal("decision has empty reason")
			}
		})
	}
}

func TestCheckHostCap(t *testing.T) {
	roe := testRoE()
	roe.MaxHosts = 2
	if err := CheckHostCap(roe, nil, "a.example.test"); err != nil {
		t.Fatalf("first host refused: %v", err)
	}
	if err := CheckHostCap(roe, []string{"a.example.test"}, "b.example.test"); err != nil {
		t.Fatalf("second host refused: %v", err)
	}
	if err := CheckHostCap(roe, []string{"a.example.test", "b.example.test"}, "a.example.test"); err != nil {
		t.Fatalf("existing host should not increase the count: %v", err)
	}
	if err := CheckHostCap(roe, []string{"a.example.test", "b.example.test"}, "c.example.test"); err == nil {
		t.Fatal("third distinct host accepted over max_hosts=2")
	}
	if err := CheckHostCap(roe, nil, " "); err == nil {
		t.Fatal("empty target accepted")
	}
}
