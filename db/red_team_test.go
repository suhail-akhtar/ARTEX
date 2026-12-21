package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/redteam"
)

func redTeamDraft(marker string) redteam.RoE {
	start := time.Now().UTC().Add(-time.Hour)
	end := time.Now().UTC().Add(2 * time.Hour)
	return redteam.RoE{
		Name:             marker + " lab RoE",
		AuthorizationRef: marker + "-ROE",
		Lab:              true,
		Targets: []redteam.Target{
			{Kind: redteam.TargetDomain, Value: "lab.example.test"},
			{Kind: redteam.TargetIP, Value: "198.51.100.10"},
			{Kind: redteam.TargetCIDR, Value: "10.10.10.0/24"},
		},
		Exclusions:   []redteam.Target{{Kind: redteam.TargetDomain, Value: "skip.lab.example.test"}},
		AllowedRisks: []redteam.RiskClass{redteam.RiskR0, redteam.RiskR1, redteam.RiskR2, redteam.RiskR3},
		Autonomy:     redteam.AutonomyGated,
		WindowStart:  &start,
		WindowEnd:    &end,
		MaxHosts:     3,
		MaxHops:      2,
	}
}

func redTeamDB(t *testing.T) (*DB, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	marker := fmt.Sprintf("redteamDB-%s-%d", strings.ReplaceAll(t.Name(), "/", "_"), time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM red_roe WHERE name LIKE $1`, marker+"%")
	})
	return d, marker
}

func assertValidationErr(t *testing.T, err error, field string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected validation error on %s, got nil", field)
	}
	var ve *redteam.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected ValidationError, got %T: %v", err, err)
	}
	if ve.Field != field {
		t.Fatalf("validation field = %q, want %q (%v)", ve.Field, field, err)
	}
}

func TestRedTeamRoELifecycleDB(t *testing.T) {
	d, marker := redTeamDB(t)
	now := time.Now().UTC()

	// Invalid drafts are refused and leave no row.
	bad := redTeamDraft(marker + "-invalid")
	bad.AllowedRisks = []redteam.RiskClass{redteam.RiskR0, redteam.RiskR4}
	if _, err := d.CreateRedRoE(bad, "alice"); err == nil {
		t.Fatal("R4 draft accepted")
	}
	bad = redTeamDraft(marker + "-invalid2")
	bad.Targets = []redteam.Target{{Kind: redteam.TargetCIDR, Value: "0.0.0.0/0"}}
	if _, err := d.CreateRedRoE(bad, "alice"); err == nil {
		t.Fatal("0.0.0.0/0 draft accepted")
	}
	var invalidRows int
	if err := d.QueryRow(`SELECT count(*) FROM red_roe WHERE name LIKE $1`, marker+"-invalid%").Scan(&invalidRows); err != nil {
		t.Fatal(err)
	}
	if invalidRows != 0 {
		t.Fatalf("invalid drafts stored: %d rows", invalidRows)
	}

	created, err := d.CreateRedRoE(redTeamDraft(marker), "alice")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID <= 0 || created.Status != redteam.StatusDraft {
		t.Fatalf("created = %+v", created)
	}
	if len(created.Targets) != 3 || created.MaxHosts != 3 || created.MaxHops != 2 || len(created.AllowedRisks) != 4 {
		t.Fatalf("created draft not normalized: %+v", created)
	}
	got, err := d.GetRedRoE(created.ID)
	if err != nil || got.ID != created.ID || got.Status != redteam.StatusDraft || got.Name != created.Name {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := d.GetRedRoE(created.ID + 1_000_000); !errors.Is(err, ErrRedNotFound) {
		t.Fatalf("missing RoE: %v, want ErrRedNotFound", err)
	}
	list, err := d.ListRedRoEs()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range list {
		if r.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("created RoE missing from list")
	}

	// Activation requires an acknowledging operator.
	if _, err := d.ActivateRedRoE(created.ID, "  ", now); err == nil {
		t.Fatal("activation with empty actor accepted")
	}
	active, err := d.ActivateRedRoE(created.ID, " alice ", now)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if active.Status != redteam.StatusActive || active.AcknowledgedBy != "alice" || active.AcknowledgedAt == nil {
		t.Fatalf("activated = %+v", active)
	}
	if _, err := d.ActivateRedRoE(created.ID, "alice", now); err == nil {
		t.Fatal("active RoE activated again")
	}

	// Revocation needs a reason, is one-way, and is audited.
	if _, err := d.RevokeRedRoE(created.ID, "alice", "  ", now); err == nil {
		t.Fatal("revoke without reason accepted")
	}
	revoked, err := d.RevokeRedRoE(created.ID, "alice", "authorization withdrawn", now)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revoked.Status != redteam.StatusRevoked || revoked.RevokedBy != "alice" || revoked.RevokedReason != "authorization withdrawn" || revoked.RevokedAt == nil {
		t.Fatalf("revoked = %+v", revoked)
	}
	if _, err := d.RevokeRedRoE(created.ID, "alice", "again", now); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("second revoke: %v, want ErrRedConflict", err)
	}
	if _, err := d.ActivateRedRoE(created.ID, "alice", now); err == nil {
		t.Fatal("revoked RoE activated")
	}

	// A draft whose authorization window has ended cannot be activated.
	expired := redTeamDraft(marker + "-expired")
	pastStart, pastEnd := now.Add(-2*time.Hour), now.Add(-time.Hour)
	expired.WindowStart, expired.WindowEnd = &pastStart, &pastEnd
	ex, err := d.CreateRedRoE(expired, "alice")
	if err != nil {
		t.Fatalf("create expired draft: %v", err)
	}
	assertValidationErr(t, func() error { _, err := d.ActivateRedRoE(ex.ID, "alice", now); return err }(), "window_end")

	audit, err := d.ListRedAudit(created.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, e := range audit {
		kinds[e.Kind] = true
		if e.RoEID != created.ID || e.CreatedAt.IsZero() {
			t.Fatalf("bad audit entry: %+v", e)
		}
	}
	for _, want := range []string{"roe.created", "roe.activated", "roe.revoked"} {
		if !kinds[want] {
			t.Errorf("audit missing %s: %v", want, kinds)
		}
	}
	// Newest first, and limit is honoured.
	if len(audit) < 3 || audit[0].Kind != "roe.revoked" {
		t.Fatalf("audit order unexpected: %+v", audit)
	}
	limited, err := d.ListRedAudit(created.ID, 1)
	if err != nil || len(limited) != 1 || limited[0].Kind != "roe.revoked" {
		t.Fatalf("limited audit = %+v, %v", limited, err)
	}
}

func TestRedTeamActionPolicyAndApprovalsDB(t *testing.T) {
	d, marker := redTeamDB(t)
	now := time.Now().UTC()
	roe, err := d.CreateRedRoE(redTeamDraft(marker), "alice")
	if err != nil {
		t.Fatal(err)
	}
	roe, err = d.ActivateRedRoE(roe.ID, "alice", now)
	if err != nil {
		t.Fatal(err)
	}

	propose := func(req redteam.ActionRequest) redteam.Action {
		t.Helper()
		a, err := d.ProposeRedAction(roe.ID, req, "planner", now)
		if err != nil {
			t.Fatalf("propose %+v: %v", req, err)
		}
		return a
	}

	// R0 inside scope is allowed immediately.
	a0 := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"})
	if a0.State != redteam.StateApproved || a0.Decision.Outcome != redteam.OutcomeAllow || a0.Decision.Code != redteam.CodeAllowedLowRisk {
		t.Fatalf("R0 action = %+v", a0)
	}

	// R2 needs approval, then runs with a matching time-boxed approval.
	a2 := propose(redteam.ActionRequest{Target: "dc01.lab.example.test", Risk: redteam.RiskR2, Technique: "T1078"})
	if a2.State != redteam.StateAwaitingApproval || a2.Decision.Outcome != redteam.OutcomeRequireApproval || a2.Decision.Code != redteam.CodeApprovalRequired || a2.ApprovalID != nil {
		t.Fatalf("R2 action = %+v", a2)
	}
	assertValidationErr(t, func() error {
		_, err := d.ApproveRedAction(roe.ID, a2.ID, "", "ok", time.Minute, now)
		return err
	}(), "operator")
	assertValidationErr(t, func() error {
		_, err := d.ApproveRedAction(roe.ID, a2.ID, "alice", "", time.Minute, now)
		return err
	}(), "reason")
	assertValidationErr(t, func() error {
		_, err := d.ApproveRedAction(roe.ID, a2.ID, "alice", "ok", 25*time.Hour, now)
		return err
	}(), "ttl_seconds")
	approved2, err := d.ApproveRedAction(roe.ID, a2.ID, "alice", "change window", 10*time.Minute, now)
	if err != nil {
		t.Fatalf("approve R2: %v", err)
	}
	if approved2.State != redteam.StateApproved || approved2.Decision.Outcome != redteam.OutcomeAllow || approved2.Decision.Code != redteam.CodeApproved || approved2.ApprovalID == nil || *approved2.ApprovalID <= 0 {
		t.Fatalf("approved R2 = %+v", approved2)
	}
	if _, err := d.ApproveRedAction(roe.ID, a2.ID, "alice", "twice", time.Minute, now); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("double approval: %v, want ErrRedConflict", err)
	}
	if _, err := d.ApproveRedAction(roe.ID, a2.ID+1_000_000, "alice", "missing", time.Minute, now); !errors.Is(err, ErrRedNotFound) {
		t.Fatalf("approve missing action: %v, want ErrRedNotFound", err)
	}

	// R3 without a cleanup plan/expiry is denied outright.
	a3bad := propose(redteam.ActionRequest{Target: "app.lab.example.test", Risk: redteam.RiskR3, Technique: "T1053.003"})
	if a3bad.State != redteam.StateDenied || a3bad.Decision.Code != redteam.CodeCleanupRequired {
		t.Fatalf("R3 without cleanup = %+v", a3bad)
	}
	cleanupExpiry := now.Add(30 * time.Minute)
	a3 := propose(redteam.ActionRequest{
		Target: "app.lab.example.test", Risk: redteam.RiskR3, Technique: "T1053.003",
		CleanupPlan: "remove the scheduled test task", CleanupExpiresAt: &cleanupExpiry,
	})
	if a3.State != redteam.StateAwaitingApproval {
		t.Fatalf("R3 with cleanup = %+v", a3)
	}
	approved3, err := d.ApproveRedAction(roe.ID, a3.ID, "alice", "lab persistence test", 10*time.Minute, now)
	if err != nil {
		t.Fatalf("approve R3: %v", err)
	}
	if approved3.State != redteam.StateApproved || approved3.Decision.Code != redteam.CodeApproved {
		t.Fatalf("approved R3 = %+v", approved3)
	}

	// Policy refusals: out of scope, excluded, R4, hop limit.
	outOfScope := propose(redteam.ActionRequest{Target: "198.51.100.55", Risk: redteam.RiskR0, Technique: "T1046"})
	if outOfScope.State != redteam.StateDenied || outOfScope.Decision.Code != redteam.CodeTargetOutOfScope {
		t.Fatalf("out of scope = %+v", outOfScope)
	}
	excluded := propose(redteam.ActionRequest{Target: "db.skip.lab.example.test", Risk: redteam.RiskR0, Technique: "T1046"})
	if excluded.State != redteam.StateDenied || excluded.Decision.Code != redteam.CodeTargetOutOfScope {
		t.Fatalf("excluded = %+v", excluded)
	}
	r4 := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1486"})
	if r4.State != redteam.StateDenied || r4.Decision.Code != redteam.CodeRiskNotAllowed {
		t.Fatalf("R4 = %+v", r4)
	}
	hop := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046", Hop: 3})
	if hop.State != redteam.StateDenied || hop.Decision.Code != redteam.CodeHopLimit {
		t.Fatalf("hop limit = %+v", hop)
	}

	// Three distinct non-denied hosts are already in use (198.51.100.10,
	// dc01.lab.example.test and app.lab.example.test); a fourth is refused by
	// max_hosts=3, while another action on an existing host is still accepted.
	capDenied := propose(redteam.ActionRequest{Target: "other.lab.example.test", Risk: redteam.RiskR0, Technique: "T1046"})
	if capDenied.State != redteam.StateDenied || capDenied.Decision.Code != redteam.CodeHostCapExceeded {
		t.Fatalf("host cap = %+v", capDenied)
	}
	existing := propose(redteam.ActionRequest{Target: "dc01.lab.example.test", Risk: redteam.RiskR1, Technique: "T1087"})
	if existing.State != redteam.StateApproved || existing.Decision.Code != redteam.CodeAllowedLowRisk {
		t.Fatalf("existing host = %+v", existing)
	}

	// Kill switch: engage needs a reason, denies everything, release restores.
	assertValidationErr(t, func() error {
		_, err := d.SetRedKillSwitch(roe.ID, true, "alice", " ", now)
		return err
	}(), "reason")
	engaged, err := d.SetRedKillSwitch(roe.ID, true, "alice", "operator stop", now)
	if err != nil || !engaged.KillSwitch || engaged.KillSwitchReason != "operator stop" || engaged.KillSwitchAt == nil {
		t.Fatalf("engage kill switch = %+v %v", engaged, err)
	}
	killed := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"})
	if killed.State != redteam.StateDenied || killed.Decision.Code != redteam.CodeKillSwitch {
		t.Fatalf("kill switch proposal = %+v", killed)
	}
	if _, err := d.ApproveRedAction(roe.ID, a2.ID, "alice", "x", time.Minute, now); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("approval on already approved action while killed: %v, want ErrRedConflict", err)
	}
	released, err := d.SetRedKillSwitch(roe.ID, false, "alice", "cleared", now)
	if err != nil || released.KillSwitch || released.KillSwitchAt != nil {
		t.Fatalf("release kill switch = %+v %v", released, err)
	}
	afterRelease := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"})
	if afterRelease.State != redteam.StateApproved {
		t.Fatalf("after release = %+v", afterRelease)
	}

	// All actions are listed in order with their persisted decisions.
	actions, err := d.ListRedActions(roe.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) != 12 {
		t.Fatalf("expected 12 actions, got %d", len(actions))
	}
	for i := 1; i < len(actions); i++ {
		if actions[i].ID <= actions[i-1].ID {
			t.Fatalf("actions not ordered: %+v", actions)
		}
	}
	for _, a := range actions {
		if a.RoEID != roe.ID || a.Target == "" || a.Technique == "" || a.Decision.Reason == "" {
			t.Fatalf("incomplete action row: %+v", a)
		}
	}

	// Audit has the full lifecycle and is newest first.
	audit, err := d.ListRedAudit(roe.ID, 200)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for i, e := range audit {
		kinds[e.Kind]++
		if i > 0 && e.ID >= audit[i-1].ID {
			t.Fatalf("audit not newest-first: %+v", audit)
		}
		if e.Actor == "" {
			t.Fatalf("audit entry without actor: %+v", e)
		}
	}
	for _, want := range []string{"roe.created", "roe.activated", "action.proposed", "action.approved", "kill_switch.engaged", "kill_switch.released"} {
		if kinds[want] == 0 {
			t.Errorf("audit missing %s", want)
		}
	}
	if kinds["action.proposed"] != 12 {
		t.Errorf("action.proposed count = %d, want 12", kinds["action.proposed"])
	}
	if kinds["action.approved"] != 2 {
		t.Errorf("action.approved count = %d, want 2", kinds["action.approved"])
	}

	// Revoking blocks further proposals.
	if _, err := d.RevokeRedRoE(roe.ID, "alice", "done", now); err != nil {
		t.Fatal(err)
	}
	revoked := propose(redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"})
	if revoked.State != redteam.StateDenied || revoked.Decision.Code != redteam.CodeRoeInactive {
		t.Fatalf("revoked proposal = %+v", revoked)
	}
}

func TestRedTeamBoundedAutonomyNeedsLabDB(t *testing.T) {
	d, marker := redTeamDB(t)
	bad := redTeamDraft(marker)
	bad.Autonomy = redteam.AutonomyBounded
	bad.Lab = false
	_, err := d.CreateRedRoE(bad, "alice")
	assertValidationErr(t, err, "autonomy")
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM red_roe WHERE name LIKE $1`, marker+"%").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("L3 draft without lab stored: %d row(s)", n)
	}
}
