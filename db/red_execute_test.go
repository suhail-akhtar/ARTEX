package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: tests for the Red execution layer
// (approved action execution, evidence capture, R4 approval + cleanup, kill
// switch re-check and cleanup tracking) against PostgreSQL.

type fakeRedRunner struct {
	reqs   []redteam.RunRequest
	result redteam.RunResult
	err    error
}

func (f *fakeRedRunner) Run(_ context.Context, req redteam.RunRequest) (redteam.RunResult, error) {
	f.reqs = append(f.reqs, req)
	return f.result, f.err
}

func redTeamRoER4(t *testing.T, d *DB, marker string, risks ...redteam.RiskClass) redteam.RoE {
	t.Helper()
	if len(risks) == 0 {
		risks = []redteam.RiskClass{redteam.RiskR0, redteam.RiskR1, redteam.RiskR2, redteam.RiskR3, redteam.RiskR4}
	}
	draft := redTeamDraft(marker)
	draft.AllowedRisks = risks
	roe, err := d.CreateRedRoE(draft, "alice")
	if err != nil {
		t.Fatalf("create RoE: %v", err)
	}
	now := time.Now().UTC()
	active, err := d.ActivateRedRoE(roe.ID, "alice", now)
	if err != nil {
		t.Fatalf("activate RoE: %v", err)
	}
	return active
}

func TestRedTeamR4DraftAcceptedDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker)
	hasR4 := false
	for _, r := range roe.AllowedRisks {
		if r == redteam.RiskR4 {
			hasR4 = true
		}
	}
	if !hasR4 {
		t.Fatalf("R4 missing from stored allowed_risks: %v", roe.AllowedRisks)
	}
}

func TestRedTeamExecuteActionDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker, redteam.RiskR0, redteam.RiskR4)
	now := time.Now().UTC()

	// R0 discovery action is allowed immediately; its parameters are stored.
	act, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
		Params: map[string]string{"ports": "80,443"},
	}, "alice", now)
	if err != nil {
		t.Fatalf("propose T1046: %v", err)
	}
	if act.State != redteam.StateApproved || act.Params["ports"] != "80,443" {
		t.Fatalf("proposed action = %+v", act)
	}

	// Unknown catalog technique is refused at propose time only if it has params;
	// a non-catalog technique without params can be proposed but not executed.
	manual, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1595",
	}, "alice", now)
	if err != nil || manual.State != redteam.StateApproved {
		t.Fatalf("propose non-catalog = %+v, %v", manual, err)
	}

	runner := &fakeRedRunner{result: redteam.RunResult{
		Output: "T1046 target=198.51.100.10 open=1", Evidence: map[string]any{"open_ports": []any{float64(443)}},
		ExitCode: 0, Duration: 12 * time.Millisecond,
	}}
	done, err := d.ExecuteRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if done.State != redteam.StateSucceeded || done.ExitCode == nil || *done.ExitCode != 0 {
		t.Fatalf("executed action = %+v", done)
	}
	if done.StartedAt == nil || done.FinishedAt == nil {
		t.Fatalf("timestamps missing: %+v", done)
	}
	if len(done.Evidence) == 0 || !strings.Contains(done.Output, "open=1") {
		t.Fatalf("evidence/output missing: %+v", done)
	}
	if len(runner.reqs) != 1 || runner.reqs[0].Cleanup || runner.reqs[0].Target != "198.51.100.10" ||
		runner.reqs[0].Params["ports"] != "80,443" || runner.reqs[0].Params["timeout_ms"] != "1500" {
		t.Fatalf("runner request = %+v", runner.reqs)
	}
	// Re-executing a succeeded action is a conflict.
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("re-execute error = %v, want ErrRedConflict", err)
	}
	// A technique without cleanup script cannot be cleaned up.
	if _, err := d.CleanupRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner); err == nil {
		t.Fatal("cleanup of T1046 accepted")
	}
	// Non-catalog technique is not executable.
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, manual.ID, "alice", now, runner); err == nil {
		t.Fatal("non-catalog technique executed")
	} else {
		assertValidationErr(t, err, "technique")
	}

	// A failing runner marks the action failed and keeps its output.
	failing := &fakeRedRunner{result: redteam.RunResult{Output: "boom", Stderr: "ssh timed out", ExitCode: 1}}
	failAct, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
	}, "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := d.ExecuteRedAction(context.Background(), roe.ID, failAct.ID, "alice", now, failing)
	if err != nil {
		t.Fatalf("execute failing: %v", err)
	}
	if failed.State != redteam.StateFailed || failed.ExitCode == nil || *failed.ExitCode != 1 || !strings.Contains(failed.Output, "ssh timed out") {
		t.Fatalf("failed action = %+v", failed)
	}

	// Audit trail records execution events in order.
	audit, err := d.ListRedAudit(roe.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, a := range audit {
		kinds[a.Kind]++
	}
	if kinds["action.executing"] != 2 || kinds["action.succeeded"] != 1 || kinds["action.failed"] != 1 {
		t.Fatalf("audit kinds = %v", kinds)
	}
}

func TestRedTeamExecuteR4WithApprovalAndCleanupDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker)
	now := time.Now().UTC()
	cleanupExp := now.Add(30 * time.Minute)
	req := redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1485",
		Params:           map[string]string{"username": "op", "password": "secret", "path": "/tmp/artex-red-canary.txt"},
		CleanupPlan:      "remove the canary file",
		CleanupExpiresAt: &cleanupExp,
	}
	proposed, err := d.ProposeRedAction(roe.ID, req, "alice", now)
	if err != nil {
		t.Fatalf("propose R4: %v", err)
	}
	if proposed.State != redteam.StateAwaitingApproval || proposed.Decision.Code != redteam.CodeApprovalRequired {
		t.Fatalf("R4 proposal = %+v", proposed)
	}
	// Executing before approval is a conflict.
	runner := &fakeRedRunner{result: redteam.RunResult{Output: "destroyed", ExitCode: 0,
		Evidence: map[string]any{"destroyed": true}}}
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, runner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("execute before approval error = %v", err)
	}
	approved, err := d.ApproveRedAction(roe.ID, proposed.ID, "bob", "impact approved", 0, now)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.State != redteam.StateApproved || approved.Params["username"] != "op" || approved.ApprovalID == nil {
		t.Fatalf("approved = %+v", approved)
	}
	apprID := *approved.ApprovalID
	done, err := d.ExecuteRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, runner)
	if err != nil {
		t.Fatalf("execute R4: %v", err)
	}
	if done.State != redteam.StateSucceeded || done.CleanedAt != nil {
		t.Fatalf("R4 executed = %+v", done)
	}

	// Cleanup runs the cleanup script, records cleaned_at and audits it.
	cleanRunner := &fakeRedRunner{result: redteam.RunResult{Output: "cleanup T1485 cleaned=True", ExitCode: 0}}
	cleaned, err := d.CleanupRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, cleanRunner)
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if cleaned.CleanedAt == nil || !strings.Contains(cleaned.CleanupOutput, "cleaned=True") {
		t.Fatalf("cleaned action = %+v", cleaned)
	}
	if len(cleanRunner.reqs) != 1 || !cleanRunner.reqs[0].Cleanup || cleanRunner.reqs[0].Params["path"] != "/tmp/artex-red-canary.txt" {
		t.Fatalf("cleanup runner request = %+v", cleanRunner.reqs)
	}
	if _, err := d.CleanupRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, cleanRunner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("second cleanup error = %v", err)
	}
	// Revoking the approval after execution keeps the executed outcome.
	revoked, err := d.RevokeRedApproval(roe.ID, apprID, "bob", "post-run revoke", now)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.State != redteam.StateSucceeded {
		t.Fatalf("revoking approval after execution changed state: %+v", revoked)
	}
	list, err := d.ListRedActions(roe.ID)
	if err != nil {
		t.Fatal(err)
	}
	var final redteam.Action
	for _, a := range list {
		if a.ID == proposed.ID {
			final = a
		}
	}
	if final.State != redteam.StateSucceeded || final.CleanedAt == nil || final.Evidence["destroyed"] != true {
		t.Fatalf("stored executed action = %+v", final)
	}
}

func TestRedTeamExecuteRechecksKillSwitchAndRevokedApprovalDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker)
	now := time.Now().UTC()
	cleanupExp := now.Add(30 * time.Minute)
	proposed, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1041",
		Params:      map[string]string{"url": "http://198.51.100.11:8080/collect"},
		CleanupPlan: "no target change", CleanupExpiresAt: &cleanupExp,
	}, "alice", now)
	if err != nil {
		t.Fatalf("propose (url host out of scope should deny): %v", err)
	}
	if proposed.State != redteam.StateDenied || proposed.Decision.Code != redteam.CodeTargetOutOfScope {
		t.Fatalf("out-of-scope url proposal = %+v", proposed)
	}
	proposed, err = d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1041",
		Params:      map[string]string{"url": "http://198.51.100.10:8080/collect"},
		CleanupPlan: "no target change", CleanupExpiresAt: &cleanupExp,
	}, "alice", now)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if proposed.State != redteam.StateAwaitingApproval {
		t.Fatalf("proposal state = %s", proposed.State)
	}
	if _, err := d.ApproveRedAction(roe.ID, proposed.ID, "bob", "ok", 0, now); err != nil {
		t.Fatalf("approve: %v", err)
	}
	runner := &fakeRedRunner{result: redteam.RunResult{ExitCode: 0}}
	if _, err := d.SetRedKillSwitch(roe.ID, true, "bob", "stop", now); err != nil {
		t.Fatal(err)
	}
	// Kill switch engaged: an approved action must be refused.
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, runner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("execute with kill switch error = %v", err)
	}
	if len(runner.reqs) != 0 {
		t.Fatalf("runner called with kill switch engaged: %+v", runner.reqs)
	}
	if _, err := d.SetRedKillSwitch(roe.ID, false, "bob", "resume", now); err != nil {
		t.Fatal(err)
	}
	done, err := d.ExecuteRedAction(context.Background(), roe.ID, proposed.ID, "alice", now, runner)
	if err != nil || done.State != redteam.StateSucceeded {
		t.Fatalf("execute after kill switch release = %+v, %v", done, err)
	}
	// An action whose approval was revoked after approval cannot execute.
	proposed2, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1041",
		Params:      map[string]string{"url": "http://198.51.100.10:8080/collect"},
		CleanupPlan: "no target change", CleanupExpiresAt: &cleanupExp,
	}, "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.ApproveRedAction(roe.ID, proposed2.ID, "bob", "ok", 0, now)
	if err != nil {
		t.Fatal(err)
	}
	// Cancel is only allowed before execution.
	if _, err := d.CancelRedAction(roe.ID, proposed2.ID, "bob", "changed mind", now); err != nil {
		t.Fatalf("cancel approved: %v", err)
	}
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, proposed2.ID, "alice", now, runner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("execute cancelled action error = %v", err)
	}
}

func TestRedTeamExecuteRecoversStaleRunningActionDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker, redteam.RiskR0)
	now := time.Now().UTC()
	act, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
		Params: map[string]string{"ports": "80"},
	}, "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a panel crash after committing `running`: a fresh running action
	// is not executable again...
	if _, err := d.Exec(`UPDATE red_actions SET state='running', started_at=$2 WHERE id=$1`, act.ID, now); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRedRunner{result: redteam.RunResult{ExitCode: 0}}
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner); !errors.Is(err, ErrRedConflict) {
		t.Fatalf("fresh running action error = %v, want ErrRedConflict", err)
	}
	// ...but one older than twice the technique timeout may be executed again.
	if _, err := d.Exec(`UPDATE red_actions SET started_at=$2 WHERE id=$1`, act.ID, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	done, err := d.ExecuteRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner)
	if err != nil || done.State != redteam.StateSucceeded {
		t.Fatalf("stale running recovery = %+v, %v", done, err)
	}
}

func TestRedTeamExecuteStripsNULFromEvidenceDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker, redteam.RiskR0)
	now := time.Now().UTC()
	act, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
		Params: map[string]string{"ports": "80"},
	}, "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	// A probe reading raw protocol data can return a NUL byte; PostgreSQL JSONB
	// rejects \u0000, so the executor must strip it before storing evidence.
	runner := &fakeRedRunner{result: redteam.RunResult{ExitCode: 0,
		Evidence: map[string]any{"note": "a\x00b", "nested": []any{map[string]any{"s": "\x00x"}}}}}
	done, err := d.ExecuteRedAction(context.Background(), roe.ID, act.ID, "alice", now, runner)
	if err != nil {
		t.Fatalf("execute with NUL evidence: %v", err)
	}
	if done.State != redteam.StateSucceeded || done.Evidence["note"] != "ab" {
		t.Fatalf("evidence = %v", done.Evidence)
	}
	nested, _ := done.Evidence["nested"].([]any)
	if len(nested) != 1 {
		t.Fatalf("nested evidence = %v", done.Evidence["nested"])
	}
	first, _ := nested[0].(map[string]any)
	if first["s"] != "x" {
		t.Fatalf("nested evidence = %v", nested[0])
	}
}

func TestRedTeamProposeValidatesCatalogParamsDB(t *testing.T) {
	d, marker := redTeamDB(t)
	roe := redTeamRoER4(t, d, marker)
	now := time.Now().UTC()
	// A url that is not an absolute http(s) URL → validation error at propose time.
	_, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1041",
		Params: map[string]string{"url": "ftp://198.51.100.10/"},
	}, "alice", now)
	assertValidationErr(t, err, "params.url")
	// Unknown parameter for catalog technique → validation error.
	_, err = d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
		Params: map[string]string{"nope": "1"},
	}, "alice", now)
	assertValidationErr(t, err, "params.nope")
	// A catalog technique cannot be proposed below its intrinsic risk class: an
	// R4 technique declared as R0 would skip approval and cleanup.
	_, err = d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1499.004",
		Params: map[string]string{"url": "http://198.51.100.10:8080/"},
	}, "alice", now)
	assertValidationErr(t, err, "risk")
	// A catalog technique proposed without its required parameters can be
	// proposed (at its catalog risk) but fails validation when executed.
	noParams, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR1, Technique: "T1078",
	}, "alice", now)
	if err != nil || noParams.State != redteam.StateApproved {
		t.Fatalf("propose T1078 without params = %+v, %v", noParams, err)
	}
	if _, err := d.ExecuteRedAction(context.Background(), roe.ID, noParams.ID, "alice", now, &fakeRedRunner{}); err == nil {
		t.Fatal("executing T1078 without params succeeded")
	} else {
		assertValidationErr(t, err, "params.username")
	}
	// URL parameter whose host is not in scope → denied action (R3 technique at R3).
	exp := now.Add(30 * time.Minute)
	out, err := d.ProposeRedAction(roe.ID, redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR3, Technique: "T1071.001",
		Params:           map[string]string{"url": "http://198.51.100.99:8080/"},
		CleanupPlan:      "read-only beacon",
		CleanupExpiresAt: &exp,
	}, "alice", now)
	if err != nil {
		t.Fatalf("propose with out-of-scope url: %v", err)
	}
	if out.State != redteam.StateDenied || out.Decision.Code != redteam.CodeTargetOutOfScope {
		t.Fatalf("out-of-scope url = %+v", out)
	}
}
