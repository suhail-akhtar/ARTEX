package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: HTTP tests for the Red execution API
// (technique catalog, execute, cleanup) with an injected runner.

type httpFakeRunner struct {
	reqs   []redteam.RunRequest
	result redteam.RunResult
	err    error
}

func (f *httpFakeRunner) Run(_ context.Context, req redteam.RunRequest) (redteam.RunResult, error) {
	f.reqs = append(f.reqs, req)
	return f.result, f.err
}

func newRedExecuteFixture(t *testing.T, runner redteam.Runner) *redTeamHTTPFixture {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("red-team-exec-api-test-signing-key"), redRunner: runner}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &redTeamHTTPFixture{t: t, d: d, h: s.Handler(), token: token}
}

func TestRedTeamTechniquesCatalogHTTP(t *testing.T) {
	f := newRedExecuteFixture(t, &httpFakeRunner{})
	t.Setenv("ARTEX_RED_TEAM", "on")
	if rec := f.do("GET", "/api/red/techniques", nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated techniques = %d, want 401", rec.Code)
	}
	rec := f.do("GET", "/api/red/techniques", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("techniques = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Items []redteam.Technique `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode techniques: %v", err)
	}
	if len(body.Items) < 16 {
		t.Fatalf("catalog has %d techniques, want at least 16", len(body.Items))
	}
	found := map[string]redteam.Technique{}
	for _, tech := range body.Items {
		found[tech.ID] = tech
	}
	if tech, ok := found["T1499.004"]; !ok || tech.Risk != redteam.RiskR4 || tech.TacticName != "Impact" {
		t.Fatalf("T1499.004 entry = %+v (ok=%v)", tech, ok)
	}
}

func TestRedTeamExecuteAndCleanupHTTP(t *testing.T) {
	runner := &httpFakeRunner{result: redteam.RunResult{
		Output: "T1046 target=198.51.100.10 open=1 443", Evidence: map[string]any{"open_ports": []any{float64(443)}},
		ExitCode: 0, Duration: 5 * time.Millisecond,
	}}
	f := newRedExecuteFixture(t, runner)
	t.Setenv("ARTEX_RED_TEAM", "on")
	suffix := fmt.Sprintf("redExec-%d", time.Now().UnixNano())
	marker := suffix + " "
	f.cleanupRoE(marker)

	start := time.Now().UTC().Add(-time.Hour)
	end := time.Now().UTC().Add(2 * time.Hour)
	draft := redteam.RoE{
		Name: marker + "exec RoE", AuthorizationRef: "ROE-EXEC", Lab: true,
		Targets:      []redteam.Target{{Kind: "ip", Value: "198.51.100.10"}},
		AllowedRisks: []redteam.RiskClass{redteam.RiskR0, redteam.RiskR4},
		Autonomy:     redteam.AutonomyGated, WindowStart: &start, WindowEnd: &end, MaxHosts: 8, MaxHops: 2,
	}
	rec := f.do("POST", "/api/red/roe", draft, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("create RoE = %d %s", rec.Code, rec.Body)
	}
	roe := decodeRoE(t, rec)
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/activate", roe.ID), map[string]any{"actor": "alice", "acknowledge": true}, true); rec.Code != http.StatusOK {
		t.Fatalf("activate = %d %s", rec.Code, rec.Body)
	}

	// Propose an R0 action with catalog params and execute it.
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046",
		Params: map[string]string{"ports": "80,443"},
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("propose T1046 = %d %s", rec.Code, rec.Body)
	}
	act := decodeAction(t, rec)
	if act.State != redteam.StateApproved || act.Params["ports"] != "80,443" {
		t.Fatalf("proposed = %+v", act)
	}
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, act.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute T1046 = %d %s", rec.Code, rec.Body)
	}
	done := decodeAction(t, rec)
	if done.State != redteam.StateSucceeded || done.ExitCode == nil || *done.ExitCode != 0 || done.StartedAt == nil || done.FinishedAt == nil {
		t.Fatalf("executed = %+v", done)
	}
	if ports, _ := done.Evidence["open_ports"].([]any); len(ports) != 1 || ports[0] != float64(443) {
		t.Fatalf("evidence = %v", done.Evidence)
	}
	if len(runner.reqs) != 1 || runner.reqs[0].Technique != "T1046" || runner.reqs[0].Cleanup {
		t.Fatalf("runner request = %+v", runner.reqs)
	}
	// Second execute is a conflict.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, act.ID), nil, true); rec.Code != http.StatusConflict {
		t.Fatalf("second execute = %d %s, want 409", rec.Code, rec.Body)
	}
	// T1046 has no cleanup script → 400.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/cleanup", roe.ID, act.ID), nil, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("cleanup T1046 = %d %s, want 400", rec.Code, rec.Body)
	}

	// R4 impact action: propose, approve, execute, cleanup.
	exp := time.Now().UTC().Add(30 * time.Minute)
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1485",
		Params:      map[string]string{"username": "op", "password": "pw", "path": "/tmp/artex-red-canary.txt"},
		CleanupPlan: "remove the canary file", CleanupExpiresAt: &exp,
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("propose T1485 = %d %s", rec.Code, rec.Body)
	}
	r4 := decodeAction(t, rec)
	if r4.State != redteam.StateAwaitingApproval {
		t.Fatalf("R4 proposal = %+v", r4)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/approve", roe.ID, r4.ID), map[string]any{"operator": "bob", "reason": "approved impact", "ttl_seconds": 600}, true); rec.Code != http.StatusOK {
		t.Fatalf("approve T1485 = %d %s", rec.Code, rec.Body)
	}
	runner.result = redteam.RunResult{Output: "T1485 destroyed", Evidence: map[string]any{"destroyed": true}, ExitCode: 0}
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, r4.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute T1485 = %d %s", rec.Code, rec.Body)
	}
	if got := decodeAction(t, rec); got.State != redteam.StateSucceeded || got.Evidence["destroyed"] != true {
		t.Fatalf("R4 executed = %+v", got)
	}
	runner.result = redteam.RunResult{Output: "cleanup T1485 cleaned=True", ExitCode: 0}
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/cleanup", roe.ID, r4.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup T1485 = %d %s", rec.Code, rec.Body)
	}
	cleaned := decodeAction(t, rec)
	if cleaned.CleanedAt == nil {
		t.Fatalf("cleaned = %+v", cleaned)
	}
	// The cleanup request carried the cleanup flag and the stored params.
	last := runner.reqs[len(runner.reqs)-1]
	if !last.Cleanup || last.Params["path"] != "/tmp/artex-red-canary.txt" || last.Technique != "T1485" {
		t.Fatalf("cleanup runner request = %+v", last)
	}
	// Listing actions shows both executed actions.
	rec = f.do("GET", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list actions = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Items []redteam.Action `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	states := map[redteam.ActionState]int{}
	for _, a := range list.Items {
		states[a.State]++
	}
	if states[redteam.StateSucceeded] != 2 {
		t.Fatalf("action states = %v", states)
	}
	// Audit records the execution and cleanup events.
	rec = f.do("GET", fmt.Sprintf("/api/red/roe/%d/audit", roe.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d %s", rec.Code, rec.Body)
	}
	auditBody := rec.Body.String()
	for _, want := range []string{"action.executing", "action.succeeded", "action.cleaned"} {
		if !strings.Contains(auditBody, want) {
			t.Fatalf("audit missing %s: %s", want, auditBody)
		}
	}
}

func TestRedTeamExecuteHTTPErrors(t *testing.T) {
	f := newRedExecuteFixture(t, &httpFakeRunner{result: redteam.RunResult{ExitCode: 0}})
	t.Setenv("ARTEX_RED_TEAM", "on")
	suffix := fmt.Sprintf("redExecErr-%d", time.Now().UnixNano())
	marker := suffix + " "
	f.cleanupRoE(marker)

	start := time.Now().UTC().Add(-time.Hour)
	end := time.Now().UTC().Add(2 * time.Hour)
	rec := f.do("POST", "/api/red/roe", redteam.RoE{
		Name: marker + "err RoE", AuthorizationRef: "ROE-ERR", Lab: true,
		Targets:      []redteam.Target{{Kind: "ip", Value: "198.51.100.10"}},
		AllowedRisks: []redteam.RiskClass{redteam.RiskR0, redteam.RiskR1, redteam.RiskR4},
		Autonomy:     redteam.AutonomyGated, WindowStart: &start, WindowEnd: &end,
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("create RoE = %d %s", rec.Code, rec.Body)
	}
	roe := decodeRoE(t, rec)
	f.do("POST", fmt.Sprintf("/api/red/roe/%d/activate", roe.ID), map[string]any{"actor": "alice", "acknowledge": true}, true)

	// A technique outside the catalog is proposed but cannot be executed.
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1595",
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("propose non-catalog = %d %s", rec.Code, rec.Body)
	}
	manual := decodeAction(t, rec)
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, manual.ID), nil, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("execute non-catalog = %d %s, want 400", rec.Code, rec.Body)
	}
	// Unknown action → 404; bad action id → 400.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/999999999/execute", roe.ID), nil, true); rec.Code != http.StatusNotFound {
		t.Fatalf("execute unknown action = %d %s, want 404", rec.Code, rec.Body)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/abc/execute", roe.ID), nil, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("execute bad id = %d %s, want 400", rec.Code, rec.Body)
	}
	// A catalog technique cannot be proposed below its intrinsic risk class: the
	// R4 technique T1499.004 declared as R0 would skip approval and cleanup.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1499.004",
		Params: map[string]string{"url": "http://198.51.100.10:8080/"},
	}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("propose R4 technique as R0 = %d %s, want 400", rec.Code, rec.Body)
	}
	// A catalog technique missing its required parameters can be proposed at its
	// catalog risk, then fails validation at execution with 400.
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions", roe.ID), redteam.ActionRequest{
		Target: "198.51.100.10", Risk: redteam.RiskR1, Technique: "T1078",
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("propose T1078 = %d %s", rec.Code, rec.Body)
	}
	noParams := decodeAction(t, rec)
	if noParams.State != redteam.StateApproved {
		t.Fatalf("T1078 proposal = %+v", noParams)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, noParams.ID), nil, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("execute T1078 without params = %d %s, want 400", rec.Code, rec.Body)
	}
	// Unauthenticated execute is 401.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/execute", roe.ID, noParams.ID), nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated execute = %d, want 401", rec.Code)
	}
}
