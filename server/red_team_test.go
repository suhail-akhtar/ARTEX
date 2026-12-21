package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: HTTP tests for the opt-in ARTEX Red
// control plane (module gate, RoE lifecycle, policy, approvals, kill switch,
// audit).

type redTeamHTTPFixture struct {
	t     *testing.T
	d     *db.DB
	h     http.Handler
	token string
}

func newRedTeamHTTPFixture(t *testing.T) *redTeamHTTPFixture {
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
	s := &Server{m: m, jwtKey: []byte("red-team-api-test-signing-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &redTeamHTTPFixture{t: t, d: d, h: s.Handler(), token: token}
}

func (f *redTeamHTTPFixture) do(method, path string, body any, auth bool) *httptest.ResponseRecorder {
	f.t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			f.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f *redTeamHTTPFixture) cleanupRoE(namePrefix string) {
	f.t.Helper()
	f.t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM red_roe WHERE name LIKE $1`, namePrefix+"%")
	})
}

func decodeRoE(t *testing.T, rec *httptest.ResponseRecorder) redteam.RoE {
	t.Helper()
	var r redteam.RoE
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("decode RoE from %q: %v", rec.Body.String(), err)
	}
	return r
}

func decodeAction(t *testing.T, rec *httptest.ResponseRecorder) redteam.Action {
	t.Helper()
	var a redteam.Action
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("decode action from %q: %v", rec.Body.String(), err)
	}
	return a
}

func TestRedTeamModuleDisabledByDefaultHTTP(t *testing.T) {
	f := newRedTeamHTTPFixture(t)
	t.Setenv("ARTEX_RED_TEAM", "")

	// Status is authenticated and reports disabled.
	if rec := f.do("GET", "/api/red/status", nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rec.Code)
	}
	rec := f.do("GET", "/api/red/status", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["module"] != redteam.ModuleName || status["enabled"] != false || status["mode"] != "off" {
		t.Fatalf("status body = %v", status)
	}

	// Every functional route is unavailable while the module is off.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/red/roe"},
		{"POST", "/api/red/roe"},
		{"GET", "/api/red/roe/1"},
		{"POST", "/api/red/roe/1/activate"},
		{"POST", "/api/red/roe/1/revoke"},
		{"POST", "/api/red/roe/1/kill-switch"},
		{"GET", "/api/red/roe/1/actions"},
		{"POST", "/api/red/roe/1/actions"},
		{"POST", "/api/red/roe/1/actions/1/approve"},
		{"GET", "/api/red/roe/1/audit"},
	} {
		rec := f.do(tc.method, tc.path, map[string]any{}, true)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s while disabled = %d %s, want 404", tc.method, tc.path, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "disabled") {
			t.Errorf("%s %s body does not name the disabled module: %s", tc.method, tc.path, rec.Body)
		}
	}

	// An invalid env value is reported on status and fails closed on routes.
	t.Setenv("ARTEX_RED_TEAM", "maybe")
	rec = f.do("GET", "/api/red/status", nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ARTEX_RED_TEAM must be off or on") {
		t.Fatalf("invalid env status = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/red/roe", nil, true); rec.Code != http.StatusInternalServerError {
		t.Fatalf("invalid env list = %d %s, want 500", rec.Code, rec.Body)
	}
}

func TestRedTeamAPILifecycleHTTP(t *testing.T) {
	f := newRedTeamHTTPFixture(t)
	t.Setenv("ARTEX_RED_TEAM", "on")

	suffix := fmt.Sprintf("redAPI-%d", time.Now().UnixNano())
	marker := suffix + " "
	f.cleanupRoE(marker)

	// Validation errors are 400 and nothing is stored.
	badBodies := []struct {
		name string
		body any
	}{
		{"malformed JSON", "{"},
		{"unknown risk", redteam.RoE{
			Name: marker + "bad-risk", AuthorizationRef: "ROE-1", Targets: []redteam.Target{{Kind: "ip", Value: "198.51.100.10"}},
			AllowedRisks: []redteam.RiskClass{redteam.RiskR0, "R9"}, Autonomy: redteam.AutonomyGated,
		}},
		{"wildcard target", redteam.RoE{
			Name: marker + "bad-wild", AuthorizationRef: "ROE-1", Targets: []redteam.Target{{Kind: "domain", Value: "*.lab.example.test"}},
			AllowedRisks: []redteam.RiskClass{redteam.RiskR0}, Autonomy: redteam.AutonomyGated,
		}},
		{"missing auth ref", redteam.RoE{
			Name: marker + "bad-auth", Targets: []redteam.Target{{Kind: "ip", Value: "198.51.100.10"}},
			AllowedRisks: []redteam.RiskClass{redteam.RiskR0}, Autonomy: redteam.AutonomyGated,
		}},
	}
	for _, tc := range badBodies {
		if rec := f.do("POST", "/api/red/roe", tc.body, true); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: POST roe = %d %s, want 400", tc.name, rec.Code, rec.Body)
		}
	}
	var badRows int
	if err := f.d.QueryRow(`SELECT count(*) FROM red_roe WHERE name LIKE $1`, marker+"bad-%").Scan(&badRows); err != nil {
		t.Fatal(err)
	}
	if badRows != 0 {
		t.Fatalf("invalid RoE bodies stored %d rows", badRows)
	}

	start := time.Now().UTC().Add(-time.Hour)
	end := time.Now().UTC().Add(2 * time.Hour)
	draft := redteam.RoE{
		Name:             marker + "api RoE",
		AuthorizationRef: "ROE-API-1",
		Lab:              true,
		Targets: []redteam.Target{
			{Kind: "domain", Value: "lab.example.test"},
			{Kind: "ip", Value: "198.51.100.10"},
		},
		Exclusions:   []redteam.Target{{Kind: "domain", Value: "skip.lab.example.test"}},
		AllowedRisks: []redteam.RiskClass{redteam.RiskR0, redteam.RiskR1, redteam.RiskR2, redteam.RiskR3},
		Autonomy:     redteam.AutonomyGated,
		WindowStart:  &start,
		WindowEnd:    &end,
		MaxHosts:     8,
		MaxHops:      2,
	}
	rec := f.do("POST", "/api/red/roe", draft, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("create RoE = %d %s", rec.Code, rec.Body)
	}
	roe := decodeRoE(t, rec)
	if roe.ID <= 0 || roe.Status != redteam.StatusDraft || roe.Name != marker+"api RoE" {
		t.Fatalf("created RoE = %+v", roe)
	}

	// List and get.
	rec = f.do("GET", "/api/red/roe", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Items []redteam.RoE `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range list.Items {
		if item.ID == roe.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("created RoE not in list response")
	}
	rec = f.do("GET", fmt.Sprintf("/api/red/roe/%d", roe.ID), nil, true)
	if rec.Code != http.StatusOK || decodeRoE(t, rec).ID != roe.ID {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/red/roe/999999999", http.StatusNotFound},
		{"/api/red/roe/not-a-number", http.StatusBadRequest},
	} {
		if rec := f.do("GET", tc.path, nil, true); rec.Code != tc.code {
			t.Errorf("GET %s = %d %s, want %d", tc.path, rec.Code, rec.Body, tc.code)
		}
	}

	// Activation records the authenticated operator.
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/activate", roe.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate = %d %s", rec.Code, rec.Body)
	}
	active := decodeRoE(t, rec)
	if active.Status != redteam.StatusActive || active.AcknowledgedBy != artexUsername {
		t.Fatalf("activated = %+v", active)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/activate", roe.ID), nil, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("re-activate = %d %s, want 400", rec.Code, rec.Body)
	}

	// Action proposal validation.
	actionPath := fmt.Sprintf("/api/red/roe/%d/actions", roe.ID)
	badActions := []struct {
		name string
		body any
	}{
		{"bad target", redteam.ActionRequest{Target: "https://lab.example.test", Risk: redteam.RiskR0, Technique: "T1046"}},
		{"bad risk", map[string]any{"target": "198.51.100.10", "risk": "R9", "technique": "T1046"}},
		{"bad technique", redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "nuclei"}},
		{"negative hop", redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046", Hop: -1}},
		{"malformed JSON", "{"},
	}
	for _, tc := range badActions {
		if rec := f.do("POST", actionPath, tc.body, true); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: propose = %d %s, want 400", tc.name, rec.Code, rec.Body)
		}
	}

	// R0 is allowed within scope.
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("propose R0 = %d %s", rec.Code, rec.Body)
	}
	r0 := decodeAction(t, rec)
	if r0.State != redteam.StateApproved || r0.Decision.Code != redteam.CodeAllowedLowRisk {
		t.Fatalf("R0 action = %+v", r0)
	}

	// R2 awaits approval; approving it records the operator and a bounded TTL.
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "dc01.lab.example.test", Risk: redteam.RiskR2, Technique: "T1078"}, true)
	r2 := decodeAction(t, rec)
	if rec.Code != http.StatusOK || r2.State != redteam.StateAwaitingApproval {
		t.Fatalf("propose R2 = %d %+v", rec.Code, r2)
	}
	approvePath := fmt.Sprintf("/api/red/roe/%d/actions/%d/approve", roe.ID, r2.ID)
	if rec := f.do("POST", approvePath, map[string]any{"reason": "ok", "ttl_seconds": 90001}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("approve ttl too long = %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := f.do("POST", approvePath, map[string]any{"reason": " ", "ttl_seconds": 60}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("approve empty reason = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = f.do("POST", approvePath, map[string]any{"reason": "change window", "ttl_seconds": 600}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve R2 = %d %s", rec.Code, rec.Body)
	}
	approved := decodeAction(t, rec)
	if approved.State != redteam.StateApproved || approved.Decision.Code != redteam.CodeApproved || approved.ApprovalID == nil {
		t.Fatalf("approved R2 = %+v", approved)
	}
	if rec := f.do("POST", approvePath, map[string]any{"reason": "again", "ttl_seconds": 60}, true); rec.Code != http.StatusConflict {
		t.Fatalf("double approve = %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/999999999/approve", roe.ID), map[string]any{"reason": "missing", "ttl_seconds": 60}, true); rec.Code != http.StatusNotFound {
		t.Fatalf("approve missing action = %d %s, want 404", rec.Code, rec.Body)
	}

	// R3 needs cleanup and approval; missing cleanup is denied.
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "app.lab.example.test", Risk: redteam.RiskR3, Technique: "T1053.003"}, true)
	if a := decodeAction(t, rec); rec.Code != http.StatusOK || a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeCleanupRequired {
		t.Fatalf("R3 without cleanup = %d %+v", rec.Code, a)
	}
	cleanup := time.Now().UTC().Add(30 * time.Minute)
	rec = f.do("POST", actionPath, redteam.ActionRequest{
		Target: "app.lab.example.test", Risk: redteam.RiskR3, Technique: "T1053.003",
		CleanupPlan: "remove test task", CleanupExpiresAt: &cleanup,
	}, true)
	r3 := decodeAction(t, rec)
	if rec.Code != http.StatusOK || r3.State != redteam.StateAwaitingApproval {
		t.Fatalf("R3 with cleanup = %d %+v", rec.Code, r3)
	}
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/approve", roe.ID, r3.ID), map[string]any{"reason": "lab test", "ttl_seconds": 600}, true)
	if rec.Code != http.StatusOK || decodeAction(t, rec).State != redteam.StateApproved {
		t.Fatalf("approve R3 = %d %s", rec.Code, rec.Body)
	}

	// Policy refusals come back as stored deny decisions.
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.55", Risk: redteam.RiskR0, Technique: "T1046"}, true)
	if a := decodeAction(t, rec); a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeTargetOutOfScope {
		t.Fatalf("out of scope = %+v", a)
	}
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR4, Technique: "T1486"}, true)
	if a := decodeAction(t, rec); a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeRiskNotAllowed {
		t.Fatalf("R4 = %+v", a)
	}
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046", Hop: 3}, true)
	if a := decodeAction(t, rec); a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeHopLimit {
		t.Fatalf("hop = %+v", a)
	}

	// Kill switch: engage needs a reason, blocks actions, release re-allows.
	killPath := fmt.Sprintf("/api/red/roe/%d/kill-switch", roe.ID)
	if rec := f.do("POST", killPath, map[string]any{"engaged": true, "reason": ""}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("kill switch without reason = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = f.do("POST", killPath, map[string]any{"engaged": true, "reason": "stop the lab"}, true)
	if rec.Code != http.StatusOK || !decodeRoE(t, rec).KillSwitch {
		t.Fatalf("engage kill switch = %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"}, true)
	if a := decodeAction(t, rec); a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeKillSwitch {
		t.Fatalf("killed proposal = %+v", a)
	}
	rec = f.do("POST", killPath, map[string]any{"engaged": false, "reason": "lab reset"}, true)
	if rec.Code != http.StatusOK || decodeRoE(t, rec).KillSwitch {
		t.Fatalf("release kill switch = %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"}, true)
	if a := decodeAction(t, rec); rec.Code != http.StatusOK || a.State != redteam.StateApproved {
		t.Fatalf("proposal after kill switch release = %d %+v", rec.Code, a)
	}

	// List actions and audit.
	rec = f.do("GET", actionPath, nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list actions = %d %s", rec.Code, rec.Body)
	}
	var actions struct {
		Items []redteam.Action `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &actions); err != nil {
		t.Fatal(err)
	}
	if len(actions.Items) != 9 {
		t.Fatalf("actions = %d, want 9", len(actions.Items))
	}
	auditPath := fmt.Sprintf("/api/red/roe/%d/audit", roe.ID)
	rec = f.do("GET", auditPath, nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d %s", rec.Code, rec.Body)
	}
	var audit struct {
		Items []redteam.AuditEntry `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range audit.Items {
		kinds[e.Kind]++
	}
	for _, want := range []string{"roe.created", "roe.activated", "action.proposed", "action.approved", "kill_switch.engaged", "kill_switch.released"} {
		if kinds[want] == 0 {
			t.Errorf("audit missing %s (have %v)", want, kinds)
		}
	}
	rec = f.do("GET", auditPath+"?limit=1", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("limited audit = %d %s", rec.Code, rec.Body)
	}
	audit.Items = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil || len(audit.Items) != 1 {
		t.Fatalf("limited audit items = %d, %v", len(audit.Items), err)
	}

	// Revocation blocks all further actions.
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/revoke", roe.ID), map[string]any{"reason": ""}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("revoke without reason = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = f.do("POST", fmt.Sprintf("/api/red/roe/%d/revoke", roe.ID), map[string]any{"reason": "engagement complete"}, true)
	if rec.Code != http.StatusOK || decodeRoE(t, rec).Status != redteam.StatusRevoked {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", actionPath, redteam.ActionRequest{Target: "198.51.100.10", Risk: redteam.RiskR0, Technique: "T1046"}, true)
	if a := decodeAction(t, rec); a.State != redteam.StateDenied || a.Decision.Code != redteam.CodeRoeInactive {
		t.Fatalf("revoked proposal = %+v", a)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/revoke", roe.ID), map[string]any{"reason": "again"}, true); rec.Code != http.StatusConflict {
		t.Fatalf("second revoke = %d %s, want 409", rec.Code, rec.Body)
	}
	// The audit endpoint still works after revocation.
	if rec := f.do("GET", auditPath, nil, true); rec.Code != http.StatusOK {
		t.Fatalf("audit after revoke = %d %s", rec.Code, rec.Body)
	}
}

func TestRedTeamCancelAndRevokeApprovalHTTP(t *testing.T) {
	f := newRedTeamHTTPFixture(t)
	t.Setenv("ARTEX_RED_TEAM", "on")
	marker := fmt.Sprintf("redAPI-cancel-%d ", time.Now().UnixNano())
	f.cleanupRoE(marker)

	start := time.Now().UTC().Add(-time.Hour)
	end := time.Now().UTC().Add(2 * time.Hour)
	draft := redteam.RoE{
		Name: marker + "RoE", AuthorizationRef: "ROE-CANCEL-1", Lab: true,
		Targets:      []redteam.Target{{Kind: "domain", Value: "lab.example.test"}},
		AllowedRisks: []redteam.RiskClass{redteam.RiskR0, redteam.RiskR1, redteam.RiskR2},
		Autonomy:     redteam.AutonomyGated, WindowStart: &start, WindowEnd: &end, MaxHosts: 8, MaxHops: 2,
	}
	rec := f.do("POST", "/api/red/roe", draft, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	roe := decodeRoE(t, rec)
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/activate", roe.ID), nil, true); rec.Code != http.StatusOK {
		t.Fatalf("activate = %d %s", rec.Code, rec.Body)
	}
	actionPath := fmt.Sprintf("/api/red/roe/%d/actions", roe.ID)
	propose := func(risk redteam.RiskClass, target string) redteam.Action {
		t.Helper()
		rec := f.do("POST", actionPath, redteam.ActionRequest{Target: target, Risk: risk, Technique: "T1078"}, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("propose = %d %s", rec.Code, rec.Body)
		}
		return decodeAction(t, rec)
	}

	// Cancel an awaiting action.
	a := propose(redteam.RiskR2, "dc01.lab.example.test")
	if a.State != redteam.StateAwaitingApproval {
		t.Fatalf("action = %+v", a)
	}
	cancelPath := fmt.Sprintf("/api/red/roe/%d/actions/%d/cancel", roe.ID, a.ID)
	if rec := f.do("POST", cancelPath, map[string]any{"reason": ""}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("cancel without reason = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = f.do("POST", cancelPath, map[string]any{"reason": "operator stop"}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body)
	}
	canceled := decodeAction(t, rec)
	if canceled.State != redteam.StateDenied || canceled.Decision.Code != redteam.CodeActionCancelled || !strings.Contains(canceled.Decision.Reason, "cancelled by "+artexUsername+": operator stop") {
		t.Fatalf("cancelled = %+v", canceled)
	}
	if rec := f.do("POST", cancelPath, map[string]any{"reason": "again"}, true); rec.Code != http.StatusConflict {
		t.Fatalf("second cancel = %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/999999999/cancel", roe.ID), map[string]any{"reason": "missing"}, true); rec.Code != http.StatusNotFound {
		t.Fatalf("cancel missing = %d %s, want 404", rec.Code, rec.Body)
	}

	// Approve, then revoke the approval through the approvals endpoint.
	a2 := propose(redteam.RiskR2, "dc01.lab.example.test")
	approvePath := fmt.Sprintf("/api/red/roe/%d/actions/%d/approve", roe.ID, a2.ID)
	rec = f.do("POST", approvePath, map[string]any{"reason": "change window", "ttl_seconds": 600}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	approved := decodeAction(t, rec)
	if approved.State != redteam.StateApproved || approved.ApprovalID == nil {
		t.Fatalf("approved = %+v", approved)
	}
	revokePath := fmt.Sprintf("/api/red/roe/%d/approvals/%d/revoke", roe.ID, *approved.ApprovalID)
	if rec := f.do("POST", revokePath, map[string]any{"reason": " "}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("revoke approval without reason = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = f.do("POST", revokePath, map[string]any{"reason": "scope changed"}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke approval = %d %s", rec.Code, rec.Body)
	}
	revoked := decodeAction(t, rec)
	if revoked.State != redteam.StateDenied || revoked.Decision.Code != redteam.CodeApprovalRevoked || !strings.Contains(revoked.Decision.Reason, "approval revoked by "+artexUsername+": scope changed") {
		t.Fatalf("revoked approval action = %+v", revoked)
	}
	if rec := f.do("POST", revokePath, map[string]any{"reason": "again"}, true); rec.Code != http.StatusConflict {
		t.Fatalf("second revoke = %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/approvals/999999999/revoke", roe.ID), map[string]any{"reason": "missing"}, true); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke missing approval = %d %s, want 404", rec.Code, rec.Body)
	}

	// A directly allowed R1 action (T1078's catalog class) can be cancelled; audit contains both new kinds.
	a3 := propose(redteam.RiskR1, "dc01.lab.example.test")
	if rec := f.do("POST", fmt.Sprintf("/api/red/roe/%d/actions/%d/cancel", roe.ID, a3.ID), map[string]any{"reason": "no longer needed"}, true); rec.Code != http.StatusOK {
		t.Fatalf("cancel R1 = %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", fmt.Sprintf("/api/red/roe/%d/audit", roe.ID), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d %s", rec.Code, rec.Body)
	}
	var audit struct {
		Items []redteam.AuditEntry `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range audit.Items {
		kinds[e.Kind]++
	}
	if kinds["action.cancelled"] != 2 || kinds["approval.revoked"] != 1 {
		t.Fatalf("audit counts = %v, want action.cancelled=2 approval.revoked=1", kinds)
	}
}
