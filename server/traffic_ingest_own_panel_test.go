package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// The extension captures everything its tab sends. Requests to the ARTEX panel
// itself, and any request carrying an ARTEX session token, are not stored as
// target traffic.
func TestIngestSkipsOwnPanelRequests(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"exchanges": []map[string]any{
		// httptest requests reach the panel as example.com.
		{"method": "GET", "url": "http://example.com/api/llm/profiles", "status": 200, "requestHeaders": map[string]string{"Accept": "application/json"}},
		{"method": "GET", "url": "http://127.0.0.1:8787/api/tasks", "status": 200, "requestHeaders": map[string]string{"authorization": "Bearer " + token}},
		{"method": "GET", "url": "https://target.example.test/login", "status": 200, "requestHeaders": map[string]string{"Authorization": "Bearer target-app-token"}},
	}})
	w := request("POST", "/api/traffic/ingest", string(body))
	if w.Code != 200 {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	var out struct{ Ingested, Failed, Skipped int }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Ingested != 1 || out.Skipped != 2 {
		t.Fatalf("ingest result = %+v, want 1 ingested (the target) and 2 skipped", out)
	}
	var stored int
	if err := s.m.traffic.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ?`, "%"+token+"%").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 || strings.Contains(w.Body.String(), token) {
		t.Fatalf("the ARTEX session token was stored in captured traffic (%d rows)", stored)
	}
}
