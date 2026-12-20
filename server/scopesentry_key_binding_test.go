package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/mcphttp"
)

// The ScopeSentry key is stored for the URL it was saved with. Changing the URL
// without entering the key again must not send the stored key to the new URL.
func TestScopeSentryDatasourceKeepsKeyOnItsURL(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	if _, err := s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, scopeSentryMCPName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, scopeSentryMCPName) })

	const key = "ss-secret-key-123"
	var leaked atomic.Bool
	mcp := func(record bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if record && r.Header.Get("X-API-Key") == key {
				leaked.Store(true)
			}
			http.Error(w, "not an MCP server", http.StatusNotFound)
		}))
	}
	legit, other := mcp(false), mcp(true)
	defer legit.Close()
	defer other.Close()

	if w := request("POST", "/api/sync/scopesentry/datasource", `{"url":"`+legit.URL+`","api_key":"`+key+`"}`); w.Code != 200 {
		t.Fatalf("save with key: %d %s", w.Code, w.Body.String())
	}
	w := request("POST", "/api/sync/scopesentry/datasource", `{"url":"`+other.URL+`"}`)
	if leaked.Load() {
		t.Fatal("the stored ScopeSentry key was sent to the new URL")
	}
	if w.Code != 400 || !strings.Contains(w.Body.String(), "api_key") {
		t.Fatalf("URL change without a key: %d %s, want 400 asking for api_key", w.Code, w.Body.String())
	}
	// Entering the key again with the new URL is fine.
	if w := request("POST", "/api/sync/scopesentry/datasource", `{"url":"`+other.URL+`","api_key":"`+key+`"}`); w.Code != 200 {
		t.Fatalf("URL change with the key: %d %s", w.Code, w.Body.String())
	}
}
