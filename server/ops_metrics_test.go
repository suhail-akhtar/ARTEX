package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// Author: Suhail Akhtar — ops: the metrics route exists, needs a session, and
// reports runtime numbers; pprof routes exist only with ARTEX_PPROF=1.
func TestAdminMetricsRouteRequiresSession(t *testing.T) {
	t.Setenv(pprofEnv, "")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	if got := mux.perms["GET /api/admin/metrics"]; got != perm.Authenticated {
		t.Fatalf("metrics permission = %v, want authenticated", got)
	}
	for pattern := range mux.perms {
		if strings.Contains(pattern, "/api/admin/pprof") {
			t.Fatalf("pprof route %q registered without %s=1", pattern, pprofEnv)
		}
	}
	// The real chain (requireAuth → requirePerm) turns an anonymous caller away.
	h := s.requireAuth(s.requirePerm(mux))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous /api/admin/metrics = %d, want 401", rec.Code)
	}
}

func TestAdminMetricsBody(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.adminMetrics(rec, httptest.NewRequest("GET", "/api/admin/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if g, _ := got["goroutines"].(float64); g < 1 {
		t.Fatalf("goroutines = %v", got["goroutines"])
	}
	for _, k := range []string{"uptime_seconds", "num_cpu", "gomaxprocs", "memory", "pprof_enabled"} {
		if _, ok := got[k]; !ok {
			t.Errorf("metrics lacks %q: %v", k, got)
		}
	}
	if _, ok := got["db_pool"]; ok {
		t.Error("db_pool reported without a database")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("metrics must not be cacheable")
	}
}

func TestDBPoolMetricsKeys(t *testing.T) {
	got := dbPoolMetrics(sql.DBStats{MaxOpenConnections: 10, InUse: 2, WaitCount: 3, WaitDuration: 1500 * time.Millisecond})
	if got["max_open_connections"] != 10 || got["in_use"] != 2 || got["wait_count"] != int64(3) || got["wait_duration_ms"] != int64(1500) {
		t.Fatalf("dbPoolMetrics = %v", got)
	}
}

func TestPprofRoutesGatedByEnv(t *testing.T) {
	t.Setenv(pprofEnv, "1")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	for _, pattern := range []string{"GET /api/admin/pprof/", "GET /api/admin/pprof/profile", "GET /api/admin/pprof/{name}"} {
		if got := mux.perms[pattern]; got != perm.Authenticated {
			t.Fatalf("%s permission = %v, want authenticated", pattern, got)
		}
	}
	// Anonymous callers are refused even with pprof on.
	h := s.requireAuth(s.requirePerm(mux))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/pprof/heap", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous pprof = %d, want 401", rec.Code)
	}

	// Past authentication the handlers work (served from the mux directly).
	for _, tc := range []struct {
		path string
		code int
		body string
	}{
		{"/api/admin/pprof/", 200, "goroutine"},
		{"/api/admin/pprof/goroutine?debug=1", 200, "goroutine profile"},
		{"/api/admin/pprof/nope", 404, "unknown profile"},
		{"/api/admin/pprof/heap?debug=9", 400, "debug must be"},
		{"/api/admin/pprof/profile?seconds=999", 400, "seconds must be"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", tc.path, nil))
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%s = %d %q, want %d containing %q", tc.path, rec.Code, rec.Body.String(), tc.code, tc.body)
		}
	}
}

func TestPprofCPUProfileShort(t *testing.T) {
	t.Setenv(pprofEnv, "1")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.pprofCPU(rec, httptest.NewRequest("GET", "/api/admin/pprof/profile?seconds=1", nil))
	if rec.Code != 200 || rec.Body.Len() == 0 {
		t.Fatalf("cpu profile = %d with %d bytes", rec.Code, rec.Body.Len())
	}
}
