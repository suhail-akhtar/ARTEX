package server

import (
	"database/sql"
	"net/http"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// Author: Suhail Akhtar — ops: observability endpoints. The product has one
// permission above Public (perm.Authenticated, no admin role), so these routes
// need a valid session like every other non-public API route. Profiling is
// additionally opt-in (ARTEX_PPROF=1): heap and goroutine dumps expose process
// internals, so the routes do not exist unless the operator asked for them.
// net/http/pprof is deliberately not imported: it registers its handlers on
// http.DefaultServeMux as an init side effect; runtime/pprof is used directly.

// pprofEnv is the environment switch that registers the /api/admin/pprof routes.
const pprofEnv = "ARTEX_PPROF"

// maxCPUProfileSeconds bounds ?seconds= on the CPU profile: the request holds a
// connection and the process-wide CPU profiler for that long.
const maxCPUProfileSeconds = 60

// processStart is set at package init; uptime in /api/admin/metrics counts from it.
var processStart = time.Now()

// registerOpsRoutes registers GET /api/admin/metrics and, when ARTEX_PPROF=1,
// the pprof routes.
// Author: Suhail Akhtar — ops: metrics + gated pprof.
func (s *Server) registerOpsRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/admin/metrics", perm.Authenticated, s.adminMetrics)
	if os.Getenv(pprofEnv) == "1" {
		s.handle(mux, "GET /api/admin/pprof/", perm.Authenticated, s.pprofIndex)
		s.handle(mux, "GET /api/admin/pprof/profile", perm.Authenticated, s.pprofCPU)
		s.handle(mux, "GET /api/admin/pprof/{name}", perm.Authenticated, s.pprofNamed)
	}
}

// dbPoolMetrics renders sql.DBStats with stable snake_case keys (the struct has
// no JSON tags, and durations would otherwise be raw nanoseconds).
// Author: Suhail Akhtar — ops: db pool numbers for /api/admin/metrics.
func dbPoolMetrics(st sql.DBStats) map[string]any {
	return map[string]any{
		"max_open_connections": st.MaxOpenConnections,
		"open_connections":     st.OpenConnections,
		"in_use":               st.InUse,
		"idle":                 st.Idle,
		"wait_count":           st.WaitCount,
		"wait_duration_ms":     st.WaitDuration.Milliseconds(),
		"max_idle_closed":      st.MaxIdleClosed,
		"max_idle_time_closed": st.MaxIdleTimeClosed,
		"max_lifetime_closed":  st.MaxLifetimeClosed,
	}
}

// adminMetrics answers GET /api/admin/metrics: runtime and database-pool
// numbers as plain JSON (no Prometheus dependency). Cheap: no table is queried.
// Author: Suhail Akhtar — ops: new endpoint.
func (s *Server) adminMetrics(w http.ResponseWriter, _ *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	out := map[string]any{
		"uptime_seconds": int64(time.Since(processStart).Seconds()),
		"goroutines":     runtime.NumGoroutine(),
		"num_cpu":        runtime.NumCPU(),
		"gomaxprocs":     runtime.GOMAXPROCS(0),
		"memory": map[string]any{
			"heap_alloc_bytes":  mem.HeapAlloc,
			"heap_inuse_bytes":  mem.HeapInuse,
			"sys_bytes":         mem.Sys,
			"total_alloc_bytes": mem.TotalAlloc,
			"num_gc":            mem.NumGC,
		},
		"pprof_enabled": os.Getenv(pprofEnv) == "1",
	}
	if s.m != nil && s.m.pg != nil {
		out["db_pool"] = dbPoolMetrics(s.m.pg.Stats())
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// pprofIndex lists the named profiles this process can serve.
// Author: Suhail Akhtar — ops: gated pprof.
func (s *Server) pprofIndex(w http.ResponseWriter, _ *http.Request) {
	profiles := pprof.Profiles()
	names := make([]string, 0, len(profiles)+1)
	for _, p := range profiles {
		names = append(names, p.Name())
	}
	names = append(names, "profile")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"profiles": names})
}

// pprofNamed writes a named runtime profile (heap, goroutine, allocs, ...) in
// pprof's protobuf form, or as text with ?debug=1|2.
// Author: Suhail Akhtar — ops: gated pprof.
func (s *Server) pprofNamed(w http.ResponseWriter, r *http.Request) {
	p := pprof.Lookup(r.PathValue("name"))
	if p == nil {
		writeErr(w, http.StatusNotFound, "unknown profile")
		return
	}
	debug, _ := strconv.Atoi(r.URL.Query().Get("debug"))
	if debug < 0 || debug > 2 {
		writeErr(w, http.StatusBadRequest, "debug must be 0, 1 or 2")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if debug == 0 {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+p.Name()+`.pprof"`)
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_ = p.WriteTo(w, debug)
}

// pprofCPU records a CPU profile for ?seconds= (default 10, at most
// maxCPUProfileSeconds) and streams it. Only one CPU profile can run in a
// process; a concurrent request gets 409.
// Author: Suhail Akhtar — ops: gated pprof.
func (s *Server) pprofCPU(w http.ResponseWriter, r *http.Request) {
	seconds := 10
	if v := r.URL.Query().Get("seconds"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxCPUProfileSeconds {
			writeErr(w, http.StatusBadRequest, "seconds must be 1.."+strconv.Itoa(maxCPUProfileSeconds))
			return
		}
		seconds = n
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="profile.pprof"`)
	if err := pprof.StartCPUProfile(w); err != nil {
		w.Header().Del("Content-Disposition")
		writeErr(w, http.StatusConflict, "a CPU profile is already running")
		return
	}
	defer pprof.StopCPUProfile()
	select {
	case <-time.After(time.Duration(seconds) * time.Second):
	case <-r.Context().Done():
	}
}
