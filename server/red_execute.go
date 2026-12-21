package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: ARTEX Red execution API — the technique
// catalog, executing an approved action and cleaning an executed action up.

// redTeamRunner returns the configured runner, or the local Python runner.
func (s *Server) redTeamRunner() redteam.Runner {
	if s.redRunner != nil {
		return s.redRunner
	}
	return redteam.NewLocalRunner()
}

// redTeamTechniques lists the executable ATT&CK technique catalog.
func (s *Server) redTeamTechniques(w http.ResponseWriter, r *http.Request) {
	if !s.requireRedTeam(w) {
		return
	}
	items := redteam.TechniqueCatalog()
	writeJSON(w, 200, map[string]any{"items": items})
}

// redTeamExecuteAction runs an approved action's technique and returns the
// action with its execution state, output and evidence. The call is
// synchronous: it returns once the script finishes or its technique timeout
// (bounded to at most 300 seconds) expires.
func (s *Server) redTeamExecuteAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireRedTeam(w) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := redTeamRoEID(w, r)
	if !ok {
		return
	}
	actionID, err := strconv.ParseInt(r.PathValue("actionID"), 10, 64)
	if err != nil || actionID <= 0 {
		writeErr(w, 400, "invalid action id")
		return
	}
	action, err := pg.ExecuteRedAction(r.Context(), id, actionID, redTeamActor(r), time.Now().UTC(), s.redTeamRunner())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}

// redTeamCleanupAction runs the cleanup script of an executed action.
func (s *Server) redTeamCleanupAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireRedTeam(w) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := redTeamRoEID(w, r)
	if !ok {
		return
	}
	actionID, err := strconv.ParseInt(r.PathValue("actionID"), 10, 64)
	if err != nil || actionID <= 0 {
		writeErr(w, 400, "invalid action id")
		return
	}
	action, err := pg.CleanupRedAction(r.Context(), id, actionID, redTeamActor(r), time.Now().UTC(), s.redTeamRunner())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}
