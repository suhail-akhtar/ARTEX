package server

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redteam"
	"github.com/Autumn-27/artex/server/perm"
)

// Author: Suhail Akhtar — Enhancement: opt-in ARTEX Red HTTP API
// (authorized adversary emulation). Every route is authenticated and every
// route except GET /api/red/status is unavailable (404) unless
// ARTEX_RED_TEAM=on. This control plane records policy decisions, approvals
// and audit entries; it does not execute any action.

func (s *Server) registerRedTeamRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/red/status", perm.Authenticated, s.redTeamStatus)
	s.handle(mux, "GET /api/red/techniques", perm.Authenticated, s.redTeamTechniques)
	s.handle(mux, "GET /api/red/roe", perm.Authenticated, s.redTeamListRoE)
	s.handle(mux, "POST /api/red/roe", perm.Authenticated, s.redTeamCreateRoE)
	s.handle(mux, "GET /api/red/roe/{id}", perm.Authenticated, s.redTeamGetRoE)
	s.handle(mux, "POST /api/red/roe/{id}/activate", perm.Authenticated, s.redTeamActivateRoE)
	s.handle(mux, "POST /api/red/roe/{id}/revoke", perm.Authenticated, s.redTeamRevokeRoE)
	s.handle(mux, "POST /api/red/roe/{id}/kill-switch", perm.Authenticated, s.redTeamKillSwitch)
	s.handle(mux, "GET /api/red/roe/{id}/actions", perm.Authenticated, s.redTeamListActions)
	s.handle(mux, "POST /api/red/roe/{id}/actions", perm.Authenticated, s.redTeamProposeAction)
	s.handle(mux, "POST /api/red/roe/{id}/actions/{actionID}/approve", perm.Authenticated, s.redTeamApproveAction)
	s.handle(mux, "POST /api/red/roe/{id}/actions/{actionID}/cancel", perm.Authenticated, s.redTeamCancelAction)
	s.handle(mux, "POST /api/red/roe/{id}/actions/{actionID}/execute", perm.Authenticated, s.redTeamExecuteAction)
	s.handle(mux, "POST /api/red/roe/{id}/actions/{actionID}/cleanup", perm.Authenticated, s.redTeamCleanupAction)
	s.handle(mux, "POST /api/red/roe/{id}/approvals/{approvalID}/revoke", perm.Authenticated, s.redTeamRevokeApproval)
	s.handle(mux, "GET /api/red/roe/{id}/audit", perm.Authenticated, s.redTeamListAudit)
}

// redTeamStatus reports whether the optional module is enabled. It answers 200
// even when disabled so the console can show the switch state; an invalid
// ARTEX_RED_TEAM value is reported as disabled plus the error.
func (s *Server) redTeamStatus(w http.ResponseWriter, _ *http.Request) {
	cfg, err := redteam.FromEnv()
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"module": redteam.ModuleName, "enabled": false, "mode": "", "error": err.Error(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"module": redteam.ModuleName, "enabled": cfg.Enabled, "mode": cfg.Mode,
	})
}

// requireRedTeam gates the module routes. When ARTEX_RED_TEAM is off, the
// module behaves as if it were not installed (404). An invalid value is an
// operator error (500) rather than a silent disable.
func (s *Server) requireRedTeam(w http.ResponseWriter) bool {
	cfg, err := redteam.FromEnv()
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	if !cfg.Enabled {
		writeErr(w, 404, "red team module is disabled (set ARTEX_RED_TEAM=on)")
		return false
	}
	return true
}

func redTeamActor(r *http.Request) string {
	if p, ok := requestPrincipal(r); ok {
		return strings.TrimSpace(p.Username)
	}
	return ""
}

func redTeamRoEID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid RoE id")
		return 0, false
	}
	return id, true
}

// writeRedTeamError maps domain errors to HTTP answers: validation -> 400,
// missing record -> 404, state conflict -> 409, anything else -> 500 with the
// detail kept in the server log.
func writeRedTeamError(w http.ResponseWriter, err error) {
	var ve *redteam.ValidationError
	switch {
	case errors.As(err, &ve):
		writeErr(w, 400, err.Error())
	case errors.Is(err, redteam.ErrNotExecutable):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrRedNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, db.ErrRedConflict):
		writeErr(w, 409, err.Error())
	default:
		log.Printf("[red] request failed: %v", err)
		writeErr(w, 500, "red team request failed; see the server log")
	}
}

func (s *Server) redTeamListRoE(w http.ResponseWriter, r *http.Request) {
	if !s.requireRedTeam(w) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.ListRedRoEs()
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": rows})
}

func (s *Server) redTeamCreateRoE(w http.ResponseWriter, r *http.Request) {
	if !s.requireRedTeam(w) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req redteam.RoE
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	created, err := pg.CreateRedRoE(req, redTeamActor(r))
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, created)
}

func (s *Server) redTeamGetRoE(w http.ResponseWriter, r *http.Request) {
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
	roe, err := pg.GetRedRoE(id)
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, roe)
}

func (s *Server) redTeamActivateRoE(w http.ResponseWriter, r *http.Request) {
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
	roe, err := pg.ActivateRedRoE(id, redTeamActor(r), time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, roe)
}

func (s *Server) redTeamRevokeRoE(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	roe, err := pg.RevokeRedRoE(id, redTeamActor(r), req.Reason, time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, roe)
}

func (s *Server) redTeamKillSwitch(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Engaged bool   `json:"engaged"`
		Reason  string `json:"reason"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	roe, err := pg.SetRedKillSwitch(id, req.Engaged, redTeamActor(r), req.Reason, time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, roe)
}

func (s *Server) redTeamListActions(w http.ResponseWriter, r *http.Request) {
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
	if _, err := pg.GetRedRoE(id); err != nil {
		writeRedTeamError(w, err)
		return
	}
	items, err := pg.ListRedActions(id)
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) redTeamProposeAction(w http.ResponseWriter, r *http.Request) {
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
	var req redteam.ActionRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	action, err := pg.ProposeRedAction(id, req, redTeamActor(r), time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}

func (s *Server) redTeamApproveAction(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Reason     string `json:"reason"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > int64(redteam.MaxApprovalTTL/time.Second) {
		writeErr(w, 400, "ttl_seconds must be between 1 and 86400")
		return
	}
	action, err := pg.ApproveRedAction(id, actionID, redTeamActor(r), req.Reason, time.Duration(req.TTLSeconds)*time.Second, time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}

func (s *Server) redTeamCancelAction(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	action, err := pg.CancelRedAction(id, actionID, redTeamActor(r), req.Reason, time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}

func (s *Server) redTeamRevokeApproval(w http.ResponseWriter, r *http.Request) {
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
	approvalID, err := strconv.ParseInt(r.PathValue("approvalID"), 10, 64)
	if err != nil || approvalID <= 0 {
		writeErr(w, 400, "invalid approval id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	action, err := pg.RevokeRedApproval(id, approvalID, redTeamActor(r), req.Reason, time.Now().UTC())
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, action)
}

func (s *Server) redTeamListAudit(w http.ResponseWriter, r *http.Request) {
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
	if _, err := pg.GetRedRoE(id); err != nil {
		writeRedTeamError(w, err)
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	items, err := pg.ListRedAudit(id, limit)
	if err != nil {
		writeRedTeamError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
