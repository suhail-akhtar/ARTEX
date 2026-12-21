package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: opt-in ARTEX Red control-plane storage
// (rules of engagement, policy decisions, approvals and the audit trail).

var (
	// ErrRedNotFound means the requested RoE or action does not exist.
	ErrRedNotFound = errors.New("red team record not found")
	// ErrRedConflict means the requested transition is not valid in the
	// record's current state (or the policy engine refused it).
	ErrRedConflict = errors.New("red team state conflict")
)

const redRoECols = `id, name, authorization_ref, lab, targets, exclusions, allowed_risks, autonomy,
	window_start, window_end, max_hosts, max_hops, status, acknowledged_by, acknowledged_at,
	kill_switch, kill_switch_reason, kill_switch_at, revoked_by, revoked_at, revoked_reason,
	created_at, updated_at`

const redActionCols = `id, roe_id, target, risk_class, technique, description, hop, cleanup_plan,
	cleanup_expires_at, state, decision_code, decision_reason, approval_id,
	params, exit_code, output, evidence, started_at, finished_at, cleaned_at, cleanup_output,
	created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func nullableTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func scanRedRoE(row rowScanner, r *redteam.RoE) error {
	var targetsJSON, exclusionsJSON, risksJSON []byte
	var autonomy, status string
	var winStart, winEnd, ackAt, killAt, revokedAt sql.NullTime
	err := row.Scan(
		&r.ID, &r.Name, &r.AuthorizationRef, &r.Lab, &targetsJSON, &exclusionsJSON, &risksJSON, &autonomy,
		&winStart, &winEnd, &r.MaxHosts, &r.MaxHops, &status, &r.AcknowledgedBy, &ackAt,
		&r.KillSwitch, &r.KillSwitchReason, &killAt, &r.RevokedBy, &revokedAt, &r.RevokedReason,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return err
	}
	r.Autonomy = redteam.Autonomy(autonomy)
	r.Status = redteam.RoEStatus(status)
	r.WindowStart, r.WindowEnd = nullableTime(winStart), nullableTime(winEnd)
	r.AcknowledgedAt, r.KillSwitchAt, r.RevokedAt = nullableTime(ackAt), nullableTime(killAt), nullableTime(revokedAt)
	if err := json.Unmarshal(targetsJSON, &r.Targets); err != nil {
		return fmt.Errorf("red_roe %d targets: %w", r.ID, err)
	}
	if err := json.Unmarshal(exclusionsJSON, &r.Exclusions); err != nil {
		return fmt.Errorf("red_roe %d exclusions: %w", r.ID, err)
	}
	if err := json.Unmarshal(risksJSON, &r.AllowedRisks); err != nil {
		return fmt.Errorf("red_roe %d allowed_risks: %w", r.ID, err)
	}
	if r.Targets == nil {
		r.Targets = []redteam.Target{}
	}
	if r.Exclusions == nil {
		r.Exclusions = []redteam.Target{}
	}
	if r.AllowedRisks == nil {
		r.AllowedRisks = []redteam.RiskClass{}
	}
	return nil
}

func scanRedAction(row rowScanner, a *redteam.Action) error {
	var risk, state, code, reason string
	var cleanupAt, startedAt, finishedAt, cleanedAt sql.NullTime
	var approvalID, exitCode sql.NullInt64
	var paramsJSON, evidenceJSON []byte
	err := row.Scan(
		&a.ID, &a.RoEID, &a.Target, &risk, &a.Technique, &a.Description, &a.Hop,
		&a.CleanupPlan, &cleanupAt, &state, &code, &reason, &approvalID,
		&paramsJSON, &exitCode, &a.Output, &evidenceJSON, &startedAt, &finishedAt, &cleanedAt, &a.CleanupOutput,
		&a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return err
	}
	a.Risk = redteam.RiskClass(risk)
	a.State = redteam.ActionState(state)
	a.Decision = redteam.Decision{Outcome: redteam.OutcomeFromState(a.State), Code: code, Reason: reason}
	a.CleanupExpiresAt = nullableTime(cleanupAt)
	a.StartedAt, a.FinishedAt, a.CleanedAt = nullableTime(startedAt), nullableTime(finishedAt), nullableTime(cleanedAt)
	if approvalID.Valid {
		id := approvalID.Int64
		a.ApprovalID = &id
	}
	if exitCode.Valid {
		v := int(exitCode.Int64)
		a.ExitCode = &v
	}
	a.Params = nil
	if len(paramsJSON) > 0 {
		_ = json.Unmarshal(paramsJSON, &a.Params)
		if len(a.Params) == 0 {
			a.Params = nil
		}
	}
	a.Evidence = nil
	if len(evidenceJSON) > 0 {
		_ = json.Unmarshal(evidenceJSON, &a.Evidence)
		if len(a.Evidence) == 0 {
			a.Evidence = nil
		}
	}
	return nil
}

func insertRedAuditTx(tx *sql.Tx, roeID int64, actor, kind string, detail map[string]any) error {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "system"
	}
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO red_audit(roe_id, actor, kind, detail) VALUES ($1, $2, $3, $4)`, roeID, actor, kind, raw)
	return err
}

// CreateRedRoE validates a draft rules-of-engagement payload and stores it as
// a draft. Activation is a separate, acknowledged step.
func (d *DB) CreateRedRoE(in redteam.RoE, actor string) (redteam.RoE, error) {
	draft, err := redteam.NormalizeDraft(in)
	if err != nil {
		return redteam.RoE{}, err
	}
	targetsJSON, err := json.Marshal(draft.Targets)
	if err != nil {
		return redteam.RoE{}, err
	}
	exclusionsJSON, err := json.Marshal(draft.Exclusions)
	if err != nil {
		return redteam.RoE{}, err
	}
	risksJSON, err := json.Marshal(draft.AllowedRisks)
	if err != nil {
		return redteam.RoE{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.RoE{}, err
	}
	defer tx.Rollback()
	var winStart, winEnd any
	if draft.WindowStart != nil {
		winStart = *draft.WindowStart
	}
	if draft.WindowEnd != nil {
		winEnd = *draft.WindowEnd
	}
	err = tx.QueryRow(`
INSERT INTO red_roe(name, authorization_ref, lab, targets, exclusions, allowed_risks, autonomy,
                    window_start, window_end, max_hosts, max_hops, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'draft')
RETURNING id, created_at, updated_at`,
		draft.Name, draft.AuthorizationRef, draft.Lab, targetsJSON, exclusionsJSON, risksJSON, string(draft.Autonomy),
		winStart, winEnd, draft.MaxHosts, draft.MaxHops,
	).Scan(&draft.ID, &draft.CreatedAt, &draft.UpdatedAt)
	if err != nil {
		return redteam.RoE{}, err
	}
	if err := insertRedAuditTx(tx, draft.ID, actor, "roe.created", map[string]any{
		"name": draft.Name, "targets": len(draft.Targets), "allowed_risks": draft.AllowedRisks, "autonomy": draft.Autonomy,
	}); err != nil {
		return redteam.RoE{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.RoE{}, err
	}
	return draft, nil
}

// GetRedRoE returns one RoE, or ErrRedNotFound.
func (d *DB) GetRedRoE(id int64) (redteam.RoE, error) {
	var r redteam.RoE
	err := scanRedRoE(d.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1`, id), &r)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.RoE{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.RoE{}, err
	}
	return r, nil
}

// ListRedRoEs returns every RoE, newest first.
func (d *DB) ListRedRoEs() ([]redteam.RoE, error) {
	rows, err := d.Query(`SELECT ` + redRoECols + ` FROM red_roe ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []redteam.RoE{}
	for rows.Next() {
		var r redteam.RoE
		if err := scanRedRoE(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActivateRedRoE activates a draft RoE, recording the operator who acknowledged
// it. Only an active RoE allows the policy engine to evaluate actions.
func (d *DB) ActivateRedRoE(id int64, actor string, now time.Time) (redteam.RoE, error) {
	tx, err := d.Begin()
	if err != nil {
		return redteam.RoE{}, err
	}
	defer tx.Rollback()
	var cur redteam.RoE
	err = scanRedRoE(tx.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1 FOR UPDATE`, id), &cur)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.RoE{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.RoE{}, err
	}
	if err := redteam.ValidateActivation(cur, actor, now); err != nil {
		return redteam.RoE{}, err
	}
	actor = strings.TrimSpace(actor)
	updated := cur
	updated.Status = redteam.StatusActive
	updated.AcknowledgedBy = actor
	updated.AcknowledgedAt = &now
	if err := scanRedRoE(tx.QueryRow(`
UPDATE red_roe SET status='active', acknowledged_by=$2, acknowledged_at=$3, updated_at=$3
WHERE id=$1 RETURNING `+redRoECols, id, actor, now), &updated); err != nil {
		return redteam.RoE{}, err
	}
	if err := insertRedAuditTx(tx, id, actor, "roe.activated", map[string]any{
		"authorization_ref": cur.AuthorizationRef, "autonomy": cur.Autonomy,
	}); err != nil {
		return redteam.RoE{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.RoE{}, err
	}
	return updated, nil
}

// RevokeRedRoE permanently revokes a RoE. A revoked RoE can never be
// re-activated; a new one must be created and acknowledged.
func (d *DB) RevokeRedRoE(id int64, actor, reason string, now time.Time) (redteam.RoE, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return redteam.RoE{}, &redteam.ValidationError{Field: "reason", Message: "is required"}
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.RoE{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.RoE{}, err
	}
	defer tx.Rollback()
	var cur redteam.RoE
	err = scanRedRoE(tx.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1 FOR UPDATE`, id), &cur)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.RoE{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.RoE{}, err
	}
	if cur.Status == redteam.StatusRevoked {
		return redteam.RoE{}, fmt.Errorf("%w: RoE is already revoked", ErrRedConflict)
	}
	var updated redteam.RoE
	if err := scanRedRoE(tx.QueryRow(`
UPDATE red_roe SET status='revoked', revoked_by=$2, revoked_at=$3, revoked_reason=$4, updated_at=$3
WHERE id=$1 RETURNING `+redRoECols, id, actor, now, reason), &updated); err != nil {
		return redteam.RoE{}, err
	}
	if err := insertRedAuditTx(tx, id, actor, "roe.revoked", map[string]any{"reason": reason}); err != nil {
		return redteam.RoE{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.RoE{}, err
	}
	return updated, nil
}

// SetRedKillSwitch engages or releases the RoE kill switch. While engaged, the
// policy engine denies every action.
func (d *DB) SetRedKillSwitch(id int64, engaged bool, actor, reason string, now time.Time) (redteam.RoE, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.RoE{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}
	reason = strings.TrimSpace(reason)
	if engaged && reason == "" {
		return redteam.RoE{}, &redteam.ValidationError{Field: "reason", Message: "is required to engage the kill switch"}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.RoE{}, err
	}
	defer tx.Rollback()
	var cur redteam.RoE
	err = scanRedRoE(tx.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1 FOR UPDATE`, id), &cur)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.RoE{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.RoE{}, err
	}
	var killAt any
	if engaged {
		killAt = now
	}
	var updated redteam.RoE
	if err := scanRedRoE(tx.QueryRow(`
UPDATE red_roe SET kill_switch=$2, kill_switch_reason=$3, kill_switch_at=$4, updated_at=$5
WHERE id=$1 RETURNING `+redRoECols, id, engaged, reason, killAt, now), &updated); err != nil {
		return redteam.RoE{}, err
	}
	kind := "kill_switch.released"
	if engaged {
		kind = "kill_switch.engaged"
	}
	if err := insertRedAuditTx(tx, id, actor, kind, map[string]any{"reason": reason}); err != nil {
		return redteam.RoE{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.RoE{}, err
	}
	return updated, nil
}

// ProposeRedAction evaluates one proposed action against the RoE and stores
// the result. An allowed or approved action is an authorization that the
// execution layer can run (ExecuteRedAction).
func (d *DB) ProposeRedAction(roeID int64, req redteam.ActionRequest, actor string, now time.Time) (redteam.Action, error) {
	norm, err := redteam.NormalizeActionRequest(req)
	if err != nil {
		return redteam.Action{}, err
	}
	if tech, ok := redteam.LookupTechnique(norm.Technique); ok {
		if err := redteam.ValidateProvidedParams(tech, norm.Params); err != nil {
			return redteam.Action{}, err
		}
		if err := redteam.ValidateTechniqueRisk(tech, norm.Risk); err != nil {
			return redteam.Action{}, err
		}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx.Rollback()
	var roe redteam.RoE
	err = scanRedRoE(tx.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1 FOR UPDATE`, roeID), &roe)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	decision := redteam.Evaluate(roe, norm, nil, now)
	if decision.Outcome != redteam.OutcomeDeny {
		rows, err := tx.Query(`SELECT target FROM red_actions WHERE roe_id=$1 AND state <> $2`, roeID, string(redteam.StateDenied))
		if err != nil {
			return redteam.Action{}, err
		}
		var existing []string
		for rows.Next() {
			var target string
			if err := rows.Scan(&target); err != nil {
				rows.Close()
				return redteam.Action{}, err
			}
			existing = append(existing, target)
		}
		if err := rows.Close(); err != nil {
			return redteam.Action{}, err
		}
		if err := rows.Err(); err != nil {
			return redteam.Action{}, err
		}
		if capErr := redteam.CheckHostCap(roe, existing, norm.Target); capErr != nil {
			decision = redteam.Decision{Outcome: redteam.OutcomeDeny, Code: redteam.CodeHostCapExceeded, Reason: capErr.Error()}
		}
	}
	state := redteam.StateDenied
	switch decision.Outcome {
	case redteam.OutcomeAllow:
		state = redteam.StateApproved
	case redteam.OutcomeRequireApproval:
		state = redteam.StateAwaitingApproval
	}
	var cleanupAt any
	if norm.CleanupExpiresAt != nil {
		cleanupAt = *norm.CleanupExpiresAt
	}
	paramsJSON, err := json.Marshal(norm.Params)
	if err != nil {
		return redteam.Action{}, err
	}
	if norm.Params == nil {
		paramsJSON = []byte("{}")
	}
	var action redteam.Action
	if err := scanRedAction(tx.QueryRow(`
INSERT INTO red_actions(roe_id, target, risk_class, technique, description, hop, cleanup_plan, cleanup_expires_at,
                        params, state, decision_code, decision_reason)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING `+redActionCols,
		roeID, norm.Target, string(norm.Risk), norm.Technique, norm.Description, norm.Hop, norm.CleanupPlan, cleanupAt,
		paramsJSON, string(state), decision.Code, decision.Reason,
	), &action); err != nil {
		return redteam.Action{}, err
	}
	if err := insertRedAuditTx(tx, roeID, actor, "action.proposed", map[string]any{
		"action_id": action.ID, "target": action.Target, "risk": action.Risk, "technique": action.Technique,
		"state": action.State, "code": decision.Code, "params": len(norm.Params),
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}
	return action, nil
}

// ApproveRedAction records a time-boxed operator approval for an R2/R3 action
// and re-evaluates the policy with it. Only an action awaiting approval can be
// approved.
func (d *DB) ApproveRedAction(roeID, actionID int64, operator, reason string, ttl time.Duration, now time.Time) (redteam.Action, error) {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "operator", Message: "is required"}
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "reason", Message: "is required"}
	}
	if ttl == 0 {
		ttl = redteam.DefaultApproval
	}
	if ttl < 0 || ttl > redteam.MaxApprovalTTL {
		return redteam.Action{}, &redteam.ValidationError{Field: "ttl_seconds", Message: fmt.Sprintf("must be between 1 and %d seconds", int(redteam.MaxApprovalTTL.Seconds()))}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx.Rollback()
	var roe redteam.RoE
	err = scanRedRoE(tx.QueryRow(`SELECT `+redRoECols+` FROM red_roe WHERE id=$1 FOR UPDATE`, roeID), &roe)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	var action redteam.Action
	err = scanRedAction(tx.QueryRow(`SELECT `+redActionCols+` FROM red_actions WHERE id=$1 AND roe_id=$2 FOR UPDATE`, actionID, roeID), &action)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	if action.State != redteam.StateAwaitingApproval {
		return redteam.Action{}, fmt.Errorf("%w: action is %s, not awaiting_approval", ErrRedConflict, action.State)
	}
	expiresAt := now.Add(ttl).UTC()
	if roe.WindowEnd != nil && expiresAt.After(*roe.WindowEnd) {
		return redteam.Action{}, &redteam.ValidationError{Field: "ttl_seconds", Message: "approval expiry must not exceed the RoE window"}
	}
	approval := redteam.Approval{
		RoEID: roeID, ActionID: actionID, Target: action.Target, Risk: action.Risk, Technique: action.Technique,
		Operator: operator, Reason: reason, ExpiresAt: expiresAt, CreatedAt: now.UTC(),
	}
	req := redteam.ActionRequest{
		Target: action.Target, Risk: action.Risk, Technique: action.Technique, Hop: action.Hop,
		Params: action.Params, CleanupPlan: action.CleanupPlan, CleanupExpiresAt: action.CleanupExpiresAt,
	}
	decision := redteam.Evaluate(roe, req, &approval, now)
	if decision.Outcome != redteam.OutcomeAllow {
		return redteam.Action{}, fmt.Errorf("%w: %s: %s", ErrRedConflict, decision.Code, decision.Reason)
	}
	if err := tx.QueryRow(`
INSERT INTO red_approvals(roe_id, action_id, target, risk_class, technique, operator, reason, expires_at, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		roeID, actionID, action.Target, string(action.Risk), action.Technique, operator, reason, expiresAt, now.UTC(),
	).Scan(&approval.ID); err != nil {
		return redteam.Action{}, err
	}
	var updated redteam.Action
	if err := scanRedAction(tx.QueryRow(`
UPDATE red_actions SET state=$3, approval_id=$4, decision_code=$5, decision_reason=$6, updated_at=$7
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols,
		actionID, roeID, string(redteam.StateApproved), approval.ID, decision.Code, decision.Reason, now.UTC(),
	), &updated); err != nil {
		return redteam.Action{}, err
	}
	if err := insertRedAuditTx(tx, roeID, operator, "action.approved", map[string]any{
		"action_id": actionID, "approval_id": approval.ID, "risk": action.Risk, "target": action.Target,
		"technique": action.Technique, "reason": reason, "expires_at": expiresAt,
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}
	return updated, nil
}

// CancelRedAction cancels an action that is still awaiting approval or was
// approved but not executed. Any approval recorded for it is revoked in the
// same transaction and the action becomes denied with code action_cancelled.
func (d *DB) CancelRedAction(roeID, actionID int64, actor, reason string, now time.Time) (redteam.Action, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "reason", Message: "is required"}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx.Rollback()
	var roeIDCheck int64
	err = tx.QueryRow(`SELECT id FROM red_roe WHERE id=$1 FOR UPDATE`, roeID).Scan(&roeIDCheck)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	var action redteam.Action
	err = scanRedAction(tx.QueryRow(`SELECT `+redActionCols+` FROM red_actions WHERE id=$1 AND roe_id=$2 FOR UPDATE`, actionID, roeID), &action)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	if action.State == redteam.StateDenied {
		return redteam.Action{}, fmt.Errorf("%w: action is already denied", ErrRedConflict)
	}
	if action.State != redteam.StateAwaitingApproval && action.State != redteam.StateApproved {
		return redteam.Action{}, fmt.Errorf("%w: action is %s, only awaiting_approval or approved actions can be cancelled", ErrRedConflict, action.State)
	}
	decisionReason := fmt.Sprintf("cancelled by %s: %s", actor, reason)
	if action.ApprovalID != nil {
		if _, err := tx.Exec(`UPDATE red_approvals SET revoked_at=$2, revoked_reason=$3 WHERE id=$1 AND revoked_at IS NULL`,
			*action.ApprovalID, now, decisionReason); err != nil {
			return redteam.Action{}, err
		}
	}
	var updated redteam.Action
	if err := scanRedAction(tx.QueryRow(`
UPDATE red_actions SET state=$3, decision_code=$4, decision_reason=$5, updated_at=$6
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols,
		actionID, roeID, string(redteam.StateDenied), redteam.CodeActionCancelled, decisionReason, now), &updated); err != nil {
		return redteam.Action{}, err
	}
	if err := insertRedAuditTx(tx, roeID, actor, "action.cancelled", map[string]any{
		"action_id": actionID, "previous_state": action.State, "reason": reason,
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}
	return updated, nil
}

// RevokeRedApproval revokes one recorded approval and, when the action still
// relied on it, denies that action with code approval_revoked in the same
// transaction.
func (d *DB) RevokeRedApproval(roeID, approvalID int64, actor, reason string, now time.Time) (redteam.Action, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "reason", Message: "is required"}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx.Rollback()
	var roeIDCheck int64
	err = tx.QueryRow(`SELECT id FROM red_roe WHERE id=$1 FOR UPDATE`, roeID).Scan(&roeIDCheck)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	var actionID int64
	var revokedAt sql.NullTime
	err = tx.QueryRow(`SELECT action_id, revoked_at FROM red_approvals WHERE id=$1 AND roe_id=$2 FOR UPDATE`, approvalID, roeID).
		Scan(&actionID, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	if revokedAt.Valid {
		return redteam.Action{}, fmt.Errorf("%w: approval is already revoked", ErrRedConflict)
	}
	decisionReason := fmt.Sprintf("approval revoked by %s: %s", actor, reason)
	if _, err := tx.Exec(`UPDATE red_approvals SET revoked_at=$2, revoked_reason=$3 WHERE id=$1`, approvalID, now, decisionReason); err != nil {
		return redteam.Action{}, err
	}
	var action redteam.Action
	err = scanRedAction(tx.QueryRow(`SELECT `+redActionCols+` FROM red_actions WHERE id=$1 AND roe_id=$2 FOR UPDATE`, actionID, roeID), &action)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	updated := action
	// Only an action that still relies on the approval becomes denied; an
	// executed action (running/succeeded/failed) keeps its outcome.
	if action.State == redteam.StateAwaitingApproval || action.State == redteam.StateApproved {
		if err := scanRedAction(tx.QueryRow(`
UPDATE red_actions SET state=$3, decision_code=$4, decision_reason=$5, updated_at=$6
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols,
			actionID, roeID, string(redteam.StateDenied), redteam.CodeApprovalRevoked, decisionReason, now), &updated); err != nil {
			return redteam.Action{}, err
		}
	}
	if err := insertRedAuditTx(tx, roeID, actor, "approval.revoked", map[string]any{
		"approval_id": approvalID, "action_id": actionID, "reason": reason,
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}
	return updated, nil
}

// ListRedActions returns the actions of one RoE, oldest first.
func (d *DB) ListRedActions(roeID int64) ([]redteam.Action, error) {
	rows, err := d.Query(`SELECT `+redActionCols+` FROM red_actions WHERE roe_id=$1 ORDER BY id`, roeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []redteam.Action{}
	for rows.Next() {
		var a redteam.Action
		if err := scanRedAction(rows, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListRedAudit returns the newest audit entries of one RoE.
func (d *DB) ListRedAudit(roeID int64, limit int) ([]redteam.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT id, roe_id, actor, kind, detail, created_at FROM red_audit WHERE roe_id=$1 ORDER BY id DESC LIMIT $2`, roeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []redteam.AuditEntry{}
	for rows.Next() {
		var e redteam.AuditEntry
		var detail []byte
		if err := rows.Scan(&e.ID, &e.RoEID, &e.Actor, &e.Kind, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		if len(detail) > 0 {
			_ = json.Unmarshal(detail, &e.Detail)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
