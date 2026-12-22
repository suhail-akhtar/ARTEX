package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redteam"
)

// Author: Suhail Akhtar — Enhancement: Red execution layer storage — run an
// approved action's technique, record its evidence, and run cleanup.

// loadRedApprovalTx returns the recorded approval for an executed action (nil
// when the action was allowed without one, for example R0/R1).
func loadRedApprovalTx(tx *sql.Tx, approvalID *int64) (*redteam.Approval, error) {
	if approvalID == nil {
		return nil, nil
	}
	var a redteam.Approval
	var risk string
	var revokedAt sql.NullTime
	err := tx.QueryRow(`
SELECT id, roe_id, action_id, target, risk_class, technique, operator, reason, expires_at, revoked_at, created_at
FROM red_approvals WHERE id=$1`, *approvalID).
		Scan(&a.ID, &a.RoEID, &a.ActionID, &a.Target, &risk, &a.Technique, &a.Operator, &a.Reason,
			&a.ExpiresAt, &revokedAt, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.Risk = redteam.RiskClass(risk)
	a.RevokedAt = nullableTime(revokedAt)
	return &a, nil
}

// ExecuteRedAction runs an approved action's technique through runner and
// records the result. The policy is re-evaluated at execution time, so an
// engaged kill switch, a closed window or a revoked/expired approval refuses
// the run (ErrRedConflict, the action stays approved). The action moves
// approved → running → succeeded/failed; the state is persisted around the
// external process so a long technique never holds a transaction open.
func (d *DB) ExecuteRedAction(ctx context.Context, roeID, actionID int64, actor string, now time.Time, runner redteam.Runner) (redteam.Action, error) {
	if runner == nil {
		return redteam.Action{}, errors.New("red execution: no runner configured")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}

	// Phase 1: approve → running, validating the technique and re-checking policy.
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
	tech, ok := redteam.LookupTechnique(action.Technique)
	if !ok {
		return redteam.Action{}, &redteam.ValidationError{Field: "technique", Message: fmt.Sprintf("ATT&CK technique %s has no executor in the catalog", action.Technique)}
	}
	// If the panel stopped between committing `running` and recording the result,
	// the action stays `running`; one older than twice its technique timeout
	// (plus a grace period) may be executed again.
	staleAfter := 2*tech.Timeout() + 30*time.Second
	staleRunning := action.State == redteam.StateRunning &&
		(action.StartedAt == nil || now.Sub(*action.StartedAt) > staleAfter)
	if action.State != redteam.StateApproved && !staleRunning {
		return redteam.Action{}, fmt.Errorf("%w: action is %s, only an approved action can be executed", ErrRedConflict, action.State)
	}
	resolved, err := redteam.MergeTechniqueParams(tech, action.Params)
	if err != nil {
		return redteam.Action{}, err
	}
	approval, err := loadRedApprovalTx(tx, action.ApprovalID)
	if err != nil {
		return redteam.Action{}, err
	}
	req := redteam.ActionRequest{
		Target: action.Target, Risk: action.Risk, Technique: action.Technique, Hop: action.Hop,
		Params: resolved, CleanupPlan: action.CleanupPlan, CleanupExpiresAt: action.CleanupExpiresAt,
	}
	decision := redteam.Evaluate(roe, req, approval, now)
	if decision.Outcome != redteam.OutcomeAllow {
		return redteam.Action{}, fmt.Errorf("%w: %s: %s", ErrRedConflict, decision.Code, decision.Reason)
	}
	// Author: Suhail Akhtar — Enhancement: T1018 subnet fan-out. When a cidr
	// parameter is given, expand it to the concrete in-scope hosts here, in Go,
	// where the RoE is in hand. ExpandScopedHosts re-validates every address
	// against the rules of engagement and the host cap, so the sweep can never
	// reach a host the RoE does not permit. A malformed or out-of-scope cidr
	// fails the action before it is marked running.
	var scopedHosts []string
	if action.Technique == "T1018" {
		if cidr := strings.TrimSpace(resolved["cidr"]); cidr != "" {
			scopedHosts, err = roe.ExpandScopedHosts(cidr)
			if err != nil {
				return redteam.Action{}, fmt.Errorf("%w: %v", ErrRedConflict, err)
			}
		}
	}
	if err := scanRedAction(tx.QueryRow(`
UPDATE red_actions
SET state=$3, started_at=$4, finished_at=NULL, exit_code=NULL, output='', evidence='{}', cleaned_at=NULL,
    cleanup_output='', updated_at=$4
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols,
		actionID, roeID, string(redteam.StateRunning), now), &action); err != nil {
		return redteam.Action{}, err
	}
	if err := insertRedAuditTx(tx, roeID, actor, "action.executing", map[string]any{
		"action_id": actionID, "target": action.Target, "risk": action.Risk, "technique": action.Technique,
		"params": len(resolved), "timeout_seconds": int(tech.Timeout() / time.Second),
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}

	// Phase 2: run outside the transaction.
	started := time.Now()
	res, runErr := runner.Run(ctx, redteam.RunRequest{
		ActionID: actionID, Technique: action.Technique, Target: action.Target,
		Params: resolved, Timeout: tech.Timeout(), ScopedHosts: scopedHosts,
	})
	if runErr != nil { // the script could not be started at all
		res.ExitCode = -1
		if res.Stderr == "" {
			res.Stderr = runErr.Error()
		}
	}
	finished := now.Add(time.Since(started))

	// Phase 3: running → succeeded/failed with evidence.
	tx2, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx2.Rollback()
	err = scanRedAction(tx2.QueryRow(`SELECT `+redActionCols+` FROM red_actions WHERE id=$1 AND roe_id=$2 FOR UPDATE`, actionID, roeID), &action)
	if errors.Is(err, sql.ErrNoRows) {
		return redteam.Action{}, ErrRedNotFound
	}
	if err != nil {
		return redteam.Action{}, err
	}
	finalState := redteam.StateFailed
	if runErr == nil && !res.TimedOut && res.ExitCode == 0 {
		finalState = redteam.StateSucceeded
	}
	evidence := res.Evidence
	if evidence == nil {
		evidence = map[string]any{}
	}
	// PostgreSQL JSONB rejects \u0000 escapes, and a probe can carry a NUL byte
	// from raw protocol data; drop NUL characters before storing the evidence.
	evidenceJSON, err := json.Marshal(stripNULJSON(evidence))
	if err != nil {
		return redteam.Action{}, err
	}
	output := res.Output
	if strings.TrimSpace(res.Stderr) != "" && finalState == redteam.StateFailed {
		if output != "" {
			output += "\n"
		}
		output += "stderr: " + res.Stderr
	}
	if runErr != nil && strings.TrimSpace(res.Stderr) == "" {
		output += "\n" + runErr.Error()
	}
	output = truncateRedText(output, redteam.MaxOutputBytes)
	if err := scanRedAction(tx2.QueryRow(`
UPDATE red_actions
SET state=$3, exit_code=$4, output=$5, evidence=$6, finished_at=$7, updated_at=$7
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols,
		actionID, roeID, string(finalState), res.ExitCode, output, evidenceJSON, finished), &action); err != nil {
		return redteam.Action{}, err
	}
	kind := "action.succeeded"
	if finalState == redteam.StateFailed {
		kind = "action.failed"
	}
	if err := insertRedAuditTx(tx2, roeID, actor, kind, map[string]any{
		"action_id": actionID, "target": action.Target, "technique": action.Technique,
		"exit_code": res.ExitCode, "duration_ms": res.Duration.Milliseconds(),
		"timed_out": res.TimedOut, "evidence_keys": len(evidence),
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx2.Commit(); err != nil {
		return redteam.Action{}, err
	}
	return action, nil
}

// CleanupRedAction runs the cleanup script of an executed action and records
// when it happened. Cleanup stays available even when the kill switch is
// engaged or the RoE window closed, because it only undoes the action's own
// changes. It requires the technique to ship a cleanup script, an executed
// action (succeeded or failed) and no earlier successful cleanup.
func (d *DB) CleanupRedAction(ctx context.Context, roeID, actionID int64, actor string, now time.Time, runner redteam.Runner) (redteam.Action, error) {
	if runner == nil {
		return redteam.Action{}, errors.New("red execution: no runner configured")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return redteam.Action{}, &redteam.ValidationError{Field: "actor", Message: "is required"}
	}
	tx, err := d.Begin()
	if err != nil {
		return redteam.Action{}, err
	}
	defer tx.Rollback()
	var roeCheck int64
	err = tx.QueryRow(`SELECT id FROM red_roe WHERE id=$1`, roeID).Scan(&roeCheck)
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
	if action.CleanedAt != nil {
		return redteam.Action{}, fmt.Errorf("%w: action is already cleaned up", ErrRedConflict)
	}
	if action.State != redteam.StateSucceeded && action.State != redteam.StateFailed {
		return redteam.Action{}, fmt.Errorf("%w: action is %s, only a succeeded or failed action can be cleaned up", ErrRedConflict, action.State)
	}
	tech, ok := redteam.LookupTechnique(action.Technique)
	if !ok || !tech.HasCleanup() {
		return redteam.Action{}, &redteam.ValidationError{Field: "technique", Message: fmt.Sprintf("technique %s has no cleanup script", action.Technique)}
	}
	resolved, err := redteam.MergeTechniqueParams(tech, action.Params)
	if err != nil {
		return redteam.Action{}, err
	}

	// The action row stays locked (FOR UPDATE) while the cleanup script runs so
	// two concurrent cleanup calls cannot both see CleanedAt == nil and run twice.
	res, runErr := runner.Run(ctx, redteam.RunRequest{
		ActionID: actionID, Technique: action.Technique, Target: action.Target,
		Params: resolved, Cleanup: true, Timeout: tech.Timeout(),
	})
	if runErr != nil {
		res.ExitCode = -1
		if res.Stderr == "" {
			res.Stderr = runErr.Error()
		}
	}
	cleaned := runErr == nil && !res.TimedOut && res.ExitCode == 0
	summary := strings.TrimSpace(res.Output)
	if strings.TrimSpace(res.Stderr) != "" {
		if summary != "" {
			summary += "\n"
		}
		summary += "stderr: " + res.Stderr
	}
	if runErr != nil && strings.TrimSpace(res.Stderr) == "" {
		summary += "\n" + runErr.Error()
	}
	summary = truncateRedText(summary, redteam.MaxOutputBytes)

	if cleaned {
		err = scanRedAction(tx.QueryRow(`
UPDATE red_actions SET cleaned_at=$3, cleanup_output=$4, updated_at=$3
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols, actionID, roeID, now, summary), &action)
	} else {
		err = scanRedAction(tx.QueryRow(`
UPDATE red_actions SET cleanup_output=$3, updated_at=$4
WHERE id=$1 AND roe_id=$2 RETURNING `+redActionCols, actionID, roeID, summary, now), &action)
	}
	if err != nil {
		return redteam.Action{}, err
	}
	kind := "action.cleaned"
	if !cleaned {
		kind = "action.cleanup_failed"
	}
	if err := insertRedAuditTx(tx, roeID, actor, kind, map[string]any{
		"action_id": actionID, "target": action.Target, "technique": action.Technique,
		"exit_code": res.ExitCode, "duration_ms": res.Duration.Milliseconds(),
	}); err != nil {
		return redteam.Action{}, err
	}
	if err := tx.Commit(); err != nil {
		return redteam.Action{}, err
	}
	if !cleaned {
		return action, fmt.Errorf("%w: cleanup script failed (exit %d)", ErrRedConflict, res.ExitCode)
	}
	return action, nil
}

// stripNULJSON removes NUL characters from every string in a decoded JSON
// value so the result can be stored in a PostgreSQL JSONB column.
func stripNULJSON(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", "")
	case []any:
		for i := range t {
			t[i] = stripNULJSON(t[i])
		}
		return t
	case map[string]any:
		for k, val := range t {
			t[k] = stripNULJSON(val)
		}
		return t
	default:
		return v
	}
}

func truncateRedText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const suffix = "…[truncated]"
	if max <= len(suffix) {
		return s[:max]
	}
	return s[:max-len(suffix)] + suffix
}
