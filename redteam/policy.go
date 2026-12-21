package redteam

import (
	"fmt"
	"strings"
	"time"
)

// DecisionOutcome is the result of the policy engine for one action.
type DecisionOutcome string

const (
	// OutcomeAllow means the action may run now (subject to the execution
	// layer built in a later phase; this module only records the decision).
	OutcomeAllow DecisionOutcome = "allow"
	// OutcomeRequireApproval means an operator must grant a matching approval.
	OutcomeRequireApproval DecisionOutcome = "require_approval"
	// OutcomeDeny means the action must not run.
	OutcomeDeny DecisionOutcome = "deny"
)

// Stable decision codes, part of the API contract.
const (
	CodeRoeInactive      = "roe_inactive"
	CodeKillSwitch       = "kill_switch"
	CodeOutsideWindow    = "outside_window"
	CodeTargetOutOfScope = "target_out_of_scope"
	CodeRiskNotAllowed   = "risk_not_allowed"
	CodeHopLimit         = "hop_limit"
	CodeCleanupRequired  = "cleanup_required"
	CodeInvalidTechnique = "invalid_technique"
	CodeApprovalRequired = "approval_required"
	CodeHostCapExceeded  = "host_cap_exceeded"
	CodeAllowedLowRisk   = "allowed_low_risk"
	CodeManualApproval   = "manual_approval_required"
	CodeApproved         = "approved"
	CodeActionCancelled  = "action_cancelled"
	CodeApprovalRevoked  = "approval_revoked"
)

// Decision is the policy engine's verdict.
type Decision struct {
	Outcome DecisionOutcome `json:"outcome"`
	Code    string          `json:"code"`
	Reason  string          `json:"reason"`
}

// ActionRequest is one action a planner proposes.
type ActionRequest struct {
	Target           string            `json:"target"`
	Risk             RiskClass         `json:"risk"`
	Technique        string            `json:"technique"`
	Description      string            `json:"description,omitempty"`
	Params           map[string]string `json:"params,omitempty"`
	Hop              int               `json:"hop,omitempty"`
	CleanupPlan      string            `json:"cleanup_plan,omitempty"`
	CleanupExpiresAt *time.Time        `json:"cleanup_expires_at,omitempty"`
}

// Approval is an operator's time-boxed approval for an R2/R3 action.
type Approval struct {
	ID        int64      `json:"id,omitempty"`
	RoEID     int64      `json:"roe_id,omitempty"`
	ActionID  int64      `json:"action_id,omitempty"`
	Target    string     `json:"target"`
	Risk      RiskClass  `json:"risk"`
	Technique string     `json:"technique"`
	Operator  string     `json:"operator"`
	Reason    string     `json:"reason"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
}

// Matches reports whether the approval covers req at now.
func (a *Approval) Matches(req ActionRequest, now time.Time) bool {
	if a == nil || a.RevokedAt != nil {
		return false
	}
	if strings.TrimSpace(a.Operator) == "" || strings.TrimSpace(a.Reason) == "" {
		return false
	}
	if !a.ExpiresAt.After(now) {
		return false
	}
	target, err := canonicalHost(a.Target)
	if err != nil || target != req.Target {
		return false
	}
	if a.Risk != req.Risk {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(a.Technique), strings.TrimSpace(req.Technique))
}

// Evaluate applies the RoE policy to one proposed action. It is pure: the
// caller persists the returned decision and, for R2/R3, records an operator
// approval before calling Evaluate again with approval.
//
// Order of checks: RoE active, kill switch, time window, risk class allowed,
// hop limit, target scope (including any url parameter), technique id, cleanup
// declaration (R3/R4), then low-risk allow or matching approval.
func Evaluate(roe RoE, req ActionRequest, approval *Approval, now time.Time) Decision {
	if roe.Status != StatusActive {
		return Decision{Outcome: OutcomeDeny, Code: CodeRoeInactive, Reason: "rules of engagement are not active"}
	}
	if roe.KillSwitch {
		reason := "kill switch is engaged"
		if strings.TrimSpace(roe.KillSwitchReason) != "" {
			reason += ": " + strings.TrimSpace(roe.KillSwitchReason)
		}
		return Decision{Outcome: OutcomeDeny, Code: CodeKillSwitch, Reason: reason}
	}
	if roe.WindowStart != nil && now.Before(*roe.WindowStart) {
		return Decision{Outcome: OutcomeDeny, Code: CodeOutsideWindow, Reason: "current time is before the RoE authorization window starts"}
	}
	if roe.WindowEnd != nil && !now.Before(*roe.WindowEnd) {
		return Decision{Outcome: OutcomeDeny, Code: CodeOutsideWindow, Reason: "the RoE authorization window has ended"}
	}
	if !req.Risk.Valid() {
		return Decision{Outcome: OutcomeDeny, Code: CodeRiskNotAllowed, Reason: fmt.Sprintf("unknown risk class %q", string(req.Risk))}
	}
	if !ContainsRisk(roe.AllowedRisks, req.Risk) {
		return Decision{Outcome: OutcomeDeny, Code: CodeRiskNotAllowed, Reason: fmt.Sprintf("risk class %s (%s) is not allowed by the rules of engagement", req.Risk, req.Risk.RiskLabel())}
	}
	if req.Hop < 0 || req.Hop > roe.MaxHops {
		return Decision{Outcome: OutcomeDeny, Code: CodeHopLimit, Reason: fmt.Sprintf("hop depth %d exceeds max_hops=%d", req.Hop, roe.MaxHops)}
	}
	if !roe.PermitsHost(req.Target) {
		return Decision{Outcome: OutcomeDeny, Code: CodeTargetOutOfScope, Reason: fmt.Sprintf("target %q is outside the rules-of-engagement scope", req.Target)}
	}
	if u := strings.TrimSpace(req.Params["url"]); u != "" {
		host, err := URLHost(u)
		if err != nil {
			return Decision{Outcome: OutcomeDeny, Code: CodeTargetOutOfScope, Reason: "url parameter: " + err.Error()}
		}
		if !roe.PermitsHost(host) {
			return Decision{Outcome: OutcomeDeny, Code: CodeTargetOutOfScope, Reason: fmt.Sprintf("url host %q is outside the rules-of-engagement scope", host)}
		}
	}
	if !ValidTechnique(req.Technique) {
		return Decision{Outcome: OutcomeDeny, Code: CodeInvalidTechnique, Reason: "technique must be an ATT&CK technique id"}
	}
	if req.Risk.RequiresCleanup() {
		if strings.TrimSpace(req.CleanupPlan) == "" || req.CleanupExpiresAt == nil {
			return Decision{Outcome: OutcomeDeny, Code: CodeCleanupRequired, Reason: fmt.Sprintf("%s actions require a cleanup plan and a future cleanup expiry", req.Risk)}
		}
		if !req.CleanupExpiresAt.After(now) {
			return Decision{Outcome: OutcomeDeny, Code: CodeCleanupRequired, Reason: "cleanup expiry must be in the future"}
		}
		if roe.WindowEnd != nil && req.CleanupExpiresAt.After(*roe.WindowEnd) {
			return Decision{Outcome: OutcomeDeny, Code: CodeCleanupRequired, Reason: "cleanup expiry must not exceed the RoE window"}
		}
	}
	if !req.Risk.RequiresApproval() {
		if roe.Autonomy == AutonomyManual {
			return Decision{Outcome: OutcomeRequireApproval, Code: CodeManualApproval, Reason: "L0_manual requires operator approval for every action"}
		}
		return Decision{Outcome: OutcomeAllow, Code: CodeAllowedLowRisk, Reason: fmt.Sprintf("%s is allowed automatically within the approved scope", req.Risk)}
	}
	if approval == nil || !approval.Matches(req, now) {
		return Decision{Outcome: OutcomeRequireApproval, Code: CodeApprovalRequired, Reason: fmt.Sprintf("%s actions require a matching, unexpired operator approval", req.Risk)}
	}
	return Decision{Outcome: OutcomeAllow, Code: CodeApproved, Reason: fmt.Sprintf("approved by %s until %s", approval.Operator, approval.ExpiresAt.UTC().Format(time.RFC3339))}
}
