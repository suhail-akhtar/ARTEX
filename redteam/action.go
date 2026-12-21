package redteam

import "time"

// ActionState is the persisted lifecycle state of a proposed action. This
// control plane records decisions and approvals; execution adapters arrive in
// a later phase and consume only actions in StateApproved.
type ActionState string

const (
	StateAwaitingApproval ActionState = "awaiting_approval"
	StateApproved         ActionState = "approved"
	StateDenied           ActionState = "denied"
)

// Action is one proposed adversary-emulation action with its policy decision.
type Action struct {
	ID               int64       `json:"id"`
	RoEID            int64       `json:"roe_id"`
	Target           string      `json:"target"`
	Risk             RiskClass   `json:"risk"`
	Technique        string      `json:"technique"`
	Description      string      `json:"description,omitempty"`
	Hop              int         `json:"hop"`
	CleanupPlan      string      `json:"cleanup_plan,omitempty"`
	CleanupExpiresAt *time.Time  `json:"cleanup_expires_at,omitempty"`
	State            ActionState `json:"state"`
	Decision         Decision    `json:"decision"`
	ApprovalID       *int64      `json:"approval_id,omitempty"`
	CreatedAt        time.Time   `json:"created_at"`
	UpdatedAt        time.Time   `json:"updated_at"`
}

// AuditEntry is one append-only record of who did what in a RoE.
type AuditEntry struct {
	ID        int64          `json:"id"`
	RoEID     int64          `json:"roe_id"`
	Actor     string         `json:"actor"`
	Kind      string         `json:"kind"`
	Detail    map[string]any `json:"detail,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// OutcomeFromState maps a stored action state back to the policy outcome it
// represents, for actions rebuilt from the database.
func OutcomeFromState(s ActionState) DecisionOutcome {
	switch s {
	case StateApproved:
		return OutcomeAllow
	case StateAwaitingApproval:
		return OutcomeRequireApproval
	default:
		return OutcomeDeny
	}
}
