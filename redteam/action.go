package redteam

import "time"

// ActionState is the persisted lifecycle state of a proposed action: the policy
// decision (awaiting_approval / approved / denied) and, once the execution layer
// runs an approved action, its execution outcome (running / succeeded / failed).
type ActionState string

const (
	StateAwaitingApproval ActionState = "awaiting_approval"
	StateApproved         ActionState = "approved"
	StateRunning          ActionState = "running"
	StateSucceeded        ActionState = "succeeded"
	StateFailed           ActionState = "failed"
	StateDenied           ActionState = "denied"
)

// Executed reports whether the state is the outcome of an execution attempt.
func (s ActionState) Executed() bool {
	return s == StateRunning || s == StateSucceeded || s == StateFailed
}

// Action is one proposed adversary-emulation action with its policy decision
// and, when executed, the captured result of the technique.
type Action struct {
	ID               int64             `json:"id"`
	RoEID            int64             `json:"roe_id"`
	Target           string            `json:"target"`
	Risk             RiskClass         `json:"risk"`
	Technique        string            `json:"technique"`
	Description      string            `json:"description,omitempty"`
	Params           map[string]string `json:"params,omitempty"`
	Hop              int               `json:"hop"`
	CleanupPlan      string            `json:"cleanup_plan,omitempty"`
	CleanupExpiresAt *time.Time        `json:"cleanup_expires_at,omitempty"`
	State            ActionState       `json:"state"`
	Decision         Decision          `json:"decision"`
	ApprovalID       *int64            `json:"approval_id,omitempty"`
	ExitCode         *int              `json:"exit_code,omitempty"`
	Output           string            `json:"output,omitempty"`
	Evidence         map[string]any    `json:"evidence,omitempty"`
	StartedAt        *time.Time        `json:"started_at,omitempty"`
	FinishedAt       *time.Time        `json:"finished_at,omitempty"`
	CleanedAt        *time.Time        `json:"cleaned_at,omitempty"`
	CleanupOutput    string            `json:"cleanup_output,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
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
// represents, for actions rebuilt from the database. Execution states keep the
// OutcomeAllow they were approved under.
func OutcomeFromState(s ActionState) DecisionOutcome {
	switch s {
	case StateApproved, StateRunning, StateSucceeded, StateFailed:
		return OutcomeAllow
	case StateAwaitingApproval:
		return OutcomeRequireApproval
	default:
		return OutcomeDeny
	}
}
