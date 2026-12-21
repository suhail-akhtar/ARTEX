-- Author: Suhail Akhtar — Enhancement: opt-in ARTEX Red control plane
-- (authorized adversary emulation). These tables store rules of engagement,
-- proposed actions, operator approvals and the audit trail. The module is
-- disabled unless ARTEX_RED_TEAM=on; no row here executes anything by itself.

CREATE TABLE IF NOT EXISTS red_roe (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT        NOT NULL,
    authorization_ref  TEXT        NOT NULL,
    lab                BOOLEAN     NOT NULL DEFAULT false,
    targets            JSONB       NOT NULL DEFAULT '[]',
    exclusions         JSONB       NOT NULL DEFAULT '[]',
    allowed_risks      JSONB       NOT NULL DEFAULT '[]',
    autonomy           TEXT        NOT NULL,
    window_start       TIMESTAMPTZ,
    window_end         TIMESTAMPTZ,
    max_hosts          INTEGER     NOT NULL,
    max_hops           INTEGER     NOT NULL,
    status             TEXT        NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'revoked')),
    acknowledged_by    TEXT        NOT NULL DEFAULT '',
    acknowledged_at    TIMESTAMPTZ,
    kill_switch        BOOLEAN     NOT NULL DEFAULT false,
    kill_switch_reason TEXT        NOT NULL DEFAULT '',
    kill_switch_at     TIMESTAMPTZ,
    revoked_by         TEXT        NOT NULL DEFAULT '',
    revoked_at         TIMESTAMPTZ,
    revoked_reason     TEXT        NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS red_actions (
    id                 BIGSERIAL PRIMARY KEY,
    roe_id             BIGINT      NOT NULL REFERENCES red_roe(id) ON DELETE CASCADE,
    target             TEXT        NOT NULL,
    risk_class         TEXT        NOT NULL,
    technique          TEXT        NOT NULL,
    description        TEXT        NOT NULL DEFAULT '',
    hop                INTEGER     NOT NULL DEFAULT 0,
    cleanup_plan       TEXT        NOT NULL DEFAULT '',
    cleanup_expires_at TIMESTAMPTZ,
    state              TEXT        NOT NULL CHECK (state IN ('awaiting_approval', 'approved', 'denied')),
    decision_code      TEXT        NOT NULL DEFAULT '',
    decision_reason    TEXT        NOT NULL DEFAULT '',
    approval_id        BIGINT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS red_approvals (
    id            BIGSERIAL PRIMARY KEY,
    roe_id        BIGINT      NOT NULL REFERENCES red_roe(id) ON DELETE CASCADE,
    action_id     BIGINT      NOT NULL REFERENCES red_actions(id) ON DELETE CASCADE,
    target        TEXT        NOT NULL,
    risk_class    TEXT        NOT NULL,
    technique     TEXT        NOT NULL,
    operator      TEXT        NOT NULL,
    reason        TEXT        NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    revoked_reason TEXT       NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS red_audit (
    id         BIGSERIAL PRIMARY KEY,
    roe_id     BIGINT      NOT NULL REFERENCES red_roe(id) ON DELETE CASCADE,
    actor      TEXT        NOT NULL DEFAULT '',
    kind       TEXT        NOT NULL,
    detail     JSONB       NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_red_actions_roe ON red_actions(roe_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_red_approvals_action ON red_approvals(action_id);
CREATE INDEX IF NOT EXISTS idx_red_audit_roe ON red_audit(roe_id, id DESC);
