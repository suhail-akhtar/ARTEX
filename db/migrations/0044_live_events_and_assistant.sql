-- Live events, assistant proposals and the operator action log.
--
-- Live events: each trigger below sends a small JSON notice on channel
-- artex_events when its transaction commits. The server LISTENs on one
-- connection and fans the notices out to the console's single event stream
-- (GET /api/events), which replaces most of the console's polling. A notice
-- carries ids and states only, never row content: a browser that receives one
-- refetches through the normal, authorized API.

CREATE OR REPLACE FUNCTION artex_events_intercept_pending() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'pending' THEN
            PERFORM pg_notify('artex_events', json_build_object('type', 'approval.created',
                'id', NEW.id, 'task', NEW.task_id, 'conv', NEW.conversation_id)::text);
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.status = 'pending' THEN
            PERFORM pg_notify('artex_events', json_build_object('type', 'approval.decided',
                'id', OLD.id, 'task', OLD.task_id, 'conv', OLD.conversation_id, 'status', 'deleted')::text);
        END IF;
    ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'approval.decided',
            'id', NEW.id, 'task', NEW.task_id, 'conv', NEW.conversation_id, 'status', NEW.status)::text);
    END IF;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_intercept_pending ON intercept_pending;
CREATE TRIGGER trg_events_intercept_pending
    AFTER INSERT OR DELETE OR UPDATE OF status ON intercept_pending
    FOR EACH ROW EXECUTE FUNCTION artex_events_intercept_pending();

-- Scope rows change in bulk (auto-fill inserts hundreds), so one notice per
-- statement; the listener refetches the pending scope requests.
CREATE OR REPLACE FUNCTION artex_events_task_scope() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('artex_events', json_build_object('type', 'scope.changed')::text);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_task_scope ON task_scope;
CREATE TRIGGER trg_events_task_scope
    AFTER INSERT OR UPDATE OR DELETE ON task_scope
    FOR EACH STATEMENT EXECUTE FUNCTION artex_events_task_scope();

CREATE OR REPLACE FUNCTION artex_events_findings() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'finding.created',
            'id', NEW.id, 'task', NEW.task_id, 'severity', NEW.severity)::text);
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'finding.updated',
            'id', OLD.id, 'task', OLD.task_id, 'status', 'deleted')::text);
    ELSIF NEW.status IS DISTINCT FROM OLD.status OR NEW.severity IS DISTINCT FROM OLD.severity
          OR NEW.name IS DISTINCT FROM OLD.name THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'finding.updated',
            'id', NEW.id, 'task', NEW.task_id, 'status', NEW.status, 'severity', NEW.severity)::text);
    END IF;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_findings ON findings;
CREATE TRIGGER trg_events_findings
    AFTER INSERT OR UPDATE OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION artex_events_findings();

CREATE OR REPLACE FUNCTION artex_events_tasks() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'task.status', 'task', OLD.id::text, 'status', 'deleted')::text);
    ELSIF TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status OR NEW.paused IS DISTINCT FROM OLD.paused
          OR NEW.queued IS DISTINCT FROM OLD.queued OR NEW.name IS DISTINCT FROM OLD.name
          OR NEW.turbo IS DISTINCT FROM OLD.turbo OR NEW.target_gate IS DISTINCT FROM OLD.target_gate THEN
        PERFORM pg_notify('artex_events', json_build_object('type', 'task.status', 'task', NEW.id::text,
            'status', NEW.status, 'paused', NEW.paused, 'queued', NEW.queued)::text);
    END IF;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_tasks ON tasks;
CREATE TRIGGER trg_events_tasks
    AFTER INSERT OR UPDATE OR DELETE ON tasks
    FOR EACH ROW EXECUTE FUNCTION artex_events_tasks();

-- Intents are exploration nodes; the server maps exploration_id to its task.
CREATE OR REPLACE FUNCTION artex_events_intents() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('artex_events', json_build_object('type', 'intent.status',
        'exp', NEW.exploration_id, 'id', NEW.id, 'state', NEW.state)::text);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_intents_ins ON exploration_nodes;
CREATE TRIGGER trg_events_intents_ins
    AFTER INSERT ON exploration_nodes
    FOR EACH ROW WHEN (NEW.kind = 'intent')
    EXECUTE FUNCTION artex_events_intents();
DROP TRIGGER IF EXISTS trg_events_intents_upd ON exploration_nodes;
CREATE TRIGGER trg_events_intents_upd
    AFTER UPDATE OF state ON exploration_nodes
    FOR EACH ROW WHEN (NEW.kind = 'intent' AND OLD.state IS DISTINCT FROM NEW.state)
    EXECUTE FUNCTION artex_events_intents();

-- A worker's ask_operator question is a user-kind activity row with this prefix
-- (server/ask_operator.go). Only those rows fire: the activity table is the
-- busiest table in the database.
CREATE OR REPLACE FUNCTION artex_events_questions() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('artex_events', json_build_object('type', 'question.created',
        'exp', NEW.exploration_id, 'id', NEW.node_id)::text);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_questions ON activity;
CREATE TRIGGER trg_events_questions
    AFTER INSERT ON activity
    FOR EACH ROW WHEN (NEW.kind = 'user' AND NEW.summary LIKE 'OPERATOR INPUT REQUESTED:%')
    EXECUTE FUNCTION artex_events_questions();

CREATE OR REPLACE FUNCTION artex_events_conversation_activity() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('artex_events', json_build_object('type', 'conversation.activity',
        'conv', NEW.conversation_id, 'id', NEW.id, 'kind', NEW.kind)::text);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_conversation_activity ON conversation_activities;
CREATE TRIGGER trg_events_conversation_activity
    AFTER INSERT ON conversation_activities
    FOR EACH ROW EXECUTE FUNCTION artex_events_conversation_activity();

-- Where a conversation came from: chat (an operator opened it), trigger (an
-- agent trigger fired, e.g. the report writer on report_finding) or retest. The
-- chat list shows operator conversations first and folds the rest away.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT 'chat';
UPDATE conversations c SET origin = 'retest'
 WHERE origin = 'chat' AND EXISTS (SELECT 1 FROM finding_retests r WHERE r.conversation_id = c.id);
UPDATE conversations SET origin = 'trigger'
 WHERE origin = 'chat' AND title ~ '^[A-Za-z-]+ trigger · ';

-- Assistant proposals: an action the assistant prepared that runs only when an
-- operator confirms it. request is built by the server from typed tool
-- arguments ({method, path, body} of one allow-listed API call), never written
-- by the model; confirming replays it through the normal API with the
-- confirming operator's session.
CREATE TABLE IF NOT EXISTS assistant_proposals (
    id              BIGSERIAL PRIMARY KEY,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL DEFAULT '',
    task_id         BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    request         JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'running', 'confirmed', 'dismissed', 'failed')),
    result          JSONB,
    decided_by      TEXT NOT NULL DEFAULT '',
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assistant_proposals_open ON assistant_proposals(created_at DESC) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_assistant_proposals_conv ON assistant_proposals(conversation_id, id);

CREATE OR REPLACE FUNCTION artex_events_proposals() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('artex_events', json_build_object('type', 'proposal.changed',
        'id', NEW.id, 'conv', NEW.conversation_id, 'status', NEW.status)::text);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS trg_events_proposals ON assistant_proposals;
CREATE TRIGGER trg_events_proposals
    AFTER INSERT OR UPDATE OF status ON assistant_proposals
    FOR EACH ROW EXECUTE FUNCTION artex_events_proposals();

-- Operator action log: who changed what, when and from where. source is ui (a
-- console request), assistant (a tool the assistant ran), proposal (an operator
-- confirmed an assistant proposal) or telegram. undo, when set, names the
-- request that reverses an assistant action.
CREATE TABLE IF NOT EXISTS operator_actions (
    id              BIGSERIAL PRIMARY KEY,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor           TEXT NOT NULL DEFAULT '',
    source          TEXT NOT NULL,
    action          TEXT NOT NULL,
    target          TEXT NOT NULL DEFAULT '',
    summary         TEXT NOT NULL DEFAULT '',
    status          INTEGER NOT NULL DEFAULT 0,
    ok              BOOLEAN NOT NULL DEFAULT true,
    conversation_id BIGINT,
    task_id         BIGINT,
    undo            JSONB,
    undone_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_operator_actions_time ON operator_actions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_operator_actions_source ON operator_actions(source, created_at DESC);
