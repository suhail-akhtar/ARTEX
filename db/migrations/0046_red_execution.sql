-- Author: Suhail Akhtar — Enhancement: Red execution layer (technique parameters,
-- execution result, cleanup tracking and the running/succeeded/failed states).

ALTER TABLE red_actions DROP CONSTRAINT IF EXISTS red_actions_state_check;
ALTER TABLE red_actions ADD CONSTRAINT red_actions_state_check
    CHECK (state IN ('awaiting_approval', 'approved', 'running', 'succeeded', 'failed', 'denied'));

ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS params JSONB NOT NULL DEFAULT '{}';
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS exit_code INTEGER;
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS output TEXT NOT NULL DEFAULT '';
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS evidence JSONB NOT NULL DEFAULT '{}';
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS cleaned_at TIMESTAMPTZ;
ALTER TABLE red_actions ADD COLUMN IF NOT EXISTS cleanup_output TEXT NOT NULL DEFAULT '';
