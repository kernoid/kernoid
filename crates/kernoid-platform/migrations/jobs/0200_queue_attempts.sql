-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Attempts in the queue (KPR 0018, 4.2): a job's logs and results say which attempt they are of, and a result sent again
-- replaces its entry in the manifest. Jobs may be bound to the accounts of runners. Written so that it runs once more
-- on tables that have it.

-- Every attempt there was; `attempts` starts again when an operator retries the job.
ALTER TABLE queue_jobs ADD COLUMN IF NOT EXISTS attempts_ever bigint NOT NULL DEFAULT 0;
UPDATE queue_jobs SET attempts_ever = attempts WHERE attempts_ever < attempts;
-- The accounts whose runners may take the job. NULL: everyone's.
ALTER TABLE queue_jobs ADD COLUMN IF NOT EXISTS accounts text[];
-- The attempt a result is of, counted as `attempts_ever`.
ALTER TABLE queue_results ADD COLUMN IF NOT EXISTS attempt bigint NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION jobs_grant_runtime(runtime name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- Jobs are added, claimed, renewed, finished, retried, cancelled; old ones removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON queue_jobs TO %I', runtime);
    -- Schedules are put, paused and removed; making runs moves their last run.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON queue_schedules TO %I', runtime);
    -- Runners register, are seen, and are removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON queue_runners TO %I', runtime);
    -- Logs are written once and go with their job (a line resent is the same line).
    EXECUTE format('GRANT SELECT, INSERT ON queue_logs TO %I', runtime);
    -- So do results, but one sent again is the newer one.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON queue_results TO %I', runtime);
END
$$;

REVOKE ALL ON FUNCTION jobs_grant_runtime(name) FROM PUBLIC;
