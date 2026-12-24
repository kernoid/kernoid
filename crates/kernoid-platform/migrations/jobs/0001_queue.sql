-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The queue (KPR 0018, 3): jobs, schedules, runners and the logs and results of runners' jobs – in kernoid's schema
-- (one history: kernoid-store's migrations link this file) or in a program's own (kernoid_platform::jobs::MIGRATOR,
-- with a history table of its own). Written so that it runs once more on tables that exist.

CREATE TABLE IF NOT EXISTS queue_jobs (
    id            uuid        PRIMARY KEY,
    kind          text        NOT NULL CHECK (length(kind) BETWEEN 1 AND 200),
    payload       jsonb       NOT NULL CHECK (octet_length(payload::text) <= 262144),
    key           text        CHECK (length(key) BETWEEN 1 AND 500),
    key_mode      text        CHECK (key_mode IN ('dedupe', 'exclusive')),
    state         text        NOT NULL CHECK (state IN ('ready', 'running', 'done', 'failed', 'cancelled')),
    priority      smallint    NOT NULL DEFAULT 0 CHECK (priority BETWEEN -100 AND 100),
    run_at        timestamptz NOT NULL,
    attempts      integer     NOT NULL DEFAULT 0,
    max_attempts  integer     NOT NULL CHECK (max_attempts >= 1),
    -- Every attempt there was; `attempts` starts again when an operator retries the job.
    attempts_ever bigint      NOT NULL DEFAULT 0,
    lease_until   timestamptz,
    -- The worker or runner holding the lease.
    worker        text,
    -- A running job asked to stop: it ends cancelled, whatever its handler says.
    cancelling    boolean     NOT NULL DEFAULT false,
    last_error    text        CHECK (length(last_error) <= 4096),
    -- For runners: the capabilities one needs to take the job. NULL: a job for the program's own workers.
    requires      text[],
    -- The accounts whose runners may take the job. NULL: everyone's.
    accounts      text[],
    schedule      text,
    scheduled_for timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    CHECK ((key IS NULL) = (key_mode IS NULL))
);
-- One waiting job per deduping key; one running job per exclusive key; one job per run of a schedule.
CREATE UNIQUE INDEX IF NOT EXISTS queue_jobs_dedupe ON queue_jobs (key) WHERE state = 'ready' AND key_mode = 'dedupe';
CREATE UNIQUE INDEX IF NOT EXISTS queue_jobs_exclusive ON queue_jobs (key)
    WHERE state = 'running' AND key_mode = 'exclusive';
CREATE UNIQUE INDEX IF NOT EXISTS queue_jobs_runs ON queue_jobs (schedule, scheduled_for) WHERE schedule IS NOT NULL;
CREATE INDEX IF NOT EXISTS queue_jobs_due ON queue_jobs (priority DESC, run_at) WHERE state = 'ready';
CREATE INDEX IF NOT EXISTS queue_jobs_leases ON queue_jobs (lease_until) WHERE state = 'running';
-- Counting the jobs of a state and kind, and paging through them; texts by their bytes (KPR 0025, 3).
CREATE INDEX IF NOT EXISTS queue_jobs_kinds ON queue_jobs (state COLLATE "C", kind COLLATE "C", id);
CREATE INDEX IF NOT EXISTS queue_jobs_finished ON queue_jobs (finished_at) WHERE state IN ('done', 'cancelled');

CREATE TABLE IF NOT EXISTS queue_schedules (
    name         text        PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 200),
    kind         text        NOT NULL CHECK (length(kind) BETWEEN 1 AND 200),
    payload      jsonb       NOT NULL,
    -- A cron expression in a time zone, or one instant.
    cron         text,
    zone         text,
    at           timestamptz,
    missed       text        NOT NULL,
    priority     smallint    NOT NULL DEFAULT 0 CHECK (priority BETWEEN -100 AND 100),
    max_attempts integer     NOT NULL DEFAULT 10 CHECK (max_attempts >= 1),
    -- The last run made, or the moment a cron schedule was made; NULL for an instant that has not run.
    last_run     timestamptz,
    paused       boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK ((cron IS NULL) <> (at IS NULL))
);

CREATE TABLE IF NOT EXISTS queue_runners (
    id           uuid        PRIMARY KEY,
    name         text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    -- Who registered it: the service account of the token (its subject).
    account      text        NOT NULL,
    capabilities text[]      NOT NULL,
    kinds        text[]      NOT NULL,
    version      text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS queue_logs (
    job    uuid        NOT NULL REFERENCES queue_jobs (id) ON DELETE CASCADE,
    seq    bigint      NOT NULL,
    at     timestamptz NOT NULL DEFAULT now(),
    stream text        NOT NULL CHECK (stream IN ('stdout', 'stderr', 'event')),
    text   text        NOT NULL CHECK (octet_length(text) <= 16384),
    PRIMARY KEY (job, seq)
);

-- What runners hand back: the bytes are in the program's object storage, here their name, hash and size.
CREATE TABLE IF NOT EXISTS queue_results (
    job        uuid        NOT NULL REFERENCES queue_jobs (id) ON DELETE CASCADE,
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    sha256     bytea       NOT NULL CHECK (length(sha256) = 32),
    size       bigint      NOT NULL,
    -- The attempt it is of, counted as `attempts_ever`; a result sent again replaces its entry.
    attempt    bigint      NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job, name)
);

-- What the runtime role of the program (or kernoid) may do with the queue's tables.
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
