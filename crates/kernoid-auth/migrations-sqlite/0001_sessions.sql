-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The sessions of a program that logs in with kernoid-auth (KPR 0008, 8), in the program's SQLite database: the table
-- of the same name and columns as in PostgreSQL. A session is found by the hash of its id – the id itself is only in
-- the browser's cookie.
CREATE TABLE kernoid_auth_sessions (
    id_hash          BLOB    PRIMARY KEY CHECK (length(id_hash) = 32),
    principal        TEXT    NOT NULL,
    id_token         TEXT    NOT NULL,
    -- From the principal, to end the sessions a back-channel logout names.
    subject          TEXT    NOT NULL,
    provider_session TEXT,
    -- Milliseconds since 1970-01-01 UTC.
    expires_at       INTEGER NOT NULL
) STRICT;
CREATE INDEX kernoid_auth_sessions_by_subject ON kernoid_auth_sessions (subject);
CREATE INDEX kernoid_auth_sessions_by_provider_session ON kernoid_auth_sessions (provider_session);
