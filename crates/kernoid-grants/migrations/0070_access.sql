-- SPDX-License-Identifier: AGPL-3.0-or-later
-- A program's tuples of access (RFC 0016, 13.2), in the program's database, with a history of their own.

-- One row: the revision of the last change, and the revision before which removed tuples were pruned. Writers take it
-- first (`UPDATE … RETURNING`), so revisions follow the order of commits, without gaps.
CREATE TABLE access_state (
    one           boolean PRIMARY KEY DEFAULT true CHECK (one),
    revision      bigint  NOT NULL DEFAULT 0 CHECK (revision >= 0),
    pruned_before bigint  NOT NULL DEFAULT 0 CHECK (pruned_before >= 0 AND pruned_before <= revision)
);
INSERT INTO access_state DEFAULT VALUES;

-- The schemas installed, the latest in force.
CREATE TABLE access_schema (
    version    integer     PRIMARY KEY CHECK (version > 0),
    text       text        NOT NULL,
    hash       bytea       NOT NULL CHECK (length(hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Tuples with their history: written at `added_rev`, taken away at `removed_rev`. The subject is an object
-- (`subject_relation` empty), everyone of a type (`subject_id` '*') or a subject set.
CREATE TABLE access_tuples (
    id               bigserial   PRIMARY KEY,
    object_type      text        NOT NULL,
    object_id        text        NOT NULL,
    relation         text        NOT NULL,
    subject_type     text        NOT NULL,
    subject_id       text        NOT NULL,
    subject_relation text        NOT NULL DEFAULT '',
    valid_from       timestamptz,
    valid_until      timestamptz,
    added_rev        bigint      NOT NULL CHECK (added_rev > 0),
    added_by         text        NOT NULL,
    removed_rev      bigint      CHECK (removed_rev > added_rev),
    removed_by       text,
    CHECK ((removed_rev IS NULL) = (removed_by IS NULL)),
    CHECK (valid_until > valid_from)
);
CREATE INDEX access_tuples_object ON access_tuples (object_type, object_id, relation, added_rev);
CREATE INDEX access_tuples_subject ON access_tuples (subject_type, subject_id, subject_relation, added_rev);
CREATE INDEX access_tuples_removed ON access_tuples (removed_rev) WHERE removed_rev IS NOT NULL;

-- Every change at its revision; never deleted. A prune is a change too, without a tuple.
CREATE TABLE access_changes (
    rev      bigint      PRIMARY KEY CHECK (rev > 0),
    at       timestamptz NOT NULL DEFAULT now(),
    actor    text        NOT NULL,
    op       text        NOT NULL CHECK (op IN ('add', 'remove', 'prune')),
    -- `object#relation@subject`, with its validity in the tuple's columns; empty for a prune.
    tuple    text        NOT NULL,
    valid_from  timestamptz,
    valid_until timestamptz
);

-- What a program's runtime role needs (RFC 0016, 13.2): select and insert everywhere, update only what takes a tuple
-- away and moves the revision, delete only removed tuples (a prune). A program calls it from its own migrations.
CREATE FUNCTION access_grant_runtime(role name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('GRANT SELECT ON access_state, access_schema, access_tuples, access_changes TO %I', role);
    EXECUTE format('GRANT INSERT ON access_schema, access_tuples, access_changes TO %I', role);
    EXECUTE format('GRANT UPDATE (revision, pruned_before) ON access_state TO %I', role);
    EXECUTE format('GRANT UPDATE (removed_rev, removed_by) ON access_tuples TO %I', role);
    EXECUTE format('GRANT DELETE ON access_tuples TO %I', role);
    EXECUTE format('GRANT USAGE ON SEQUENCE access_tuples_id_seq TO %I', role);
END
$$;
