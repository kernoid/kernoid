-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Files (KPR 0005): the file store of each account – directories and files, their contents and versions, the journal of
-- changes – with the content in object storage, sealed per tenant and stored in parts. Its own store beside the mail
-- store: files do not need a mailbox.

-- The store -----------------------------------------------------------------------------------------------------------

-- One row per account that has used files: its modification sequence and the bytes its files take. Every change to the
-- account's files takes this row first.
CREATE TABLE file_accounts (
    account_id    uuid        PRIMARY KEY REFERENCES accounts (id),
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    modseq        bigint      NOT NULL DEFAULT 0 CHECK (modseq >= 0),
    -- Journal rows up to this modseq are gone: older states cannot be brought up to date.
    changes_floor bigint      NOT NULL DEFAULT 0,
    -- The contents of all files and their versions.
    used_bytes    bigint      NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE file_nodes (
    id             uuid        PRIMARY KEY,
    account_id     uuid        NOT NULL REFERENCES file_accounts (account_id),
    parent_id      uuid        REFERENCES file_nodes (id),
    node_type      text        NOT NULL CHECK (node_type IN ('directory', 'file')),
    name           text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 255),
    role           text        CHECK (role IN ('trash')),
    -- Files: the current content (references file_contents, see below), its size (as there, for queries) and type.
    content_id     uuid        UNIQUE,
    size           bigint      CHECK (size >= 0),
    media_type     text,
    executable     boolean,
    created        timestamptz NOT NULL,
    modified       timestamptz NOT NULL,
    accessed       timestamptz NOT NULL,
    changed        timestamptz NOT NULL DEFAULT now(),
    is_subscribed  boolean     NOT NULL DEFAULT true,
    -- Where a node lay before it went into a trash (KPR 0005, 4): while it is there it keeps the rights it had.
    trashed_from   uuid        REFERENCES file_nodes (id) ON DELETE SET NULL,

    -- Vaults (KPR 0006, 6): directories whose content only their members can read. A vault's root holds the vault's
    -- public key, which every writer encrypts to; each node inside names its vault, so that moves and copies across a
    -- vault's boundary can be refused and WebDAV and the content search leave vaults out. Inside a vault the name is an
    -- id the client chose, the real name an OpenPGP message of its own.
    vault_key      bytea       CHECK (length(vault_key) <= 65536),
    vault_id       uuid        REFERENCES file_nodes (id),
    encrypted_name bytea       CHECK (length(encrypted_name) <= 16384),
    -- A vault on a space (KPR 0006, 10): the account's apps keep it end to end on the relay. The store keeps only its
    -- directory, naming the space; nothing lies in it, and its name is an id (the real one is in the space).
    space_id       text        CHECK (space_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),

    CHECK ((node_type = 'file') = (content_id IS NOT NULL AND size IS NOT NULL AND media_type IS NOT NULL
                                   AND executable IS NOT NULL)),
    CHECK (role IS NULL OR node_type = 'directory'),
    CONSTRAINT file_nodes_vault_root
        CHECK ((vault_key IS NULL AND space_id IS NULL) OR (node_type = 'directory' AND vault_id = id)),
    CONSTRAINT file_nodes_vault_kind CHECK (vault_key IS NULL OR space_id IS NULL),
    CONSTRAINT file_nodes_vault_names CHECK (vault_id IS NULL OR encrypted_name IS NOT NULL OR space_id IS NOT NULL)
);
CREATE UNIQUE INDEX file_nodes_one_role ON file_nodes (account_id, role) WHERE role IS NOT NULL;
-- Names are unique among siblings; NULLS NOT DISTINCT makes it hold at the top as well.
CREATE UNIQUE INDEX file_nodes_unique_name ON file_nodes (account_id, parent_id, name) NULLS NOT DISTINCT;
CREATE INDEX file_nodes_by_parent ON file_nodes (parent_id);
CREATE INDEX file_nodes_by_origin ON file_nodes (trashed_from) WHERE trashed_from IS NOT NULL;
CREATE INDEX file_nodes_by_vault ON file_nodes (vault_id) WHERE vault_id IS NOT NULL;
CREATE UNIQUE INDEX file_nodes_by_space ON file_nodes (space_id) WHERE space_id IS NOT NULL;

-- The contents of a file: the current one and earlier versions (KPR 0005, 5 and 6). The parts lie below prefix in
-- object storage – files/<account>/<id>, or the upload's own prefix when a file took an upload; several contents may
-- share one prefix (copies), which goes to the garbage with the last of them.
CREATE TABLE file_contents (
    id             uuid        PRIMARY KEY,
    account_id     uuid        NOT NULL REFERENCES file_accounts (account_id),
    node_id        uuid        NOT NULL REFERENCES file_nodes (id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    prefix         text        NOT NULL,
    parts          integer     NOT NULL CHECK (parts >= 0),
    size           bigint      NOT NULL CHECK (size >= 0),
    sha256         bytea       NOT NULL,
    media_type     text        NOT NULL,
    -- The file's modification time while this was its content.
    modified       timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),

    -- The text of textual contents, for searching inside files (KPR 0005, 8). NULL: not looked at yet; an empty vector:
    -- nothing to search (not text, too large). A content that could not be read is tried again later, and holds up
    -- nobody else's.
    body_search    tsvector,
    index_attempts smallint    NOT NULL DEFAULT 0,
    index_after    timestamptz,

    -- Scanning for malware (module `clamav`; KPR 0005, 5): when it was last scanned, the malware found in it – it is
    -- then not handed out until a later scan finds it clean –, and why the last scan could not read it.
    scanned_at     timestamptz,
    malware        text,
    scan_error     text
);
CREATE INDEX file_contents_by_node ON file_contents (node_id, created_at);
CREATE INDEX file_contents_by_prefix ON file_contents (prefix);
CREATE INDEX file_contents_body_search ON file_contents USING gin (body_search);
CREATE INDEX file_contents_unindexed ON file_contents (id) WHERE body_search IS NULL;
CREATE INDEX file_contents_to_scan ON file_contents (scanned_at NULLS FIRST, created_at);
CREATE INDEX file_contents_to_scan_again ON file_contents (scanned_at) WHERE scan_error IS NOT NULL;

ALTER TABLE file_nodes ADD CONSTRAINT file_nodes_content FOREIGN KEY (content_id) REFERENCES file_contents (id)
    DEFERRABLE INITIALLY DEFERRED;

-- The journal of changes, for JMAP FileNode/changes (KPR 0005, 7); old rows are removed by the worker.
CREATE TABLE file_changes (
    account_id uuid        NOT NULL REFERENCES file_accounts (account_id),
    modseq     bigint      NOT NULL,
    node_id    uuid        NOT NULL,
    change     text        NOT NULL CHECK (change IN ('created', 'updated', 'destroyed')),
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, modseq, node_id)
);
CREATE INDEX file_changes_by_age ON file_changes (changed_at);

-- WebDAV locks (RFC 4918, 6 and 7) on nodes; they expire.
CREATE TABLE file_locks (
    token      text        PRIMARY KEY,
    account_id uuid        NOT NULL REFERENCES file_accounts (account_id),
    node_id    uuid        NOT NULL REFERENCES file_nodes (id) ON DELETE CASCADE,
    holder_id  uuid        NOT NULL REFERENCES accounts (id),
    exclusive  boolean     NOT NULL,
    deep       boolean     NOT NULL,
    owner_info text,
    expires_at timestamptz NOT NULL
);
CREATE INDEX file_locks_by_node ON file_locks (node_id);
CREATE INDEX file_locks_by_expiry ON file_locks (expires_at);

-- The secret of a vault, sealed to the OpenPGP key of each account that may read it – by members' apps, never readable
-- by kernoid: the vault's secret key, or for a vault on a space the member's recovery code (KPR 0006, 6 and 10).
CREATE TABLE file_vault_keys (
    vault_id   uuid        NOT NULL REFERENCES file_nodes (id) ON DELETE CASCADE,
    account_id uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sealed     bytea       NOT NULL CHECK (length(sealed) BETWEEN 1 AND 65536),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, account_id)
);

-- Sharing (KPR 0005, 11) ----------------------------------------------------------------------------------------------

-- Who may use whose files: a read model of account.file_access_set and account.file_access_removed. A grant is on one
-- directory and what lies below it, or on the whole store (node_id null). Rights are letters: r read, a add children, n
-- rename, d delete, w modify content, s share.
CREATE TABLE file_access (
    owner_id        uuid        NOT NULL REFERENCES accounts (id),
    node_id         uuid,
    grantee_account uuid        REFERENCES accounts (id),
    grantee_group   uuid        REFERENCES groups (id) ON DELETE CASCADE,
    rights          text        NOT NULL CHECK (rights ~ '^[randws]+$'),
    granted_at      timestamptz NOT NULL,
    CHECK ((grantee_account IS NULL) <> (grantee_group IS NULL))
);
CREATE UNIQUE INDEX file_access_one_grant ON file_access
    (owner_id, node_id, coalesce(grantee_account, grantee_group)) NULLS NOT DISTINCT;
CREATE INDEX file_access_by_account ON file_access (grantee_account);
CREATE INDEX file_access_by_group ON file_access (grantee_group);

-- Links to files for people without an account (KPR 0005, 11.3): a link opens one file or one directory with all below
-- it. A read model of account.file_link_added and account.file_link_removed; the token (as SHA-256) and the password
-- (as Argon2id) are written in the transaction of the event and never are in it.
CREATE TABLE file_links (
    id            uuid        PRIMARY KEY,
    owner_id      uuid        NOT NULL REFERENCES accounts (id),
    node_id       uuid        NOT NULL REFERENCES file_nodes (id) ON DELETE CASCADE,
    token_hash    bytea       NOT NULL UNIQUE,
    password_hash text,
    -- Read what it names, add files to the directory it names, or both. A link that only adds is a drop box: people put
    -- files in without seeing what is there.
    may_read      boolean     NOT NULL DEFAULT true,
    may_add       boolean     NOT NULL DEFAULT false,
    expires_at    timestamptz,
    created_by    text        NOT NULL,
    created_at    timestamptz NOT NULL,
    CONSTRAINT file_links_do_something CHECK (may_read OR may_add)
);
CREATE INDEX file_links_by_node ON file_links (node_id);
CREATE INDEX file_links_by_owner ON file_links (owner_id);

-- A link with a password, opened: what the browser shows instead of the password for a while (SHA-256).
CREATE TABLE file_link_access (
    token_hash bytea       PRIMARY KEY,
    link_id    uuid        NOT NULL REFERENCES file_links (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX file_link_access_by_link ON file_link_access (link_id);

-- Wrong passwords per link, counted in a window – anonymous callers cause no events.
CREATE TABLE file_link_failures (
    link_id      uuid        PRIMARY KEY REFERENCES file_links (id) ON DELETE CASCADE,
    failures     integer     NOT NULL,
    window_start timestamptz NOT NULL
);

-- Files added through a link, until the link's maker is told: one notice per link once nothing more has come in for a
-- while, then the rows go. Anonymous adds cause no events; this is a queue.
CREATE TABLE file_link_arrivals (
    id       uuid        PRIMARY KEY,
    link_id  uuid        NOT NULL REFERENCES file_links (id) ON DELETE CASCADE,
    name     text        NOT NULL,
    size     bigint      NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX file_link_arrivals_by_link ON file_link_arrivals (link_id, added_at);

-- Uploads (KPR 0005, 5) -----------------------------------------------------------------------------------------------

-- A blob uploaded through JMAP, for mail, calendars or files, in object storage in parts (upload/<account>/<id>/<n>);
-- kept a day. Until something uses it, it is its uploader's alone, in an account shared with others as well (RFC 8620,
-- 6.1), and the room for uploads is counted for each person.
CREATE TABLE jmap_uploads (
    id           uuid        PRIMARY KEY,
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    uploader_id  uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    content_type text        NOT NULL,
    size         bigint      NOT NULL,
    -- Null: one object, without parts.
    parts        integer     CHECK (parts >= 0),
    sha256       bytea,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX jmap_uploads_by_expiry ON jmap_uploads (expires_at);
CREATE INDEX jmap_uploads_by_uploader ON jmap_uploads (uploader_id, account_id, expires_at);

-- Upload sessions (KPR 0005, 5.1): one large upload in parts that belong together. The parts lie where those of the
-- finished upload do, below `upload/<account>/<id>`; the upload gets the session's id.
CREATE TABLE upload_sessions (
    id           uuid        PRIMARY KEY,
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    uploader_id  uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    content_type text        NOT NULL,
    -- Of the whole, as announced: its room is taken from the start.
    size         bigint      NOT NULL CHECK (size >= 0),
    -- A day after the last activity.
    expires_at   timestamptz NOT NULL,
    -- When the parts written so far are garbage; later than expires_at, and put off with it.
    garbage_at   timestamptz NOT NULL
);
CREATE INDEX upload_sessions_by_uploader ON upload_sessions (uploader_id, account_id, expires_at);
CREATE INDEX upload_sessions_by_expiry ON upload_sessions (expires_at);

-- The hash is there before the part is written, and never changes: whatever writes the part writes the same.
CREATE TABLE upload_session_parts (
    session_id uuid    NOT NULL REFERENCES upload_sessions (id) ON DELETE CASCADE,
    number     integer NOT NULL CHECK (number >= 0),
    sha256     bytea   NOT NULL,
    stored     boolean NOT NULL DEFAULT false,
    PRIMARY KEY (session_id, number)
);
