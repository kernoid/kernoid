-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Mail (KPR 0002): the mail store of each account, receiving, sending and sharing. Mail is data, not events. The raw
-- messages are in object storage, sealed per tenant.

-- The store -----------------------------------------------------------------------------------------------------------

-- One row per account that has used mail, calendars or contacts: its modification sequence and the bytes its data
-- takes. Every change to the store takes this row first.
CREATE TABLE mail_accounts (
    account_id           uuid        PRIMARY KEY REFERENCES accounts (id),
    tenant_id            uuid        NOT NULL REFERENCES tenants (id),
    modseq               bigint      NOT NULL DEFAULT 0 CHECK (modseq >= 0),
    -- Journal rows up to this modseq are gone: older states cannot be brought up to date.
    changes_floor        bigint      NOT NULL DEFAULT 0,
    used_bytes           bigint      NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),

    -- What the account chose (KPR 0002, 2). How long its Trash keeps emails; none: the tenant's days.
    trash_retention_days integer     CHECK (trash_retention_days BETWEEN 1 AND 3650),
    -- The address it sends from unless it picks another; none: its own.
    default_from         text,
    -- How long the web app holds what it sends, to take it back; 0: it sends at once.
    undo_send_seconds    integer     NOT NULL DEFAULT 0 CHECK (undo_send_seconds BETWEEN 0 AND 30),
    -- The names it gives the mail stores it reaches – its own and shared mailboxes –, shown instead of their addresses:
    -- `{ "<account id>": "<name>" }`.
    mailbox_names        jsonb       NOT NULL DEFAULT '{}',

    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mailboxes (
    id            uuid        PRIMARY KEY,
    account_id    uuid        NOT NULL REFERENCES mail_accounts (account_id),
    parent_id     uuid        REFERENCES mailboxes (id),
    name          text        NOT NULL,
    role          text        CHECK (role IN ('inbox', 'drafts', 'sent', 'archive', 'junk', 'trash')),
    sort_order    integer     NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
    is_subscribed boolean     NOT NULL DEFAULT true,
    uid_validity  bigint      NOT NULL CHECK (uid_validity BETWEEN 1 AND 4294967295),
    uid_next      bigint      NOT NULL DEFAULT 1 CHECK (uid_next BETWEEN 1 AND 4294967296),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX mailboxes_one_role ON mailboxes (account_id, role) WHERE role IS NOT NULL;
-- Names are unique among siblings; NULLS NOT DISTINCT makes it hold at the top as well.
CREATE UNIQUE INDEX mailboxes_unique_name ON mailboxes (account_id, parent_id, name) NULLS NOT DISTINCT;
CREATE INDEX mailboxes_by_parent ON mailboxes (parent_id);

CREATE TABLE threads (
    id         uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES mail_accounts (account_id)
);
CREATE INDEX threads_by_account ON threads (account_id);

CREATE TABLE emails (
    id                uuid        PRIMARY KEY,
    account_id        uuid        NOT NULL REFERENCES mail_accounts (account_id),
    thread_id         uuid        NOT NULL REFERENCES threads (id),
    size              bigint      NOT NULL CHECK (size >= 0),
    received_at       timestamptz NOT NULL,
    sent_at           timestamptz,
    message_id        text,
    in_reply_to       text[]      NOT NULL DEFAULT '{}',
    "references"      text[]      NOT NULL DEFAULT '{}',
    subject           text,
    from_addresses    jsonb       NOT NULL DEFAULT '[]',
    to_addresses      jsonb       NOT NULL DEFAULT '[]',
    cc_addresses      jsonb       NOT NULL DEFAULT '[]',
    bcc_addresses     jsonb       NOT NULL DEFAULT '[]',
    reply_to          jsonb       NOT NULL DEFAULT '[]',
    sender            jsonb       NOT NULL DEFAULT '[]',
    preview           text        NOT NULL DEFAULT '',
    has_attachment    boolean     NOT NULL DEFAULT false,
    keywords          text[]      NOT NULL DEFAULT '{}',
    -- The words of the text, for full-text search (KPR 0002, 13.1); null until the worker has indexed them.
    body_search       tsvector,

    -- An email encrypted to its account's key carries its summary encrypted the same way (KPR 0006, 5.2), as an OpenPGP
    -- message; `subject` and `preview` are then empty.
    encrypted         boolean     NOT NULL DEFAULT false,
    encrypted_summary bytea       CHECK (length(encrypted_summary) <= 65536),
    -- When encrypting a stored email is tried again, after it failed: one that cannot be read – or has no room for its
    -- copy – holds up no other.
    encrypt_after     timestamptz,

    -- IMAP's \Deleted belongs to an email in one mailbox (`email_mailboxes`).
    CONSTRAINT emails_deleted_is_no_keyword CHECK (NOT '$deleted' = ANY(keywords))
);
CREATE INDEX emails_by_account ON emails (account_id, received_at DESC);
CREATE INDEX emails_by_thread ON emails (thread_id, received_at);
CREATE INDEX emails_body_search ON emails USING gin (body_search);
CREATE INDEX emails_not_indexed ON emails (id) WHERE body_search IS NULL;

-- The mailboxes an email is in, with its IMAP UID there and the modseq of its last change there.
CREATE TABLE email_mailboxes (
    email_id   uuid        NOT NULL REFERENCES emails (id) ON DELETE CASCADE,
    mailbox_id uuid        NOT NULL REFERENCES mailboxes (id),
    uid        bigint      NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
    modseq     bigint      NOT NULL,
    -- IMAP's \Deleted (KPR 0002, 11.2): what EXPUNGE removes from this mailbox.
    deleted    boolean     NOT NULL DEFAULT false,
    -- When it entered the mailbox, for retention.
    added_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (email_id, mailbox_id)
);
CREATE UNIQUE INDEX email_mailboxes_by_uid ON email_mailboxes (mailbox_id, uid);

-- Threading (KPR 0002, 5): the message ids of each email, with a hash of its base subject.
CREATE TABLE email_thread_refs (
    account_id   uuid  NOT NULL REFERENCES mail_accounts (account_id),
    subject_hash bytea NOT NULL,
    message_ref  text  NOT NULL,
    email_id     uuid  NOT NULL REFERENCES emails (id) ON DELETE CASCADE,
    PRIMARY KEY (account_id, subject_hash, message_ref, email_id)
);
CREATE INDEX email_thread_refs_by_email ON email_thread_refs (email_id);

-- The journal of changes, for JMAP */changes (KPR 0002, 6); old rows are removed by the worker.
CREATE TABLE mail_changes (
    account_id  uuid        NOT NULL REFERENCES mail_accounts (account_id),
    modseq      bigint      NOT NULL,
    object_type text        NOT NULL CHECK (object_type IN ('mailbox', 'email', 'thread')),
    object_id   uuid        NOT NULL,
    change      text        NOT NULL CHECK (change IN ('created', 'updated', 'destroyed')),
    changed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, object_type, modseq, object_id)
);
CREATE INDEX mail_changes_by_age ON mail_changes (changed_at);

-- UIDs that left a mailbox, for VANISHED (RFC 7162); pruned like the journal.
CREATE TABLE mailbox_expunged (
    mailbox_id  uuid        NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    uid         bigint      NOT NULL,
    modseq      bigint      NOT NULL,
    expunged_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (mailbox_id, uid)
);
CREATE INDEX mailbox_expunged_by_modseq ON mailbox_expunged (mailbox_id, modseq);

-- Who may use whose mail (KPR 0002, 12.2): a read model of account.mail_access_set and account.mail_access_removed. A
-- grant is for the whole store (mailbox_id null) or one mailbox, to an account or a group.
CREATE TABLE mail_access (
    owner_id        uuid        NOT NULL REFERENCES accounts (id),
    mailbox_id      uuid,
    grantee_account uuid        REFERENCES accounts (id),
    grantee_group   uuid        REFERENCES groups (id) ON DELETE CASCADE,
    rights          text        NOT NULL,
    send_as         boolean     NOT NULL DEFAULT false,
    granted_at      timestamptz NOT NULL,
    CHECK ((grantee_account IS NULL) <> (grantee_group IS NULL))
);
CREATE UNIQUE INDEX mail_access_one_grant ON mail_access
    (owner_id, coalesce(mailbox_id, '00000000-0000-0000-0000-000000000000'), coalesce(grantee_account, grantee_group));
CREATE INDEX mail_access_by_account ON mail_access (grantee_account);
CREATE INDEX mail_access_by_group ON mail_access (grantee_group);

-- Receiving (KPR 0002, 9) ---------------------------------------------------------------------------------------------

-- What an account received, and what its script sent on: a delivery tried again is then not done again (KPR 0002, 9.4).
-- `key` is a hash of the Message-ID, with the address for what was sent on. Kept for a week.
CREATE TABLE mail_deliveries (
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id) ON DELETE CASCADE,
    key        bytea       NOT NULL,
    at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, key)
);
CREATE INDEX mail_deliveries_at ON mail_deliveries (at);

-- Sieve scripts of an account; at most one is active.
CREATE TABLE sieve_scripts (
    id         uuid        PRIMARY KEY,
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id),
    name       text        NOT NULL,
    content    text        NOT NULL,
    active     boolean     NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, name)
);
CREATE UNIQUE INDEX sieve_scripts_one_active ON sieve_scripts (account_id) WHERE active;

-- The vacation response of an account (RFC 8621, 8; KPR 0002, 9.1): when it is on and the time is within its dates,
-- mail delivered to the account is answered as a Sieve `vacation` would (RFC 5230) – after the account's own script.
CREATE TABLE vacation_responses (
    account_id uuid        PRIMARY KEY REFERENCES accounts (id),
    is_enabled boolean     NOT NULL DEFAULT false,
    from_date  timestamptz,
    to_date    timestamptz,
    subject    text,
    text_body  text,
    html_body  text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Whom an account's vacation reply went to, and until when it is not sent again (RFC 5230, 4.6).
CREATE TABLE sieve_vacation_sent (
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id),
    key        text        NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (account_id, key)
);

-- Sending (KPR 0002, 10) ----------------------------------------------------------------------------------------------

-- JMAP EmailSubmission objects: what was sent, through which identity (KPR 0002, 11.1). A submission held with HOLDFOR
-- is `pending` until its `send_at`, may be `canceled` until then, and is `final` once sent. Its message waits in object
-- storage (`submissions/<id>`), sealed like all content.
CREATE TABLE email_submissions (
    id            uuid        PRIMARY KEY,
    account_id    uuid        NOT NULL REFERENCES mail_accounts (account_id),
    email_id      uuid        NOT NULL,
    identity_id   text        NOT NULL,
    envelope_from text        NOT NULL,
    recipients    text[]      NOT NULL,
    send_at       timestamptz NOT NULL DEFAULT now(),
    undo_status   text        NOT NULL DEFAULT 'final' CHECK (undo_status IN ('pending', 'final', 'canceled')),
    -- The worker sending a held submission has it until then.
    leased_until  timestamptz
);
CREATE INDEX email_submissions_by_account ON email_submissions (account_id, send_at);
CREATE INDEX email_submissions_pending ON email_submissions (send_at) WHERE undo_status = 'pending';

-- The queue (KPR 0002, 10.2): outgoing messages; the message itself is in object storage, sealed with the tenant's key.
CREATE TABLE outbound_messages (
    id            uuid        PRIMARY KEY,
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    -- The account that sent it, if any (bounces and replies of Sieve have one too).
    account_id    uuid        REFERENCES accounts (id),
    -- Empty for bounces: they get no bounce of their own.
    envelope_from text        NOT NULL,
    size          bigint      NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- After this, recipients still waiting fail and are bounced.
    expires_at    timestamptz NOT NULL,
    -- When a worker may (again) tell the sender what failed.
    report_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE outbound_recipients (
    message_id      uuid        NOT NULL REFERENCES outbound_messages (id) ON DELETE CASCADE,
    address         text        NOT NULL,
    domain          text        NOT NULL,
    status          text        NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'delivered', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    -- The worker that delivers to it, and until when: one whose lease ran out changes nothing any more.
    lease           uuid,
    leased_until    timestamptz,
    last_error      text,
    -- What a refusal said, for the bounce: the server and its reply code.
    remote          text,
    code            smallint,
    -- Whether the sender was told that it failed. Until then the message stays.
    reported        boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (message_id, address)
);
CREATE INDEX outbound_recipients_due ON outbound_recipients (next_attempt_at, domain) WHERE status = 'queued';
CREATE INDEX outbound_recipients_unreported ON outbound_recipients (message_id)
    WHERE status = 'failed' AND NOT reported;

-- DKIM keys of a tenant's verified domains (KPR 0002, 10.3): the private key sealed with the main key, the public key
-- as published (SubjectPublicKeyInfo, DER). A domain has keys of two algorithms – RSA and Ed25519 (RFC 8463) –, each
-- under a selector of its own. A key is `next` (published, not yet signing: it signs once DNS shows its record),
-- `active` (signing) or `retired` (no longer signing; its record may go).
CREATE TABLE dkim_keys (
    domain         text        NOT NULL,
    selector       text        NOT NULL,
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    algorithm      text        NOT NULL CHECK (algorithm IN ('rsa', 'ed25519')),
    state          text        NOT NULL CHECK (state IN ('next', 'active', 'retired')),
    private_sealed bytea       NOT NULL,
    public_key     bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    state_since    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (domain, selector)
);
-- One key of an algorithm signs at a time, and one waits.
CREATE UNIQUE INDEX dkim_keys_one_active ON dkim_keys (domain, algorithm) WHERE state = 'active';
CREATE UNIQUE INDEX dkim_keys_one_next ON dkim_keys (domain, algorithm) WHERE state = 'next';

-- The Sender Rewriting Scheme (KPR 0002, 10.6): forwarded mail keeps its original sender in an SRS address of the
-- forwarding domain; the secret its hashes are made with is made at the first forward and never changes – a new one
-- would make the SRS addresses of the last 21 days unknown.
CREATE TABLE srs_secret (
    id         smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    secret     bytea       NOT NULL CHECK (length(secret) = 32),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- MTA-STS policies of the domains kernoid sends to (RFC 8461; KPR 0002, 10.4), kept for their max_age.
CREATE TABLE mta_sts_policies (
    domain     text        PRIMARY KEY,
    -- The id from the _mta-sts TXT record: a new one means a new policy.
    policy_id  text        NOT NULL,
    mode       text        NOT NULL CHECK (mode IN ('enforce', 'testing', 'none')),
    mx         text[]      NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
