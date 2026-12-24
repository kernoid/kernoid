-- SPDX-License-Identifier: AGPL-3.0-or-later
-- What runs beside the stores: certificates, repeated requests, push subscriptions, notifications, privacy and the
-- tables of modules. Webhooks and limits have tables of kernoid-platform's own declaration (KPR 0025, 3), which
-- `kernoid migrate` makes after these.

-- Certificates from an ACME CA (RFC 8555; KPR 0024, 1) ----------------------------------------------------------------

-- For the instances' domains, kept in PostgreSQL so that every process of an installation serves them and answers the
-- CA's HTTP-01 challenges.

-- The installation's account at a CA; its key sealed with the main key.
CREATE TABLE acme_accounts (
    directory          text        PRIMARY KEY,
    credentials_sealed bytea       NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

-- A certificate per domain: the chain (PEM) and its private key, sealed with the main key.
CREATE TABLE tls_certificates (
    domain     text        PRIMARY KEY,
    chain_pem  text        NOT NULL,
    key_sealed bytea       NOT NULL,
    not_after  timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- HTTP-01 challenges being answered: token and key authorization, as the CA expects them under
-- /.well-known/acme-challenge/<token>.
CREATE TABLE acme_challenges (
    token             text        PRIMARY KEY,
    key_authorization text        NOT NULL,
    expires_at        timestamptz NOT NULL
);

-- Orders that failed, so that the next attempt waits (the CA's rate limits).
CREATE TABLE acme_orders (
    domain          text        PRIMARY KEY,
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text
);

-- The administration API (KPR 0024, 4) --------------------------------------------------------------------------------

-- The answer to a request with an idempotency key, given again for 24 hours.
CREATE TABLE idempotent_requests (
    instance_id  uuid        NOT NULL REFERENCES instances (id),
    -- Who asked, for which tenant.
    scope        text        NOT NULL,
    key          text        NOT NULL,
    request_hash bytea       NOT NULL,
    -- Whoever takes over an abandoned request gets a turn of their own, so that the late answer of the first does not
    -- replace theirs.
    turn         uuid        NOT NULL DEFAULT gen_random_uuid(),
    -- Null: the request is still being worked on.
    status       smallint,
    etag         text,
    body         bytea,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_id, scope, key)
);
CREATE INDEX idempotent_requests_created ON idempotent_requests (created_at);

-- Push (KPR 0019, 10) -------------------------------------------------------------------------------------------------

-- Push subscriptions (RFC 8620, 7.2): a device – the web app's service worker, an app with UnifiedPush – asks to be
-- woken through a push service while no connection is open. kernoid verifies the URL first, then sends a StateChange
-- there, encrypted for the device (RFC 8291) and signed with the instance's VAPID key (RFC 8292).
CREATE TABLE push_subscriptions (
    id                uuid        PRIMARY KEY,
    account_id        uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_client_id  text        NOT NULL CHECK (length(device_client_id) BETWEEN 1 AND 255),
    url               text        NOT NULL CHECK (length(url) <= 2048),
    -- The device's P-256 public key (65 bytes, uncompressed) and authentication secret (16 bytes), RFC 8291.
    p256dh            bytea       CHECK (length(p256dh) = 65),
    auth              bytea       CHECK (length(auth) = 16),
    verification_code text        NOT NULL,
    verified          boolean     NOT NULL DEFAULT false,
    expires           timestamptz NOT NULL,
    -- The data types wanted; NULL: all.
    types             text[],
    -- What it was told last, per JMAP account and type (KPR 0019, 10.2):
    -- {"<account>": {"Email": "42", "EmailDelivery": "7"}}.
    sent              jsonb       NOT NULL DEFAULT '{}',
    sent_at           timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    -- The login it was made with, and ends with (RFC 8620, 7.2): a session, an application's (its family of tokens), an
    -- app password, or the account's own password as set at that time.
    session_id        uuid        REFERENCES sessions (id) ON DELETE CASCADE,
    token_family      text        REFERENCES auth_requests (id) ON DELETE CASCADE,
    app_password_id   uuid        REFERENCES account_app_passwords (id) ON DELETE CASCADE,
    password_set      timestamptz,
    CHECK ((p256dh IS NULL) = (auth IS NULL)),
    CHECK (num_nonnulls(session_id, token_family, app_password_id, password_set) <= 1)
);
CREATE INDEX push_subscriptions_by_account ON push_subscriptions (account_id);
CREATE INDEX push_subscriptions_by_session ON push_subscriptions (session_id);
CREATE INDEX push_subscriptions_by_family ON push_subscriptions (token_family);
CREATE INDEX push_subscriptions_by_app_password ON push_subscriptions (app_password_id);

-- The VAPID key of an instance: an ECDSA P-256 key, its private half sealed with the main key.
CREATE TABLE web_push_keys (
    instance_id    uuid        PRIMARY KEY REFERENCES instances (id),
    private_sealed bytea       NOT NULL,
    public_key     bytea       NOT NULL CHECK (length(public_key) = 65),
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- Notifications (KPR 0019, 7) -----------------------------------------------------------------------------------------

-- Telling a person something on the channel they chose – the inbox, push, mail – for kernoid and for programs that send
-- through it. Recipients are opaque text, so that a program without kernoid takes the same tables into its own database
-- (KPR 0008, 15): in kernoid they are account ids.

-- The kinds a program declared (KPR 0019, 1.1): their default channels and urgency, whether a tenant may make them
-- mandatory, whether they are security kinds, their group texts.
CREATE TABLE notify_kinds (
    program      text        NOT NULL CHECK (length(program) BETWEEN 1 AND 100),
    kind         text        NOT NULL CHECK (length(kind) BETWEEN 1 AND 100),
    -- The program's name as people read it, in mail.
    program_name text        NOT NULL CHECK (length(program_name) BETWEEN 1 AND 200),
    spec         jsonb       NOT NULL,
    declared_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (program, kind)
);

-- Each recipient's inbox state for JMAP (`Notification/changes`): the last modseq given out.
CREATE TABLE notify_recipients (
    recipient text   PRIMARY KEY CHECK (length(recipient) BETWEEN 1 AND 255),
    modseq    bigint NOT NULL DEFAULT 0,
    -- Changes since a state below this were pruned: `Notification/changes` cannot tell them.
    floor     bigint NOT NULL DEFAULT 0
);

-- Notices (KPR 0019, 1). `content` is sealed by the server (the tenant's key in kernoid) unless `sealed` names the form
-- the sending device sealed it in – then it is the sealed bytes as they came (KPR 0019, 6).
CREATE TABLE notify_notices (
    id             uuid        PRIMARY KEY,
    recipient      text        NOT NULL REFERENCES notify_recipients (recipient),
    tenant_id      uuid,
    program        text        NOT NULL,
    kind           text        NOT NULL,
    subject        text        NOT NULL CHECK (length(subject) BETWEEN 1 AND 500),
    urgency        text        NOT NULL CHECK (urgency IN ('low', 'normal', 'high', 'urgent')),
    content        bytea       NOT NULL CHECK (length(content) <= 65536),
    sealed         text        CHECK (sealed IN ('stream', 'openpgp')),
    -- For notices sealed to a person of a space: which space and person.
    sealed_to      jsonb,
    language       text        NOT NULL,
    created        timestamptz NOT NULL,
    expires        timestamptz,
    is_read        boolean     NOT NULL DEFAULT false,
    is_archived    boolean     NOT NULL DEFAULT false,
    archived_at    timestamptz,
    created_modseq bigint      NOT NULL,
    modseq         bigint      NOT NULL,
    FOREIGN KEY (program, kind) REFERENCES notify_kinds (program, kind)
);
-- Texts are ordered by their bytes, whatever the database was made with (KPR 0025, 3).
CREATE INDEX notify_notices_by_program ON notify_notices (program, recipient, created);
-- The inbox, newest first.
CREATE INDEX notify_notices_newest ON notify_notices (recipient COLLATE "C", created DESC, id DESC);
CREATE INDEX notify_notices_subject ON notify_notices
    (recipient COLLATE "C", program COLLATE "C", kind COLLATE "C", subject COLLATE "C", created, id);
-- What `Notification/changes` tells, in the order it happened.
CREATE INDEX notify_notices_made ON notify_notices (recipient COLLATE "C", created_modseq, id);
CREATE INDEX notify_notices_changed ON notify_notices (recipient COLLATE "C", modseq, id);
-- What is cleaned up.
CREATE INDEX notify_notices_expiring ON notify_notices (expires) WHERE expires IS NOT NULL;
CREATE INDEX notify_notices_archived ON notify_notices (archived_at) WHERE archived_at IS NOT NULL;

-- Notices destroyed, for `Notification/changes`; pruned with the journal.
CREATE TABLE notify_destroyed (
    recipient text        NOT NULL,
    id        uuid        NOT NULL,
    modseq    bigint      NOT NULL,
    at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (recipient, id)
);
CREATE INDEX notify_destroyed_changed ON notify_destroyed (recipient COLLATE "C", modseq, id);
CREATE INDEX notify_destroyed_old ON notify_destroyed (at);

-- Each channel of a notice (KPR 0019, 2): `waiting` until `due`, `collected` into the next collection, then `sent` – or
-- `undelivered` once given up, `dropped` when it expired or the channel was switched off before it went.
CREATE TABLE notify_deliveries (
    notice_id uuid        NOT NULL REFERENCES notify_notices (id) ON DELETE CASCADE,
    -- Whose the notice is, so that what is due to somebody is found without their notices.
    recipient text        NOT NULL,
    channel   text        NOT NULL CHECK (channel IN ('push', 'mail')),
    state     text        NOT NULL CHECK (state IN ('waiting', 'collected', 'sent', 'undelivered', 'dropped')),
    due       timestamptz NOT NULL,
    attempts  integer     NOT NULL DEFAULT 0,
    security  boolean     NOT NULL DEFAULT false,
    updated   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (notice_id, channel)
);
CREATE INDEX notify_deliveries_due ON notify_deliveries (due) WHERE state IN ('waiting', 'collected');
CREATE INDEX notify_deliveries_recipient ON notify_deliveries (recipient COLLATE "C", due)
    WHERE state IN ('waiting', 'collected');
-- The mails of the last hour.
CREATE INDEX notify_deliveries_mailed ON notify_deliveries (recipient COLLATE "C", updated)
    WHERE channel = 'mail' AND state = 'sent';

-- Preferences (KPR 0019, 1.3) by layer: a tenant's defaults (in kernoid the projection of its events) and a recipient's
-- own. An empty program or kind is every program or kind.
CREATE TABLE notify_preferences (
    scope    text  NOT NULL CHECK (scope IN ('tenant', 'recipient')),
    scope_id text  NOT NULL,
    program  text  NOT NULL,
    kind     text  NOT NULL,
    setting  jsonb NOT NULL,
    PRIMARY KEY (scope, scope_id, program, kind)
);

-- One-click unsubscribe (RFC 8058; KPR 0019, 4): the token's hash, bound to recipient, program and kind.
CREATE TABLE notify_unsubscribe (
    token_hash bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    recipient  text        NOT NULL,
    program    text        NOT NULL,
    kind       text        NOT NULL,
    created    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notify_unsubscribe_created ON notify_unsubscribe (created);

-- Privacy and retention (KPR 0020) ------------------------------------------------------------------------------------

-- Personal data never stands in a log entry in the clear (KPR 0020, 2): erasable members of events are sealed under a
-- key of their subject, wrapped with the tenant's key, and kept apart; destroying both erases what the events said
-- about the subject.

-- Keys of subjects: 32 random bytes per subject and number, sealed with the owner's tenant key (the tenant's, or the
-- instance's for instance-wide aggregates). Never in events. Rotation adds a number.
CREATE TABLE privacy_subject_keys (
    instance_id uuid        NOT NULL,
    subject     text        NOT NULL,
    number      integer     NOT NULL CHECK (number > 0),
    -- The tenant (or instance) whose key seals it, and that key's number.
    owner       uuid        NOT NULL,
    tenant_key  integer     NOT NULL CHECK (tenant_key > 0),
    sealed      bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_id, subject, number)
);

-- The sealed bytes of erasable members, by the hash an event names them by (SHA-256 of these bytes, hex).
CREATE TABLE privacy_payloads (
    instance_id uuid  NOT NULL,
    hash        text  NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    subject     text  NOT NULL,
    sealed      bytea NOT NULL,
    PRIMARY KEY (instance_id, hash)
);
CREATE INDEX privacy_payloads_by_subject ON privacy_payloads (instance_id, subject);

-- The instance's secret for keyed hashes of subjects, sealed with the main key.
CREATE TABLE privacy_secrets (
    instance_id uuid        PRIMARY KEY,
    sealed      bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Subjects erased, by their keyed hash: no personal data. Also kept in object storage, apart from the database's
-- backups, and applied again after a restore (KPR 0020, 4.4).
CREATE TABLE privacy_erased (
    instance_id  uuid        NOT NULL,
    subject_hash bytea       NOT NULL,
    erased_at    timestamptz NOT NULL,
    PRIMARY KEY (instance_id, subject_hash)
);

-- Records of erasures: what was erased and held back, and when – without personal data.
CREATE TABLE privacy_records (
    request_id   uuid        PRIMARY KEY,
    instance_id  uuid        NOT NULL,
    owner        uuid        NOT NULL,
    subject_hash bytea       NOT NULL,
    erased       jsonb       NOT NULL,
    held         jsonb       NOT NULL,
    done_at      timestamptz NOT NULL
);
CREATE INDEX privacy_records_by_done ON privacy_records (instance_id, owner, done_at);

-- Read model of the events of requests (aggregate `privacy_request`; KPR 0020, 4.1).
CREATE TABLE privacy_requests (
    id                uuid        PRIMARY KEY,
    instance_id       uuid        NOT NULL,
    owner             uuid        NOT NULL,
    subject           text        NOT NULL,
    kind              text        NOT NULL CHECK (kind IN ('export', 'erase', 'restrict', 'release')),
    state             text        NOT NULL,
    requested_by      text        NOT NULL,
    requested_at      timestamptz NOT NULL,
    due_at            timestamptz,
    state_since       timestamptz NOT NULL,
    -- When the grace period of an erasure ends, and until when held data keeps it restricted.
    grace_ends_at     timestamptz,
    held_until        timestamptz,
    -- What an export wrote: the key in object storage it lies below in parts of 8 MiB, its size, which says how many,
    -- the hash of its manifest, and when its link expires.
    export_object     text,
    export_size       bigint,
    export_manifest   text,
    export_expires_at timestamptz,
    attempts          integer     NOT NULL DEFAULT 0,
    last_error        text
);
-- What is to be carried out, and the exports whose links have expired.
CREATE INDEX privacy_requests_pending ON privacy_requests (state_since, id)
    WHERE state IN ('requested', 'checked', 'waiting', 'restricted', 'erasing', 'working');
CREATE INDEX privacy_requests_expiring ON privacy_requests (export_expires_at) WHERE export_object IS NOT NULL;
CREATE INDEX privacy_requests_by_owner ON privacy_requests (instance_id, owner, requested_at);
-- Looking for what restricts a subject, and for the exports to remove with them.
CREATE INDEX privacy_requests_by_subject ON privacy_requests (instance_id, subject, requested_at);

-- Read model of the events of holds (aggregate `privacy_hold`; KPR 0020, 5.2). What a hold keeps, nobody deletes for
-- good: the stores ask what is held in a tenant before they delete (KPR 0020, 5.3).
CREATE TABLE privacy_holds (
    id          uuid        PRIMARY KEY,
    instance_id uuid        NOT NULL,
    owner       uuid        NOT NULL,
    covers_type text        NOT NULL CHECK (covers_type IN ('object', 'kind', 'subject')),
    covers_id   text        NOT NULL,
    -- For an object: the kind of data it is of; NULL if no store knew it when the hold was set.
    object_kind text,
    reason      text        NOT NULL,
    ends_at     timestamptz,
    set_by      text        NOT NULL,
    set_at      timestamptz NOT NULL,
    lifted_at   timestamptz
);
CREATE INDEX privacy_holds_set ON privacy_holds (instance_id, owner, set_at);
-- One look per change, of a tenant: next to nothing where there is no hold.
CREATE INDEX privacy_holds_by_tenant ON privacy_holds (owner) WHERE lifted_at IS NULL;

-- What lay in something held and left it – into the trash, another folder, another calendar – stays held until the hold
-- ends.
CREATE TABLE privacy_held_objects (
    hold_id   uuid NOT NULL REFERENCES privacy_holds (id) ON DELETE CASCADE,
    object_id uuid NOT NULL,
    PRIMARY KEY (hold_id, object_id)
);

-- What the holds in force keep, by tenant: `object`, `kind` or `subject`, and which.
CREATE VIEW privacy_holds_in_force (hold_id, owner, covers_type, covers_id) AS
    SELECT id, owner, covers_type, covers_id FROM privacy_holds
        WHERE lifted_at IS NULL AND (ends_at IS NULL OR ends_at > now())
    UNION ALL
    SELECT h.id, h.owner, 'object', o.object_id::text
        FROM privacy_held_objects o JOIN privacy_holds h ON h.id = o.hold_id
        WHERE h.lifted_at IS NULL AND (h.ends_at IS NULL OR h.ends_at > now());

-- Read models of a tenant's privacy policy (aggregate `privacy_policy`): retention per kind (KPR 0020, 5.1), and the
-- periods of requests and what people may ask for themselves.
CREATE TABLE privacy_retention (
    instance_id  uuid    NOT NULL,
    owner        uuid    NOT NULL,
    kind         text    NOT NULL,
    minimum_days integer CHECK (minimum_days >= 0),
    maximum_days integer CHECK (maximum_days >= 0),
    PRIMARY KEY (instance_id, owner, kind)
);
CREATE TABLE privacy_settings (
    instance_id uuid    NOT NULL,
    owner       uuid    NOT NULL,
    -- None: the defaults.
    periods     jsonb,
    -- Whether the people of the tenant may ask for their own erasure (KPR 0020, 4.1).
    own_erasure boolean NOT NULL DEFAULT true,
    PRIMARY KEY (instance_id, owner)
);

-- Read models of consent texts and consents (aggregates `privacy_consent_text`, `privacy_consent`; KPR 0020, 6).
CREATE TABLE privacy_consent_texts (
    instance_id uuid    NOT NULL,
    owner       uuid    NOT NULL,
    text_id     text    NOT NULL,
    version     integer NOT NULL CHECK (version > 0),
    texts       jsonb   NOT NULL,
    covers      jsonb   NOT NULL,
    PRIMARY KEY (instance_id, owner, text_id, version)
);
CREATE TABLE privacy_consents (
    instance_id uuid        NOT NULL,
    owner       uuid        NOT NULL,
    subject     text        NOT NULL,
    sequence    bigint      NOT NULL,
    text_id     text        NOT NULL,
    version     integer     NOT NULL,
    given       boolean     NOT NULL,
    -- Whether someone else gave or withdrew it for the subject; who is in the event, sealed under the subject's key.
    on_behalf   boolean     NOT NULL,
    at          timestamptz NOT NULL,
    PRIMARY KEY (instance_id, subject, sequence)
);

-- The module jitsi (KPR 0024, 2) --------------------------------------------------------------------------------------

-- Video meetings in a Jitsi Meet that trusts kernoid's tokens. A room is made by an account of a tenant that uses the
-- module – its owner, who joins as moderator; the link kernoid hands out names only the room. Rooms are data, not
-- events: made and read, never changed.
CREATE TABLE jitsi_rooms (
    room        text        PRIMARY KEY CHECK (room ~ '^[a-z0-9]{8,64}$'),
    instance_id uuid        NOT NULL REFERENCES instances (id),
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    owner_id    uuid        NOT NULL REFERENCES accounts (id),
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jitsi_rooms_owner ON jitsi_rooms (owner_id);
