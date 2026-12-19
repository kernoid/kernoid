-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Privacy and retention (RFC 0020, kernoid-privacy): subject keys and erasable payloads, the list of erased subjects,
-- requests, holds, retention rules, consents and the records of erasures. The tables carry the block's prefix
-- `privacy_` (RFC 0014, 4). Personal data never stands in a log entry in the clear: erasable members of events are
-- sealed under a key of their subject (`privacy_subject_keys`, wrapped with the tenant's key) and kept apart
-- (`privacy_payloads`); destroying both erases what the events said about the subject.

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
-- backups, and applied again after a restore (RFC 0020, 5.4).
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

-- Read model of the events of requests (aggregate `privacy_request`).
CREATE TABLE privacy_requests (
    id             uuid        PRIMARY KEY,
    instance_id    uuid        NOT NULL,
    owner          uuid        NOT NULL,
    subject        text        NOT NULL,
    kind           text        NOT NULL CHECK (kind IN ('export', 'erase', 'restrict', 'release')),
    state          text        NOT NULL,
    requested_by   text        NOT NULL,
    requested_at   timestamptz NOT NULL,
    due_at         timestamptz,
    state_since    timestamptz NOT NULL,
    -- When the grace period of an erasure ends, and until when held data keeps it restricted.
    grace_ends_at  timestamptz,
    held_until     timestamptz,
    -- What an export wrote: the object in object storage, the hash of its manifest, when its link expires.
    export_object  text,
    export_manifest text,
    export_expires_at timestamptz,
    attempts       integer     NOT NULL DEFAULT 0,
    last_error     text
);
CREATE INDEX privacy_requests_open ON privacy_requests (state, state_since) WHERE state NOT IN ('done', 'withdrawn');
CREATE INDEX privacy_requests_by_owner ON privacy_requests (instance_id, owner, requested_at);

-- Read model of the events of holds (aggregate `privacy_hold`).
CREATE TABLE privacy_holds (
    id          uuid        PRIMARY KEY,
    instance_id uuid        NOT NULL,
    owner       uuid        NOT NULL,
    covers_type text        NOT NULL CHECK (covers_type IN ('object', 'kind', 'subject')),
    covers_id   text        NOT NULL,
    reason      text        NOT NULL,
    ends_at     timestamptz,
    set_by      text        NOT NULL,
    set_at      timestamptz NOT NULL,
    lifted_at   timestamptz
);
CREATE INDEX privacy_holds_by_owner ON privacy_holds (instance_id, owner) WHERE lifted_at IS NULL;

-- Read models of a tenant's privacy policy (aggregate `privacy_policy`): retention per kind, periods of requests.
CREATE TABLE privacy_retention (
    instance_id  uuid    NOT NULL,
    owner        uuid    NOT NULL,
    kind         text    NOT NULL,
    minimum_days integer CHECK (minimum_days >= 0),
    maximum_days integer CHECK (maximum_days >= 0),
    PRIMARY KEY (instance_id, owner, kind)
);
CREATE TABLE privacy_settings (
    instance_id uuid  NOT NULL,
    owner       uuid  NOT NULL,
    periods     jsonb NOT NULL,
    PRIMARY KEY (instance_id, owner)
);

-- Read models of consent texts and consents (aggregates `privacy_consent_text`, `privacy_consent`).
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

CREATE OR REPLACE FUNCTION kernoid_grant_runtime(runtime name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- Events are read and added, never changed or removed.
    EXECUTE format('GRANT SELECT, INSERT ON events TO %I', runtime);
    -- Cursors are created and moved; a projection is rebuilt by the owner, not by kernoid itself.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON projection_cursors TO %I', runtime);
    -- Tenant keys are created and read; removing them (destroying a tenant's content) is left to the owner.
    EXECUTE format('GRANT SELECT, INSERT ON tenant_keys TO %I', runtime);
    -- Read models follow the events, including removals; they can be rebuilt from the events.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON instances, tenants, accounts, applications TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON instance_domains, tenant_domains, tenant_modules, addresses, groups, group_members, role_assignments,
                   instance_role_assignments, tenant_roles, projects, project_roles, project_authorizations,
                   project_grants, mail_access, collection_access, file_access, account_usernames, account_emails,
                   account_services, tenant_service_policies,
                   identity_providers, account_links,
                   scim_tokens, file_links,
                   consents, instance_roles TO %I',
                   runtime);
    -- Credentials are set, replaced and removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON account_passwords, application_secrets, signing_keys, account_totp, account_passkeys, account_recovery_codes,
                   identity_provider_secrets, saml_sp_keys, acme_accounts, tls_certificates TO %I',
                   runtime);
    -- Sessions, requests, challenges, codes and tokens end and expire; expired ones are cleaned up.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON sessions, login_failures, auth_requests, authorization_codes, access_tokens, refresh_tokens, webauthn_challenges,
                   idp_logins,
                   session_applications, logout_notifications, known_devices,
                   idp_sessions, saml_logouts, acme_challenges, acme_orders,
                   file_link_access, file_link_failures TO %I',
                   runtime);
    -- What came in through links, until its notice is sent.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON file_link_arrivals TO %I', runtime);
    -- The mail store of an account is created and changed, never removed by kernoid itself.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON mail_accounts TO %I', runtime);
    -- Mail is data (RFC 0002): mailboxes, emails and threads are created, changed and destroyed; the journal and the
    -- garbage of object storage are written and cleaned up.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON mailboxes, emails, email_mailboxes, threads, email_thread_refs,
                   sieve_scripts TO %I',
                   runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON mail_changes TO %I', runtime);
    -- The secret of SRS addresses (RFC 0002, 10.6): made once, then only read.
    EXECUTE format('GRANT SELECT, INSERT ON srs_secret TO %I', runtime);
    -- DKIM keys are made by the worker and read for signing; they go from next to active to retired; removing them
    -- is left to the owner.
    EXECUTE format('GRANT SELECT, INSERT ON dkim_keys TO %I', runtime);
    EXECUTE format('GRANT UPDATE (state, state_since) ON dkim_keys TO %I', runtime);
    -- The queue: messages and their recipients come and go.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON outbound_messages, outbound_recipients TO %I', runtime);
    -- App passwords are credentials: set, used and removed. Policies and vacation replies are caches that expire.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON account_app_passwords, mta_sts_policies, sieve_vacation_sent TO %I',
                   runtime);
    -- What the protocols keep: uploads and submissions come and go; expunged UIDs are pruned with the journal.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON jmap_uploads, email_submissions TO %I', runtime);
    -- A UID that leaves a mailbox again moves its modseq on (INSERT … ON CONFLICT … DO UPDATE needs UPDATE).
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON mailbox_expunged TO %I', runtime);
    EXECUTE format('GRANT UPDATE (modseq) ON mailbox_expunged TO %I', runtime);
    -- Calendars and contacts are data like mail (RFC 0004): created, changed and destroyed; the journal is written and
    -- pruned.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON groupware_accounts, calendars, calendar_events,
                   calendar_notifications, addressbooks, contacts TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON groupware_changes TO %I', runtime);
    -- Files are data like mail (RFC 0005): the store is created and changed, never removed by kernoid itself; nodes,
    -- contents and locks are created, changed and destroyed; the journal is written and pruned.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON file_accounts TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON file_nodes, file_contents, file_locks TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON file_changes TO %I', runtime);
    -- Registrations wait for their code, then become accounts (events); the rest expire.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON registrations TO %I', runtime);
    -- An account's vacation response is made and changed by its owner.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON vacation_responses TO %I', runtime);
    -- Meeting rooms of the module jitsi are made and read.
    EXECUTE format('GRANT SELECT, INSERT ON jitsi_rooms TO %I', runtime);
    -- An account's picture is set, replaced and removed by its owner.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON account_avatars TO %I', runtime);
    -- Public keys of accounts and tenants and the protected copies of secret keys (RFC 0006): added, retired, replaced
    -- and removed as their events say.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON openpgp_keys, openpgp_key_copies, tenant_recovery_keys TO %I', runtime);
    -- Vaults' keys, wrapped for their members: added, replaced and removed by the members' apps.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON file_vault_keys TO %I', runtime);
    -- Encrypted collections: their wrapped keys and their entries come and go as their members' apps write them.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON collection_keys, sealed_items TO %I', runtime);
    -- A mark made again keeps the earlier due time (ON CONFLICT … DO UPDATE).
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON blob_garbage TO %I', runtime);
    -- Objects kept in PostgreSQL instead of object storage (`[blob] kind = "database"`): stored, replaced, removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON blob_objects TO %I', runtime);
    -- The relay (RFC 0010, 4): spaces are founded and removed; member records and envelopes are added, never changed;
    -- requests to join come and go. Removing a space removes what it holds.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON relay_spaces, relay_requests TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON relay_records, relay_envelopes TO %I', runtime);
    -- Streams (RFC 0012): the roster, streams, their tokens, records and originals are added and removed with their
    -- stream or space, never changed – but for the bytes a stream holds, counted as records and originals arrive (and
    -- the stream's row locked for it, `FOR UPDATE`, which needs an UPDATE right too).
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON relay_roster, relay_streams, relay_stream_tokens, relay_stream_records,
                   relay_stream_originals TO %I', runtime);
    EXECUTE format('GRANT UPDATE (bytes) ON relay_streams TO %I', runtime);
    -- Spaces of destroyed vaults wait for the worker.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON relay_space_removals TO %I', runtime);
    -- A server as a node of spaces (kernoid-relay's node): its state, streams and positions change; the rest is added and
    -- removed with its stream or space.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON node_spaces, node_streams TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON node_roster, node_stream_keys, node_stream_parents, node_stream_records,
                   node_stream_events TO %I', runtime);
    -- What a node wrote waits in its outbox until it is sent; the record made for an entry is kept, and forgotten
    -- when the stream moved on.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON node_outbox TO %I', runtime);
    -- Push subscriptions (RFC 0007, 3) are made, verified, renewed and removed by their devices, and removed when the
    -- push service no longer knows them; what was sent last is kept with them.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON push_subscriptions TO %I', runtime);
    -- An instance's VAPID key is made once, then only read.
    EXECUTE format('GRANT SELECT, INSERT ON web_push_keys TO %I', runtime);
    -- The queue (RFC 0018, 4): what kernoid-queue names for its tables.
    PERFORM queue_grant_runtime(runtime);
    -- Notifications (RFC 0019): kinds are declared again when they change; notices are made, read, archived, replaced
    -- while undelivered and removed when they expire; their deliveries move from waiting to sent; preferences are
    -- set and removed by their owners (the tenant's through its events); the journal of the inbox is written and
    -- pruned; one-click unsubscribe tokens are made and used.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON notify_kinds, notify_recipients TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON notify_notices, notify_deliveries, notify_preferences TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON notify_destroyed, notify_unsubscribe TO %I', runtime);
    -- Privacy (RFC 0020): subject keys and the sealed payloads of erasable members are made, read and destroyed –
    -- destroying them is the erasure; never changed.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON privacy_subject_keys, privacy_payloads TO %I', runtime);
    -- The list of erased subjects, the instance's secret of its keyed hashes and the records of erasures are added,
    -- never changed or removed.
    EXECUTE format('GRANT SELECT, INSERT ON privacy_erased, privacy_secrets, privacy_records TO %I', runtime);
    -- Read models of the privacy events (requests, holds, rules, settings, consent texts, consents) follow their events;
    -- a subject's consents are removed with the subject.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON privacy_requests, privacy_holds TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON privacy_retention, privacy_settings TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT ON privacy_consent_texts TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON privacy_consents TO %I', runtime);
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;


