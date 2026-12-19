-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Notifications (RFC 0019): telling a person something on the channel they chose – the inbox, push, mail – for kernoid
-- and for programs that send through it. Recipients are opaque text, so that a program without kernoid takes the same
-- tables into its own database (RFC 0014, 2): in kernoid they are account ids.

-- The kinds a program declared (RFC 0019, 3.1): their default channels and urgency, whether a tenant may make them
-- mandatory, whether they are security kinds, their group texts.
CREATE TABLE notify_kinds (
    program             text        NOT NULL CHECK (length(program) BETWEEN 1 AND 100),
    kind                text        NOT NULL CHECK (length(kind) BETWEEN 1 AND 100),
    -- The program's name as people read it, in mail.
    program_name        text        NOT NULL CHECK (length(program_name) BETWEEN 1 AND 200),
    spec                jsonb       NOT NULL,
    declared_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (program, kind)
);

-- Each recipient's inbox state for JMAP (`Notification/changes`): the last modseq given out.
CREATE TABLE notify_recipients (
    recipient           text        PRIMARY KEY CHECK (length(recipient) BETWEEN 1 AND 255),
    modseq              bigint      NOT NULL DEFAULT 0,
    -- Changes since a state below this were pruned: `Notification/changes` cannot tell them.
    floor               bigint      NOT NULL DEFAULT 0
);

-- Notices (RFC 0019, 3). `content` is sealed by the server (the tenant's key in kernoid) unless `sealed` names the
-- form the sending device sealed it in – then it is the sealed bytes as they came (RFC 0019, 6).
CREATE TABLE notify_notices (
    id                  uuid        PRIMARY KEY,
    recipient           text        NOT NULL REFERENCES notify_recipients (recipient),
    tenant_id           uuid,
    program             text        NOT NULL,
    kind                text        NOT NULL,
    subject             text        NOT NULL CHECK (length(subject) BETWEEN 1 AND 500),
    urgency             text        NOT NULL CHECK (urgency IN ('low', 'normal', 'high', 'urgent')),
    content             bytea       NOT NULL CHECK (length(content) <= 65536),
    sealed              text        CHECK (sealed IN ('stream', 'openpgp')),
    -- For notices sealed to a person of a space: which space and person (RFC 0019, 6).
    sealed_to           jsonb,
    language            text        NOT NULL,
    created             timestamptz NOT NULL,
    expires             timestamptz,
    is_read             boolean     NOT NULL DEFAULT false,
    is_archived         boolean     NOT NULL DEFAULT false,
    archived_at         timestamptz,
    created_modseq      bigint      NOT NULL,
    modseq              bigint      NOT NULL,
    FOREIGN KEY (program, kind) REFERENCES notify_kinds (program, kind)
);
CREATE INDEX notify_notices_inbox ON notify_notices (recipient, created DESC);
CREATE INDEX notify_notices_dedupe ON notify_notices (recipient, program, kind, subject);
CREATE INDEX notify_notices_by_program ON notify_notices (program, recipient, created);

-- Notices destroyed, for `Notification/changes`; pruned with the journal.
CREATE TABLE notify_destroyed (
    recipient           text        NOT NULL,
    id                  uuid        NOT NULL,
    modseq              bigint      NOT NULL,
    at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (recipient, id)
);

-- Each channel of a notice (RFC 0019, 4): `waiting` until `due`, `collected` into the next collection, then `sent` –
-- or `undelivered` once given up, `dropped` when it expired or the channel was switched off before it went.
CREATE TABLE notify_deliveries (
    notice_id           uuid        NOT NULL REFERENCES notify_notices (id) ON DELETE CASCADE,
    channel             text        NOT NULL CHECK (channel IN ('push', 'mail')),
    state               text        NOT NULL CHECK (state IN ('waiting', 'collected', 'sent', 'undelivered', 'dropped')),
    due                 timestamptz NOT NULL,
    attempts            integer     NOT NULL DEFAULT 0,
    security            boolean     NOT NULL DEFAULT false,
    updated             timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (notice_id, channel)
);
CREATE INDEX notify_deliveries_due ON notify_deliveries (due) WHERE state IN ('waiting', 'collected');

-- Preferences (RFC 0019, 3.3) by layer: a tenant's defaults (in kernoid the projection of its events) and a
-- recipient's own. An empty program or kind is every program or kind.
CREATE TABLE notify_preferences (
    scope               text        NOT NULL CHECK (scope IN ('tenant', 'recipient')),
    scope_id            text        NOT NULL,
    program             text        NOT NULL,
    kind                text        NOT NULL,
    setting             jsonb       NOT NULL,
    PRIMARY KEY (scope, scope_id, program, kind)
);

-- One-click unsubscribe (RFC 8058; RFC 0019, 9): the token's hash, bound to recipient, program and kind.
CREATE TABLE notify_unsubscribe (
    token_hash          bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    recipient           text        NOT NULL,
    program             text        NOT NULL,
    kind                text        NOT NULL,
    created             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notify_unsubscribe_created ON notify_unsubscribe (created);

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
    -- Notifications (RFC 0019): kinds are declared again when they change; notices are made, read, archived, replaced
    -- while undelivered and removed when they expire; their deliveries move from waiting to sent; preferences are
    -- set and removed by their owners (the tenant's through its events); the journal of the inbox is written and
    -- pruned; one-click unsubscribe tokens are made and used.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON notify_kinds, notify_recipients TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON notify_notices, notify_deliveries, notify_preferences TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON notify_destroyed, notify_unsubscribe TO %I', runtime);
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;

