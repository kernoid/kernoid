-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Tasks and task lists of their own (KPR 0004, 10 to 21). They stay where they were - a VTODO in a calendar -, but JMAP
-- shows them as TaskList and Task and no longer as Calendar and CalendarEvent.

-- The list new tasks go to: at most one per account, one that takes VTODO.
ALTER TABLE calendars ADD COLUMN is_default_tasks boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX calendars_one_default_tasks ON calendars (account_id) WHERE is_default_tasks;
-- The alerts a list gives its tasks, as JSON, sealed.
ALTER TABLE calendars ADD COLUMN task_alerts bytea;

-- For an existing account the default calendar is the default list if it holds a task; for any other, "Tasks" is made
-- when tasks are first asked for.
UPDATE calendars c SET is_default_tasks = true
WHERE c.is_default AND 'VTODO' = ANY(c.components)
  AND EXISTS (SELECT 1 FROM calendar_events e WHERE e.calendar_id = c.id AND e.component = 'VTODO');

-- False exactly when a task does not recur and is completed, failed or cancelled. What is stored is sealed, so tasks of
-- before count as open until they are next written: they are read once more than they had to be, and none is missed.
ALTER TABLE calendar_events ADD COLUMN open boolean NOT NULL DEFAULT true;
CREATE INDEX calendar_events_tasks ON calendar_events (account_id, open) WHERE component = 'VTODO';

ALTER TABLE groupware_changes DROP CONSTRAINT groupware_changes_object_type_check;
ALTER TABLE groupware_changes ADD CONSTRAINT groupware_changes_object_type_check CHECK (object_type IN
    ('calendar', 'event', 'notification', 'tasklist', 'task', 'tasknotification', 'addressbook', 'contact'));
-- A change that only one person is told of: their own properties of a shared task or list, a notification for them.
ALTER TABLE groupware_changes ADD COLUMN only_for uuid;

-- Clients drop the tasks from their calendars and find them as tasks: one more modification sequence for each account
-- that has either. Whether guests saw them is sealed: they are sent to read the collection anew. ETags stay.
WITH changed AS (
    UPDATE mail_accounts m SET modseq = m.modseq + 1
    WHERE EXISTS (SELECT 1 FROM calendars c WHERE c.account_id = m.account_id AND 'VTODO' = ANY(c.components))
       OR EXISTS (SELECT 1 FROM calendar_events e WHERE e.account_id = m.account_id AND e.component = 'VTODO')
    RETURNING m.account_id, m.modseq
)
INSERT INTO groupware_changes
    (account_id, modseq, object_type, object_id, collection_id, resource_name, change, guest_change)
SELECT m.account_id, m.modseq, 'event', e.id, e.calendar_id, e.resource_name, 'destroyed', 'unknown'
FROM calendar_events e JOIN changed m USING (account_id) WHERE e.component = 'VTODO'
UNION ALL
SELECT m.account_id, m.modseq, 'task', e.id, e.calendar_id, e.resource_name, 'created', 'unknown'
FROM calendar_events e JOIN changed m USING (account_id) WHERE e.component = 'VTODO'
UNION ALL
SELECT m.account_id, m.modseq, 'tasklist', c.id, NULL, NULL, 'created', NULL
FROM calendars c JOIN changed m USING (account_id) WHERE 'VTODO' = ANY(c.components)
UNION ALL
SELECT m.account_id, m.modseq, 'calendar', c.id, NULL, NULL, 'destroyed', NULL
FROM calendars c JOIN changed m USING (account_id)
WHERE 'VTODO' = ANY(c.components) AND NOT 'VEVENT' = ANY(c.components);

-- What a person keeps for themselves about a list shared with them; the owner's is the list's own.
CREATE TABLE tasklist_personal (
    account_id    uuid    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    calendar_id   uuid    NOT NULL REFERENCES calendars (id) ON DELETE CASCADE,
    is_subscribed boolean NOT NULL DEFAULT false,
    -- Name, colour, order, visibility, time zone and default alerts as JSON, sealed.
    data          bytea,
    PRIMARY KEY (account_id, calendar_id)
);
CREATE INDEX tasklist_personal_by_calendar ON tasklist_personal (calendar_id);

-- Keywords, colour and alerts of a person on a task shared with them, sealed.
CREATE TABLE task_personal (
    account_id uuid   NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    event_id   uuid   NOT NULL REFERENCES calendar_events (id) ON DELETE CASCADE,
    data       bytea  NOT NULL,
    -- Of the task's owner, like the task's own.
    modseq     bigint NOT NULL,
    PRIMARY KEY (account_id, event_id)
);
CREATE INDEX task_personal_by_event ON task_personal (event_id);

-- What somebody else did to a task in a list a person subscribes to; it goes after 30 days.
CREATE TABLE task_notifications (
    id         uuid        PRIMARY KEY,
    -- The list's owner, in whose account the task is, and who is told.
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id),
    recipient  uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    task_id    uuid        NOT NULL,
    calendar_id uuid       NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('created', 'updated', 'destroyed')),
    -- `principalId`, or `calendarAddress` of somebody who wrote by mail.
    changed_by jsonb       NOT NULL,
    -- The task before and after, sealed.
    data       bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX task_notifications_by_recipient ON task_notifications (account_id, recipient, created_at);
CREATE INDEX task_notifications_by_age ON task_notifications (created_at);

CREATE OR REPLACE FUNCTION kernoid_grant_runtime(runtime name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- Events are read and added, never changed or removed.
    EXECUTE format('GRANT SELECT, INSERT ON events TO %I', runtime);
    -- Cursors are created and moved; a projection is rebuilt by the owner, not by kernoid itself.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON projection_cursors TO %I', runtime);
    -- Tenant keys are created and read; removing them (destroying a tenant's content) is left to the owner.
    EXECUTE format('GRANT SELECT, INSERT ON tenant_keys TO %I', runtime);
    -- Read models follow the events, including removals; they can be rebuilt from the events.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON instances, tenants, accounts TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON instance_domains, tenant_domains, tenant_modules, addresses, groups, group_members, role_assignments,
                   instance_role_assignments, tenant_roles, projects, project_roles, project_authorizations,
                   project_grants, mail_access, collection_access, file_access, account_usernames, account_emails,
                   account_services, tenant_service_policies,
                   identity_providers, account_links,
                   scim_tokens, file_links, applications,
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
    -- One-time links are made, used once and removed.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON password_links TO %I', runtime);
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
    -- The relay (RFC 0010, 4): spaces are founded and removed; requests to join come and go.
    -- Removing a space removes what it holds.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON relay_spaces, relay_requests TO %I', runtime);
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
    PERFORM jobs_grant_runtime(runtime);
    -- Answers to repeated requests (KPR 0024, 4): made, used, expired.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON idempotent_requests TO %I', runtime);
    -- Tokens with which service accounts administer (KPR 0024, 6): issued, revoked, and removed once expired.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON service_admin_tokens TO %I', runtime);
    -- Service accounts (RFC 0003, 9): secrets are added and removed, and when one was last used is noted.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON service_secrets TO %I', runtime);
    EXECUTE format('GRANT UPDATE (last_used_at) ON service_secrets TO %I', runtime);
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
    -- Digital credentials (KPR 0022): read models of trust configurations, purposes, credential types, offers and links
    -- follow their events; keys are made, their chains imported, one activated, old ones removed; transactions,
    -- access tokens, nonces and DPoP proofs end and expire; issued credentials are recorded and their status set;
    -- status lists are made and their entries set.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON credential_trust, credential_purposes, credential_types,
                   credential_offers, credential_links TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON credential_keys TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON credential_transactions, credential_access_tokens,
                   credential_nonces, credential_dpop_proofs TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON issued_credentials, credential_status_lists TO %I', runtime);
    -- Trusted lists are fetched again and again; issuer settings follow their events; authorizations of the
    -- authorization code flow are pushed, decided, redeemed and expire.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON credential_trusted_lists, credential_issuer_settings,
                   credential_authorizations, credential_attestation_challenges, credential_deferred TO %I', runtime);
    -- What people keep for themselves about shared tasks, and what others did to theirs (KPR 0004, 14 and 16).
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON task_personal, tasklist_personal, task_notifications TO %I',
                   runtime);
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;
