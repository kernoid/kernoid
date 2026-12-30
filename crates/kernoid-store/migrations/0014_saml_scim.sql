-- SPDX-License-Identifier: AGPL-3.0-or-later
-- kernoid as a SAML 2.0 identity provider, SAML logout without a browser, and provisioning connected services with SCIM
-- 2.0 (KPR 0023, 7 to 9).

-- Applications that speak SAML -----------------------------------------------------------------------------------------

ALTER TABLE applications DROP CONSTRAINT applications_kind_check;
ALTER TABLE applications ADD CONSTRAINT applications_kind_check CHECK (kind IN ('confidential', 'public', 'saml'));
-- The service's entity ID, and its other settings (`kernoid_passport::saml_app::SamlApp`).
ALTER TABLE applications ADD COLUMN saml_entity_id text;
ALTER TABLE applications ADD COLUMN saml jsonb;
ALTER TABLE applications ADD CONSTRAINT applications_saml
    CHECK ((kind = 'saml') = (saml_entity_id IS NOT NULL) AND (kind = 'saml') = (saml IS NOT NULL));
-- A message names the application by it, within the tenant whose address it came to.
CREATE UNIQUE INDEX applications_saml_entity ON applications (tenant_id, saml_entity_id) WHERE saml_entity_id IS NOT NULL;

-- An AuthnRequest waits for the login UI as an authorization request does. It has no PKCE; its answer is bound to the
-- browser that brought it (`browser_hash`: the hash of a cookie).
ALTER TABLE auth_requests ALTER COLUMN code_challenge DROP NOT NULL;
ALTER TABLE auth_requests ADD COLUMN browser_hash bytea CHECK (length(browser_hash) = 32);
ALTER TABLE auth_requests ADD CONSTRAINT auth_requests_bound CHECK (code_challenge IS NOT NULL OR browser_hash IS NOT NULL);
-- The AuthnRequest's ID; none for a login that began at kernoid.
ALTER TABLE auth_requests ADD COLUMN saml_request_id text;
-- Which authentication contexts it takes, and whom it asks for, if it says so.
ALTER TABLE auth_requests ADD COLUMN saml_contexts text[] NOT NULL DEFAULT '{}';
ALTER TABLE auth_requests ADD COLUMN saml_subject text;

-- kernoid's keys as the identity provider of a tenant stand beside its keys as a service provider, which have none.
ALTER TABLE saml_sp_keys RENAME TO saml_keys;
ALTER TABLE saml_keys ADD COLUMN tenant_id uuid REFERENCES tenants (id);
DROP INDEX saml_sp_keys_one_active;
DROP INDEX saml_sp_keys_one_next;
CREATE UNIQUE INDEX saml_keys_one_active ON saml_keys (instance_id, tenant_id) NULLS NOT DISTINCT WHERE state = 'active';
CREATE UNIQUE INDEX saml_keys_one_next ON saml_keys (instance_id, tenant_id) NULLS NOT DISTINCT WHERE state = 'next';

-- Persistent name identifiers: random, one per account and application.
CREATE TABLE saml_name_ids (
    application_id uuid        NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    account_id     uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name_id        text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (application_id, account_id),
    UNIQUE (application_id, name_id)
);

-- Which SAML applications a session logged in to, and as whom, for single logout.
CREATE TABLE saml_app_sessions (
    session_index  text        PRIMARY KEY,
    session_id     uuid        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    application_id uuid        NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    name_id        text        NOT NULL,
    name_id_format text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX saml_app_sessions_by_session ON saml_app_sessions (session_id);
CREATE INDEX saml_app_sessions_by_name ON saml_app_sessions (application_id, name_id);

-- A logout in the browser under way: the frames that tell applications of it, where the browser goes next, and at the
-- end the application that asked for it, which is answered, or an address.
CREATE TABLE saml_app_logouts (
    id             text        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    sessions       uuid[]      NOT NULL,
    frames         text[]      NOT NULL,
    next           text,
    application_id uuid        REFERENCES applications (id) ON DELETE CASCADE,
    request_id     text,
    relay_state    text,
    return_to      text,
    expires_at     timestamptz NOT NULL
);
CREATE INDEX saml_app_logouts_by_expiry ON saml_app_logouts (expires_at);
-- The requests kernoid sent for it through the browser, and whether they were confirmed.
CREATE TABLE saml_app_logout_requests (
    request_id     text        PRIMARY KEY,
    logout_id      text        NOT NULL REFERENCES saml_app_logouts (id) ON DELETE CASCADE,
    application_id uuid        NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    session_index  text        NOT NULL,
    name_id        text        NOT NULL,
    name_id_format text        NOT NULL,
    confirmed_at   timestamptz
);
CREATE INDEX saml_app_logout_requests_by_logout ON saml_app_logout_requests (logout_id);

-- Logout without a browser --------------------------------------------------------------------------------------------

ALTER TABLE identity_providers ADD COLUMN saml_sso_binding text NOT NULL DEFAULT 'redirect'
    CHECK (saml_sso_binding IN ('redirect', 'post'));
ALTER TABLE identity_providers ADD COLUMN saml_slo_binding text NOT NULL DEFAULT 'redirect'
    CHECK (saml_slo_binding IN ('redirect', 'post'));
ALTER TABLE identity_providers ADD COLUMN saml_slo_soap_url text;

-- LogoutRequests the worker sends (SOAP) to a provider a session came from, or to an application it logged in to;
-- removed once delivered.
CREATE TABLE saml_logout_notices (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    -- The session that ended; it may be gone.
    session_id      uuid        NOT NULL,
    idp_id          uuid        REFERENCES identity_providers (id) ON DELETE CASCADE,
    application_id  uuid        REFERENCES applications (id) ON DELETE CASCADE,
    name_id         text        NOT NULL,
    name_id_format  text,
    session_index   text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    CONSTRAINT saml_logout_notices_one_receiver CHECK (num_nonnulls(idp_id, application_id) = 1)
);
CREATE INDEX saml_logout_notices_due ON saml_logout_notices (next_attempt_at);
CREATE INDEX saml_logout_notices_by_session ON saml_logout_notices (session_id);

-- Connected services --------------------------------------------------------------------------------------------------

CREATE TABLE scim_targets (
    id               uuid        PRIMARY KEY,
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    name             text        NOT NULL,
    base_url         text        NOT NULL,
    auth             text        NOT NULL CHECK (auth IN ('bearer', 'basic', 'oauth')),
    -- The user name, or OAuth 2.0's client id.
    auth_user        text,
    auth_token_url   text,
    auth_scope       text,
    -- Every person of the tenant goes there.
    everyone         boolean     NOT NULL DEFAULT false,
    removal          text        NOT NULL DEFAULT 'deactivate' CHECK (removal IN ('deactivate', 'delete')),
    -- Accounts there under the same name are taken over.
    adopt            boolean     NOT NULL DEFAULT false,
    -- What is said of a person: a list of SCIM attributes and their sources.
    mapping          jsonb       NOT NULL,
    removal_limit    integer     NOT NULL DEFAULT 10 CHECK (removal_limit >= 0),
    -- Counts changes of what a preview depends on.
    revision         bigint      NOT NULL DEFAULT 1,
    state            text        NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'on', 'off', 'held', 'failing')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- How the service fares: failures in a row, since when, and when to try again as a whole.
    failures         integer     NOT NULL DEFAULT 0,
    failing_since    timestamptz,
    resume_at        timestamptz,
    last_success     timestamptz,
    last_status      integer,
    last_error       text,
    -- What the service can do, as its ServiceProviderConfig says.
    can_patch        boolean,
    -- Reconciliation: when it is due, when it last ended, and how many accounts there are not kernoid's.
    reconcile_at     timestamptz,
    reconciled_at    timestamptz,
    foreign_accounts integer,
    -- Removals an administrator confirmed, up to this many.
    removals_allowed integer     NOT NULL DEFAULT 0
);
CREATE INDEX scim_targets_by_tenant ON scim_targets (tenant_id);

CREATE TABLE scim_target_secrets (
    target_id uuid  PRIMARY KEY REFERENCES scim_targets (id) ON DELETE CASCADE,
    sealed    bytea NOT NULL
);

-- Who goes there: accounts, and the members of groups; `as_group`: the group itself, too.
CREATE TABLE scim_target_assignments (
    target_id      uuid    NOT NULL REFERENCES scim_targets (id) ON DELETE CASCADE,
    principal_kind text    NOT NULL CHECK (principal_kind IN ('account', 'group')),
    principal_id   uuid    NOT NULL,
    as_group       boolean NOT NULL DEFAULT false,
    PRIMARY KEY (target_id, principal_kind, principal_id),
    CHECK (NOT as_group OR principal_kind = 'group')
);
CREATE INDEX scim_target_assignments_by_principal ON scim_target_assignments (principal_id);

-- What is there of ours, and what is still to be sent. No personal data: a hash of what was sent.
CREATE TABLE scim_target_objects (
    target_id       uuid        NOT NULL REFERENCES scim_targets (id) ON DELETE CASCADE,
    kind            text        NOT NULL CHECK (kind IN ('user', 'group')),
    object_id       uuid        NOT NULL,
    -- The service's id for it.
    remote_id       text,
    sent_hash       bytea       CHECK (length(sent_hash) = 32),
    -- Whether it was there and active when last looked at.
    present         boolean     NOT NULL DEFAULT false,
    state           text        NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'synced', 'failed', 'conflict')),
    -- Counts marks, so that a change during a request is not taken for sent.
    marked          bigint      NOT NULL DEFAULT 1,
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz,
    tried_at        timestamptz,
    synced_at       timestamptz,
    status          integer,
    error           text,
    PRIMARY KEY (target_id, kind, object_id)
);
CREATE INDEX scim_target_objects_due ON scim_target_objects (target_id, next_attempt_at) WHERE next_attempt_at IS NOT NULL;
CREATE INDEX scim_target_objects_by_object ON scim_target_objects (object_id);
-- No two of ours are one there.
CREATE UNIQUE INDEX scim_target_objects_by_remote ON scim_target_objects (target_id, kind, remote_id);

-- Who belongs there now: active people, and the groups named for it.
CREATE VIEW scim_target_people AS
    SELECT t.id AS target_id, a.id AS account_id
    FROM scim_targets t JOIN accounts a ON a.tenant_id = t.tenant_id
    WHERE a.kind = 'person' AND a.active AND a.removed_at IS NULL
      AND (t.everyone
           OR EXISTS (SELECT 1 FROM scim_target_assignments s
                      WHERE s.target_id = t.id AND s.principal_kind = 'account' AND s.principal_id = a.id)
           OR EXISTS (SELECT 1 FROM scim_target_assignments s
                          JOIN group_members m ON m.group_id = s.principal_id
                      WHERE s.target_id = t.id AND s.principal_kind = 'group' AND m.account_id = a.id));
CREATE VIEW scim_target_groups AS
    SELECT t.id AS target_id, g.id AS group_id
    FROM scim_targets t
        JOIN scim_target_assignments s ON s.target_id = t.id AND s.principal_kind = 'group' AND s.as_group
        JOIN groups g ON g.id = s.principal_id AND g.tenant_id = t.tenant_id;

-- The last preview of a service: numbers, and the first objects of each kind of change by their ids.
CREATE TABLE scim_target_previews (
    target_id  uuid        PRIMARY KEY REFERENCES scim_targets (id) ON DELETE CASCADE,
    revision   bigint      NOT NULL,
    state      text        NOT NULL CHECK (state IN ('running', 'done', 'failed')),
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_at   timestamptz,
    error      text,
    result     jsonb
);

-- The runtime role -----------------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION kernoid_grant_runtime(runtime name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- Events are read and added, never changed or removed. Cursors are created and moved; a projection is rebuilt by
    -- the owner, not by kernoid itself.
    EXECUTE format('GRANT SELECT, INSERT ON events TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON projection_cursors TO %I', runtime);

    -- Read models follow the events, including removals. The rows of instances, tenants and accounts stay.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON instances, tenants, accounts TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        instance_domains, instance_roles, instance_role_assignments,
        tenant_domains, tenant_modules, tenant_service_policies, tenant_roles, role_assignments,
        account_usernames, account_emails, account_services, groups, group_members, addresses,
        projects, project_roles, project_grants, project_authorizations,
        applications, consents, identity_providers, account_links, scim_tokens,
        mail_access, collection_access, file_access, file_links TO %I', runtime);
    -- An account's picture is set, replaced and removed by its owner.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON account_avatars TO %I', runtime);

    -- Credentials are set, replaced and removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        account_passwords, account_app_passwords, account_totp, account_passkeys, account_recovery_codes,
        application_secrets, signing_keys, identity_provider_secrets, saml_keys TO %I', runtime);
    -- Secrets of service accounts are added and removed, and when one was last used is noted; the tokens they
    -- administer with are issued, revoked, and removed once expired.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON service_secrets, service_admin_tokens TO %I', runtime);
    EXECUTE format('GRANT UPDATE (last_used_at) ON service_secrets TO %I', runtime);
    -- One-time links are made, used once and removed; a new one takes the place of the one before.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON password_links TO %I', runtime);
    EXECUTE format('GRANT UPDATE (token_hash, created_at, expires_at) ON password_links TO %I', runtime);
    -- Sessions, requests, challenges, codes and tokens end and expire; attempts are counted; expired ones are cleaned
    -- up.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        sessions, session_applications, login_failures, known_devices, webauthn_challenges, contact_codes,
        registrations, auth_requests, authorization_codes, access_tokens, refresh_tokens, logout_notifications,
        idp_logins, idp_sessions, saml_logouts TO %I', runtime);

    -- Tenant keys are created and read, and destroyed with a deleted tenant (KPR 0024, 4) – a trigger refuses any
    -- other.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON tenant_keys TO %I', runtime);
    -- Garbage comes and goes; a mark made again keeps the earlier due time (ON CONFLICT … DO UPDATE). Objects kept here
    -- instead of in object storage are stored, replaced and removed.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON blob_garbage, blob_objects TO %I', runtime);
    -- Public keys of accounts and tenants and the protected copies of secret keys (KPR 0006): added, retired, replaced
    -- and removed as their events say.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        openpgp_keys, openpgp_key_copies, tenant_recovery_keys TO %I', runtime);

    -- Mail is data (KPR 0002): the store, its mailboxes, emails and threads are created, changed and destroyed, and
    -- removed when their person is erased (KPR 0020, 3); submissions, deliveries and the queue come and go; policies
    -- and vacation replies are caches that expire.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        mail_accounts, mailboxes, threads, emails, email_mailboxes, email_thread_refs,
        mail_deliveries, sieve_scripts, vacation_responses, sieve_vacation_sent,
        email_submissions, outbound_messages, outbound_recipients, mta_sts_policies TO %I', runtime);
    -- The journal is written and pruned, and expunged UIDs with it. A UID that leaves a mailbox again moves its modseq
    -- on (INSERT … ON CONFLICT … DO UPDATE needs UPDATE).
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON mail_changes, mailbox_expunged TO %I', runtime);
    EXECUTE format('GRANT UPDATE (modseq) ON mailbox_expunged TO %I', runtime);
    -- DKIM keys are made by the worker and read for signing; they go from next to active to retired, and are removed
    -- with their tenant.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON dkim_keys TO %I', runtime);
    EXECUTE format('GRANT UPDATE (state, state_since) ON dkim_keys TO %I', runtime);
    -- The secret of SRS addresses (KPR 0002, 10.6): made once, then only read.
    EXECUTE format('GRANT SELECT, INSERT ON srs_secret TO %I', runtime);

    -- Calendars, contacts and tasks are data like mail (KPR 0004), with what is attached to them, what people keep for
    -- themselves about shared tasks, and the entries and wrapped keys of encrypted collections (KPR 0006, 7).
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        groupware_accounts, calendars, calendar_events, calendar_notifications, addressbooks, contacts,
        groupware_blobs, groupware_blob_uses, task_personal, tasklist_personal, task_notifications, task_alerts,
        collection_keys, sealed_items TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON groupware_changes TO %I', runtime);

    -- Files are data like mail (KPR 0005), with locks and the wrapped keys of vaults; uploads come and go.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        file_accounts, file_nodes, file_contents, file_locks, file_vault_keys, file_link_access, file_link_failures,
        jmap_uploads, upload_sessions, upload_session_parts TO %I', runtime);
    -- The journal is written and pruned. What came in through links stays until its notice is sent.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON file_changes, file_link_arrivals TO %I', runtime);

    -- The relay (KPR 0012, 14): spaces are founded and removed with what they hold; requests to join come and go.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON relay_spaces, relay_requests TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT ON relay_removed_spaces TO %I', runtime);
    -- The roster, streams, their tokens, records and originals are added and removed with their stream or space, never
    -- changed – but for the bytes a stream holds, counted as records and originals arrive (and the stream's row locked
    -- for it, `FOR UPDATE`, which needs an UPDATE right too). Spaces of destroyed vaults wait for the worker.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON
        relay_roster, relay_streams, relay_stream_tokens, relay_stream_records, relay_stream_originals,
        relay_space_removals TO %I', runtime);
    EXECUTE format('GRANT UPDATE (bytes) ON relay_streams TO %I', runtime);
    -- A server as a node of spaces (KPR 0012, 15): its state, streams and positions change; what it wrote waits in its
    -- outbox until it is sent, with the record made for an entry, which is forgotten when the stream moved on. The rest
    -- is added and removed with its stream or space.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON node_spaces, node_streams, node_outbox TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON
        node_roster, node_stream_keys, node_stream_parents, node_stream_records, node_stream_events TO %I', runtime);

    -- Digital credentials (KPR 0022): read models of trust configurations, purposes, types, issuer settings, offers and
    -- links follow their events; keys are made, their chains imported, one activated, old ones removed; trusted lists
    -- are fetched again and again; transactions, authorizations, tokens, nonces, proofs and challenges end and expire.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        credential_keys, credential_trust, credential_trusted_lists, credential_purposes, credential_transactions,
        credential_links, credential_issuer_settings, credential_types, credential_offers, credential_authorizations,
        credential_access_tokens, credential_nonces, credential_dpop_proofs, credential_attestation_challenges,
        credential_deferred TO %I', runtime);
    -- Issued credentials are recorded and their status set; status lists are made and their entries set.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON issued_credentials, credential_status_lists TO %I', runtime);

    -- The queue names what its tables need (KPR 0018, 3.1).
    PERFORM jobs_grant_runtime(runtime);

    -- Certificates are ordered and renewed; challenges and failed orders come and go.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        acme_accounts, tls_certificates, acme_challenges, acme_orders TO %I', runtime);
    -- Answers to repeated requests (KPR 0024, 4): made, used, expired.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON idempotent_requests TO %I', runtime);
    -- Push subscriptions (KPR 0019, 10) are made, verified, renewed and removed by their devices, and removed when the
    -- push service no longer knows them. An instance's VAPID key is made once, then only read.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON push_subscriptions TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT ON web_push_keys TO %I', runtime);

    -- Notifications (KPR 0019): kinds are declared again when they change; notices are made, read, archived, replaced
    -- while undelivered and removed when they expire; their deliveries move from waiting to sent; preferences are set
    -- and removed by their owners (the tenant's through its events); the journal of the inbox is written and pruned;
    -- one-click unsubscribe tokens are made and used.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON notify_kinds TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        notify_recipients, notify_notices, notify_deliveries, notify_preferences TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON notify_destroyed, notify_unsubscribe TO %I', runtime);

    -- Privacy (KPR 0020): subject keys and the sealed payloads of erasable members are made, read and destroyed –
    -- destroying them is the erasure –, never changed.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON privacy_subject_keys, privacy_payloads TO %I', runtime);
    -- The list of erased subjects, the instance's secret of its keyed hashes and the records of erasures are added,
    -- never changed or removed.
    EXECUTE format('GRANT SELECT, INSERT ON privacy_erased, privacy_secrets, privacy_records TO %I', runtime);
    -- Read models follow their events; a subject's consents are removed with the subject, the consent texts with their
    -- tenant.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON privacy_requests, privacy_holds TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON privacy_retention, privacy_settings TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON privacy_consent_texts, privacy_consents TO %I', runtime);
    -- What holds in force keep is asked before anything is deleted for good; what leaves something held is noted, and
    -- forgotten when the hold ends.
    EXECUTE format('GRANT SELECT ON privacy_holds_in_force TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON privacy_held_objects TO %I', runtime);

    -- Meeting rooms of the module jitsi are made and read, and removed with their tenant.
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON jitsi_rooms TO %I', runtime);

    -- kernoid as a SAML identity provider (KPR 0023, 7): name identifiers made and removed with
    -- their account or application; logins, logouts and notices of them come and go.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        saml_app_sessions, saml_app_logouts, saml_app_logout_requests, saml_logout_notices TO %I', runtime);
    EXECUTE format('GRANT SELECT, INSERT, DELETE ON saml_name_ids TO %I', runtime);
    -- Connected services (KPR 0023, 9): read models of their events, their secrets, and the state of what is sent.
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON
        scim_targets, scim_target_secrets, scim_target_assignments, scim_target_objects,
        scim_target_previews TO %I', runtime);
    EXECUTE format('GRANT SELECT ON scim_target_people, scim_target_groups TO %I', runtime);
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;
