-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Digital credentials (KPR 0022): kernoid as verifier (OpenID4VP) and issuer (OpenID4VCI). Configuration is events
-- (trust, purposes, types, offers, links, status changes); keys, transactions, codes, tokens and nonces are not.

-- The instance's keys for credentials: `access` signs requests to wallets (its certificate is the access
-- certificate), `issuing` signs credentials and status lists. PKCS #8 sealed with the main key; the chain is DER,
-- leaf first, without the anchor; `anchor` is the certification authority kernoid made for a key it certified itself
-- (development), null for an imported chain.
CREATE TABLE credential_keys (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    purpose         text        NOT NULL CHECK (purpose IN ('access', 'issuing')),
    sealed          bytea       NOT NULL,
    chain           bytea[]     NOT NULL,
    anchor          bytea,
    active          boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX credential_keys_active ON credential_keys (instance_id, purpose) WHERE active;

-- Whom the instance trusts to issue a credential type (KPR 0022, 9.1).
CREATE TABLE credential_trust (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    name            text        NOT NULL,
    format          text        NOT NULL CHECK (format IN ('dc+sd-jwt', 'mso_mdoc')),
    credential_type text        NOT NULL,
    anchors         bytea[]     NOT NULL,
    subject_claims  jsonb       NOT NULL
);
CREATE INDEX credential_trust_instance ON credential_trust (instance_id);

-- What a tenant asks wallets for (KPR 0022, 6.2).
CREATE TABLE credential_purposes (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    name            text        NOT NULL,
    use             text        NOT NULL CHECK (use IN ('login', 'check')),
    query           jsonb       NOT NULL,
    trust           uuid[]      NOT NULL
);
CREATE INDEX credential_purposes_tenant ON credential_purposes (tenant_id);

-- A presentation asked for: one request object, one response, one result – used once.
CREATE TABLE credential_transactions (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    purpose_id      uuid        NOT NULL REFERENCES credential_purposes (id) ON DELETE CASCADE,
    nonce           text        NOT NULL,
    browser_hash    bytea       NOT NULL,
    response_key    bytea       NOT NULL,
    same_device     boolean     NOT NULL,
    redirect        text        NOT NULL,
    code_hash       bytea,
    state           text        NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'sent', 'done', 'failed')),
    result          bytea,
    error           text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz
);
CREATE INDEX credential_transactions_expiry ON credential_transactions (expires_at);

-- A credential as a login of an account: the subject key only (KPR 0022, 5.6) – a keyed hash, kept here and never in
-- the link's events, as other login credentials.
CREATE TABLE credential_links (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    trust_id        uuid        NOT NULL,
    subject_key     bytea       NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (instance_id, subject_key)
);
CREATE INDEX credential_links_account ON credential_links (account_id);

-- What a tenant issues (KPR 0022, 10.1).
CREATE TABLE credential_types (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    name            text        NOT NULL,
    title           text        NOT NULL,
    claims          text[]      NOT NULL,
    formats         text[]      NOT NULL,
    lifetime_secs   integer     NOT NULL,
    UNIQUE (tenant_id, name)
);

-- Offers of a credential type to an account: the pre-authorized code and the transaction code as SHA-256.
CREATE TABLE credential_offers (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    type_id         uuid        NOT NULL REFERENCES credential_types (id) ON DELETE CASCADE,
    code_hash       bytea       UNIQUE,
    tx_code_hash    bytea,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    redeemed_at     timestamptz,
    withdrawn       boolean     NOT NULL DEFAULT false
);
CREATE INDEX credential_offers_account ON credential_offers (account_id);

-- Access tokens of the credential endpoint, bound to the DPoP key's thumbprint.
CREATE TABLE credential_access_tokens (
    token_hash      bytea       PRIMARY KEY,
    offer_id        uuid        NOT NULL REFERENCES credential_offers (id) ON DELETE CASCADE,
    dpop_thumbprint bytea       NOT NULL,
    expires_at      timestamptz NOT NULL
);

-- `c_nonce`s handed out and DPoP proofs seen, until they expire.
CREATE TABLE credential_nonces (
    nonce_hash      bytea       PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    expires_at      timestamptz NOT NULL
);
CREATE TABLE credential_dpop_proofs (
    jti_hash        bytea       PRIMARY KEY,
    expires_at      timestamptz NOT NULL
);

-- Status lists of the instance (KPR 0022, 10.4): two bits per entry, the raw bytes.
CREATE TABLE credential_status_lists (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    size            integer     NOT NULL,
    bytes           bytea       NOT NULL,
    used            integer     NOT NULL DEFAULT 0,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- What kernoid issued (KPR 0022, 10.5): not the credential, not its salts.
CREATE TABLE issued_credentials (
    id              uuid        PRIMARY KEY,
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    type_id         uuid        NOT NULL,
    format          text        NOT NULL,
    status_list     uuid        NOT NULL REFERENCES credential_status_lists (id),
    status_index    integer     NOT NULL,
    status          smallint    NOT NULL DEFAULT 0,
    issued_at       timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    UNIQUE (status_list, status_index)
);
CREATE INDEX issued_credentials_account ON issued_credentials (account_id);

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
    PERFORM jobs_grant_runtime(runtime);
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
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;


