-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Push subscriptions (RFC 8620, 7.2; RFC 0007, 3): a device – the web app's service worker, an app with UnifiedPush –
-- asks to be woken through a push service while no connection is open. kernoid verifies the URL first, then sends a
-- StateChange there, encrypted for the device (RFC 8291) and signed with the instance's VAPID key (RFC 8292).

CREATE TABLE push_subscriptions (
    id                  uuid        PRIMARY KEY,
    account_id          uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_client_id    text        NOT NULL CHECK (length(device_client_id) BETWEEN 1 AND 255),
    url                 text        NOT NULL CHECK (length(url) <= 2048),
    -- The device's P-256 public key (65 bytes, uncompressed) and authentication secret (16 bytes), RFC 8291.
    p256dh              bytea       CHECK (length(p256dh) = 65),
    auth                bytea       CHECK (length(auth) = 16),
    verification_code   text        NOT NULL,
    verified            boolean     NOT NULL DEFAULT false,
    expires             timestamptz NOT NULL,
    -- The data types wanted; NULL: all.
    types               text[],
    -- What was sent last: the mail store's state, and the inbox's next UID – new mail there is `EmailDelivery`.
    sent_state          text,
    sent_inbox_uid      bigint,
    sent_at             timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CHECK ((p256dh IS NULL) = (auth IS NULL))
);
CREATE INDEX push_subscriptions_by_account ON push_subscriptions (account_id);

-- The VAPID key of an instance (RFC 8292): an ECDSA P-256 key, its private half sealed with the main key.
CREATE TABLE web_push_keys (
    instance_id         uuid        PRIMARY KEY REFERENCES instances (id),
    private_sealed      bytea       NOT NULL,
    public_key          bytea       NOT NULL CHECK (length(public_key) = 65),
    created_at          timestamptz NOT NULL DEFAULT now()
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
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;

