-- SPDX-License-Identifier: AGPL-3.0-or-later
-- kernoid runs with a role that does not own the schema. After the migrations `kernoid migrate` (as the owner) calls
-- these functions for the runtime role, so that it has exactly what it needs and nothing more. A migration that adds a
-- table replaces kernoid_grant_runtime with the complete list of grants.

CREATE FUNCTION kernoid_grant_runtime(runtime name) RETURNS void LANGUAGE plpgsql AS $$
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
        application_secrets, signing_keys, identity_provider_secrets, saml_sp_keys TO %I', runtime);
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
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_runtime(name) FROM PUBLIC;

-- kernoid's tables may live in a schema of their own (`database.schema`; KPR 0008, 10): a program that builds kernoid
-- in keeps its own tables apart in the same database. The runtime role needs to use that schema. For the public schema
-- this changes nothing.
CREATE FUNCTION kernoid_grant_schema(runtime name) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', current_schema(), runtime);
END
$$;

REVOKE ALL ON FUNCTION kernoid_grant_schema(name) FROM PUBLIC;
