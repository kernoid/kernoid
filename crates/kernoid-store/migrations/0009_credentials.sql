-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Digital credentials (KPR 0022): kernoid as verifier (OpenID4VP) and issuer (OpenID4VCI). Configuration is events –
-- trust, purposes, types, issuer settings, offers, links, status changes –, projected here; keys, transactions, codes,
-- tokens and nonces are not in events. Codes, handles, tokens, nonces and challenges are kept as SHA-256.

-- The instance's keys for credentials: `access` signs requests to wallets (its certificate is the access certificate),
-- `issuing` signs credentials and status lists. PKCS #8 sealed with the main key; the chain is DER, leaf first, without
-- the anchor; `anchor` is the certification authority kernoid made for a key it certified itself (development), null
-- for an imported chain.
CREATE TABLE credential_keys (
    id          uuid        PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    purpose     text        NOT NULL CHECK (purpose IN ('access', 'issuing')),
    sealed      bytea       NOT NULL,
    chain       bytea[]     NOT NULL,
    anchor      bytea,
    active      boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX credential_keys_active ON credential_keys (instance_id, purpose) WHERE active;

-- Verifying -----------------------------------------------------------------------------------------------------------

-- Whom the instance trusts to issue a credential type (KPR 0022, 9.1).
CREATE TABLE credential_trust (
    id              uuid    PRIMARY KEY,
    instance_id     uuid    NOT NULL REFERENCES instances (id),
    name            text    NOT NULL,
    format          text    NOT NULL CHECK (format IN ('dc+sd-jwt', 'mso_mdoc')),
    credential_type text    NOT NULL,
    anchors         bytea[] NOT NULL,
    subject_claims  jsonb   NOT NULL,
    -- A list to take further anchors from (KPR 0022, 9.2): where it is and with whose certificates it is signed.
    trusted_list    jsonb
);
CREATE INDEX credential_trust_instance ON credential_trust (instance_id);

-- What was read last from a trusted list: a cache.
CREATE TABLE credential_trusted_lists (
    trust_id    uuid        PRIMARY KEY REFERENCES credential_trust (id) ON DELETE CASCADE,
    anchors     bytea[]     NOT NULL DEFAULT '{}',
    lists       integer     NOT NULL DEFAULT 0,
    next_update timestamptz,
    fetched_at  timestamptz,
    checked_at  timestamptz NOT NULL DEFAULT now(),
    error       text
);

-- What a tenant asks wallets for (KPR 0022, 6.2).
CREATE TABLE credential_purposes (
    id                       uuid   PRIMARY KEY,
    instance_id              uuid   NOT NULL REFERENCES instances (id),
    tenant_id                uuid   NOT NULL REFERENCES tenants (id),
    name                     text   NOT NULL,
    use                      text   NOT NULL CHECK (use IN ('login', 'check')),
    query                    jsonb  NOT NULL,
    trust                    uuid[] NOT NULL,
    -- The registration certificate (a JWT as the operator obtained it) and its registrar's dataset, sent in
    -- `verifier_info` (KPR 0022, 9.3).
    registration_certificate text,
    registrar_dataset        jsonb
);
CREATE INDEX credential_purposes_tenant ON credential_purposes (tenant_id);

-- A presentation asked for: one request object, one response, one result – used once.
CREATE TABLE credential_transactions (
    id           uuid        PRIMARY KEY,
    instance_id  uuid        NOT NULL REFERENCES instances (id),
    purpose_id   uuid        NOT NULL REFERENCES credential_purposes (id) ON DELETE CASCADE,
    nonce        text        NOT NULL,
    browser_hash bytea       NOT NULL,
    response_key bytea       NOT NULL,
    same_device  boolean     NOT NULL,
    -- Over the Digital Credentials API (KPR 0022, 5.3): no request_uri, no response_uri – the browser hands both over.
    dc_api       boolean     NOT NULL DEFAULT false,
    redirect     text        NOT NULL,
    code_hash    bytea,
    state        text        NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'sent', 'done', 'failed')),
    result       bytea,
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz
);
CREATE INDEX credential_transactions_expiry ON credential_transactions (expires_at);

-- A credential as a login of an account: the subject key only (KPR 0022, 5.6) – a keyed hash, kept here and never in
-- the link's events, as other login credentials.
CREATE TABLE credential_links (
    id          uuid        PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    account_id  uuid        NOT NULL REFERENCES accounts (id),
    trust_id    uuid        NOT NULL,
    subject_key bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (instance_id, subject_key)
);
CREATE INDEX credential_links_account ON credential_links (account_id);

-- Issuing -------------------------------------------------------------------------------------------------------------

-- A tenant's issuer settings: wallet attestation and its attesters (KPR 0022, 10.3).
CREATE TABLE credential_issuer_settings (
    tenant_id          uuid    PRIMARY KEY REFERENCES tenants (id),
    instance_id        uuid    NOT NULL REFERENCES instances (id),
    wallet_attestation text    NOT NULL CHECK (wallet_attestation IN ('off', 'optional', 'required')),
    attesters          bytea[] NOT NULL DEFAULT '{}'
);

-- What a tenant issues (KPR 0022, 10.1).
CREATE TABLE credential_types (
    id            uuid    PRIMARY KEY,
    instance_id   uuid    NOT NULL REFERENCES instances (id),
    tenant_id     uuid    NOT NULL REFERENCES tenants (id),
    name          text    NOT NULL,
    title         text    NOT NULL,
    claims        text[]  NOT NULL,
    formats       text[]  NOT NULL,
    lifetime_secs integer NOT NULL,
    -- An administrator approves its credentials before they are issued (deferred issuance; KPR 0022, 10.2).
    approval      boolean NOT NULL DEFAULT false,
    UNIQUE (tenant_id, name)
);

-- Offers of a credential type to an account, with the hashes of the pre-authorized code and the transaction code.
CREATE TABLE credential_offers (
    id           uuid        PRIMARY KEY,
    instance_id  uuid        NOT NULL REFERENCES instances (id),
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    type_id      uuid        NOT NULL REFERENCES credential_types (id) ON DELETE CASCADE,
    code_hash    bytea       UNIQUE,
    tx_code_hash bytea,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    redeemed_at  timestamptz,
    withdrawn    boolean     NOT NULL DEFAULT false
);
CREATE INDEX credential_offers_account ON credential_offers (account_id);

-- Authorizations of the authorization code flow (KPR 0022, 10.2): pushed (the request_uri's hash), shown to a person
-- (the handle's hash), decided (the account), redeemed (the code's hash).
CREATE TABLE credential_authorizations (
    id             uuid        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    type_id        uuid        NOT NULL REFERENCES credential_types (id) ON DELETE CASCADE,
    request_hash   bytea       NOT NULL UNIQUE,
    handle_hash    bytea       UNIQUE,
    code_hash      bytea       UNIQUE,
    client_id      text        NOT NULL,
    redirect_uri   text        NOT NULL,
    code_challenge text        NOT NULL,
    state          text,
    attested_key   bytea,
    account_id     uuid        REFERENCES accounts (id),
    declined       boolean     NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    redeemed_at    timestamptz
);
CREATE INDEX credential_authorizations_expiry ON credential_authorizations (expires_at);

-- Access tokens of the credential endpoint, from an offer or from an authorization, bound to the DPoP key's thumbprint.
CREATE TABLE credential_access_tokens (
    token_hash      bytea       PRIMARY KEY,
    offer_id        uuid        REFERENCES credential_offers (id) ON DELETE CASCADE,
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    type_id         uuid        NOT NULL REFERENCES credential_types (id) ON DELETE CASCADE,
    dpop_thumbprint bytea       NOT NULL,
    expires_at      timestamptz NOT NULL
);

-- `c_nonce`s handed out and DPoP proofs seen, until they expire.
CREATE TABLE credential_nonces (
    nonce_hash  bytea       PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    expires_at  timestamptz NOT NULL
);
CREATE TABLE credential_dpop_proofs (
    jti_hash   bytea       PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

-- Challenges of the attestation challenge endpoint (KPR 0022, 10.3): used once, expiring.
CREATE TABLE credential_attestation_challenges (
    challenge_hash bytea       PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    expires_at     timestamptz NOT NULL
);
CREATE INDEX credential_attestation_challenges_expiry ON credential_attestation_challenges (expires_at);

-- Credential requests waiting for an administrator: the holder keys (public JWKs) the proofs named, and the hashes of
-- the transaction id and of the access token that asked – the token serves the deferred credential endpoint for this
-- transaction alone, with its DPoP key. Nothing is signed until it is approved.
CREATE TABLE credential_deferred (
    id               uuid        PRIMARY KEY,
    instance_id      uuid        NOT NULL REFERENCES instances (id),
    tenant_id        uuid        NOT NULL REFERENCES tenants (id),
    account_id       uuid        NOT NULL REFERENCES accounts (id),
    type_id          uuid        NOT NULL REFERENCES credential_types (id) ON DELETE CASCADE,
    format           text        NOT NULL,
    holder_keys      jsonb       NOT NULL,
    transaction_hash bytea       NOT NULL UNIQUE,
    token_hash       bytea       NOT NULL,
    dpop_thumbprint  bytea       NOT NULL,
    state            text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'declined')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    decided_at       timestamptz,
    expires_at       timestamptz NOT NULL
);
CREATE INDEX credential_deferred_tenant ON credential_deferred (tenant_id, state);
CREATE INDEX credential_deferred_account ON credential_deferred (account_id);

-- Status lists of the instance (KPR 0022, 10.4): two bits per entry, the raw bytes.
CREATE TABLE credential_status_lists (
    id          uuid        PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    size        integer     NOT NULL,
    bytes       bytea       NOT NULL,
    used        integer     NOT NULL DEFAULT 0,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- What kernoid issued (KPR 0022, 10.5): not the credential, not its salts.
CREATE TABLE issued_credentials (
    id           uuid        PRIMARY KEY,
    instance_id  uuid        NOT NULL REFERENCES instances (id),
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    type_id      uuid        NOT NULL,
    format       text        NOT NULL,
    status_list  uuid        NOT NULL REFERENCES credential_status_lists (id),
    status_index integer     NOT NULL,
    status       smallint    NOT NULL DEFAULT 0,
    issued_at    timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    UNIQUE (status_list, status_index)
);
CREATE INDEX issued_credentials_account ON issued_credentials (account_id);
