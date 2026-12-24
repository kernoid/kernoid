-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Signing in: credentials, sessions, OpenID Connect, external identity providers and provisioning (KPR 0003 and 0023).
-- Credentials are not events: they live here, so that they can be replaced and removed, as hashes or sealed with the
-- main key; the events only say that they changed.

-- Credentials of accounts ---------------------------------------------------------------------------------------------

CREATE TABLE account_passwords (
    account_id uuid        PRIMARY KEY REFERENCES accounts (id),
    -- PHC string: algorithm, parameters, salt, hash.
    hash       text        NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);

-- One-time links with which a person sets the password of an account (KPR 0001, 3.1; KPR 0003, 14). An account has at
-- most one given to it – by `kernoid bootstrap` or an administrator – and one it asked for by mail (`requested`), so
-- that asking, which anybody can do for any name, does not end a link somebody was given.
CREATE TABLE password_links (
    account_id uuid        NOT NULL REFERENCES accounts (id),
    requested  boolean     NOT NULL DEFAULT false,
    token_hash bytea       NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (account_id, requested)
);
CREATE INDEX password_links_by_expiry ON password_links (expires_at);

-- App passwords (KPR 0002, 10.1): random, so a SHA-256 hash is enough, as for tokens.
CREATE TABLE account_app_passwords (
    id           uuid        PRIMARY KEY,
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    name         text        NOT NULL,
    hash         bytea       NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX account_app_passwords_by_account ON account_app_passwords (account_id);

-- Second factors (KPR 0003, 12): TOTP (RFC 6238), the secret sealed with the main key.
CREATE TABLE account_totp (
    account_id    uuid        PRIMARY KEY REFERENCES accounts (id),
    secret_sealed bytea       NOT NULL,
    -- Set when the first code was confirmed; until then the secret is only proposed.
    confirmed_at  timestamptz,
    -- The last time step accepted: every code works once.
    last_step     bigint
);

-- Passkeys (WebAuthn).
CREATE TABLE account_passkeys (
    id            uuid        PRIMARY KEY,
    account_id    uuid        NOT NULL REFERENCES accounts (id),
    name          text        NOT NULL,
    credential_id bytea       NOT NULL UNIQUE,
    -- Public key, counter and backup state.
    credential    jsonb       NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);
CREATE INDEX account_passkeys_by_account ON account_passkeys (account_id);

-- Recovery codes for when the devices are gone, as SHA-256 bound to their account.
CREATE TABLE account_recovery_codes (
    code_hash  bytea       PRIMARY KEY CHECK (length(code_hash) = 32),
    account_id uuid        NOT NULL REFERENCES accounts (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz
);
CREATE INDEX account_recovery_codes_by_account ON account_recovery_codes (account_id);

-- Codes with which a person confirms the contact address of their account (KPR 0003, 1). Only the hash is kept; an
-- account has at most one.
CREATE TABLE contact_codes (
    account_id uuid        PRIMARY KEY REFERENCES accounts (id),
    -- What the code was sent to.
    email      text        NOT NULL,
    code_hash  bytea       NOT NULL,
    attempts   integer     NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL
);
CREATE INDEX contact_codes_by_expiry ON contact_codes (expires_at);

-- A registration waiting for its code (KPR 0003, 5): not yet an account, no events.
CREATE TABLE registrations (
    id             uuid        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    email          text        NOT NULL,
    native_address text,
    username       text,
    display_name   text        NOT NULL,
    password_hash  text        NOT NULL,
    code_hash      bytea       NOT NULL,
    attempts       integer     NOT NULL DEFAULT 0,
    expires_at     timestamptz NOT NULL
);
CREATE INDEX registrations_by_expiry ON registrations (expires_at);

-- Secrets of service accounts (KPR 0023, 5), as SHA-256.
CREATE TABLE service_secrets (
    id           uuid        PRIMARY KEY,
    account_id   uuid        NOT NULL REFERENCES accounts (id),
    secret_hash  bytea       NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz
);
CREATE INDEX service_secrets_account ON service_secrets (account_id);

-- Administration by service accounts (KPR 0024, 6): short-lived opaque tokens, as SHA-256. A token hangs on the secret
-- it was issued for and goes with it. What it may do is not stored: that is read from the account's roles.
CREATE TABLE service_admin_tokens (
    id          uuid        PRIMARY KEY,
    token_hash  bytea       NOT NULL UNIQUE,
    secret_id   uuid        NOT NULL REFERENCES service_secrets (id) ON DELETE CASCADE,
    -- Restrictions the client asked for: one tenant only, some permissions only.
    tenant_id   uuid        REFERENCES tenants (id),
    permissions text[],
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX service_admin_tokens_secret ON service_admin_tokens (secret_id);
CREATE INDEX service_admin_tokens_expiry ON service_admin_tokens (expires_at);

-- Sessions (KPR 0003, 11) ---------------------------------------------------------------------------------------------

-- A session exists only after a successful check, so requests without credentials never write events. Its token is a
-- credential: only its SHA-256 is kept, here and never in an event.
CREATE TABLE sessions (
    id             uuid        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    tenant_id      uuid        NOT NULL REFERENCES tenants (id),
    account_id     uuid        NOT NULL REFERENCES accounts (id),
    token_hash     bytea       NOT NULL CHECK (length(token_hash) = 32),
    -- Which checks the session passed, e.g. {password}.
    checks         text[]      NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    terminated_at  timestamptz,
    client_address inet,
    user_agent     text
);
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

-- Failed login attempts per login name and per client address, in a sliding window. They are counted here, not as
-- events, so that nobody can fill the event log from outside.
CREATE TABLE login_failures (
    instance_id  uuid        NOT NULL,
    -- `name:<login name as typed, normalised>` or `address:<client address>`.
    key          text        NOT NULL,
    failures     integer     NOT NULL,
    window_start timestamptz NOT NULL,
    -- An attempt is counted before its password is checked: those whose answer is still out, and when the last of them
    -- began.
    pending      integer     NOT NULL DEFAULT 0,
    booked_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_id, key)
);

-- A device that logged in to an account before carries a token (stored as SHA-256) that lets it log in although the
-- login name is throttled, so that failed logins of others cannot lock an account out (OWASP: device cookies). It
-- belongs to the login name as typed.
CREATE TABLE known_devices (
    token_hash   bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    instance_id  uuid        NOT NULL REFERENCES instances (id),
    account_id   uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name_key     text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX known_devices_by_account ON known_devices (account_id);
CREATE INDEX known_devices_by_expiry ON known_devices (expires_at);

-- Challenges of WebAuthn ceremonies stay on the server, for five minutes.
CREATE TABLE webauthn_challenges (
    id          text        PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    -- registration, authentication (a further check of a session) or login (no session yet).
    purpose     text        NOT NULL CHECK (purpose IN ('registration', 'authentication', 'login')),
    account_id  uuid        REFERENCES accounts (id) ON DELETE CASCADE,
    session_id  uuid        REFERENCES sessions (id) ON DELETE CASCADE,
    state       jsonb       NOT NULL,
    expires_at  timestamptz NOT NULL
);

-- OpenID Connect (KPR 0023, 1) ----------------------------------------------------------------------------------------

-- Keys an instance signs ID tokens with (KPR 0001, 6). initial: published, not yet signing; active: signs (one per
-- instance); inactive: published until the tokens it signed have expired; removed keys are deleted.
CREATE TABLE signing_keys (
    kid            text        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    algorithm      text        NOT NULL,
    state          text        NOT NULL CHECK (state IN ('initial', 'active', 'inactive')),
    -- The public key as a JWK.
    public_jwk     jsonb       NOT NULL,
    -- The private key (PKCS #8), sealed with the main key and bound to instance and kid.
    private_sealed bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    state_since    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (instance_id) WHERE state = 'active';

-- Applications are read models of their events – but for the client of kernoid's own apps, which every instance has:
-- built in, public, of no tenant and usable by every account of the instance. Nobody sets anything about it.
CREATE TABLE applications (
    id                        uuid    PRIMARY KEY,
    instance_id               uuid    NOT NULL REFERENCES instances (id),
    tenant_id                 uuid    REFERENCES tenants (id),
    project_id                uuid    REFERENCES projects (id),
    builtin                   boolean NOT NULL DEFAULT false,
    name                      text    NOT NULL,
    -- `confidential` (has a secret) or `public` (browser and mobile apps; PKCE only).
    kind                      text    NOT NULL CHECK (kind IN ('confidential', 'public')),
    active                    boolean NOT NULL DEFAULT true,
    -- Exact matches only, no patterns.
    redirect_uris             text[]  NOT NULL,
    post_logout_redirect_uris text[]  NOT NULL DEFAULT '{}',
    backchannel_logout_uri    text,
    frontchannel_logout_uri   text,
    access_token_format       text    NOT NULL DEFAULT 'opaque' CHECK (access_token_format IN ('opaque', 'jwt')),
    offline_access            boolean NOT NULL DEFAULT false,
    consent_required          boolean NOT NULL DEFAULT false,
    mfa_required              boolean NOT NULL DEFAULT false,
    CONSTRAINT applications_builtin_has_no_tenant CHECK (builtin = (tenant_id IS NULL))
);
CREATE INDEX applications_by_tenant ON applications (tenant_id);
CREATE INDEX applications_by_project ON applications (project_id);
CREATE UNIQUE INDEX applications_builtin_per_instance ON applications (instance_id) WHERE builtin;

CREATE TABLE application_secrets (
    application_id uuid        PRIMARY KEY REFERENCES applications (id),
    -- SHA-256 of a 256-bit random secret.
    secret_hash    bytea       NOT NULL CHECK (length(secret_hash) = 32),
    changed_at     timestamptz NOT NULL DEFAULT now()
);

-- What an account agreed an application may have.
CREATE TABLE consents (
    account_id     uuid        NOT NULL REFERENCES accounts (id),
    application_id uuid        NOT NULL REFERENCES applications (id),
    scopes         text[]      NOT NULL,
    granted_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, application_id)
);

-- An authorization request waiting for a login UI to finish it with a session; the worker removes expired ones.
--
-- The device authorization grant (RFC 8628) is one of its own kind: a device without a browser – the terminal app –
-- asks for a login, the person enters its user code on the login UI of another device and logs in there. The login UI
-- answers it as any other (log in, second factor, consent).
CREATE TABLE auth_requests (
    id               text        PRIMARY KEY,
    instance_id      uuid        NOT NULL REFERENCES instances (id),
    application_id   uuid        NOT NULL REFERENCES applications (id),
    redirect_uri     text        NOT NULL,
    scopes           text[]      NOT NULL,
    state            text,
    nonce            text,
    code_challenge   text        NOT NULL,
    -- What the login UI must respect (OpenID Connect Core, 3.1.2.1).
    prompt           text[]      NOT NULL DEFAULT '{}',
    max_age          integer     CHECK (max_age >= 0),
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    -- Set when a session finished it; it is then used up.
    session_id       uuid,

    -- Of a device: the hash of the code it polls with, and the code the person enters, until it is used.
    device_code_hash bytea       UNIQUE CHECK (length(device_code_hash) = 32),
    user_code        text        UNIQUE,
    -- When the device last asked for its tokens, and how many seconds it must wait between two polls.
    polled_at        timestamptz,
    poll_interval    integer,
    -- The person declined on the login UI.
    denied_at        timestamptz,
    -- The device took its tokens: the device code is used up.
    device_used_at   timestamptz,
    CONSTRAINT auth_requests_device CHECK (
        (device_code_hash IS NULL) = (poll_interval IS NULL)
        AND (user_code IS NULL OR device_code_hash IS NOT NULL)
    )
);

CREATE TABLE authorization_codes (
    code_hash       bytea       PRIMARY KEY CHECK (length(code_hash) = 32),
    auth_request_id text        NOT NULL REFERENCES auth_requests (id) ON DELETE CASCADE,
    session_id      uuid        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz
);

CREATE TABLE access_tokens (
    token_hash      bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    application_id  uuid        NOT NULL REFERENCES applications (id),
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    session_id      uuid        REFERENCES sessions (id) ON DELETE CASCADE,
    -- The request the token came from: if its code is presented a second time, its tokens are revoked.
    auth_request_id text        REFERENCES auth_requests (id) ON DELETE CASCADE,
    scopes          text[]      NOT NULL,
    expires_at      timestamptz NOT NULL
);
CREATE INDEX access_tokens_by_expiry ON access_tokens (expires_at);

-- A refresh token is used once: refreshing hands out the next one. All tokens from one login form a family (its auth
-- request); a token presented after it was used means it was copied, and the whole family is revoked.
CREATE TABLE refresh_tokens (
    token_hash     bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    family         text        NOT NULL REFERENCES auth_requests (id) ON DELETE CASCADE,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    application_id uuid        NOT NULL REFERENCES applications (id),
    account_id     uuid        NOT NULL REFERENCES accounts (id),
    -- Offline tokens (`offline_access`) outlive the session they came from; others never expire later than it.
    session_id     uuid        REFERENCES sessions (id) ON DELETE SET NULL,
    offline        boolean     NOT NULL DEFAULT false,
    scopes         text[]      NOT NULL,
    -- What the login was, for ID tokens issued after the session is gone.
    auth_time      timestamptz NOT NULL DEFAULT now(),
    checks         text[]      NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz
);
CREATE INDEX refresh_tokens_by_family ON refresh_tokens (family);
CREATE INDEX refresh_tokens_by_expiry ON refresh_tokens (expires_at);

-- Which applications a session logged in to: they are told when it ends (front- and back-channel logout).
CREATE TABLE session_applications (
    session_id     uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    application_id uuid NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    PRIMARY KEY (session_id, application_id)
);

-- Back-channel logout: an ended session is told to every application that got tokens in it.
CREATE TABLE logout_notifications (
    session_id      uuid        NOT NULL,
    application_id  uuid        NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    account_id      uuid        NOT NULL REFERENCES accounts (id),
    instance_id     uuid        NOT NULL REFERENCES instances (id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz,
    last_error      text,
    PRIMARY KEY (session_id, application_id)
);
CREATE INDEX logout_notifications_due ON logout_notifications (next_attempt_at) WHERE delivered_at IS NULL;

-- External identity providers (KPR 0023, 2) ---------------------------------------------------------------------------

-- A provider belongs to a tenant, or to the instance (tenant_id NULL) and serves all its tenants' domains.
CREATE TABLE identity_providers (
    id                   uuid    PRIMARY KEY,
    instance_id          uuid    NOT NULL REFERENCES instances (id),
    tenant_id            uuid    REFERENCES tenants (id),
    name                 text    NOT NULL,
    kind                 text    NOT NULL CHECK (kind IN ('oidc', 'saml')),
    active               boolean NOT NULL DEFAULT true,
    -- Mail domains whose logins go to this provider.
    domains              text[]  NOT NULL DEFAULT '{}',
    -- People may register and log in with it without a domain of their own (a "Sign in with …" button).
    register             boolean NOT NULL DEFAULT false,
    -- Create an account at the first login (just in time), and link an existing account with the same address.
    auto_create          boolean NOT NULL DEFAULT false,
    auto_link            boolean NOT NULL DEFAULT false,
    -- At every login the account's display name becomes the provider's.
    sync_profile         boolean NOT NULL DEFAULT false,
    issuer               text    NOT NULL,
    client_id            text    NOT NULL,
    scopes               text[]  NOT NULL,
    -- SAML 2.0: where to send AuthnRequests and LogoutRequests, the provider's signing certificates (Base64 DER), and
    -- which attributes carry address and name.
    saml_sso_url         text,
    saml_slo_url         text,
    saml_certificates    text[]  NOT NULL DEFAULT '{}',
    saml_email_attribute text,
    saml_name_attribute  text,
    saml_sign_requests   boolean NOT NULL DEFAULT false
);
CREATE INDEX identity_providers_by_instance ON identity_providers (instance_id);
CREATE INDEX identity_providers_by_tenant ON identity_providers (tenant_id);

-- The client secret kernoid authenticates with at the provider, sealed with the main key: it must be read again.
CREATE TABLE identity_provider_secrets (
    idp_id uuid  PRIMARY KEY REFERENCES identity_providers (id) ON DELETE CASCADE,
    sealed bytea NOT NULL
);

-- Which external identity (the provider's `sub`) is which account.
CREATE TABLE account_links (
    idp_id     uuid        NOT NULL REFERENCES identity_providers (id),
    subject    text        NOT NULL,
    account_id uuid        NOT NULL REFERENCES accounts (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (idp_id, subject)
);
CREATE INDEX account_links_by_account ON account_links (account_id);

-- Logins under way at a provider: started, then answered at the callback, then handed to the browser once.
CREATE TABLE idp_logins (
    id                  uuid        PRIMARY KEY,
    instance_id         uuid        NOT NULL REFERENCES instances (id),
    idp_id              uuid        NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    auth_request_id     text,
    -- The account that links the provider's identity, from its account page (KPR 0003, 3).
    link_account        uuid        REFERENCES accounts (id),
    expires_at          timestamptz NOT NULL,

    -- A login belongs to the browser that started it: the login UI sends the browser to kernoid first (`start_hash` is
    -- the hash of that address's one-time part), which leaves a cookie there – its hash is `browser_hash` – and sends
    -- it on to the provider (`start_url`).
    start_hash          bytea,
    start_url           text,
    browser_hash        bytea,

    -- SHA-256 of the `state` sent to the provider; for SAML also the ID of the AuthnRequest an answer is awaited for.
    state_hash          bytea       NOT NULL UNIQUE CHECK (length(state_hash) = 32),
    verifier            text        NOT NULL,
    nonce               text        NOT NULL,
    saml_request_id     text,

    -- Set at the callback: who logged in, with what, and the SHA-256 of the code the browser exchanges once.
    account_id          uuid        REFERENCES accounts (id),
    checks              text[],
    handoff_hash        bytea       CHECK (length(handoff_hash) = 32),
    used_at             timestamptz,
    -- What the provider said of the person, and an account with the same verified address that linking is proposed to
    -- (KPR 0003, 3).
    subject             text,
    email               text,
    display_name        text,
    proposal_account    uuid        REFERENCES accounts (id),
    -- Who logged in at a SAML provider, for single logout; and when the session there ends, if it says so
    -- (`SessionNotOnOrAfter`): kernoid's ends with it.
    saml_name_id        text,
    saml_name_id_format text,
    saml_session_index  text,
    session_ends_at     timestamptz
);
CREATE INDEX idp_logins_by_expiry ON idp_logins (expires_at);

-- Sessions that began at a SAML provider, for single logout.
CREATE TABLE idp_sessions (
    session_id     uuid PRIMARY KEY REFERENCES sessions (id) ON DELETE CASCADE,
    idp_id         uuid NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    name_id        text NOT NULL,
    name_id_format text,
    session_index  text
);
CREATE INDEX idp_sessions_by_name ON idp_sessions (idp_id, name_id);

-- Logout requests kernoid sent, until the provider answers.
CREATE TABLE saml_logouts (
    request_id  text        PRIMARY KEY,
    instance_id uuid        NOT NULL REFERENCES instances (id),
    idp_id      uuid        NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    -- Where the browser goes then – an application's post_logout_redirect_uri when the logout came through OpenID
    -- Connect; else the login UI.
    return_to   text,
    expires_at  timestamptz NOT NULL
);

-- kernoid's SAML keys of an instance: sign requests, decrypt assertions; sealed with the main key. The certificate
-- (self-signed) carries the public key into the metadata. A key is `next` (in the metadata – for providers to take in,
-- and to decrypt with – but not signing), `active` (signs; one per instance) or `retired` (no longer in the metadata;
-- still decrypts what a provider encrypted for it).
CREATE TABLE saml_sp_keys (
    id             uuid        PRIMARY KEY,
    instance_id    uuid        NOT NULL REFERENCES instances (id),
    state          text        NOT NULL CHECK (state IN ('next', 'active', 'retired')),
    private_sealed bytea       NOT NULL,
    certificate    bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    state_since    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX saml_sp_keys_by_instance ON saml_sp_keys (instance_id);
CREATE UNIQUE INDEX saml_sp_keys_one_active ON saml_sp_keys (instance_id) WHERE state = 'active';
CREATE UNIQUE INDEX saml_sp_keys_one_next ON saml_sp_keys (instance_id) WHERE state = 'next';

-- Provisioning with SCIM 2.0 (KPR 0023, 3): tokens a tenant gives its directory (Entra ID, Okta …).
CREATE TABLE scim_tokens (
    id           uuid        PRIMARY KEY,
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    name         text        NOT NULL,
    -- SHA-256 of the token; the token is shown once.
    token_hash   bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX scim_tokens_by_tenant ON scim_tokens (tenant_id);
