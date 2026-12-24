-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Content in object storage (KPR 0002, 7; KPR 0006, 3) and the keys it is sealed with, and the public keys of accounts
-- for end-to-end encryption (KPR 0006).

-- Tenant keys, wrapped by the main key (KPR 0001, 6). Kept apart from the events on purpose: removing a tenant's keys
-- makes its content unreadable, which an append-only log could not do.
CREATE TABLE tenant_keys (
    tenant_id  uuid        NOT NULL,
    number     integer     NOT NULL CHECK (number > 0),
    -- Nonce, then the key encrypted and authenticated with the main key, bound to tenant_id and number.
    wrapped    bytea       NOT NULL,
    -- Which main key wrapped it: 8 bytes derived from the main key, not the key itself. Lets `kernoid keys rewrap` find
    -- what is still wrapped with a previous one. Without it the configured main keys are tried.
    main_key   bytea       CHECK (main_key IS NULL OR length(main_key) = 8),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, number)
);

-- The runtime role may remove keys, but only a deleted tenant's (KPR 0024, 4): losing any other would lose what they
-- seal.
CREATE FUNCTION kernoid_keep_tenant_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id AND removed_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    RAISE insufficient_privilege USING MESSAGE = 'the keys of a tenant stay until it is deleted';
END
$$;

CREATE TRIGGER tenant_keys_stay BEFORE DELETE ON tenant_keys FOR EACH ROW EXECUTE FUNCTION kernoid_keep_tenant_keys();

-- Objects to remove from object storage once due (KPR 0002, 7): written before an object is stored and removed when the
-- row that needs it is committed, or written when that row goes.
CREATE TABLE blob_garbage (
    tenant_id uuid        NOT NULL REFERENCES tenants (id),
    key       text        NOT NULL,
    due_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, key)
);
CREATE INDEX blob_garbage_by_due ON blob_garbage (due_at);

-- Objects in PostgreSQL (KPR 0008, 5): a small installation keeps the few objects it has here instead of in object
-- storage (`[blob] kind = "database"`). Sealed with the tenant's key like every object; the path is the one object
-- storage would have.
CREATE TABLE blob_objects (
    path      text        PRIMARY KEY CHECK (length(path) BETWEEN 1 AND 1024),
    content   bytea       NOT NULL CHECK (length(content) <= 4325376),
    stored_at timestamptz NOT NULL DEFAULT now()
);

-- OpenPGP keys of accounts (KPR 0006, 4): public keys, which anyone may learn (the directory, WKD, Autocrypt). The
-- server never holds a secret key unprotected. Events say a key or copy was added; the bytes are here.
CREATE TABLE openpgp_keys (
    fingerprint text        PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    account_id  uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    kind        text        NOT NULL CHECK (kind IN ('pqc', 'compatible')),
    public_key  bytea       NOT NULL CHECK (length(public_key) <= 65536),
    created_at  timestamptz NOT NULL DEFAULT now(),
    -- Retired keys decrypt what was encrypted to them; nothing is encrypted to them again.
    retired_at  timestamptz
);
CREATE INDEX openpgp_keys_by_account ON openpgp_keys (account_id) WHERE retired_at IS NULL;
-- One key in use per account.
CREATE UNIQUE INDEX openpgp_keys_one_current ON openpgp_keys (account_id) WHERE retired_at IS NULL;

-- Protected copies of a secret key, which only the account's own clients can open (KPR 0006, 4.2), by label:
-- `recovery`, `tenant`, `passkey:<credential id>`, `device:<id>`. `salt` is what a passkey's PRF extension is evaluated
-- with.
CREATE TABLE openpgp_key_copies (
    fingerprint text        NOT NULL REFERENCES openpgp_keys (fingerprint) ON DELETE CASCADE,
    label       text        NOT NULL
        CHECK (label ~ '^(recovery|tenant|passkey:[A-Za-z0-9_-]{1,200}|device:[A-Za-z0-9_-]{1,64})$'),
    protected   bytea       NOT NULL CHECK (length(protected) <= 65536),
    salt        bytea       CHECK (length(salt) BETWEEN 16 AND 64),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (fingerprint, label)
);

-- The tenant's recovery key (KPR 0006, 8.2): public only; its secret stays with the administrators.
CREATE TABLE tenant_recovery_keys (
    tenant_id   uuid        PRIMARY KEY REFERENCES tenants (id),
    fingerprint text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    public_key  bytea       NOT NULL CHECK (length(public_key) <= 65536),
    created_at  timestamptz NOT NULL DEFAULT now()
);
