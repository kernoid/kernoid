-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Instances, tenants, accounts, groups, roles and projects (KPR 0001, 1 and 3; KPR 0003). These are read models:
-- they are written in the transaction that appends the events, so that a lookup right after a change sees it – and so
-- that PostgreSQL enforces uniqueness: a login domain names one instance, a verified mail domain one tenant and an
-- address one account or group in the whole installation (incoming mail must find exactly one recipient). They can be
-- rebuilt from the events at any time.

-- Instances -----------------------------------------------------------------------------------------------------------

CREATE TABLE instances (
    id                  uuid        PRIMARY KEY,
    name                text        NOT NULL,
    -- A login UI of the instance's own, elsewhere than kernoid's /login (KPR 0023, 1).
    login_ui_url        text,
    -- What passkeys are bound to (KPR 0003, 12). It starts as the instance's first domain and does not follow the
    -- primary one.
    passkey_rp_id       text,
    -- Where people without a native address register (KPR 0003, 5). References tenants, see below.
    registration_tenant uuid,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- Hosts under which an instance is reached (login, API, web app).
CREATE TABLE instance_domains (
    domain      text    PRIMARY KEY,
    instance_id uuid    NOT NULL REFERENCES instances (id),
    is_primary  boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX instance_domains_one_primary ON instance_domains (instance_id) WHERE is_primary;

-- Tenants -------------------------------------------------------------------------------------------------------------

CREATE TABLE tenants (
    id                         uuid        PRIMARY KEY,
    instance_id                uuid        NOT NULL REFERENCES instances (id),
    name                       text        NOT NULL,
    active                     boolean     NOT NULL DEFAULT true,
    -- The language of the emails kernoid writes itself, for accounts without one of their own; none: English
    -- (KPR 0003, 1).
    language                   text,
    -- The services of the installation the tenant does not get (KPR 0008, 4).
    services_off               text[]      NOT NULL DEFAULT '{}',

    -- Logins and registration (KPR 0003, 2 and 5).
    usernames                  boolean     NOT NULL DEFAULT false,
    email_login                boolean     NOT NULL DEFAULT true,
    registration_allowed       boolean     NOT NULL DEFAULT false,
    registration_domains       text[]      NOT NULL DEFAULT '{}',
    -- Whether accounts may set a new password through their confirmed contact address (KPR 0003, 14).
    password_reset             boolean     NOT NULL DEFAULT false,

    -- Second factors (KPR 0003, 12). An account without one may log in without it this many days after the requirement
    -- (or the account) began.
    mfa_required               boolean     NOT NULL DEFAULT false,
    mfa_required_since         timestamptz,
    mfa_grace_days             integer     NOT NULL DEFAULT 0 CHECK (mfa_grace_days BETWEEN 0 AND 365),

    -- Quotas in bytes: of accounts that have none of their own, and of the tenant's spaces on the relay together
    -- (KPR 0012, 14). None means no limit.
    default_mail_quota         bigint,
    default_files_quota        bigint      CHECK (default_files_quota >= 0),
    relay_quota                bigint      CHECK (relay_quota >= 0),

    -- Days after which emails leave Trash and Junk (KPR 0002, 13.2) and files the trash (KPR 0005, 4); none keeps them.
    trash_retention_days       integer,
    junk_retention_days        integer,
    files_trash_retention_days integer     CHECK (files_trash_retention_days BETWEEN 1 AND 3650),

    -- The policy for end-to-end encryption (KPR 0006, 8), and recovery through the tenant.
    e2e_mail                   text        NOT NULL DEFAULT 'allowed'
        CHECK (e2e_mail IN ('allowed', 'required', 'forbidden')),
    e2e_vaults                 text        NOT NULL DEFAULT 'allowed'
        CHECK (e2e_vaults IN ('allowed', 'required', 'forbidden')),
    e2e_collections            text        NOT NULL DEFAULT 'allowed'
        CHECK (e2e_collections IN ('allowed', 'required', 'forbidden')),
    e2e_recovery               boolean     NOT NULL DEFAULT false,

    created_at                 timestamptz NOT NULL DEFAULT now(),
    -- A deleted tenant's row stays, without its name, so that its id is never used again and what the worker still has
    -- to clear finds its tenant; the worker notes when nothing is left (KPR 0024, 4).
    removed_at                 timestamptz,
    cleared_at                 timestamptz
);
CREATE INDEX tenants_by_instance ON tenants (instance_id);
CREATE INDEX tenants_to_clear ON tenants (id) WHERE removed_at IS NOT NULL AND cleared_at IS NULL;

ALTER TABLE instances ADD FOREIGN KEY (registration_tenant) REFERENCES tenants (id);

-- Mail domains of tenants (KPR 0001, 2). Any tenant may claim a domain; only one can have it verified.
CREATE TABLE tenant_domains (
    tenant_id uuid    NOT NULL REFERENCES tenants (id),
    domain    text    NOT NULL,
    -- Published by the tenant in DNS to prove the domain is theirs.
    token     text    NOT NULL,
    verified  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, domain)
);
CREATE UNIQUE INDEX tenant_domains_verified_once ON tenant_domains (domain) WHERE verified;

-- The modules a tenant switched on (KPR 0024, 2).
CREATE TABLE tenant_modules (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    module    text NOT NULL,
    PRIMARY KEY (tenant_id, module)
);

-- Which accounts of a tenant get a service when they are added, and whether an administrator approves it first
-- (KPR 0003, 4). Calendars may simply go with mail.
CREATE TABLE tenant_service_policies (
    tenant_id uuid    NOT NULL REFERENCES tenants (id),
    service   text    NOT NULL CHECK (service IN ('mail', 'calendars', 'files')),
    assign    text    NOT NULL,
    approval  boolean NOT NULL,
    PRIMARY KEY (tenant_id, service),
    CONSTRAINT tenant_service_policies_assign_check
        CHECK (assign IN ('none', 'native', 'all') OR (assign = 'with_mail' AND service = 'calendars' AND NOT approval))
);

-- Accounts ------------------------------------------------------------------------------------------------------------

CREATE TABLE accounts (
    id              uuid        PRIMARY KEY,
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    -- `person` logs in; `shared` is a shared mailbox nobody logs in as (KPR 0002, 12.1); `drive` a file store of the
    -- tenant, without a login and without an address (KPR 0005, 12); `service` logs in with its secrets alone
    -- (KPR 0023, 5).
    kind            text        NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'shared', 'drive', 'service')),
    display_name    text        NOT NULL,
    -- The native address; an external account has none.
    primary_address text,
    username        text,
    -- The contact address.
    email           text,
    email_verified  boolean     NOT NULL DEFAULT false,
    -- The directory's own identifier (`externalId`), set by provisioning (KPR 0023, 3).
    external_id     text,
    -- The language of the emails kernoid writes for the account; none: the tenant's (KPR 0003, 1).
    language        text,
    active          boolean     NOT NULL DEFAULT true,
    -- In bytes; none: the tenant's default.
    mail_quota      bigint      CHECK (mail_quota >= 0),
    files_quota     bigint      CHECK (files_quota >= 0),
    -- Mail is encrypted on arrival (KPR 0006, 5.1).
    mail_e2e        boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- A removed drive, or an erased account: its row stays for what refers to it, but nobody finds it any more.
    removed_at      timestamptz
);
CREATE INDEX accounts_by_tenant ON accounts (tenant_id);
CREATE INDEX accounts_by_external_id ON accounts (tenant_id, external_id) WHERE external_id IS NOT NULL;

-- Logins that are unique in an instance (KPR 0003, 2): usernames and verified contact addresses.
CREATE TABLE account_usernames (
    instance_id uuid NOT NULL REFERENCES instances (id),
    username    text NOT NULL,
    account_id  uuid NOT NULL UNIQUE REFERENCES accounts (id),
    PRIMARY KEY (instance_id, username)
);
CREATE TABLE account_emails (
    instance_id uuid NOT NULL REFERENCES instances (id),
    email       text NOT NULL,
    account_id  uuid NOT NULL UNIQUE REFERENCES accounts (id),
    PRIMARY KEY (instance_id, email)
);

-- What an account uses (KPR 0003, 4): `requested` waits for an administrator.
CREATE TABLE account_services (
    account_id uuid NOT NULL REFERENCES accounts (id),
    service    text NOT NULL CHECK (service IN ('mail', 'calendars', 'files')),
    state      text NOT NULL CHECK (state IN ('requested', 'on')),
    PRIMARY KEY (account_id, service)
);

-- Calendars follow mail, unless the transaction says that it writes each service for itself (`kernoid.services` is
-- `apart`).
CREATE FUNCTION kernoid_calendars_with_mail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM account_services WHERE account_id = OLD.account_id AND service = 'calendars';
        RETURN OLD;
    END IF;
    INSERT INTO account_services (account_id, service, state) VALUES (NEW.account_id, 'calendars', NEW.state)
        ON CONFLICT (account_id, service) DO UPDATE SET state = excluded.state;
    RETURN NEW;
END
$$;
CREATE TRIGGER calendars_with_mail_added AFTER INSERT OR UPDATE ON account_services
    FOR EACH ROW WHEN (NEW.service = 'mail' AND current_setting('kernoid.services', true) IS DISTINCT FROM 'apart')
    EXECUTE FUNCTION kernoid_calendars_with_mail();
CREATE TRIGGER calendars_with_mail_removed AFTER DELETE ON account_services
    FOR EACH ROW WHEN (OLD.service = 'mail' AND current_setting('kernoid.services', true) IS DISTINCT FROM 'apart')
    EXECUTE FUNCTION kernoid_calendars_with_mail();

-- An account's picture (KPR 0001, 7.4) is content: sealed with the tenant's key in object storage under
-- `avatars/<account>/<version>`. This table names the version, so that a new picture gets a new address and caches
-- never show an old one.
CREATE TABLE account_avatars (
    account_id uuid        PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    version    uuid        NOT NULL,
    media_type text        NOT NULL CHECK (media_type IN ('image/png', 'image/jpeg', 'image/webp')),
    size       integer     NOT NULL CHECK (size > 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Groups and addresses ------------------------------------------------------------------------------------------------

CREATE TABLE groups (
    id              uuid        PRIMARY KEY,
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    name            text        NOT NULL,
    -- The directory's own identifier (`externalId`), set by provisioning (KPR 0023, 3).
    external_id     text,
    -- Whether its members may send from its addresses (KPR 0002, 10.1).
    members_send_as boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX groups_by_tenant ON groups (tenant_id);
CREATE INDEX groups_by_external_id ON groups (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE group_members (
    group_id   uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts (id),
    PRIMARY KEY (group_id, account_id)
);
CREATE INDEX group_members_by_account ON group_members (account_id);

-- Addresses, primary ones and aliases: a mail destination and, for an account, a login name at once. An address belongs
-- to one account or to one group, which is then a distribution list (KPR 0002, 9.2).
CREATE TABLE addresses (
    address    text    PRIMARY KEY,
    tenant_id  uuid    NOT NULL REFERENCES tenants (id),
    account_id uuid    REFERENCES accounts (id),
    group_id   uuid    REFERENCES groups (id),
    is_primary boolean NOT NULL DEFAULT false,
    -- The domain part, for checking whether a domain is still in use.
    domain     text    NOT NULL,
    CONSTRAINT addresses_one_owner CHECK (num_nonnulls(account_id, group_id) = 1)
);
CREATE INDEX addresses_by_account ON addresses (account_id);
CREATE INDEX addresses_by_group ON addresses (group_id) WHERE group_id IS NOT NULL;
CREATE INDEX addresses_by_domain ON addresses (domain);
CREATE UNIQUE INDEX addresses_one_primary ON addresses (account_id) WHERE is_primary;

-- Roles (KPR 0001, 7.4) -----------------------------------------------------------------------------------------------

-- Roles a tenant defines: a name and the permissions it grants; the built-in roles are not stored.
CREATE TABLE tenant_roles (
    tenant_id   uuid   NOT NULL REFERENCES tenants (id),
    name        text   NOT NULL,
    permissions text[] NOT NULL,
    PRIMARY KEY (tenant_id, name)
);

-- A role is granted to an account or to a group, whose members then hold it.
CREATE TABLE role_assignments (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    principal_kind text NOT NULL CHECK (principal_kind IN ('account', 'group')),
    principal_id   uuid NOT NULL,
    role           text NOT NULL,
    PRIMARY KEY (tenant_id, principal_kind, principal_id, role)
);
CREATE INDEX role_assignments_by_principal ON role_assignments (principal_id);

-- Instance roles of an instance's own: instance permissions at the instance, tenant permissions in every tenant.
CREATE TABLE instance_roles (
    instance_id uuid   NOT NULL REFERENCES instances (id),
    name        text   NOT NULL,
    permissions text[] NOT NULL,
    PRIMARY KEY (instance_id, name)
);

-- Instance roles held by accounts or groups of any tenant of the instance.
CREATE TABLE instance_role_assignments (
    instance_id    uuid NOT NULL REFERENCES instances (id),
    principal_kind text NOT NULL CHECK (principal_kind IN ('account', 'group')),
    principal_id   uuid NOT NULL,
    role           text NOT NULL,
    PRIMARY KEY (instance_id, principal_kind, principal_id, role)
);
CREATE INDEX instance_role_assignments_by_principal ON instance_role_assignments (principal_id);

-- Projects (KPR 0001, 7.5) --------------------------------------------------------------------------------------------

-- Projects hold applications and the roles those applications know.
CREATE TABLE projects (
    id             uuid    PRIMARY KEY,
    tenant_id      uuid    NOT NULL REFERENCES tenants (id),
    name           text    NOT NULL,
    -- Put the account's project roles into ID tokens and userinfo.
    role_assertion boolean NOT NULL DEFAULT false,
    -- Let only accounts with a role in the project log in to its applications.
    role_check     boolean NOT NULL DEFAULT false
);
CREATE INDEX projects_by_tenant ON projects (tenant_id);

CREATE TABLE project_roles (
    project_id   uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key          text NOT NULL,
    display_name text NOT NULL,
    role_group   text,
    PRIMARY KEY (project_id, key)
);

-- Projects granted to other tenants of the instance, with a part of their roles.
CREATE TABLE project_grants (
    project_id uuid   NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    tenant_id  uuid   NOT NULL REFERENCES tenants (id),
    -- The project roles the tenant may give its own accounts and groups.
    roles      text[] NOT NULL,
    PRIMARY KEY (project_id, tenant_id)
);
CREATE INDEX project_grants_by_tenant ON project_grants (tenant_id);

-- Who holds which project role ("authorizations").
CREATE TABLE project_authorizations (
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- Who gave it to one of its accounts or groups: the project's own tenant, or one the project is granted to.
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    principal_kind text NOT NULL CHECK (principal_kind IN ('account', 'group')),
    principal_id   uuid NOT NULL,
    role           text NOT NULL,
    PRIMARY KEY (project_id, principal_kind, principal_id, role),
    FOREIGN KEY (project_id, role) REFERENCES project_roles (project_id, key)
);
CREATE INDEX project_authorizations_by_principal ON project_authorizations (principal_id);
CREATE INDEX project_authorizations_by_tenant ON project_authorizations (project_id, tenant_id);
