-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Calendars, contacts and tasks (KPR 0004). They live in the account's store (mail_accounts): its row orders changes,
-- its modseq numbers them and its quota counts them.

-- An account whose default calendar and address book exist.
CREATE TABLE groupware_accounts (
    account_id uuid        PRIMARY KEY REFERENCES mail_accounts (account_id),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Calendars and events ------------------------------------------------------------------------------------------------

-- A calendar that takes VTODO is a task list (KPR 0004, 11): JMAP shows it as TaskList, its tasks as Task.
CREATE TABLE calendars (
    id               uuid        PRIMARY KEY,
    account_id       uuid        NOT NULL REFERENCES mail_accounts (account_id),
    -- Its name in the account's calendar home (CalDAV), as the client chose it; the id by default.
    resource_name    text        NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 255),
    name             text        NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
    description      text,
    color            text,
    sort_order       bigint      NOT NULL DEFAULT 0,
    timezone         text,
    -- VEVENT, VTODO or both.
    components       text[]      NOT NULL DEFAULT '{VEVENT,VTODO}',
    is_default       boolean     NOT NULL DEFAULT false,
    -- The list new tasks go to: at most one per account, one that takes VTODO.
    is_default_tasks boolean     NOT NULL DEFAULT false,
    is_subscribed    boolean     NOT NULL DEFAULT true,
    is_visible       boolean     NOT NULL DEFAULT true,
    -- The alerts a list gives its tasks, as JSON, sealed.
    task_alerts      bytea,
    -- The public key of an encrypted calendar (KPR 0006, 7), chosen when it is made: its entries are in `sealed_items`.
    collection_key   bytea       CHECK (length(collection_key) <= 65536),
    -- Properties clients set that kernoid does not know (WebDAV dead properties), as JSON.
    dead_properties  jsonb       NOT NULL DEFAULT '[]',
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, resource_name)
);
CREATE UNIQUE INDEX calendars_one_default ON calendars (account_id) WHERE is_default;
CREATE UNIQUE INDEX calendars_one_default_tasks ON calendars (account_id) WHERE is_default_tasks;

-- An event or task with its exceptions: the iCalendar object sealed with the tenant's key, and what finding needs.
CREATE TABLE calendar_events (
    id            uuid        PRIMARY KEY,
    account_id    uuid        NOT NULL REFERENCES mail_accounts (account_id),
    calendar_id   uuid        NOT NULL REFERENCES calendars (id),
    resource_name text        NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 255),
    uid           text        NOT NULL,
    component     text        NOT NULL CHECK (component IN ('VEVENT', 'VTODO', 'VJOURNAL')),
    -- From the start of the first instance to the end of the last; unbounded above for endless recurrences.
    span          tstzrange,
    -- False exactly when a task does not recur and is completed, failed or cancelled.
    open          boolean     NOT NULL DEFAULT true,
    organized     boolean     NOT NULL DEFAULT false,
    data          bytea       NOT NULL,
    size          bigint      NOT NULL CHECK (size >= 0),
    schedule_tag  bigint      NOT NULL DEFAULT 0,
    modseq        bigint      NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (calendar_id, resource_name),
    UNIQUE (calendar_id, uid)
);
CREATE INDEX calendar_events_by_account ON calendar_events (account_id);
CREATE INDEX calendar_events_by_uid ON calendar_events (account_id, uid);
CREATE INDEX calendar_events_by_span ON calendar_events USING gist (span);
CREATE INDEX calendar_events_tasks ON calendar_events (account_id, open) WHERE component = 'VTODO';

-- What scheduling changed in an account's events (JMAP CalendarEventNotification; KPR 0004, 6).
CREATE TABLE calendar_notifications (
    id         uuid        PRIMARY KEY,
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id),
    event_id   uuid,
    kind       text        NOT NULL CHECK (kind IN ('created', 'updated', 'destroyed')),
    changed_by jsonb       NOT NULL,
    comment    text,
    data       bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX calendar_notifications_by_account ON calendar_notifications (account_id, created_at);

-- Tasks ---------------------------------------------------------------------------------------------------------------

-- What a person keeps for themselves about a list shared with them (KPR 0004, 14); the owner's is the list's own.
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

-- When the alerts of a task are to be looked at next (KPR 0004, 15): one row for each open task somebody has an alert
-- on, or that changed and was not looked at since. It says nothing about what is due, nor for whom.
CREATE TABLE task_alerts (
    event_id uuid        PRIMARY KEY REFERENCES calendar_events (id) ON DELETE CASCADE,
    -- What was due before has been set off.
    since    timestamptz NOT NULL DEFAULT now(),
    -- When the next alert of anybody is due; none: the task, its list or somebody's alerts changed.
    due      timestamptz
);
CREATE INDEX task_alerts_by_due ON task_alerts (due NULLS FIRST);

-- What somebody else did to a task in a list a person subscribes to (KPR 0004, 16); it goes after 30 days.
CREATE TABLE task_notifications (
    id          uuid        PRIMARY KEY,
    -- The list's owner, in whose account the task is, and who is told.
    account_id  uuid        NOT NULL REFERENCES mail_accounts (account_id),
    recipient   uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    task_id     uuid        NOT NULL,
    calendar_id uuid        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('created', 'updated', 'destroyed')),
    -- `principalId`, or `calendarAddress` of somebody who wrote by mail.
    changed_by  jsonb       NOT NULL,
    -- The task before and after, sealed.
    data        bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX task_notifications_by_recipient ON task_notifications (account_id, recipient, created_at);
CREATE INDEX task_notifications_by_age ON task_notifications (created_at);

-- Address books and contacts (KPR 0004, 5) ----------------------------------------------------------------------------

CREATE TABLE addressbooks (
    id              uuid        PRIMARY KEY,
    account_id      uuid        NOT NULL REFERENCES mail_accounts (account_id),
    resource_name   text        NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 255),
    name            text        NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
    description     text,
    sort_order      bigint      NOT NULL DEFAULT 0,
    is_default      boolean     NOT NULL DEFAULT false,
    is_subscribed   boolean     NOT NULL DEFAULT true,
    -- The public key of an encrypted address book, as for calendars.
    collection_key  bytea       CHECK (length(collection_key) <= 65536),
    dead_properties jsonb       NOT NULL DEFAULT '[]',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, resource_name)
);
CREATE UNIQUE INDEX addressbooks_one_default ON addressbooks (account_id) WHERE is_default;

CREATE TABLE contacts (
    id             uuid        PRIMARY KEY,
    account_id     uuid        NOT NULL REFERENCES mail_accounts (account_id),
    addressbook_id uuid        NOT NULL REFERENCES addressbooks (id),
    resource_name  text        NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 255),
    uid            text        NOT NULL,
    kind           text        NOT NULL DEFAULT 'individual',
    -- Lower case, for finding a contact by address.
    emails         text[]      NOT NULL DEFAULT '{}',
    data           bytea       NOT NULL,
    size           bigint      NOT NULL CHECK (size >= 0),
    modseq         bigint      NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (addressbook_id, resource_name),
    UNIQUE (addressbook_id, uid)
);
CREATE INDEX contacts_by_account ON contacts (account_id);
CREATE INDEX contacts_by_email ON contacts USING gin (emails);

-- Of all of them ------------------------------------------------------------------------------------------------------

-- The journal (KPR 0004, 2), with the collection and resource name so that a sync of one collection also finds what
-- left it.
CREATE TABLE groupware_changes (
    account_id    uuid        NOT NULL REFERENCES mail_accounts (account_id),
    modseq        bigint      NOT NULL,
    object_type   text        NOT NULL CHECK (object_type IN
        ('calendar', 'event', 'notification', 'tasklist', 'task', 'tasknotification', 'addressbook', 'contact')),
    object_id     uuid        NOT NULL,
    collection_id uuid,
    resource_name text,
    change        text        NOT NULL CHECK (change IN ('created', 'updated', 'destroyed')),
    -- What the change is to a guest of a shared calendar where that differs (KPR 0004, 9.1): confidential events do not
    -- exist for guests, nor may the journal name them. An event made confidential is `destroyed`, one shown again
    -- `created`, one that stays hidden `none`; after `unknown` guests read the calendar anew.
    guest_change  text        CHECK (guest_change IN ('created', 'updated', 'destroyed', 'none', 'unknown')),
    -- The one person who is told of the change: their own properties of a shared task or list, a notification for them.
    only_for      uuid,
    changed_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, object_type, modseq, object_id)
);
CREATE INDEX groupware_changes_by_collection ON groupware_changes (collection_id, modseq);
CREATE INDEX groupware_changes_by_age ON groupware_changes (changed_at);

-- Who may use whose calendars and address books (KPR 0004, 9): a read model of account.collection_access_set and
-- account.collection_access_removed.
CREATE TABLE collection_access (
    owner_id        uuid        NOT NULL REFERENCES accounts (id),
    collection_type text        NOT NULL CHECK (collection_type IN ('calendar', 'addressbook')),
    collection_id   uuid        NOT NULL,
    grantee_account uuid        REFERENCES accounts (id),
    grantee_group   uuid        REFERENCES groups (id) ON DELETE CASCADE,
    level           text        NOT NULL CHECK (level IN ('freebusy', 'read', 'rsvp', 'write', 'admin')),
    granted_at      timestamptz NOT NULL,
    CHECK ((grantee_account IS NULL) <> (grantee_group IS NULL))
);
CREATE UNIQUE INDEX collection_access_one_grant ON collection_access
    (collection_id, coalesce(grantee_account, grantee_group));
CREATE INDEX collection_access_by_account ON collection_access (grantee_account);
CREATE INDEX collection_access_by_group ON collection_access (grantee_group);
CREATE INDEX collection_access_by_owner ON collection_access (owner_id);

-- Attachments of events and tasks and the pictures of contacts (KPR 0004, 20). A row is a content of one account,
-- counted against its store's quota; its parts lie in object storage below `prefix`, which the rows of several accounts
-- may share.
CREATE TABLE groupware_blobs (
    id         uuid        PRIMARY KEY,
    account_id uuid        NOT NULL REFERENCES mail_accounts (account_id) ON DELETE CASCADE,
    prefix     text        NOT NULL,
    parts      integer     NOT NULL,
    size       bigint      NOT NULL,
    sha256     bytea       NOT NULL,
    media_type text        NOT NULL,
    -- Who stored it, until the first object names it: only they may name it then, for an hour.
    staged_by  uuid,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX groupware_blobs_by_account ON groupware_blobs (account_id);
CREATE INDEX groupware_blobs_by_prefix ON groupware_blobs (prefix);
CREATE INDEX groupware_blobs_staged ON groupware_blobs (created_at) WHERE staged_by IS NOT NULL;

-- Which objects name a content. What counts is their text; these rows follow it, and go with the object however it
-- goes.
CREATE TABLE groupware_blob_uses (
    blob_id    uuid   NOT NULL REFERENCES groupware_blobs (id) ON DELETE CASCADE,
    event_id   uuid   REFERENCES calendar_events (id) ON DELETE CASCADE,
    contact_id uuid   REFERENCES contacts (id) ON DELETE CASCADE,
    -- The object's modification sequence when its text was read for this; where it is another one, the worker counts
    -- again.
    modseq     bigint NOT NULL,
    CHECK (num_nonnulls(event_id, contact_id) = 1),
    UNIQUE (event_id, blob_id),
    UNIQUE (contact_id, blob_id)
);
CREATE INDEX groupware_blob_uses_by_blob ON groupware_blob_uses (blob_id);

-- Encrypted calendars and address books (KPR 0006, 7) -----------------------------------------------------------------

-- The collection's secret key, wrapped by a member's app for each account that may read the collection. A collection is
-- a calendar or an address book; the key goes with it (`kernoid-groupware` removes them together).
CREATE TABLE collection_keys (
    collection_id uuid        NOT NULL,
    account_id    uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sealed        bytea       NOT NULL CHECK (length(sealed) BETWEEN 1 AND 65536),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, account_id)
);

-- The entries: not iCalendar or vCard kernoid can read but OpenPGP messages the members' apps write, each an event or a
-- contact as the apps describe it. kernoid keeps them, counts them and tells of changes, nothing more; CalDAV and
-- CardDAV do not show such collections.
CREATE TABLE sealed_items (
    id            uuid        PRIMARY KEY,
    account_id    uuid        NOT NULL REFERENCES mail_accounts (account_id),
    collection_id uuid        NOT NULL,
    data          bytea       NOT NULL CHECK (length(data) BETWEEN 1 AND 1048576),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sealed_items_by_collection ON sealed_items (collection_id);
