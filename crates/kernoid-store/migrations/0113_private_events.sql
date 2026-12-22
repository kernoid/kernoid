-- SPDX-License-Identifier: AGPL-3.0-or-later
-- What guests of a shared calendar are told of a change (KPR 0004, 9.1): private events show them only their time,
-- confidential ones do not exist for them – nor may the journal name them. `guest_change` is what a change is to a guest
-- where that differs from `change`: an event made confidential is `destroyed`, one shown again is `created`, one that
-- stays hidden is `none`.
ALTER TABLE groupware_changes ADD COLUMN guest_change text
    CHECK (guest_change IN ('created', 'updated', 'destroyed', 'none', 'unknown'));

-- What was written before is sealed, so this cannot tell which events were confidential: guests asking for changes of
-- that time are sent to read the calendar anew.
UPDATE groupware_changes SET guest_change = 'unknown' WHERE object_type = 'event';

-- Guests that are up to date do so too, once, and so drop the details they were given before: each calendar shared now
-- gets an entry that says so. For the owner it names an event that does not exist (the calendar's id) as gone.
WITH shared AS (
    SELECT DISTINCT c.id AS calendar, c.account_id AS account
    FROM collection_access a JOIN calendars c ON c.id = a.collection_id AND c.account_id = a.owner_id
), moved AS (
    UPDATE mail_accounts m SET modseq = m.modseq + 1
    WHERE m.account_id IN (SELECT account FROM shared)
    RETURNING m.account_id, m.modseq
)
INSERT INTO groupware_changes (account_id, modseq, object_type, object_id, collection_id, change, guest_change)
SELECT s.account, m.modseq, 'event', s.calendar, s.calendar, 'destroyed', 'unknown'
FROM shared s JOIN moved m ON m.account_id = s.account;
