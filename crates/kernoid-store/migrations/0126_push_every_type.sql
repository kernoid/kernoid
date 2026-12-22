-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Push subscriptions for every type and for stores shared with the account (KPR 0019, 10.2): what a subscription was
-- told last, per JMAP account and type – {"<account>": {"Email": "42", "EmailDelivery": "7"}}. It replaces
-- `sent_state` and `sent_inbox_uid`, which processes until 0.9 still use while they are replaced.
ALTER TABLE push_subscriptions ADD COLUMN sent jsonb NOT NULL DEFAULT '{}';

UPDATE push_subscriptions SET sent = jsonb_build_object(account_id::text,
    jsonb_build_object(
        'Mailbox', sent_state, 'Email', sent_state, 'Thread', sent_state, 'EmailSubmission', sent_state,
        'Calendar', sent_state, 'CalendarEvent', sent_state, 'CalendarEventNotification', sent_state,
        'AddressBook', sent_state, 'ContactCard', sent_state)
    || CASE WHEN sent_inbox_uid IS NULL THEN '{}'::jsonb
            ELSE jsonb_build_object('EmailDelivery', sent_inbox_uid::text) END)
 WHERE verified AND sent_state IS NOT NULL;
