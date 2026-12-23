-- SPDX-License-Identifier: AGPL-3.0-or-later
-- IMAP's \Deleted belongs to an email in one mailbox (KPR 0002, 11.2): it says what EXPUNGE removes there. Until now it
-- was the keyword $deleted of the whole email, so that marking the original of a copy marked the copy as well – and
-- the next EXPUNGE in the copy's mailbox destroyed the email.

ALTER TABLE email_mailboxes ADD COLUMN deleted boolean NOT NULL DEFAULT false;

-- What is marked today becomes a mark in a mailbox only where it can have been made in no other: the email is in this
-- mailbox alone, and the journal knows it since it came and names no other mailbox in any of its changes. (A keyword
-- changed names the mailboxes whose counts it changed, an email copied or moved the ones it entered and left.) An
-- email in several mailboxes, or one that may have been, loses the mark: nobody can say where it was meant, and an
-- EXPUNGE must not remove a copy that was not marked. Whoever wanted it gone marks it again.
CREATE TEMPORARY TABLE marked ON COMMIT DROP AS
    SELECT e.id, e.account_id, (array_agg(em.mailbox_id))[1] AS mailbox_id, count(em.mailbox_id) AS mailboxes
    FROM emails e LEFT JOIN email_mailboxes em ON em.email_id = e.id
    WHERE '$deleted' = ANY(e.keywords)
    GROUP BY e.id;

UPDATE email_mailboxes em SET deleted = true
FROM (
    SELECT m.id
    FROM marked m
    JOIN mail_accounts a ON a.account_id = m.account_id
    JOIN mail_changes c ON c.account_id = m.account_id AND c.object_type = 'email' AND c.object_id = m.id
    LEFT JOIN mail_changes o ON o.account_id = c.account_id AND o.object_type = 'mailbox' AND o.modseq = c.modseq
                            AND o.object_id <> m.mailbox_id
    WHERE m.mailboxes = 1
    GROUP BY m.id, a.changes_floor
    HAVING count(o.object_id) = 0 AND min(c.modseq) FILTER (WHERE c.change = 'created') > a.changes_floor
) certain
WHERE em.email_id = certain.id;

-- A change like any other: IMAP and JMAP clients that know the email hear of it.
UPDATE mail_accounts SET modseq = modseq + 1 WHERE account_id IN (SELECT account_id FROM marked);
UPDATE email_mailboxes em SET modseq = a.modseq
FROM marked m JOIN mail_accounts a ON a.account_id = m.account_id WHERE em.email_id = m.id;
INSERT INTO mail_changes (account_id, modseq, object_type, object_id, change)
    SELECT m.account_id, a.modseq, 'email', m.id, 'updated' FROM marked m JOIN mail_accounts a ON a.account_id = m.account_id;
UPDATE emails SET keywords = array_remove(keywords, '$deleted') WHERE id IN (SELECT id FROM marked);

-- Never again a keyword: a process of the version before, still running during an upgrade, is refused instead.
ALTER TABLE emails ADD CONSTRAINT emails_deleted_is_no_keyword CHECK (NOT '$deleted' = ANY(keywords));
