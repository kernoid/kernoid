-- SPDX-License-Identifier: AGPL-3.0-or-later
-- An email is never refused for what it contains (KPR 0002, 4).

-- Duplicates are found in `mail_deliveries` since 0181. Nothing reads this index any more, and a Message-ID longer than
-- an index entry may be kept its email from being stored.
DROP INDEX emails_by_message_id;

-- When encrypting an email stored before is tried again, after it failed: one that cannot be read – or has no room for
-- its copy – holds up no other.
ALTER TABLE emails ADD COLUMN encrypt_after timestamptz;
