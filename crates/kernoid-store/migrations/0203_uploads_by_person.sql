-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Who made an upload: until something uses it, it is theirs alone, in an account shared with others as well
-- (RFC 8620, 6.1), and the room for uploads is counted for each person (KPR 0005, 5). Uploads from before – a day old at
-- most – count as the account's own: nobody knows who made them.
ALTER TABLE jmap_uploads ADD COLUMN uploader_id uuid REFERENCES accounts (id) ON DELETE CASCADE;
UPDATE jmap_uploads SET uploader_id = account_id;
ALTER TABLE jmap_uploads ALTER COLUMN uploader_id SET NOT NULL;
DROP INDEX jmap_uploads_by_account;
CREATE INDEX jmap_uploads_by_uploader ON jmap_uploads (uploader_id, account_id, expires_at);
