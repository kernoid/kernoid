-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Stored files whose content could not be read when they were to be scanned for malware or indexed for searching
-- (KPR 0005, 5 and 8): they are tried again later, and hold up nobody else's.

-- Why the last scan could not read it; null once it was scanned.
ALTER TABLE file_contents ADD COLUMN scan_error text;
CREATE INDEX file_contents_to_scan_again ON file_contents (scanned_at) WHERE scan_error IS NOT NULL;

ALTER TABLE file_contents ADD COLUMN index_attempts smallint NOT NULL DEFAULT 0;
ALTER TABLE file_contents ADD COLUMN index_after timestamptz;
