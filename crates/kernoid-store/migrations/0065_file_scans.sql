-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Scanning stored files for malware (module `clamav`): when each content was last scanned, and the malware found in
-- it. A content with malware is not handed out until a later scan finds it clean (or it is removed).

ALTER TABLE file_contents ADD COLUMN scanned_at timestamptz;
ALTER TABLE file_contents ADD COLUMN malware text;
CREATE INDEX file_contents_to_scan ON file_contents (scanned_at NULLS FIRST, created_at);
