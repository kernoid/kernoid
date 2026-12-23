-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Uploads of an account by age: the oldest make room for a new one (KPR 0005, 5).

CREATE INDEX jmap_uploads_by_account ON jmap_uploads (account_id, expires_at);
