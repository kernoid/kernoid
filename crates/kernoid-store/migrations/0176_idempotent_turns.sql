-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Requests with an idempotency key (KPR 0024, 4): whoever takes over an abandoned one gets a turn of their own, so that
-- the late answer of the first does not replace theirs.
ALTER TABLE idempotent_requests ADD COLUMN turn uuid NOT NULL DEFAULT gen_random_uuid();
