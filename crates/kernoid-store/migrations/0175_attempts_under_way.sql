-- SPDX-License-Identifier: AGPL-3.0-or-later
-- An attempt to log in is counted before its password is checked (KPR 0003, 11): `pending` are those whose answer is
-- still out, `booked_at` when the last of them began. No new table and no new right: the runtime role writes
-- login_failures already.
ALTER TABLE login_failures
    ADD COLUMN pending   integer     NOT NULL DEFAULT 0,
    ADD COLUMN booked_at timestamptz NOT NULL DEFAULT now();
