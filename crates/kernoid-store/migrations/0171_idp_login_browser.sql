-- SPDX-License-Identifier: AGPL-3.0-or-later
-- A login at an identity provider belongs to the browser that started it (KPR 0023, 2): the login UI sends the browser
-- to kernoid first (`start_hash` is the hash of that address's one-time part), which leaves a cookie there – its hash is
-- `browser_hash` – and sends it on to the provider (`start_url`). Logins under way during the upgrade start again.
ALTER TABLE idp_logins ADD COLUMN start_hash bytea;
ALTER TABLE idp_logins ADD COLUMN start_url text;
ALTER TABLE idp_logins ADD COLUMN browser_hash bytea;
