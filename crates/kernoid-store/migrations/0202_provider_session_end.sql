-- SPDX-License-Identifier: AGPL-3.0-or-later
-- When the session at a SAML provider ends, if it says so (`SessionNotOnOrAfter`): kernoid's ends with it (KPR 0023, 2).
ALTER TABLE idp_logins ADD COLUMN session_ends_at timestamptz;
