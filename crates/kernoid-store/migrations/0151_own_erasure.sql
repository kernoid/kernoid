-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Whether the people of a tenant may ask for their own erasure (KPR 0020, 4.1): yes, unless it is switched off. A tenant
-- may have set this and no periods, which are then the defaults.
ALTER TABLE privacy_settings
    ADD COLUMN own_erasure boolean NOT NULL DEFAULT true,
    ALTER COLUMN periods DROP NOT NULL;
