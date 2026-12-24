-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Calendars, tasks and contacts as a service of an account (KPR 0003, 4). Until now `mail` brought them.

ALTER TABLE account_services DROP CONSTRAINT account_services_service_check,
    ADD CONSTRAINT account_services_service_check CHECK (service IN ('mail', 'calendars', 'files'));
ALTER TABLE tenant_service_policies DROP CONSTRAINT tenant_service_policies_service_check,
    ADD CONSTRAINT tenant_service_policies_service_check CHECK (service IN ('mail', 'calendars', 'files')),
    DROP CONSTRAINT tenant_service_policies_assign_check,
    ADD CONSTRAINT tenant_service_policies_assign_check
        CHECK (assign IN ('none', 'native', 'all') OR (assign = 'with_mail' AND service = 'calendars' AND NOT approval));

-- Whoever has mail, or waits for it, has calendars or waits for them.
INSERT INTO account_services (account_id, service, state)
    SELECT account_id, 'calendars', state FROM account_services WHERE service = 'mail'
    ON CONFLICT DO NOTHING;
