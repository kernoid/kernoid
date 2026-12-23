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

-- During an upgrade, processes of 0.9 still write: they know `mail` alone and mean both. Processes that know
-- `calendars` say so (`kernoid.services`) and write each for itself. A later release drops the trigger.
CREATE FUNCTION kernoid_calendars_with_mail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM account_services WHERE account_id = OLD.account_id AND service = 'calendars';
        RETURN OLD;
    END IF;
    INSERT INTO account_services (account_id, service, state) VALUES (NEW.account_id, 'calendars', NEW.state)
        ON CONFLICT (account_id, service) DO UPDATE SET state = excluded.state;
    RETURN NEW;
END
$$;
CREATE TRIGGER calendars_with_mail_added AFTER INSERT OR UPDATE ON account_services
    FOR EACH ROW WHEN (NEW.service = 'mail' AND current_setting('kernoid.services', true) IS DISTINCT FROM 'apart')
    EXECUTE FUNCTION kernoid_calendars_with_mail();
CREATE TRIGGER calendars_with_mail_removed AFTER DELETE ON account_services
    FOR EACH ROW WHEN (OLD.service = 'mail' AND current_setting('kernoid.services', true) IS DISTINCT FROM 'apart')
    EXECUTE FUNCTION kernoid_calendars_with_mail();
