-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The device authorization grant (RFC 8628): a device without a browser – the terminal app – asks for a login, the
-- person enters its user code on the login UI of another device and logs in there. The request is an auth request
-- of its own kind, so that the login UI answers it as any other (log in, second factor, consent); it carries the
-- hash of the device code the device polls with and the user code the person enters, until it is used.

ALTER TABLE auth_requests
    ADD COLUMN device_code_hash bytea UNIQUE CHECK (length(device_code_hash) = 32),
    ADD COLUMN user_code        text  UNIQUE,
    -- When the device last asked for its tokens, and how many seconds it must wait between two polls.
    ADD COLUMN polled_at        timestamptz,
    ADD COLUMN poll_interval    integer,
    -- The person declined on the login UI.
    ADD COLUMN denied_at        timestamptz,
    -- The device took its tokens: the device code is used up.
    ADD COLUMN device_used_at   timestamptz,
    ADD CONSTRAINT auth_requests_device CHECK (
        (device_code_hash IS NULL) = (poll_interval IS NULL)
        AND (user_code IS NULL OR device_code_hash IS NOT NULL)
    );
