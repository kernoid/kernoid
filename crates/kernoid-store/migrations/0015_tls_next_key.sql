-- SPDX-License-Identifier: AGPL-3.0-or-later
-- A certificate's key stays when the certificate is renewed, so that what is published about it (TLSA records, RFC 7672)
-- stays true. A new one takes two steps: the next key is made and shown, and used once an operator says so
-- (`kernoid acme next-key`, `use-next-key`).

ALTER TABLE tls_certificates
    -- Sealed with the main key, like the key in use.
    ADD COLUMN next_key_sealed bytea,
    -- Its public part (SubjectPublicKeyInfo, DER), to show without the main key.
    ADD COLUMN next_public_key bytea,
    ADD COLUMN next_key_since  timestamptz,
    -- The next order takes it, and is due.
    ADD COLUMN next_key_wanted boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT tls_certificates_next_key CHECK (
        (next_key_sealed IS NULL) = (next_public_key IS NULL)
        AND (next_key_sealed IS NULL) = (next_key_since IS NULL)
        AND (next_key_sealed IS NOT NULL OR NOT next_key_wanted)
    );
