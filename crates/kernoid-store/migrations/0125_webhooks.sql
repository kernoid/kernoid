-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Webhooks (KPR 0024, 3). Their tables are declared in kernoid-platform (KPR 0025). The projection that queues events for
-- them begins with what happens after the upgrade: no webhook wants what was before it.
INSERT INTO projection_cursors (name, transaction_id, position)
SELECT 'webhooks', transaction_id::text::bigint, position FROM events ORDER BY transaction_id DESC, position DESC LIMIT 1;
