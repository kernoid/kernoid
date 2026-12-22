-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The nodes' tables are declared for kernoid-db (KPR 0025, 3; kernoid-relay's feature node), which names an index after
-- its collection: with this name it finds the one that is there instead of making a second one.
ALTER INDEX node_stream_children RENAME TO node_stream_parents_children;
