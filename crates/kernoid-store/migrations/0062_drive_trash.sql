-- SPDX-License-Identifier: AGPL-3.0-or-later
-- A trash for drives (RFC 0005, 4): where a node lay before it went into a trash, so that in a drive's trash it keeps
-- the rights it had there, and every drive a trash of its own.
ALTER TABLE file_nodes ADD COLUMN trashed_from uuid REFERENCES file_nodes (id) ON DELETE SET NULL;
CREATE INDEX file_nodes_by_origin ON file_nodes (trashed_from) WHERE trashed_from IS NOT NULL;

-- Drives whose store exists already get their trash now, as a change of the store.
WITH drives AS (
    UPDATE file_accounts f SET modseq = f.modseq + 1
    FROM accounts a
    WHERE a.id = f.account_id AND a.kind = 'drive'
      AND NOT EXISTS (SELECT 1 FROM file_nodes n WHERE n.account_id = f.account_id AND n.role = 'trash')
    RETURNING f.account_id, f.modseq
), trashes AS (
    INSERT INTO file_nodes (id, account_id, node_type, name, role, created, modified, accessed)
    -- Named as a client's own directory would be when the name is taken at the top: Trash (2), (3), …
    SELECT uuidv7(), d.account_id, 'directory',
           (SELECT CASE WHEN number = 1 THEN 'Trash' ELSE 'Trash (' || number || ')' END
            FROM generate_series(1, 1000) AS number
            WHERE NOT EXISTS (SELECT 1 FROM file_nodes n
                              WHERE n.account_id = d.account_id AND n.parent_id IS NULL
                                AND n.name = CASE WHEN number = 1 THEN 'Trash' ELSE 'Trash (' || number || ')' END)
            ORDER BY number LIMIT 1),
           'trash', now(), now(), now()
    FROM drives d
    RETURNING id, account_id
)
INSERT INTO file_changes (account_id, modseq, node_id, change)
SELECT t.account_id, d.modseq, t.id, 'created' FROM trashes t JOIN drives d ON d.account_id = t.account_id;
