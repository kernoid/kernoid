-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The kind of data an object is of that a hold covers (KPR 0020, 5.2). Holds set before have none.
ALTER TABLE privacy_holds ADD COLUMN object_kind text;
