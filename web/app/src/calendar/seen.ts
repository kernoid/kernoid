// SPDX-License-Identifier: AGPL-3.0-or-later
// What those one shares a calendar or a list with see of an event or a task in it (KPR 0004, 9.1): the property
// `privacy` of JSCalendar. The server enforces it; only the owner sets it, and for a series as a whole.

import { t } from "../i18n.js";

export type Seen = "public" | "private" | "secret";

/** Which of the three an object says; a value nobody knows counts as private, as on the server. */
export function seenOf(object: { privacy?: string | null } | undefined): Seen {
  const privacy = object?.privacy ?? "public";
  return privacy === "public" || privacy === "secret" ? privacy : "private";
}

export const seenChoices = (): [Seen, string][] => [
  ["public", t("everything")],
  ["private", t("only when it is")],
  ["secret", t("nothing, not even that it is there")],
];

/** What to write if the choice changed, otherwise nothing: a value of another program stays then. */
export function seenChange(before: Seen, after: Seen): { privacy?: Seen | null } {
  return before === after ? {} : { privacy: after === "public" ? null : after };
}
