// SPDX-License-Identifier: AGPL-3.0-or-later
// The names of kernoid's rules for links, where only the rule's own name is known.

import { t } from "../../i18n.js";

export function declaredTitle(name: string): string {
  const known: Record<string, () => string> = {
    "links.allowed": () => t("Public links"),
    "links.expiry_required": () => t("Links need an end"),
    "links.max_days": () => t("Longest duration of links"),
    "links.password_required": () => t("Links need a password"),
    "links.download": () => t("Saving files through links"),
    "links.drop_box": () => t("Adding files through links"),
  };
  return known[name]?.() ?? name;
}
