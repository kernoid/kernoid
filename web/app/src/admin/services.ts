// SPDX-License-Identifier: AGPL-3.0-or-later
// The services an account can have, as the administration lists them.
import { t } from "../i18n.js";
import { services as installation } from "../services.svelte.js";

/** Those this installation runs. */
export function serviceNames(): string[] {
  const { mail, calendars, files } = installation();
  return Object.entries({ mail, calendars, files }).flatMap(([name, runs]) => (runs ? [name] : []));
}

export function serviceLabel(service: string): string {
  return { mail: t("Mail"), calendars: t("Calendars, tasks and contacts"), files: t("Files") }[service] ?? service;
}
