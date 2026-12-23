// SPDX-License-Identifier: AGPL-3.0-or-later
// What the account section shares: kernoid's session API with the same cookie as JMAP, and a few texts.

import { LoginClient } from "@kernoid/sdk";

import { t } from "../i18n.js";

export const client = new LoginClient({ cookies: true });

/** A language by its own name. */
export function languageName(code: string): string {
  return ({ de: "Deutsch", en: "English" } as Record<string, string>)[code] ?? code;
}

export interface AppPassword {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export const when = (date: string): string => new Date(date).toLocaleString();

export function deviceName(): string {
  const agent = navigator.userAgent;
  const platform = /iPhone|iPad/.test(agent) ? "iPhone/iPad" : /Android/.test(agent) ? "Android" : /Mac/.test(agent) ? "Mac" : /Windows/.test(agent) ? "Windows" : /Linux/.test(agent) ? "Linux" : t("this device");
  return t("Passkey on {platform}", { platform });
}

/** Some things need a recent login: log in again and come back here – to the account page, or to `hash`. With `factor`,
 * the login asks for the account's second factor, too, if it has one. */
export async function relogin(hash = "#/account", factor = false): Promise<void> {
  await client.logout().catch(() => undefined);
  window.location.assign(`/login/account?${factor ? "factor=1&" : ""}next=${encodeURIComponent(`/app/${hash}`)}`);
}

/** Changing how an account with a second factor logs in needs one: the login UI asks for it, and sends the browser back
 * here. */
export function askForFactor(hash = "#/account"): void {
  window.location.assign(`/login/account?factor=1&next=${encodeURIComponent(`/app/${hash}`)}`);
}
