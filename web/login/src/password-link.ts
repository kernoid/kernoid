// SPDX-License-Identifier: AGPL-3.0-or-later
// /login/password#<token>: a one-time link to set the password of an account, made by the operator (KPR 0001, 3.1), sent
// by an administrator or asked for at the login page (KPR 0003, 14).

import { KernoidError } from "@kernoid/sdk";

import { t } from "./i18n.js";
import { show } from "./screen.svelte.js";
import Choice from "./screens/Choice.svelte";
import NewPassword from "./screens/NewPassword.svelte";
import { client } from "./session.js";

/** Asks for the new password; `done` runs once the account is logged in with it. */
export function passwordLink(done: () => Promise<void>): void {
  document.title = t("Set your password – kernoid");
  const token = window.location.hash.slice(1);
  // The token stays out of the address bar and the history.
  const page = window.location.pathname;
  window.history.replaceState(null, "", page);
  // Another link opened on this page only changes the fragment: start over with it.
  window.addEventListener("hashchange", () => {
    if (window.location.pathname === page && window.location.hash.length > 1) window.location.reload();
  });
  if (!token) return invalid();
  show(NewPassword, {
    set: async (password: string): Promise<void> => {
      let address: string;
      try {
        address = await client.redeemPasswordLink(token, password);
      } catch (error) {
        if (error instanceof KernoidError && error.status === 401) return invalid();
        throw error;
      }
      await client.login(address, password);
      await done();
    },
  });
}

function invalid(): void {
  show(Choice, {
    title: t("This link is not valid"),
    notice: { text: t("It was used already or is too old. Ask for a new one.") },
    link: { href: "/login/account", text: t("Log in") },
  });
}
