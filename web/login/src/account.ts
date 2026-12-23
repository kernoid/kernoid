// SPDX-License-Identifier: AGPL-3.0-or-later
// /login/account: logs in if needed, then goes where `?next=` said – or to the account section of the web app, which
// holds the account page (name, password, second factors, sessions …).

import { showLogin, showSecondFactor, showSetup } from "./factors.js";
import { t, when } from "./i18n.js";
import { ownPage } from "./next.js";
import { show } from "./screen.svelte.js";
import Choice from "./screens/Choice.svelte";
import { client, currentSession } from "./session.js";

/**
 * Where to go once logged in: a path of this origin from `?next=` (e.g. `/app/`, the web app), kept for the page's
 * session so that it survives the steps of logging in. Anything else is ignored: another origin, however it is
 * written – `//host`, `/\host`, or a tab in between, which browsers leave out.
 */
const NEXT = "kernoid.next";
/** `?factor=1`: what one is about to change needs the account's second factor, whether or not the tenant requires one. */
const FACTOR = "kernoid.factor";

export function rememberNext(): void {
  const query = new URLSearchParams(window.location.search);
  const next = query.get("next");
  try {
    if (query.get("factor") === "1") sessionStorage.setItem(FACTOR, "1");
    else sessionStorage.removeItem(FACTOR);
    if (next && ownPage(next, window.location.origin)) {
      sessionStorage.setItem(NEXT, next);
    }
  } catch {
    // Private mode, or no address: the account page is where one lands.
  }
}

function takeNext(): string | undefined {
  try {
    const next = ownPage(sessionStorage.getItem(NEXT), window.location.origin);
    sessionStorage.removeItem(NEXT);
    return next;
  } catch {
    return undefined;
  }
}

function factorWanted(): boolean {
  try {
    return sessionStorage.getItem(FACTOR) !== null;
  } catch {
    // Private mode: the address still says so, unless a provider's login came between.
    return new URLSearchParams(window.location.search).get("factor") === "1";
  }
}

/** Within the tenant's grace period, setting up a second factor is offered once per page. */
let offered = false;

export async function account(notice?: string): Promise<void> {
  document.title = t("Your account – kernoid");
  const session = await currentSession();
  if (!session) return showLogin(() => account(), notice ? { notice } : {});
  // The tenant may require a second factor: a session without one gets it asked for – or set up – first; the app
  // and the administration would refuse it.
  const factors = await client.secondFactors().catch(() => undefined);
  const multiFactor = session.checks.length > 1 || session.checks.includes("passkey");
  const relogin = () => showLogin(() => account(), { notice: t("Log in again to set up a second factor.") });
  if (factors && (factors.totp || factors.passkeys > 0) && !multiFactor && factorWanted()) {
    return showSecondFactor(() => account(), relogin);
  }
  if (factors?.required && !multiFactor) {
    const due = factors.setup_due && new Date(factors.setup_due) > new Date() ? factors.setup_due : null;
    if (!due) return showSecondFactor(() => account(), relogin);
    if (!offered) {
      offered = true;
      return show(Choice, {
        title: t("Set up a second factor"),
        notice: { text: t("Your organisation requires a second factor. Until {date} you can log in without one.", { date: when(due, false) }), kind: "info" },
        actions: [
          { label: t("Set it up now"), run: async () => showSetup(() => account(), relogin), kind: "primary" },
          { label: t("Later"), run: () => account(), kind: "link" },
        ],
      });
    }
  }
  // The account itself is a section of the web app (web/app, #/account).
  window.location.assign(takeNext() ?? "/app/#/account");
}
