// SPDX-License-Identifier: AGPL-3.0-or-later
// kernoid's login UI. /login?authRequest=<id> answers an OpenID Connect auth request; /login/account is the account
// page; /login/register registers; /login/password sets a password with a one-time link; /login/idp is where kernoid
// sends the browser back from an identity provider; /login/device logs in a device without a browser by the code it
// shows (RFC 8628); /login/credential is where a wallet on this device sends the browser back, /login/wallet where a
// wallet's request for a credential is answered; /login/logout asks whether to log out, /login/logged-out says one is;
// /login alone logs in and goes to the account page.

import "../../fonts/ibm-plex-sans.css";
import "./style.css";

import type { KernoidError } from "@kernoid/sdk";
import { mount } from "svelte";

import { applyTheme } from "./theme.js";

import { account, rememberNext } from "./account.js";
import App from "./App.svelte";
import { returnedFromWallet, walletAuthorization } from "./credentials.js";
import { describe } from "./describe.js";
import { showLogin, showSecondFactor } from "./factors.js";
import { device } from "./device.js";
import { answer } from "./flow.js";
import { lang, t } from "./i18n.js";
import { passwordLink } from "./password-link.js";
import { showRegistration } from "./register.js";
import { show } from "./screen.svelte.js";
import Choice from "./screens/Choice.svelte";
import { client, currentSession } from "./session.js";

applyTheme();
const target = document.getElementById("app");
if (target) {
  target.replaceChildren();
  mount(App, { target });
}

/** Back from an identity provider: the fragment holds a one-time code for the session, or an error. */
async function returned(): Promise<void> {
  const fragment = new URLSearchParams(window.location.hash.slice(1));
  window.history.replaceState(null, "", window.location.pathname);
  const login = fragment.get("login");
  const request = fragment.get("authRequest");
  const link = fragment.get("link");
  const next = async (authRequest: string | null) => {
    if (authRequest) return answer(authRequest);
    window.history.replaceState(null, "", "/login/account");
    return account();
  };
  if (link) return propose(link, request, next);
  if (!login) {
    const again = request ? `/login?authRequest=${encodeURIComponent(request)}` : "/login/account";
    return show(Choice, {
      title: t("Login failed"),
      notice: { text: fragment.get("error") ?? t("The login could not be completed.") },
      link: { href: again, text: t("Try again") },
    });
  }
  const result = await client.exchangeIdpLogin(login);
  return next(result.authRequest);
}

/** A provider login found an account with the same verified address (KPR 0003, 3): log in to it to link the
 * provider – or create a separate account. */
async function propose(link: string, request: string | null, next: (authRequest: string | null) => Promise<void>): Promise<void> {
  const proposal = await client.linkProposal(link);
  // An account with a second factor is linked only after it was passed, too.
  const confirm = async (): Promise<void> => {
    try {
      await client.confirmIdpLink(link);
    } catch (error) {
      if ((error as KernoidError).kind !== "mfa-required") throw error;
      return showSecondFactor(confirm, logIn);
    }
    await next(request);
  };
  const logIn = () => showLogin(confirm, { address: proposal.email });
  if (proposal.own) {
    // Asked for on this account's page, a moment ago. Without its session – another account's, or an old one –: log in.
    try {
      return await confirm();
    } catch (error) {
      return showLogin(confirm, { address: proposal.email, notice: describe(error) });
    }
  }
  show(Choice, {
    title: t("Link {provider}?", { provider: proposal.provider }),
    notice: {
      text: t("There is an account with {email} already. Log in to it to sign in with {provider} from now on.", { email: proposal.email, provider: proposal.provider }),
      kind: "info",
    },
    actions: [
      {
        label: t("Log in and link"),
        run: async () => logIn(),
        kind: "primary",
      },
      ...(proposal.may_register
        ? [
            {
              label: t("Create a separate account"),
              run: async () => {
                const result = await client.registerInstead(link);
                await next(result.authRequest ?? request);
              },
            },
          ]
        : []),
    ],
  });
}

/**
 * An application asked for a logout without saying whose (kernoid-server, oidc.rs): the person decides. Then back to the
 * end-session endpoint, which checks where the application wants the browser to go.
 */
async function logOut(): Promise<void> {
  document.title = t("Log out – kernoid");
  const done = `/oidc/v1/end_session${window.location.search}`;
  const session = await currentSession();
  if (!session) return window.location.replace(done);
  show(Choice, {
    title: t("Log out?"),
    text: t("You are logged in as {name}. Logging out ends this for every application you opened with it.", { name: session.account.display_name }),
    actions: [
      {
        label: t("Log out"),
        run: async () => window.location.replace((await client.logout()) ?? done),
        kind: "primary",
      },
      { label: t("Stay logged in"), run: async () => window.location.replace("/login/account") },
    ],
  });
}

async function start(): Promise<void> {
  document.documentElement.lang = lang;
  document.title = t("Log in – kernoid");
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/idp")) return returned();
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/device")) return device();
  // Where an application's logout ends that names no page of its own (kernoid-server, oidc.rs).
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/logged-out")) {
    document.title = t("Logged out – kernoid");
    return show(Choice, { title: t("You are logged out"), notice: { text: t("You can close this page now."), kind: "info" } });
  }
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/logout")) return logOut();
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/wallet")) return walletAuthorization();
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/credential")) {
    return returnedFromWallet(async (authRequest) => {
      if (authRequest) return answer(authRequest);
      window.history.replaceState(null, "", "/login/account");
      return account();
    });
  }
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/register")) {
    return showRegistration(async () => {
      window.history.replaceState(null, "", "/login/account");
      return account();
    });
  }
  if (window.location.pathname.replace(/\/+$/, "").endsWith("/password")) {
    return passwordLink(async () => {
      window.history.replaceState(null, "", "/login/account");
      return account();
    });
  }
  const id = new URLSearchParams(window.location.search).get("authRequest");
  if (id) return answer(id);
  rememberNext();
  if (!window.location.pathname.replace(/\/+$/, "").endsWith("/account")) {
    window.history.replaceState(null, "", "/login/account");
  }
  return account();
}

start().catch((error: unknown) => show(Choice, { title: t("Something went wrong"), notice: { text: describe(error) } }));
