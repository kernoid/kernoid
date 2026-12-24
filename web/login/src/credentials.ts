// SPDX-License-Identifier: AGPL-3.0-or-later
// Digital credentials in the login UI (KPR 0022): logging in with a credential linked to an account – through the
// browser's Digital Credentials API where it has one, else with a wallet on this device (a link it opens, which sends
// the browser back to /login/credential) or on another (a QR code, the page asks kernoid until it is done) – and
// /login/wallet, where a wallet's request for a credential (OpenID4VCI's authorization code flow) is answered.

import { digitalCredentialsAvailable, type KernoidError, type StartedPresentation } from "@kernoid/sdk";

import { showLogin, showSecondFactor } from "./factors.js";
import { t } from "./i18n.js";
import { show } from "./screen.svelte.js";
import Choice from "./screens/Choice.svelte";
import Wallet from "./screens/Wallet.svelte";
import { client, currentSession } from "./session.js";

/** A presentation started on this device, kept for the page's session until the wallet sends the browser back. */
const PENDING = "kernoid.presentation";

interface Pending {
  id: string;
  secret: string;
  authRequest?: string;
}

function keep(pending: Pending): void {
  try {
    sessionStorage.setItem(PENDING, JSON.stringify(pending));
  } catch {
    // Private mode: the login cannot be finished on this device; the QR code still works.
  }
}

function take(id: string): Pending | undefined {
  try {
    const pending = JSON.parse(sessionStorage.getItem(PENDING) ?? "null") as Pending | null;
    sessionStorage.removeItem(PENDING);
    return pending?.id === id ? pending : undefined;
  } catch {
    return undefined;
  }
}

/** Logs in with a credential for `purpose` and calls `done` once there is a session. */
export async function loginWithCredential(purpose: { id: string; name: string }, done: () => Promise<void>, authRequest?: string): Promise<void> {
  let notice: string | undefined;
  if (digitalCredentialsAvailable()) {
    const started = await client.startPresentation(purpose.id, { dcApi: true });
    try {
      await client.presentOverDcApi(started);
    } catch (error) {
      // No wallet answered through the browser (none there, or the person chose none): a wallet elsewhere may.
      if (!(error instanceof DOMException)) throw error;
      notice = t("No wallet answered through the browser. Use a wallet on this device or on your phone.");
    }
    if (!notice) {
      await client.loginWithPresentation(started.id, started.secret);
      return done();
    }
  }
  const redirect = `${window.location.origin}/login/credential`;
  const [here, across] = await Promise.all([
    client.startPresentation(purpose.id, { sameDevice: true, redirect }),
    client.startPresentation(purpose.id),
  ]);
  keep({ id: here.id, secret: here.secret, ...(authRequest ? { authRequest } : {}) });
  show(Wallet, { name: purpose.name, here, across, done: () => finished(across, done), ...(notice ? { notice } : {}) });
}

/** The wallet on another device answered: the session for the credential's account. */
async function finished(across: StartedPresentation, done: () => Promise<void>): Promise<void> {
  await client.loginWithPresentation(across.id, across.secret);
  return done();
}

/** /login/credential: the wallet on this device sent the browser back with a response code. */
export async function returnedFromWallet(next: (authRequest: string | null) => Promise<void>): Promise<void> {
  const fragment = new URLSearchParams(window.location.hash.slice(1));
  window.history.replaceState(null, "", window.location.pathname);
  const id = fragment.get("credential") ?? "";
  const code = fragment.get("response_code") ?? undefined;
  const pending = take(id);
  if (!pending || !code) {
    return show(Choice, {
      title: t("Login failed"),
      notice: { text: t("The wallet's answer does not belong to a login started in this browser.") },
      link: { href: "/login/account", text: t("Try again") },
    });
  }
  try {
    await client.loginWithPresentation(pending.id, pending.secret, code);
  } catch (error) {
    if ((error as KernoidError).kind !== "unauthenticated") throw error;
    return show(Choice, {
      title: t("Login failed"),
      notice: { text: t("This credential is not linked to an account. Log in another way and link it on your account page.") },
      link: { href: "/login/account", text: t("Try again") },
    });
  }
  return next(pending.authRequest ?? null);
}

/** /login/wallet#request=…: a wallet asks for a credential of the person – who logs in and agrees or declines. */
export async function walletAuthorization(): Promise<void> {
  const request = new URLSearchParams(window.location.hash.slice(1)).get("request") ?? "";
  window.history.replaceState(null, "", window.location.pathname);
  let found;
  try {
    found = await client.walletAuthorization(request);
  } catch (error) {
    if ((error as KernoidError).kind !== "not-found") throw error;
    return show(Choice, { title: t("This request has expired"), notice: { text: t("Go back to your wallet and start again."), kind: "info" } });
  }
  const authorization = found;
  const approve = async (): Promise<void> => {
    try {
      window.location.assign(await client.approveWalletAuthorization(request));
    } catch (error) {
      if ((error as KernoidError).kind !== "mfa-required") throw error;
      return showSecondFactor(approve, () => showLogin(ask, { notice: t("Log in again to set up a second factor.") }));
    }
  };
  const ask = async (): Promise<void> => {
    const session = await currentSession();
    show(Choice, {
      title: t("Add to your wallet?"),
      notice: {
        text: authorization.attested
          ? t("A wallet asks for your credential “{title}” from {tenant}.", { title: authorization.title, tenant: authorization.tenant_name })
          : t("A wallet calling itself “{wallet}” asks for your credential “{title}” from {tenant}. Only agree if you started this in your own wallet.", {
              wallet: authorization.client_id,
              title: authorization.title,
              tenant: authorization.tenant_name,
            }),
        kind: "info",
      },
      ...(session ? { note: t("Logged in as {address}.", { address: session.account.address }) } : {}),
      actions: [
        { label: t("Add to wallet"), run: approve, kind: "primary" },
        { label: t("Decline"), run: async () => window.location.assign(await client.declineWalletAuthorization(request)), kind: "link" },
      ],
    });
  };
  if (await currentSession()) return ask();
  return showLogin(ask, { notice: t("Log in to add your credential to your wallet.") });
}
