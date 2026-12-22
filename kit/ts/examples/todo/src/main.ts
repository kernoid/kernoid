// SPDX-License-Identifier: MIT
// The start of the page: who is it, and where are their tasks.

import { BrowserLogin, JmapClient, OidcError, TASKS } from "@kernoid/sdk";

import { TodoStore } from "./store";
import { mountApp, mountMessage, mountWelcome } from "./view";

const root = document.querySelector<HTMLElement>("#app")!;
const server = import.meta.env.VITE_KERNOID as string | undefined;
const clientId = import.meta.env.VITE_CLIENT_ID as string | undefined;

if (!server || !clientId) mountMessage(root, "Say which kernoid to use: copy .env.example to .env.local and fill it in.");
else void start(server, clientId);

async function start(server: string, clientId: string): Promise<void> {
  const login = new BrowserLogin({
    issuer: server,
    clientId,
    redirectUri: `${location.origin}/`,
    postLogoutRedirectUri: `${location.origin}/`,
    // Tasks, and nothing else of what the person has at kernoid.
    scopes: ["urn:kernoid:data:tasks"],
  });
  let declined: string | undefined;
  try {
    await login.start();
  } catch (error) {
    // "No" at kernoid is an answer, too.
    declined = error instanceof OidcError && error.error === "access_denied" ? "You did not log in." : String(error);
  }
  if (!login.loggedIn) return mountWelcome(root, () => login.login(), declined);

  const client = new JmapClient({ server, auth: login });
  try {
    const store = new TodoStore(client, await client.account(TASKS));
    mountApp(root, store, () => login.logout());
    // The login may end while the page is open: a new password, a logout elsewhere, a long absence.
    login.onChange((loggedIn) => {
      if (loggedIn) return;
      store.close();
      mountWelcome(root, () => login.login(), "Your login has ended.");
    });
    await store.open();
  } catch (error) {
    if (login.loggedIn) mountMessage(root, `Your tasks cannot be opened: ${String(error)}`, () => location.reload());
  }
}
