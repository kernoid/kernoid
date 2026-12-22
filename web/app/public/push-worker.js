// SPDX-License-Identifier: AGPL-3.0-or-later
// The web app's service worker, for Web Push alone (KPR 0019, 10.3): kernoid wakes it through the browser's push service
// while no page of the app is open. It confirms a new subscription (PushVerification) and, when mail came into the
// inbox (StateChange with EmailDelivery), shows the new unread emails – unless the app is in front. It asks kernoid over
// JMAP with the app's session cookie; it caches nothing and handles no requests of the pages.

const CORE = "urn:ietf:params:jmap:core";
const MAIL = "urn:ietf:params:jmap:mail";
const HEADERS = { "content-type": "application/json", accept: "application/json", "kernoid-csrf": "1" };
// What was shown last: kept in the Cache API, as a worker may be stopped between pushes.
const SHOWN = "kernoid-push";
const SHOWN_KEY = "/app/push-worker/shown";
const WINDOW = 15 * 60 * 1000;

const german = (self.navigator.language || "").toLowerCase().startsWith("de");
const text = {
  newEmail: german ? "Neue E-Mail" : "New email",
  noSubject: german ? "(kein Betreff)" : "(no subject)",
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

async function jmap(calls) {
  const session = await fetch("/jmap/session", { headers: HEADERS, credentials: "same-origin" });
  if (!session.ok) return null;
  const { apiUrl, primaryAccounts } = await session.json();
  const response = await fetch(new URL(apiUrl).pathname, {
    method: "POST",
    headers: HEADERS,
    credentials: "same-origin",
    body: JSON.stringify({ using: [CORE, MAIL], methodCalls: calls(primaryAccounts[MAIL]) }),
  });
  if (!response.ok) return null;
  return (await response.json()).methodResponses;
}

async function lastShown() {
  const cache = await caches.open(SHOWN);
  const found = await cache.match(SHOWN_KEY);
  return found ? Number(await found.text()) : 0;
}

async function setLastShown(time) {
  const cache = await caches.open(SHOWN);
  await cache.put(SHOWN_KEY, new Response(String(time)));
}

async function inFront() {
  const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  return windows.some((client) => client.focused && client.visibilityState === "visible");
}

async function showNewMail() {
  if (await inFront()) return;
  const since = Math.max(await lastShown(), Date.now() - WINDOW);
  const responses = await jmap((accountId) => [
    ["Mailbox/query", { accountId, filter: { role: "inbox" } }, "m"],
    ["Email/query", {
      accountId,
      filter: { after: new Date(since).toISOString(), notKeyword: "$seen" },
      sort: [{ property: "receivedAt", isAscending: false }],
      limit: 20,
    }, "q"],
    ["Email/get", {
      accountId,
      "#ids": { resultOf: "q", name: "Email/query", path: "/ids" },
      properties: ["subject", "receivedAt", "from", "mailboxIds"],
    }, "g"],
  ]);
  if (!responses) return;
  const inbox = responses.find(([, , id]) => id === "m")?.[1]?.ids?.[0];
  const list = responses.find(([name, , id]) => name === "Email/get" && id === "g")?.[1]?.list ?? [];
  let newest = since;
  for (const email of list.filter((email) => inbox && email.mailboxIds?.[inbox]).slice(0, 5)) {
    const sender = email.from?.[0];
    await self.registration.showNotification(sender?.name || sender?.email || text.newEmail, {
      body: email.subject || text.noSubject,
      tag: email.id,
      icon: "/app/icon-192.png",
      data: { url: "/app/#/mail" },
    });
    newest = Math.max(newest, Date.parse(email.receivedAt));
  }
  await setLastShown(newest);
}

self.addEventListener("push", (event) => {
  let message;
  try {
    message = event.data ? event.data.json() : null;
  } catch {
    return;
  }
  if (message?.["@type"] === "PushVerification") {
    event.waitUntil(jmap(() => [["PushSubscription/set", {
      update: { [message.pushSubscriptionId]: { verificationCode: message.verificationCode } },
    }, "v"]]));
  } else if (message?.["@type"] === "StateChange") {
    const delivered = Object.values(message.changed ?? {}).some((types) => "EmailDelivery" in types);
    if (delivered) event.waitUntil(showNewMail());
  }
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = event.notification.data?.url ?? "/app/";
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: "window" });
    const open = windows.find((client) => new URL(client.url).pathname.startsWith("/app/"));
    if (open) {
      await open.focus();
      if ("navigate" in open) await open.navigate(url);
    } else {
      await self.clients.openWindow(url);
    }
  })());
});
