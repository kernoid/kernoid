// SPDX-License-Identifier: AGPL-3.0-or-later
// The web app's service worker, for Web Push alone (KPR 0019, 10.3): kernoid wakes it through the browser's push service
// while no page of the app is open. It confirms a new subscription (PushVerification) and shows, unless the app is in
// front, what it is woken for: new unread emails in the inbox (StateChange with EmailDelivery), notices (StateChange with
// Notification) and reminders of tasks (TaskAlert; KPR 0004, 15). It asks kernoid over JMAP with the app's session cookie; it caches nothing and handles no requests of the pages.

const CORE = "urn:ietf:params:jmap:core";
const MAIL = "urn:ietf:params:jmap:mail";
const TASKS = "urn:ietf:params:jmap:tasks";
const NOTIFICATIONS = "https://kernoid.dev/jmap/notifications";
const HEADERS = { "content-type": "application/json", accept: "application/json", "kernoid-csrf": "1" };
// What was shown last: kept in the Cache API, as a worker may be stopped between pushes.
const SHOWN = "kernoid-push";
const SHOWN_KEY = "/app/push-worker/shown";
const EMAILS_KEY = "/app/push-worker/emails";
const NOTICES_KEY = "/app/push-worker/notices";
const WINDOW = 15 * 60 * 1000;

const german = (self.navigator.language || "").toLowerCase().startsWith("de");
const text = {
  newEmail: german ? "Neue E-Mail" : "New email",
  noSubject: german ? "(kein Betreff)" : "(no subject)",
  noTitle: german ? "(kein Titel)" : "(no title)",
  reminder: german ? "Erinnerung" : "Reminder",
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

async function jmap(calls, capability = MAIL) {
  const session = await fetch("/jmap/session", { headers: HEADERS, credentials: "same-origin" });
  if (!session.ok) return null;
  const { apiUrl, primaryAccounts } = await session.json();
  const response = await fetch(new URL(apiUrl).pathname, {
    method: "POST",
    headers: HEADERS,
    credentials: "same-origin",
    body: JSON.stringify({ using: [CORE, capability], methodCalls: calls(primaryAccounts[capability]) }),
  });
  if (!response.ok) return null;
  return (await response.json()).methodResponses;
}

async function lastShown(key = SHOWN_KEY) {
  const cache = await caches.open(SHOWN);
  const found = await cache.match(key);
  return found ? Number(await found.text()) : 0;
}

async function setLastShown(time, key = SHOWN_KEY) {
  const cache = await caches.open(SHOWN);
  await cache.put(key, new Response(String(time)));
}

/** The emails shown last, by id: the server's `after` includes the time itself, and several may have come at it. */
async function shownEmails() {
  const found = await (await caches.open(SHOWN)).match(EMAILS_KEY);
  return found ? await found.json() : [];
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
  const shown = await shownEmails();
  const fresh = list.filter((email) => inbox && email.mailboxIds?.[inbox] && !shown.includes(email.id)).slice(0, 5);
  let newest = since;
  for (const email of fresh) {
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
  await (await caches.open(SHOWN)).put(EMAILS_KEY, new Response(JSON.stringify([...fresh.map((email) => email.id), ...shown].slice(0, 50))));
}

/** What a notice points to, as the app's inbox does (src/notifications/model.ts). */
function noticeUrl(notice) {
  const [type, id = ""] = notice.program === "kernoid" ? notice.subject.split(":") : [];
  if (type === "task" && /^[\w-]+$/.test(id)) return `/app/#/tasks/${id}`;
  if (type === "link") return "/app/#/files";
  if (type === "password") return "/app/#/account";
  return "/app/";
}

async function showNotices() {
  if (await inFront()) return;
  const since = Math.max(await lastShown(NOTICES_KEY), Date.now() - WINDOW);
  const responses = await jmap((accountId) => [
    ["Notification/query", { accountId, filter: { isRead: false }, limit: 10 }, "q"],
    ["Notification/get", { accountId, "#ids": { resultOf: "q", name: "Notification/query", path: "/ids" } }, "g"],
  ], NOTIFICATIONS);
  const list = responses?.find(([name, , id]) => name === "Notification/get" && id === "g")?.[1]?.list ?? [];
  let newest = since;
  // A sealed notice is for its own program to read.
  for (const notice of list.filter((notice) => notice.sealed === null && Date.parse(notice.created) > since).slice(0, 5)) {
    await self.registration.showNotification(notice.title, {
      body: notice.text ?? "",
      tag: `notice:${notice.id}`,
      icon: "/app/icon-192.png",
      data: { url: noticeUrl(notice) },
    });
    newest = Math.max(newest, Date.parse(notice.created));
  }
  await setLastShown(newest, NOTICES_KEY);
}

async function remind(alert) {
  if (await inFront()) return;
  const id = alert.recurrenceId ? `${alert.taskId}_${alert.recurrenceId.replaceAll(/[-:]/g, "")}` : alert.taskId;
  const responses = await jmap(() => [["Task/get", { accountId: alert.accountId, ids: [id], properties: ["title"] }, "g"]], TASKS);
  const task = responses?.find(([name]) => name === "Task/get")?.[1]?.list?.[0];
  if (!task) return;
  await self.registration.showNotification(task.title || text.noTitle, {
    body: text.reminder,
    tag: `task:${id}`,
    icon: "/app/icon-192.png",
    data: { url: `/app/#/tasks/${id}` },
  });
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
    const moved = (type) => Object.values(message.changed ?? {}).some((types) => type in types);
    if (moved("EmailDelivery")) event.waitUntil(showNewMail());
    if (moved("Notification")) event.waitUntil(showNotices());
  } else if (message?.["@type"] === "TaskAlert") {
    event.waitUntil(remind(message));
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
