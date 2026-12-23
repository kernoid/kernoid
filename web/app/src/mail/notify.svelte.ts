// SPDX-License-Identifier: AGPL-3.0-or-later
// Notifications for new mail: while the app is open but not in front, each new unread email in the inbox is shown by
// the browser – if the user switched them on (account page) and the browser allows it. Kept per browser. Where the
// server offers Web Push, the service worker shows them instead, also while the app is closed.

import type { Jmap } from "../jmap.js";
import { MAIL } from "../jmap.js";
import { t } from "../i18n.js";

const KEY = "kernoid.notifications";

export function notificationsSupported(): boolean {
  return typeof Notification !== "undefined";
}

function stored(): boolean {
  try {
    return localStorage.getItem(KEY) === "on";
  } catch {
    return false;
  }
}

const setting = $state({ wanted: stored() });

export function notificationsWanted(): boolean {
  return setting.wanted;
}

/** Switches notifications on – asking the browser – or off; whether they are on. */
export async function setNotifications(on: boolean): Promise<boolean> {
  if (on && notificationsSupported() && Notification.permission !== "granted") {
    if ((await Notification.requestPermission()) !== "granted") on = false;
  }
  try {
    localStorage.setItem(KEY, on ? "on" : "off");
  } catch {
    // Not kept: off after the next reload.
  }
  setting.wanted = on;
  return on;
}

interface Arrived {
  id: string;
  subject: string | null;
  receivedAt: string;
  from: { name: string | null; email: string }[] | null;
}

/** Watches the inbox: `check` shows what arrived since the watcher began (MailNotifications.svelte calls it on push). */
export function inboxWatcher(jmap: Jmap): { check: () => Promise<void>; stop: () => void } {
  let since = new Date().toISOString();
  let inbox: string | undefined;
  const shown = new Set<string>();
  const check = async () => {
    const quiet =
      !setting.wanted ||
      !notificationsSupported() ||
      Notification.permission !== "granted" ||
      document.hasFocus() ||
      // With Web Push, the service worker shows them – once.
      pushed();
    if (quiet) {
      since = new Date().toISOString();
      return;
    }
    const accountId = jmap.account(MAIL);
    if (!inbox) {
      const found = await jmap.call<{ ids: string[] }>([MAIL], "Mailbox/query", { accountId, filter: { role: "inbox" } });
      inbox = found.ids[0];
      if (!inbox) return;
    }
    const responses = await jmap.request(
      [MAIL],
      [
        ["Email/query", { accountId, filter: { inMailbox: inbox, after: since, notKeyword: "$seen" }, sort: [{ property: "receivedAt", isAscending: false }], limit: 5 }, "q"],
        ["Email/get", { accountId, "#ids": { resultOf: "q", name: "Email/query", path: "/ids" }, properties: ["subject", "receivedAt", "from"] }, "g"],
      ],
    );
    const list = ((responses.get("g")?.[0] as { list?: Arrived[] } | undefined)?.list ?? []).filter((email) => !shown.has(email.id));
    for (const email of list) {
      shown.add(email.id);
      const sender = email.from?.[0];
      const notification = new Notification(sender?.name || sender?.email || t("New email"), {
        body: email.subject || t("(no subject)"),
        tag: email.id,
      });
      notification.onclick = () => {
        window.focus();
        window.location.hash = "#/mail";
        notification.close();
      };
      if (email.receivedAt > since) since = email.receivedAt;
    }
  };
  return { check, stop: () => shown.clear() };
}

// Web Push (KPR 0019, 10.3): with notifications on, the browser's push service wakes the service worker
// (public/push-worker.js) when mail, a reminder or a notice comes, also while no page of the app is open. The subscription lives 7 days on
// the server; every start of the app renews it.
export const WEB_PUSH = "https://kernoid.dev/jmap/web-push";
const PUSH_ID = "kernoid.push.subscription";
const PUSH_DEVICE = "kernoid.push.device";
/** What the service worker is woken for: mail, reminders of tasks (KPR 0004, 15) and notices (KPR 0019, 2). */
const PUSH_TYPES = ["EmailDelivery", "TaskAlert", "Notification"];

/** Whether the service worker shows what comes: then the page does not as well. */
export function pushed(): boolean {
  return remembered(PUSH_ID) !== null;
}

function remembered(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function remember(key: string, value: string | null): void {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // Not kept: a new subscription next time.
  }
}

export function pushSupported(jmap: Jmap): boolean {
  return "serviceWorker" in navigator && "PushManager" in window && WEB_PUSH in (jmap.session.capabilities ?? {});
}

function sameKey(subscription: PushSubscription, key: string): boolean {
  const own = subscription.options.applicationServerKey;
  if (!own) return false;
  const bytes = new Uint8Array(own);
  const encoded = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  return encoded === key;
}

/** Brings the browser's subscription and kernoid's in line with `wanted`. */
export async function syncPush(jmap: Jmap, wanted: boolean): Promise<void> {
  if (!pushSupported(jmap)) return;
  const key = String(jmap.session.capabilities[WEB_PUSH]?.applicationServerKey ?? "");
  const known = remembered(PUSH_ID);
  if (!wanted || Notification.permission !== "granted") {
    if (known) await jmap.call([], "PushSubscription/set", { destroy: [known] }).catch(() => undefined);
    remember(PUSH_ID, null);
    const registration = await navigator.serviceWorker.getRegistration("/app/");
    await (await registration?.pushManager.getSubscription())?.unsubscribe();
    return;
  }
  const registration = await navigator.serviceWorker.register("/app/push-worker.js", { scope: "/app/" });
  let subscription = await registration.pushManager.getSubscription();
  // Another key (a new installation behind the same host): the old subscription is of no use.
  if (subscription && !sameKey(subscription, key)) {
    await subscription.unsubscribe();
    subscription = null;
  }
  subscription ??= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  const { endpoint, keys } = subscription.toJSON();
  if (known) {
    // Renewed while it is the same; otherwise made anew.
    const found = await jmap.call<{ list: { id: string }[] }>([], "PushSubscription/get", { ids: [known] });
    if (found.list.length > 0 && remembered(`${PUSH_ID}.url`) === endpoint) {
      await jmap.call([], "PushSubscription/set", { update: { [known]: { expires: null, types: PUSH_TYPES } } });
      return;
    }
    await jmap.call([], "PushSubscription/set", { destroy: [known] }).catch(() => undefined);
  }
  let device = remembered(PUSH_DEVICE);
  if (!device) {
    device = crypto.randomUUID();
    remember(PUSH_DEVICE, device);
  }
  const result = await jmap.call<{ created?: Record<string, { id: string }> }>([], "PushSubscription/set", {
    create: { push: { deviceClientId: device, url: endpoint, keys, types: PUSH_TYPES } },
  });
  const id = result.created?.push?.id;
  remember(PUSH_ID, id ?? null);
  remember(`${PUSH_ID}.url`, id && endpoint ? endpoint : null);
}
