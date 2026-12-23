// SPDX-License-Identifier: AGPL-3.0-or-later
// The inbox of notifications over JMAP (KPR 0019, 5), and the preferences by kind. A sealed notice is readable only for
// the program it is for: it is left out here, and not counted.

import { type Jmap, NOTIFICATIONS } from "../jmap.js";

export interface Notice {
  id: string;
  program: string;
  kind: string;
  /** `type:id` of what it is about. */
  subject: string;
  urgency: "low" | "normal" | "high" | "urgent";
  title: string | null;
  text: string | null;
  link: string | null;
  actions: { label: string; link: string }[];
  sealed: string | null;
  created: string;
  isRead: boolean;
}

const USING = [NOTIFICATIONS];
/** More unread ones than this are shown as "99+". */
const COUNTED = 100;

export const readable = (notice: Notice): boolean => notice.sealed === null;

async function page(jmap: Jmap, args: Record<string, unknown>): Promise<{ list: Notice[]; total: number }> {
  const accountId = jmap.account(NOTIFICATIONS);
  const answers = await jmap.request(USING, [
    ["Notification/query", { accountId, ...args }, "q"],
    ["Notification/get", { accountId, "#ids": { resultOf: "q", name: "Notification/query", path: "/ids" } }, "g"],
  ]);
  const { ids, total } = answers.get("q")?.[0] as { ids: string[]; total: number };
  const found = new Map((answers.get("g")?.[0] as { list: Notice[] }).list.map((notice) => [notice.id, notice]));
  return { list: ids.flatMap((id) => found.get(id) ?? []), total };
}

/** The newest notices, and whether there are older ones. */
export async function notices(jmap: Jmap, limit: number): Promise<{ list: Notice[]; more: boolean }> {
  const { list, total } = await page(jmap, { limit });
  return { list: list.filter(readable), more: total > limit };
}

/** The unread notices, up to a hundred. */
export async function unread(jmap: Jmap): Promise<Notice[]> {
  return (await page(jmap, { filter: { isRead: false }, limit: COUNTED })).list.filter(readable);
}

export const badge = (count: number): string => (count >= COUNTED ? `${COUNTED - 1}+` : String(count));

export async function markRead(jmap: Jmap, ids: string[], isRead: boolean): Promise<void> {
  if (ids.length === 0) return;
  await jmap.set(USING, "Notification", jmap.account(NOTIFICATIONS), { update: Object.fromEntries(ids.map((id) => [id, { isRead }])) });
}

export async function remove(jmap: Jmap, id: string): Promise<void> {
  await jmap.set(USING, "Notification", jmap.account(NOTIFICATIONS), { destroy: [id] });
}

export interface Target {
  href: string;
  /** A page of somebody else: opened beside the app. */
  outside: boolean;
}

/** Where a link of a notice leads: within the app, or outside over https – anything else is no link. */
export function targetOfLink(link: string | null | undefined, origin: string): Target | undefined {
  if (!link) return undefined;
  let url: URL;
  try {
    url = new URL(link);
  } catch {
    return undefined;
  }
  if (url.origin === origin) {
    const inApp = url.pathname === "/app/" && url.search === "" && url.hash.startsWith("#/");
    return inApp ? { href: url.hash, outside: false } : { href: url.pathname + url.search + url.hash, outside: true };
  }
  return url.protocol === "https:" ? { href: url.href, outside: true } : undefined;
}

/** What a notice points to: its link, or for kernoid's own what its subject names. */
export function targetOf(notice: Notice, origin: string): Target | undefined {
  const linked = targetOfLink(notice.link, origin);
  if (linked || notice.program !== "kernoid") return linked;
  const [type, id = ""] = notice.subject.split(":");
  if (type === "task" && /^[\w-]+$/.test(id)) return { href: `#/tasks/${id}`, outside: false };
  if (type === "link") return { href: "#/files", outside: false };
  if (type === "password") return { href: "#/account", outside: false };
  return undefined;
}

// -------------------------------------------------------------------------------------------------------- preferences

export type Channel = "push" | "mail" | "inbox";
export type Cadence = { every: "now" } | { every: "hourly" } | { every: "daily"; at: string } | { every: "weekly"; day: string; at: string };

/** One layer of preferences (KPR 0019, 1.3); what it does not say, the tenant or the kind does. */
export interface Setting {
  channels?: Channel[];
  delivery?: Cadence;
  timeZone?: string;
  [other: string]: unknown;
}

export interface Kind {
  program: string;
  program_name: string;
  spec: { name: string; channels: Channel[]; delivery: Cadence; security: boolean };
}

export interface Preferences {
  preferences: { program: string; kind: string; setting: Setting | null }[];
  kinds: Kind[];
}

/** kernoid's own kinds by what they are for; another program's by their names. */
const NAMES: Record<string, string> = {
  "task.alert": "Reminders of tasks",
  "account.password_set": "Your password was set anew",
  "link.arrivals": "Files added through a link of yours",
  "webhook.paused": "A webhook gets nothing any more",
};

export function kindName(kind: Kind): string | undefined {
  return kind.program === "kernoid" ? NAMES[kind.spec.name] : undefined;
}

/** The setting with a channel switched, from what the kind does by itself if nothing was chosen. */
export function withChannel(setting: Setting, kind: Kind, channel: Channel, on: boolean): Setting {
  const channels = new Set(setting.channels ?? kind.spec.channels);
  channels.delete("inbox");
  if (on) channels.add(channel);
  else channels.delete(channel);
  return { ...setting, channels: [...channels] };
}

/** The setting with another time for its emails; those of a day come at eight, here. */
export function withDelivery(setting: Setting, every: Cadence["every"], timeZone: string): Setting {
  const delivery: Cadence =
    every === "daily" ? { every, at: "08:00:00" } : every === "weekly" ? { every, day: "monday", at: "08:00:00" } : { every };
  return { ...setting, delivery, timeZone: setting.timeZone ?? timeZone };
}
