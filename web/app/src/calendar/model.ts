// SPDX-License-Identifier: AGPL-3.0-or-later
// Calendars over JMAP (draft-ietf-jmap-calendars): calendars, the instances of a time window, events as JSCalendar
// 2.0 as kernoid writes them, invitations and answers (`sendSchedulingMessages`).

import { changeSealed, putSealed, removeSealed, sealedEntries } from "../e2e/sealed.js";
import { problemOf } from "../errors.js";
import { t } from "../i18n.js";
import { patched } from "../patch.js";
import { type Links, brought, hasAttachments, sameLinks } from "../ui/attachments.js";
import { CALENDARS, type Jmap, JmapError, MAIL } from "../jmap.js";
import type { Seen } from "./seen.js";
import { following } from "./following.js";
import { invited, inviting, named } from "./participants.js";
import { between, changedOverride, daysOf, followed, timed } from "./series.js";
import { localIn } from "../tasks/model.js";

/** What one may do in a calendar (draft-ietf-jmap-calendars, 4): kernoid takes the sets of `LEVELS` and no others. */
export interface Rights {
  mayReadFreeBusy?: boolean;
  mayReadItems?: boolean;
  mayRSVP: boolean;
  mayWriteAll: boolean;
  mayWriteOwn?: boolean;
  mayUpdatePrivate?: boolean;
  mayAdmin: boolean;
}

const rights = (mayReadItems: boolean, mayRSVP: boolean, mayWrite: boolean, mayAdmin: boolean) => ({
  mayReadFreeBusy: true,
  mayReadItems,
  mayRSVP,
  mayWriteAll: mayWrite,
  mayWriteOwn: mayWrite,
  mayUpdatePrivate: mayWrite,
  mayAdmin,
});

export const LEVELS = {
  freebusy: rights(false, false, false, false),
  read: rights(true, false, false, false),
  rsvp: rights(true, true, false, false),
  edit: rights(true, true, true, false),
  full: rights(true, true, true, true),
} as const;

export function level(rights: Rights): keyof typeof LEVELS {
  if (rights.mayAdmin) return "full";
  if (rights.mayWriteAll) return "edit";
  if (rights.mayRSVP) return "rsvp";
  return rights.mayReadItems ? "read" : "freebusy";
}

export async function shareCalendar(jmap: Jmap, calendar: Calendar, shareWith: Record<string, Rights>): Promise<void> {
  await jmap.set([CALENDARS], "Calendar", calendar.accountId, { update: { [calendar.id]: { shareWith } } });
}

export interface Calendar {
  id: string;
  name: string;
  color: string | null;
  isDefault: boolean;
  isVisible: boolean;
  myRights: Rights;
  /** With whom it is shared, by principal; only who may share it sees it. */
  shareWith?: Record<string, Rights> | null;
  accountId: string;
  shared: string | null;
  /** Encrypted (KPR 0006, 7): its events are encrypted entries only kernoid's apps read. */
  "kernoid:collectionKey"?: string | null;
  /** Encrypted, and its key not at hand on this page. */
  locked?: boolean;
}

/** Whether a calendar is encrypted. */
export const encrypted = (calendar: Pick<Calendar, "kernoid:collectionKey">): boolean => Boolean(calendar["kernoid:collectionKey"]);

export interface Participant {
  calendarAddress?: string;
  name?: string;
  participationStatus?: string;
  expectReply?: boolean;
  roles?: Record<string, boolean>;
}

/** An event, or an instance of a recurring one. */
export interface CalendarEvent {
  id: string;
  baseEventId?: string;
  calendarIds: Record<string, boolean>;
  title?: string;
  description?: string;
  start: string;
  timeZone?: string | null;
  duration?: string;
  showWithoutTime?: boolean;
  utcStart?: string;
  utcEnd?: string;
  recurrenceRule?: { frequency: string; [more: string]: unknown } | null;
  recurrenceId?: string;
  recurrenceOverrides?: Record<string, Record<string, unknown>> | null;
  locations?: Record<string, { name?: string }>;
  virtualLocations?: Record<string, { uri?: string; name?: string }>;
  links?: Links | null;
  organizerCalendarAddress?: string;
  participants?: Record<string, Participant>;
  isOrigin?: boolean;
  privacy?: string;
  freeBusyStatus?: string;
  accountId: string;
}

/** Somebody else's event that is private: kernoid tells when it is, and nothing else (KPR 0004, 9.1). */
export function withheld(event: Pick<CalendarEvent, "privacy">, calendar: Pick<Calendar, "shared"> | undefined): boolean {
  return Boolean(calendar?.shared) && event.privacy !== undefined && event.privacy !== "public";
}

/** The account's calendars and those shared with it. */
export async function calendars(jmap: Jmap): Promise<Calendar[]> {
  const out: Calendar[] = [];
  for (const [accountId, account] of Object.entries(jmap.session.accounts)) {
    if (!account.accountCapabilities[CALENDARS]) continue;
    const result = await jmap.call<{ list: Omit<Calendar, "accountId" | "shared">[] }>([CALENDARS], "Calendar/get", { accountId });
    for (const calendar of result.list) {
      out.push({ ...calendar, accountId, shared: account.isPersonal ? null : account.name });
    }
  }
  return out;
}

type Entry = Omit<CalendarEvent, "id" | "accountId" | "calendarIds">;

const entryOf = (calendar: Calendar, id: string, value: Entry): CalendarEvent => ({
  ...value, id, calendarIds: { [calendar.id]: true }, accountId: calendar.accountId,
});

/** The instances of an encrypted calendar's events in a window, computed here: the server cannot. */
async function sealedInstances(jmap: Jmap, calendar: Calendar, after: Date, before: Date): Promise<CalendarEvent[]> {
  const { locked, entries } = await sealedEntries<Entry>(jmap, CALENDARS, calendar.accountId, calendar.id);
  calendar.locked = locked;
  return entries.flatMap(({ id, value }) => between(entryOf(calendar, id, value), after, before));
}

/** The instances of the visible calendars between `after` and `before`. */
export async function instances(jmap: Jmap, list: Calendar[], after: Date, before: Date): Promise<CalendarEvent[]> {
  const out: CalendarEvent[] = [];
  for (const calendar of list.filter((entry) => entry.isVisible && encrypted(entry))) {
    out.push(...(await sealedInstances(jmap, calendar, after, before)));
  }
  const accounts = [...new Set(list.map((calendar) => calendar.accountId))];
  for (const accountId of accounts) {
    const visible = new Set(list.filter((calendar) => calendar.accountId === accountId && calendar.isVisible && !encrypted(calendar)).map((c) => c.id));
    if (visible.size === 0) continue;
    const filter = { after: after.toISOString().replace(/\.\d+Z$/, "Z"), before: before.toISOString().replace(/\.\d+Z$/, "Z") };
    const found = await jmap.find<Omit<CalendarEvent, "accountId">>([CALENDARS], "CalendarEvent", accountId, { expandRecurrences: true, filter });
    for (const event of found) {
      if (Object.keys(event.calendarIds).some((id) => visible.has(id))) out.push({ ...event, accountId });
    }
  }
  return out.sort((a, b) => (a.utcStart ?? "").localeCompare(b.utcStart ?? ""));
}

/** One event as a whole; of an encrypted calendar, read here. */
export async function event(jmap: Jmap, accountId: string, id: string, calendar?: Calendar): Promise<CalendarEvent | undefined> {
  if (calendar && encrypted(calendar)) {
    const [entry] = (await sealedEntries<Entry>(jmap, CALENDARS, accountId, calendar.id, [id])).entries;
    return entry && timed(entryOf(calendar, id, entry.value));
  }
  const result = await jmap.call<{ list: Omit<CalendarEvent, "accountId">[] }>([CALENDARS], "CalendarEvent/get", { accountId, ids: [id] });
  const found = result.list[0];
  return found ? { ...found, accountId } : undefined;
}

export interface EventForm {
  calendar: Calendar;
  title: string;
  allDay: boolean;
  /** `YYYY-MM-DDTHH:MM` in the browser's time zone, or `YYYY-MM-DD` for all-day events. */
  start: string;
  end: string;
  location: string;
  /** The link of a video meeting (JSCalendar `virtualLocations`). */
  meeting: string;
  description: string;
  participants: string[];
  repeat: "" | "daily" | "weekly" | "monthly" | "yearly";
  /** What is attached, and links to somewhere (KPR 0004, 20). */
  links?: Links;
  /** What others see of it, if that changes. */
  seen: { privacy?: Seen | null };
  /** How it repeated so far: kept, with its interval and end, while the frequency stays. */
  rule?: CalendarEvent["recurrenceRule"];
}

const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;

/** The duration between two local times, as ISO 8601 (`PT1H30M`, `P2D`). */
function duration(form: EventForm): string {
  if (form.allDay) {
    const days = Math.max(1, Math.round((Date.parse(`${form.end}T00:00:00Z`) - Date.parse(`${form.start}T00:00:00Z`)) / 86_400_000) + 1);
    return `P${days}D`;
  }
  const minutes = Math.max(0, Math.round((new Date(form.end).getTime() - new Date(form.start).getTime()) / 60_000));
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return `PT${hours ? `${hours}H` : ""}${rest || !hours ? `${rest}M` : ""}`;
}

/** The JSCalendar object of a form, but for its participants (`participants.ts`). */
function object(form: EventForm): Record<string, unknown> {
  const value: Record<string, unknown> = {
    "@type": "Event",
    title: form.title,
    start: form.allDay ? `${form.start}T00:00:00` : `${form.start}:00`,
    duration: duration(form),
    showWithoutTime: form.allDay,
    timeZone: form.allDay ? null : zone,
    description: form.description || null,
    locations: form.location ? { l1: { "@type": "Location", name: form.location } } : null,
    virtualLocations: form.meeting ? { v1: { "@type": "VirtualLocation", name: "Video", uri: form.meeting } } : null,
    recurrenceRule: form.repeat ? (form.rule?.frequency === form.repeat ? form.rule : { "@type": "RecurrenceRule", frequency: form.repeat }) : null,
    ...(form.links && Object.keys(form.links).length > 0 ? { links: form.links } : {}),
    ...form.seen,
  };
  return value;
}

/** An event of an encrypted calendar as the app stores it: no participants – the server cannot invite anyone to what it
 * cannot read (**OPEN**: invitations sent by the app). */
const sealedObject = (form: EventForm): Record<string, unknown> => object({ ...form, seen: {} });

/** What a form says of an existing event as `EventForm.start` and `end`. */
export function times(event: CalendarEvent): [string, string] {
  if (event.showWithoutTime) {
    const start = event.start.slice(0, 10);
    const end = new Date(`${start}T00:00:00`);
    end.setDate(end.getDate() + daysOf(event) - 1);
    return [start, localInput(end).slice(0, 10)];
  }
  const start = new Date(event.utcStart ?? event.start);
  return [localInput(start), localInput(new Date(event.utcEnd ?? start))];
}

/** Whether a form's end is before its start. */
export const backwards = (form: Pick<EventForm, "allDay" | "start" | "end">): boolean =>
  form.allDay ? form.end.slice(0, 10) < form.start.slice(0, 10) : new Date(form.end) < new Date(form.start);

/** What the form shows of an event or an instance, as it is typed. */
export interface Shown {
  title: string;
  allDay: boolean;
  start: string;
  end: string;
  location: string;
  meeting: string;
  description: string;
  participants: string;
  links: Links;
}

export function shownOf(event: CalendarEvent, own: string): Shown {
  const [start, end] = times(event);
  return {
    title: event.title ?? "",
    allDay: event.showWithoutTime ?? false,
    start,
    end,
    location: Object.values(event.locations ?? {})[0]?.name ?? "",
    meeting: Object.values(event.virtualLocations ?? {})[0]?.uri ?? "",
    description: event.description ?? "",
    participants: invited(event, own).join(", "),
    links: event.links ?? {},
  };
}

/** A form that was about `before` and is to be about `after`, from one event of a series to the whole of it or back: what
 * somebody typed stays, all else is as in `after`. A time that was moved is moved as far from the other one's. */
export function switched(form: Shown, before: Shown, after: Shown): Shown {
  const read = (time: string): number => Date.parse(`${time.length > 10 ? time : `${time}T00:00`}Z`);
  const moved = (name: "start" | "end"): string => {
    const by = read(form[name]) - read(before[name]);
    if (form[name] === before[name] || Number.isNaN(by)) return after[name];
    return new Date(read(after[name]) + by).toISOString().slice(0, form[name].length);
  };
  const pick = <K extends keyof Shown>(name: K): Shown[K] => (form[name] === before[name] ? after[name] : form[name]);
  return {
    title: pick("title"),
    allDay: pick("allDay"),
    start: moved("start"),
    end: moved("end"),
    location: pick("location"),
    meeting: pick("meeting"),
    description: pick("description"),
    participants: pick("participants"),
    links: sameLinks(form.links, before.links) ? after.links : form.links,
  };
}

/** What the form changes in an event or in one instance, but for its participants: nothing else is written, so what another
 * program made of the rest stays. An event keeps the time zone it was made in. */
export function changes(shown: CalendarEvent, form: EventForm): Record<string, unknown> {
  const value = sealedObject(form);
  const drop = (...names: string[]) => names.forEach((name) => delete value[name]);
  const [start, end] = times(shown);
  const allDay = shown.showWithoutTime ?? false;
  if (form.allDay === allDay && form.start === start && form.end === end) drop("start", "duration", "showWithoutTime", "timeZone");
  else if (!form.allDay && !allDay && shown.timeZone) {
    value.start = localIn(new Date(form.start), shown.timeZone);
    value.timeZone = shown.timeZone;
  }
  if (form.title === (shown.title ?? "")) drop("title");
  if (form.description === (shown.description ?? "")) drop("description");
  if (form.location === (Object.values(shown.locations ?? {})[0]?.name ?? "")) drop("locations");
  if (form.meeting === (Object.values(shown.virtualLocations ?? {})[0]?.uri ?? "")) drop("virtualLocations");
  if (form.repeat === (shown.recurrenceRule?.frequency ?? "")) drop("recurrenceRule");
  if (!form.links || sameLinks(form.links, shown.links)) drop("links");
  else value.links = Object.keys(form.links).length > 0 ? form.links : null;
  drop("@type");
  return value;
}

/** The event with these changes – and what becomes of its single instances by them. */
export function withChanges<T extends Pick<CalendarEvent, "start" | "recurrenceOverrides">>(event: T, patch: Record<string, unknown>, now?: Date): T {
  const whole = { ...event, ...patch, ...following(event, { ...event, ...patch }, now).patch };
  return Object.fromEntries(Object.entries(whole).filter(([, value]) => value !== null)) as T;
}

/** How many single changes of a series – instances changed, removed or added one by one – are lost when it is saved like
 * this. */
export const loses = (event: CalendarEvent, form: EventForm): number => following(event, { ...event, ...changes(event, form) }).changes;

/** Whether invitations and answers can be sent from an account's calendars: they are email, and the user's own account may
 * be without mail. Of one that shares a calendar the session does not say it; the server refuses then. */
export function canInvite(jmap: Jmap, accountId: string): boolean {
  const account = jmap.session.accounts[accountId];
  return !account?.isPersonal || MAIL in account.accountCapabilities;
}

const nobodyInvited = () => new Error(t("Nobody can be invited or told from this calendar: its account has no mail"));

/** Changes events, telling the participants if the account can. An event that names someone new it cannot invite is refused:
 * kept in silence, it would look as if they had been invited. */
async function change(jmap: Jmap, accountId: string, what: Parameters<Jmap["set"]>[3]): ReturnType<Jmap["set"]> {
  const sendSchedulingMessages = canInvite(jmap, accountId);
  if (!sendSchedulingMessages) {
    for (const event of Object.values(what.create ?? {})) if (named(event as object).length > 0) throw nobodyInvited();
    for (const [id, event] of Object.entries(what.update ?? {})) {
      const after = named(event as object);
      if (after.length === 0) continue;
      const got = await jmap.call<{ list: CalendarEvent[] }>([CALENDARS], "CalendarEvent/get", { accountId, ids: [id], properties: ["participants"] });
      const before = new Set(named(got.list[0] ?? {}));
      if (after.some((address) => !before.has(address))) throw nobodyInvited();
    }
  }
  try {
    return await jmap.set([CALENDARS], "CalendarEvent", accountId, what, { sendSchedulingMessages });
  } catch (error) {
    throw error instanceof JmapError && error.type === "noSupportedScheduleMethods" ? nobodyInvited() : error;
  }
}

export async function create(jmap: Jmap, form: EventForm, own: string): Promise<void> {
  if (encrypted(form.calendar)) {
    await putSealed(jmap, CALENDARS, form.calendar.accountId, form.calendar.id, undefined, sealedObject(form));
    return;
  }
  const { accountId } = form.calendar;
  const value = await brought(jmap, { ...object(form), ...inviting(undefined, form.participants, own, false) }, accountId, accountId);
  await change(jmap, accountId, { create: { e: { ...value, calendarIds: { [form.calendar.id]: true } } } });
}

/** Changes an event as a whole; `shown` is what the form was filled with. */
export async function update(jmap: Jmap, shown: CalendarEvent, form: EventForm, own: string): Promise<void> {
  const { id } = shown;
  if (encrypted(form.calendar)) {
    const patch = changes(shown, form);
    await changeSealed<Entry>(jmap, CALENDARS, form.calendar.accountId, form.calendar.id, id, (event) => withChanges(event, patch));
    return;
  }
  const patch = changes(shown, form);
  const invites = inviting(shown, form.participants, own, "start" in patch);
  const whole = { ...patch, ...following(shown, { ...shown, ...patch }).patch, ...form.seen, ...invites, calendarIds: { [form.calendar.id]: true } };
  await change(jmap, form.calendar.accountId, { update: { [id]: whole } });
}

const key = (calendar: Calendar): string => `${calendar.accountId}/${calendar.id}`;

/**
 * The calendars an event can go to. Within an account all; anywhere else it is made anew, which goes for what the page
 * can carry over: an event with participants stays in its account, where their answers arrive, one that is not public
 * with its owner (KPR 0004, 9.1), and into an encrypted calendar go only series the page can repeat (`series.ts`), and
 * nothing with attachments (20).
 */
export function places(event: CalendarEvent, from: Calendar, writable: Calendar[]): Calendar[] {
  const rich = Boolean(event.recurrenceRule) && !followed(event.recurrenceRule);
  const meeting = Object.keys(event.participants ?? {}).length > 0;
  const open = (event.privacy ?? "public") === "public";
  return writable.filter((to) => {
    if (key(to) === key(from)) return true;
    if (encrypted(to)) return !meeting && !rich && !hasAttachments(event);
    return (to.accountId === from.accountId && !encrypted(from)) || (!meeting && (open || !to.shared));
  });
}

/** What is made in the other calendar: the event with all it has, changed as the form says. */
export function carried(event: CalendarEvent, form: EventForm, own: string): Record<string, unknown> {
  const { id: _id, accountId: _account, baseEventId: _base, recurrenceId: _recurrence, calendarIds: _calendars, ...rest } = event;
  const { utcStart: _start, utcEnd: _end, isOrigin: _origin, ...all } = rest as typeof rest & { isDraft?: boolean };
  delete all.isDraft;
  const patch = changes(event, form);
  const others = encrypted(form.calendar) ? {} : { ...inviting(event, form.participants, own, "start" in patch), ...form.seen };
  return { "@type": "Event", ...withChanges(patched(all, others), patch) };
}

/** Changes an event and moves it, where it is stored elsewhere then – in another account or as an encrypted entry –:
 * made there, then removed here. If that fails, it stays where it was. */
export async function move(jmap: Jmap, event: CalendarEvent, from: Calendar, form: EventForm, own: string): Promise<void> {
  const to = form.calendar;
  const value = carried(event, form, own);
  let made: string;
  if (encrypted(to)) {
    made = await putSealed(jmap, CALENDARS, to.accountId, to.id, undefined, value);
  } else {
    const there = to.accountId === event.accountId ? value : await brought(jmap, value, event.accountId, to.accountId);
    const create = { e: { ...there, calendarIds: { [to.id]: true } } };
    const result = await change(jmap, to.accountId, { create });
    made = (result.created as Record<string, { id: string }>).e?.id ?? "";
  }
  // Nobody is told of the removal: there it had no participants (`places`).
  const drop = (calendar: Calendar, id: string): Promise<unknown> =>
    encrypted(calendar)
      ? removeSealed(jmap, CALENDARS, calendar.accountId, calendar.id, id)
      : jmap.set([CALENDARS], "CalendarEvent", calendar.accountId, { destroy: [id] });
  try {
    await drop(from, event.id);
  } catch (failure) {
    await drop(to, made).catch(() => undefined);
    throw failure;
  }
}

/** Whether an event is stored elsewhere in `to` than in `from`, so that `move` takes it there and not `update`. */
export const elsewhere = (from: Calendar, to: Calendar): boolean =>
  key(from) !== key(to) && (from.accountId !== to.accountId || encrypted(from) || encrypted(to));

/** Changes one instance of a series, `shown` in the form: its override in the event's `recurrenceOverrides` (RFC 8984,
 * 4.3.5), where what else it says stays. */
export async function updateInstance(jmap: Jmap, series: CalendarEvent, shown: CalendarEvent, form: EventForm): Promise<void> {
  const id = shown.recurrenceId ?? "";
  const { recurrenceRule: _rule, ...patch } = changes({ ...shown, recurrenceRule: series.recurrenceRule ?? null }, form);
  if (patch.timeZone === series.timeZone) delete patch.timeZone;
  if (encrypted(form.calendar)) await sealedOverride(jmap, form.calendar, series.id, id, (before) => changedOverride(before, patch));
  else await overrideInstance(jmap, series, id, changedOverride(series.recurrenceOverrides?.[id], patch));
}

/** Leaves one instance of a series out. */
export async function removeInstance(jmap: Jmap, series: CalendarEvent, recurrenceId: string, calendar?: Calendar): Promise<void> {
  if (calendar && encrypted(calendar)) await sealedOverride(jmap, calendar, series.id, recurrenceId, () => ({ excluded: true }));
  else await overrideInstance(jmap, series, recurrenceId, { excluded: true });
}

type Override = Record<string, unknown>;

async function sealedOverride(jmap: Jmap, calendar: Calendar, series: string, id: string, how: (before?: Override) => Override): Promise<void> {
  await changeSealed<Entry>(jmap, CALENDARS, calendar.accountId, calendar.id, series, (event) => ({
    ...event,
    recurrenceOverrides: { ...event.recurrenceOverrides, [id]: how(event.recurrenceOverrides?.[id]) },
  }));
}

async function overrideInstance(jmap: Jmap, series: CalendarEvent, recurrenceId: string, patch: Override): Promise<void> {
  const overrides = { ...(series.recurrenceOverrides ?? {}), [recurrenceId]: patch };
  await change(jmap, series.accountId, { update: { [series.id]: { recurrenceOverrides: overrides } } });
}

export async function remove(jmap: Jmap, accountId: string, id: string, calendar?: Calendar): Promise<void> {
  if (calendar && encrypted(calendar)) {
    await removeSealed(jmap, CALENDARS, accountId, calendar.id, id);
    return;
  }
  await change(jmap, accountId, { destroy: [id] });
}

/** Answers an invitation: the participant with one of `own` addresses gets `status`. */
export async function answer(jmap: Jmap, accountId: string, id: string, participant: string, status: string): Promise<void> {
  await change(jmap, accountId, { update: { [id]: { [`participants/${participant}/participationStatus`]: status } } });
}

/** The participant entry that is the user, by its address. */
export function me(event: CalendarEvent, addresses: string[]): [string, Participant] | undefined {
  const own = new Set(addresses.map((address) => `mailto:${address.toLowerCase()}`));
  return Object.entries(event.participants ?? {}).find(([, participant]) => own.has((participant.calendarAddress ?? "").toLowerCase()));
}

/** A local time for an `<input type=datetime-local>`. */
export function localInput(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Whether the account's tenant offers video meetings (the module jitsi). */
export async function meetingsOffered(): Promise<boolean> {
  const response = await fetch("/modules/jitsi/status", { headers: { "kernoid-csrf": "1" }, credentials: "same-origin" });
  if (!response.ok) return false;
  return ((await response.json()) as { enabled?: boolean }).enabled === true;
}

/** A new video meeting; its link. */
export async function newMeeting(): Promise<string> {
  const response = await fetch("/modules/jitsi/meetings", { method: "POST", headers: { "kernoid-csrf": "1" }, credentials: "same-origin" });
  if (!response.ok) throw problemOf(response.status, await response.text());
  return ((await response.json()) as { url: string }).url;
}
