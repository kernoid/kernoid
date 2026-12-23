// SPDX-License-Identifier: AGPL-3.0-or-later
// The events an email brings (KPR 0004, 7): shown, and added to one's own calendar if the reader wants. Adding is the
// reader's own act – it tells nobody. The server reads the iCalendar file (`CalendarEvent/parse`); what it says is
// somebody else's word, so only what is needed of it is shown, as text, and nothing of it acts for the reader.

import { type Calendar, type CalendarEvent, type Participant, calendars, encrypted, event as load } from "../calendar/model.js";
import { address } from "../calendar/participants.js";
import { timed } from "../calendar/series.js";
import { CALENDARS, type Jmap } from "../jmap.js";
import type { BodyPart, Email } from "./model.js";

/** At most so many files of an email are read, and events shown. */
const FILES = 5;
export const SHOWN = 10;
/** The largest files read, in bytes, together. */
const LARGEST = 5 * 1024 * 1024;

/** An event as an email has it. */
type Brought = Omit<CalendarEvent, "id" | "accountId" | "calendarIds"> & { uid?: string; method?: string; status?: string };

export interface Offer {
  event: Brought;
  uid: string;
  /** It may be added: an invitation or a published event that stands – not a cancellation, an answer or a part of a series
   * in several pieces. */
  addable: boolean;
  cancelled: boolean;
}

export interface Offers {
  list: Offer[];
  /** How many more there are than shown. */
  more: number;
  /** Why there is nothing to show, though a file is there. */
  problem?: "tooLarge" | "unreadable";
}

const isCalendar = (part: BodyPart): boolean =>
  /^(text\/calendar|application\/ics)$/i.test(part.type) || /\.ics$/i.test(part.name ?? "");

/** The calendar files of an email. */
export const calendarFiles = (email: Pick<Email, "attachments">): BodyPart[] => email.attachments.filter(isCalendar);

/** Whether the account has calendars, so that events can be shown and added. */
export const hasCalendars = (jmap: Jmap): boolean => Boolean(jmap.session.primaryAccounts[CALENDARS]);

/** What of the events read is shown: each once, however many files repeat it. */
export function offered(events: Brought[]): Offer[] {
  const list: Offer[] = [];
  const pieces = new Map<string, Set<string>>();
  for (const event of events) {
    const uid = typeof event.uid === "string" ? event.uid : "";
    if (!uid || typeof event.start !== "string" || Number.isNaN(Date.parse(`${event.start}Z`))) continue;
    const seen = pieces.get(uid) ?? new Set();
    pieces.set(uid, seen);
    const piece = event.recurrenceId ?? "";
    if (seen.has(piece)) continue;
    seen.add(piece);
    const method = String(event.method ?? "").toLowerCase();
    const cancelled = method === "cancel" || event.status === "cancelled";
    list.push({ event, uid, addable: ["", "request", "publish"].includes(method) && !cancelled, cancelled });
  }
  for (const offer of list) if ((pieces.get(offer.uid)?.size ?? 0) > 1) offer.addable = false;
  return list;
}

/** Reads the events of an email of the mail account `store`. An encrypted one is not read: its content would go to the
 * server. */
export async function offers(jmap: Jmap, store: string, email: Pick<Email, "attachments" | "sealed">): Promise<Offers> {
  if (email.sealed) return { list: [], more: 0 };
  const files = calendarFiles(email).filter((part) => part.blobId).slice(0, FILES);
  let size = 0;
  const read = files.filter((part) => (size += part.size) <= LARGEST).map((part) => part.blobId ?? "");
  if (read.length === 0) return { list: [], more: 0, ...(files.length > 0 && { problem: "tooLarge" as const }) };
  const accountId = jmap.account(CALENDARS);
  // A blob is read in its own account alone, and a shared mailbox may have no calendars.
  const blobIds = store === accountId ? read : Object.values(await jmap.copyBlobs(store, accountId, read));
  const { parsed } = await jmap.call<{ parsed: Record<string, Brought[]> | null }>([CALENDARS], "CalendarEvent/parse", { accountId, blobIds });
  const list = offered(blobIds.flatMap((id) => parsed?.[id] ?? []));
  if (list.length === 0) return { list, more: 0, problem: "unreadable" };
  return { list: list.slice(0, SHOWN), more: Math.max(0, list.length - SHOWN) };
}

/** What of the account decides about adding: where to, whether it is there already, and its own addresses. */
export interface Place {
  calendars: Calendar[];
  known: Set<string>;
  own: string[];
}

async function isKnown(jmap: Jmap, accountId: string, uid: string): Promise<boolean> {
  const { ids } = await jmap.call<{ ids: string[] }>([CALENDARS], "CalendarEvent/query", { accountId, filter: { uid }, limit: 1 });
  return ids.length > 0;
}

export async function place(jmap: Jmap, uids: string[]): Promise<Place> {
  const accountId = jmap.account(CALENDARS);
  const [all, identities, there] = await Promise.all([
    calendars(jmap),
    jmap.call<{ list: { calendarAddress: string }[] }>([CALENDARS], "ParticipantIdentity/get", { accountId }),
    Promise.all([...new Set(uids)].map(async (uid) => ((await isKnown(jmap, accountId, uid)) ? [uid] : []))),
  ]);
  return {
    // The server neither reads an encrypted calendar nor updates what is in it.
    calendars: all
      .filter((calendar) => calendar.accountId === accountId && calendar.myRights.mayWriteAll && !encrypted(calendar))
      .sort((a, b) => Number(b.isDefault) - Number(a.isDefault)),
    known: new Set(there.flat()),
    own: identities.list.map(({ calendarAddress }) => plain(calendarAddress)),
  };
}

/** An address as addresses are compared. */
const plain = (value: string | undefined): string => address({ calendarAddress: (value ?? "").trim() }).trim().toLowerCase();

/** Whether an event says that the reader organizes it, by one of `own` addresses. */
export const saysOwn = (event: Brought, own: string[]): boolean =>
  Boolean(event.organizerCalendarAddress) && own.includes(plain(event.organizerCalendarAddress));

/** What is stored of an event somebody adds: neither the message's method nor its alarms, nor an answer it gives for the
 * reader. Somebody else's meeting keeps its organizer, whose updates it follows. One that names the reader as organizer –
 * which they never made, or it would be there – or nobody becomes an event without participants: with them it would be
 * a meeting of the reader's, whose changes go out to whoever the email names. */
export function added(event: Brought, own: string[]): Record<string, unknown> {
  const foreign = Boolean(plain(event.organizerCalendarAddress)) && !saysOwn(event, own);
  const unanswered = (participants: unknown): Record<string, Participant> =>
    Object.fromEntries(
      Object.entries((participants ?? {}) as Record<string, Participant>).map(([key, one]) => [
        key,
        own.includes(plain(one?.calendarAddress)) ? { ...one, participationStatus: "needs-action" } : one,
      ]),
    );
  const taken = (source: object): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    for (const [path, value] of Object.entries(source)) {
      const name = path.split("/")[0] ?? "";
      if (["id", "method", "alerts", "useDefaultAlerts", "calendarIds"].includes(name)) continue;
      if (["organizerCalendarAddress", "participants", "replyTo"].includes(name) && !foreign) continue;
      if (name === "links") {
        // Of addresses only those of the web, and files in the email itself.
        const links = Object.entries((value ?? {}) as Record<string, { href?: string }>);
        if (path === name) out.links = Object.fromEntries(links.filter(([, link]) => /^(https?|data):/i.test(link?.href ?? "")));
        continue;
      }
      out[path] = path === "participants" && value ? unanswered(value) : value;
    }
    return out;
  };
  const value = taken(event);
  if (event.recurrenceOverrides) {
    value.recurrenceOverrides = Object.fromEntries(Object.entries(event.recurrenceOverrides).map(([id, patch]) => [id, taken(patch ?? {})]));
  }
  return value;
}

/** Adds an event to a calendar, and tells nobody. */
export async function add(jmap: Jmap, offer: Offer, calendar: Calendar, own: string[]): Promise<void> {
  // Another window or program may have added it since: no second copy, and what is there stays.
  if (await isKnown(jmap, calendar.accountId, offer.uid)) return;
  const create = { e: { ...added(offer.event, own), calendarIds: { [calendar.id]: true } } };
  await jmap.set([CALENDARS], "CalendarEvent", calendar.accountId, { create }, { sendSchedulingMessages: false });
}

/** An event of the reader's own calendar that they organize. */
export interface Organized {
  event: CalendarEvent;
  calendars: Calendar[];
  own: string[];
}

/** The event an email is about, if the reader organizes it: forwarding that email invites nobody, adding a participant to
 * the event does. The email only says which event; that it is theirs, their calendar says. */
export async function organized(jmap: Jmap, store: string, email: Pick<Email, "attachments" | "sealed">): Promise<Organized | undefined> {
  const { list } = await offers(jmap, store, email);
  const uids = [...new Set(list.map(({ uid }) => uid))];
  if (uids.length === 0) return;
  const at = await place(jmap, uids);
  const accountId = jmap.account(CALENDARS);
  for (const uid of uids.filter((uid) => at.known.has(uid))) {
    const { ids } = await jmap.call<{ ids: string[] }>([CALENDARS], "CalendarEvent/query", { accountId, filter: { uid }, limit: 1 });
    const event = ids[0] ? await load(jmap, accountId, ids[0]) : undefined;
    if (event && saysOwn(event, at.own) && at.calendars.some(({ id }) => event.calendarIds[id])) {
      return { event: event.utcStart ? event : timed(event), calendars: at.calendars, own: at.own };
    }
  }
  return;
}

/** A text of the event, not longer than a line or two. */
export const short = (text: unknown): string => {
  const line = typeof text === "string" ? text.replace(/\s+/g, " ").trim() : "";
  return line.length > 200 ? `${line.slice(0, 200)}…` : line;
};

/** Who organizes it, as the email says: the address always, since anybody can write any name. */
export function organizerOf(event: Brought): string {
  const at = plain(event.organizerCalendarAddress);
  if (!at) return "";
  const one = Object.values(event.participants ?? {}).find((participant) => plain(participant?.calendarAddress) === at);
  return one?.name ? `${short(one.name)} <${short(at)}>` : short(at);
}

/** When it is, for people. */
export function whenOf(event: Brought, locale: string): string {
  const day: Intl.DateTimeFormatOptions = { weekday: "short", day: "numeric", month: "long", year: "numeric" };
  try {
    const { utcStart = "", utcEnd = "" } = timed({ ...event, id: "", accountId: "", calendarIds: {} });
    const start = new Date(utcStart);
    // An all-day event ends with the day before its end.
    const end = event.showWithoutTime ? new Date(new Date(utcEnd).getTime() - 1) : new Date(utcEnd);
    const same = start.toDateString() === end.toDateString();
    if (event.showWithoutTime) return same ? start.toLocaleDateString(locale, day) : `${start.toLocaleDateString(locale, day)} – ${end.toLocaleDateString(locale, day)}`;
    const time: Intl.DateTimeFormatOptions = { hour: "2-digit", minute: "2-digit" };
    return `${start.toLocaleString(locale, { ...day, ...time })} – ${same ? end.toLocaleTimeString(locale, time) : end.toLocaleString(locale, { ...day, ...time })}`;
  } catch {
    // A length no calendar has.
    return event.start.replace("T", " ");
  }
}

