// SPDX-License-Identifier: AGPL-3.0-or-later
// Who is invited to an event: what the form's list of addresses changes in its participants. Answers, names and roles
// belong to those invited and stay; what is written names only what changes, so that an answer that comes in meanwhile
// is not overwritten.

import { type Patch, pointer } from "../patch.js";
import type { CalendarEvent, Participant } from "./model.js";

type Invites = Pick<CalendarEvent, "participants" | "organizerCalendarAddress">;

export const address = (participant: Participant): string => (participant.calendarAddress ?? "").replace(/^mailto:/i, "");

const lower = (participant: Participant): string => address(participant).trim().toLowerCase();

/** The organizer of an event, as its form knows it; `own` where nobody is invited yet. */
const organizerOf = (event: Invites | undefined, own: string): string =>
  (event?.organizerCalendarAddress ? address({ calendarAddress: event.organizerCalendarAddress }) : own).trim();

/** Those invited, without the organizer: what the form shows. */
export const invited = (event: Invites | undefined, own: string): string[] =>
  Object.values(event?.participants ?? {})
    .filter((one) => lower(one) !== organizerOf(event, own).toLowerCase())
    .map(address)
    .filter(Boolean);

/** The patch that has `addresses` invited, and nobody else; at another time (`moved`) all are asked anew. */
export function inviting(event: Invites | undefined, addresses: string[], own: string, moved: boolean): Patch {
  const organizer = organizerOf(event, own);
  const wanted = [...new Set(addresses.map((one) => one.trim().toLowerCase()))].filter((one) => one && one !== organizer.toLowerCase());
  const known = Object.entries(event?.participants ?? {});
  if (wanted.length === 0) return known.length > 0 || event?.organizerCalendarAddress ? { participants: null, organizerCalendarAddress: null } : {};

  const add: Record<string, Participant> = {};
  const free = (start: number, taken = new Set(known.map(([key]) => key))): string => {
    let n = start;
    while (taken.has(`p${n}`) || `p${n}` in add) n++;
    return `p${n}`;
  };
  const here = new Set(known.map(([, one]) => lower(one)));
  if (!here.has(organizer.toLowerCase())) {
    add[free(0)] = { calendarAddress: `mailto:${organizer}`, roles: { owner: true, attendee: true }, participationStatus: "accepted" };
  }
  for (const one of wanted.filter((each) => !here.has(each))) {
    add[free(1)] = { calendarAddress: `mailto:${one}`, roles: { attendee: true }, participationStatus: "needs-action", expectReply: true };
  }
  const patch: Patch = event?.organizerCalendarAddress ? {} : { organizerCalendarAddress: `mailto:${organizer}` };
  if (known.length === 0) return { ...patch, participants: add };
  for (const [key, one] of Object.entries(add)) patch[pointer("participants", key)] = one;
  for (const [key, one] of known) {
    // One without an address is none the form shows.
    if (!lower(one) || lower(one) === organizer.toLowerCase()) continue;
    if (!wanted.includes(lower(one))) patch[pointer("participants", key)] = null;
    else if (moved && (one.participationStatus ?? "needs-action") !== "needs-action") {
      patch[pointer("participants", key, "participationStatus")] = "needs-action";
      patch[pointer("participants", key, "expectReply")] = true;
    }
  }
  return patch;
}

/** The addresses a change to an event names, as a whole list or one by one. */
export const named = (change: object): string[] =>
  Object.entries(change)
    .flatMap(([path, value]) =>
      path === "participants" ? Object.values((value ?? {}) as Record<string, Participant>) : /^participants\/[^/]+$/.test(path) && value ? [value as Participant] : [],
    )
    .map((one) => (one.calendarAddress ?? "").toLowerCase());
