// SPDX-License-Identifier: MIT
// Calendars and events: draft-ietf-jmap-calendars with JSCalendar 2.0, as KPR 0004, 8.2 takes them.

import type { CalendarAlert, CalendarObject, Open } from "./jscalendar.js";
import { type Duration, type Id, type JmapSession, type LocalDateTime, MAIL, type SetOf, type TimeZoneId, type UtcDate } from "./types.js";

export interface CalendarRights {
  mayReadFreeBusy: boolean;
  mayReadItems: boolean;
  mayWriteAll: boolean;
  mayWriteOwn: boolean;
  mayUpdatePrivate: boolean;
  mayRSVP: boolean;
  mayAdmin: boolean;
  mayDelete: boolean;
}

export interface Calendar {
  id: Id;
  name: string;
  description: string | null;
  color: string | null;
  sortOrder: number;
  isSubscribed: boolean;
  isVisible: boolean;
  isDefault: boolean;
  includeInAvailability: "all" | "attending" | "none";
  defaultAlertsWithTime?: Record<Id, CalendarAlert> | null;
  defaultAlertsWithoutTime?: Record<Id, CalendarAlert> | null;
  timeZone: TimeZoneId | null;
  shareWith: Record<Id, CalendarRights> | null;
  myRights: CalendarRights;
}

export type CalendarCreate = Pick<Calendar, "name"> & Partial<Omit<Calendar, "id" | "isDefault" | "myRights">>;

export interface CalendarSetArgs {
  onDestroyRemoveEvents?: boolean;
  onSuccessSetIsDefault?: Id | null;
}

export interface CalendarEvent extends CalendarObject {
  id: Id;
  "@type": "Event";
  /** Of an instance (`expandRecurrences`): the event it belongs to. Instances are read-only. */
  baseEventId?: Id | null;
  /** One calendar, `{ [id]: true }`. */
  calendarIds: SetOf<Id>;
  isDraft?: boolean;
  isOrigin?: boolean;
  start: LocalDateTime;
  duration?: Duration;
  endTimeZone?: TimeZoneId;
  status?: Open<"confirmed" | "cancelled" | "tentative">;
  freeBusyStatus?: Open<"free" | "busy">;
  /** The start and end in UTC, set by the server. */
  utcStart?: UtcDate;
  utcEnd?: UtcDate;
}

export type CalendarEventCreate = Pick<CalendarEvent, "calendarIds" | "start"> &
  Partial<Omit<CalendarEvent, "id" | "baseEventId" | "utcStart" | "utcEnd">>;

/**
 * Whether the calendars of an account can invite people: its own may be without mail, which carries invitations. Of an
 * account that shares a calendar the session does not say it; the server refuses then.
 */
export function canInvite(session: JmapSession, accountId: Id): boolean {
  const account = session.accounts[accountId];
  return !account?.isPersonal || MAIL in account.accountCapabilities;
}

export interface CalendarEventSetArgs {
  /**
   * Tell the participants – invitations, updates, answers. That is email: from an account without mail (`canInvite`) the
   * server refuses a change that would send some, with the `SetError` `noSupportedScheduleMethods`.
   */
  sendSchedulingMessages?: boolean;
}

/** The conditions kernoid knows. */
export interface CalendarEventFilter {
  inCalendar?: Id;
  /** Ends after this. kernoid reads both dates in UTC for now: `2026-12-22T00:00:00Z`. */
  after?: LocalDateTime | UtcDate;
  /** Starts before this. */
  before?: LocalDateTime | UtcDate;
  text?: string;
  title?: string;
  uid?: string;
}

export interface CalendarEventQueryArgs {
  /** One id for each instance of a recurring event; needs `after` and `before` in a plain filter. */
  expandRecurrences?: boolean;
  timeZone?: TimeZoneId;
}

export interface CalendarEventNotification {
  id: Id;
  created: UtcDate;
  changedBy: { name?: string; email?: string | null; principalId?: Id | null; calendarAddress?: string | null };
  comment: string | null;
  type: "created" | "updated" | "destroyed";
  calendarEventId: Id | null;
  isDraft: boolean;
  event: Partial<CalendarEvent> | null;
  eventPatch: Record<string, unknown> | null;
}

/** An address the account takes part in events with. */
export interface ParticipantIdentity {
  id: Id;
  name: string;
  calendarAddress: string;
  isDefault: boolean;
}
