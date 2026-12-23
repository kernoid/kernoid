// SPDX-License-Identifier: MIT
// JSCalendar 2.0 as kernoid speaks it (KPR 0004, 8.2 and 10): what events and tasks have in common.

import type { Id, LocalDateTime, SetOf, SignedDuration, TimeZoneId, UtcDate } from "./types.js";

/** Values a specification lists, and others it leaves room for. */
type Open<T extends string> = T | (string & {});

export type RelationType = Open<
  | "parent"
  | "child"
  | "sibling"
  | "first"
  | "next"
  | "finishtostart"
  | "finishtofinish"
  | "starttostart"
  | "starttofinish"
  | "depends-on"
  | "refid"
  | "concept"
  | "snooze"
>;

export interface Relation {
  "@type"?: "Relation";
  /** Empty means `parent`. */
  relation?: SetOf<RelationType>;
  /** With a relation in time: the lag between the two, negative for an overlap (KPR 0004, 19). */
  gap?: SignedDuration;
}

export interface CalendarLink {
  "@type"?: "Link";
  /** A link to somewhere else. */
  href?: string;
  /** Instead of `href`: what is attached. Uploaded before when setting, and to download with when reading. */
  blobId?: Id;
  contentType?: string;
  size?: number;
  /** `enclosure` is an attachment. */
  rel?: string;
  display?: SetOf<Open<"badge" | "graphic" | "fullsize" | "thumbnail">>;
  title?: string;
}

export interface CalendarLocation {
  "@type"?: "Location";
  name?: string;
  locationTypes?: SetOf;
  /** A `geo:` URI. */
  coordinates?: string;
  links?: Record<Id, CalendarLink>;
}

export interface VirtualLocation {
  "@type"?: "VirtualLocation";
  name?: string;
  uri: string;
  features?: SetOf<Open<"audio" | "chat" | "feed" | "moderator" | "phone" | "screen" | "video">>;
}

export type Weekday = "mo" | "tu" | "we" | "th" | "fr" | "sa" | "su";

export interface RecurrenceRule {
  "@type"?: "RecurrenceRule";
  frequency: "yearly" | "monthly" | "weekly" | "daily" | "hourly" | "minutely" | "secondly";
  interval?: number;
  rscale?: string;
  skip?: "omit" | "backward" | "forward";
  firstDayOfWeek?: Weekday;
  byDay?: { "@type"?: "NDay"; day: Weekday; nthOfPeriod?: number }[];
  byMonthDay?: number[];
  byMonth?: string[];
  byYearDay?: number[];
  byWeekNo?: number[];
  byHour?: number[];
  byMinute?: number[];
  bySecond?: number[];
  bySetPosition?: number[];
  count?: number;
  until?: LocalDateTime;
}

export interface CalendarParticipant {
  "@type"?: "Participant";
  name?: string;
  email?: string;
  description?: string;
  /** `mailto:…` */
  calendarAddress?: string;
  kind?: Open<"individual" | "group" | "location" | "resource">;
  roles?: SetOf<Open<"owner" | "optional" | "informational" | "chair" | "required">>;
  participationStatus?: Open<"needs-action" | "accepted" | "declined" | "tentative" | "delegated">;
  expectReply?: boolean;
  sentBy?: string;
  delegatedTo?: SetOf;
  delegatedFrom?: SetOf;
  memberOf?: SetOf;
  links?: Record<Id, CalendarLink>;
  /** Of a task: how far this participant is. */
  progress?: Open<"in-process" | "completed" | "failed">;
  percentComplete?: number;
}

export interface OffsetTrigger {
  "@type"?: "OffsetTrigger";
  offset: SignedDuration;
  /** `end` is a task's `due`. */
  relativeTo?: "start" | "end";
}

export interface AbsoluteTrigger {
  "@type": "AbsoluteTrigger";
  when: UtcDate;
}

export interface CalendarAlert {
  "@type"?: "Alert";
  trigger: OffsetTrigger | AbsoluteTrigger;
  acknowledged?: UtcDate;
  relatedTo?: Record<Id, Relation>;
  action?: Open<"display" | "email">;
}

/** The properties of every JSCalendar object. */
export interface CalendarObject {
  uid: string;
  version?: string;
  prodId?: string;
  created?: UtcDate;
  updated?: UtcDate;
  sequence?: number;
  title?: string;
  description?: string;
  descriptionContentType?: string;
  /** Shown as whole days. */
  showWithoutTime?: boolean;
  locations?: Record<Id, CalendarLocation>;
  mainLocationId?: Id;
  virtualLocations?: Record<Id, VirtualLocation>;
  links?: Record<Id, CalendarLink>;
  locale?: string;
  keywords?: SetOf;
  /** URIs. */
  categories?: SetOf;
  color?: string;
  recurrenceId?: LocalDateTime;
  recurrenceIdTimeZone?: TimeZoneId;
  recurrenceRule?: RecurrenceRule;
  /** By recurrence id: what differs in this instance, or `{ excluded: true }`. */
  recurrenceOverrides?: Record<LocalDateTime, Record<string, unknown>>;
  /** 1 is the highest, 9 the lowest, 0 none. */
  priority?: number;
  privacy?: Open<"public" | "private" | "secret">;
  organizerCalendarAddress?: string;
  participants?: Record<Id, CalendarParticipant>;
  /** By the other object's `uid`. */
  relatedTo?: Record<string, Relation>;
  alerts?: Record<Id, CalendarAlert>;
  useDefaultAlerts?: boolean;
  /** Without one, the times are wherever the person is. */
  timeZone?: TimeZoneId;
}

export type { Open };
