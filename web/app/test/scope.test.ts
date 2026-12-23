// SPDX-License-Identifier: AGPL-3.0-or-later
// From one event of a series to all of it: the form shows – and saves – what the series says, not what the one event had
// of its own.
import { describe, expect, it } from "vitest";

import { type Calendar, type CalendarEvent, type EventForm, type Shown, backwards, changes, shownOf, switched } from "../src/calendar/model.js";

const utc = (local: string) => new Date(local).toISOString();
const series = {
  id: "s", accountId: "a", calendarIds: { c: true }, title: "Standup", description: "Every week", start: "2026-11-02T09:00:00",
  utcStart: utc("2026-11-02T09:00"), utcEnd: utc("2026-11-02T09:30"), locations: { l1: { name: "Room 1" } }, recurrenceRule: { frequency: "weekly" },
  organizerCalendarAddress: "mailto:ann@x", participants: { a: { calendarAddress: "mailto:ann@x" }, b: { calendarAddress: "mailto:bob@x" } },
} as CalendarEvent;
const one = {
  ...series, id: "i", baseEventId: "s", recurrenceId: "2026-11-16T09:00:00", title: "Standup with cake", description: "Bring forks", start: "2026-11-17T10:00:00",
  utcStart: utc("2026-11-17T10:00"), utcEnd: utc("2026-11-17T11:00"), locations: { l1: { name: "Kitchen" } }, recurrenceRule: null,
  participants: { ...series.participants, c: { calendarAddress: "mailto:carol@x" } },
} as CalendarEvent;
const [shownOne, shownAll] = [shownOf(one, "ann@x"), shownOf(series, "ann@x")];
const form = (shown: Shown): EventForm => ({
  ...shown, calendar: { id: "c", accountId: "a" } as Calendar, participants: shown.participants.split(", "), repeat: "weekly", rule: series.recurrenceRule, seen: {},
});

describe("a form that goes from one event to its series", () => {
  it("shows the series and changes nothing in it by itself", () => {
    const all = switched(shownOne, shownOne, shownAll);
    expect(all).toEqual(shownAll);
    expect(all).toMatchObject({ title: "Standup", location: "Room 1", participants: "bob@x", start: "2026-11-02T09:00" });
    expect(changes(series, form(all))).toEqual({});
    expect(switched(all, shownAll, shownOne)).toEqual(shownOne);
  });

  it("keeps what was typed, and that alone is changed", () => {
    const all = switched({ ...shownOne, title: "Sync" }, shownOne, shownAll);
    expect(changes(series, form(all))).toEqual({ title: "Sync" });
  });

  it("moves the series as far as the one event was moved", () => {
    const typed = { ...shownOne, start: "2026-11-18T10:15", end: "2026-11-18T11:15" };
    const all = switched(typed, shownOne, shownAll);
    expect(all).toMatchObject({ start: "2026-11-03T09:15", end: "2026-11-03T09:45" });
    expect(switched(all, shownAll, shownOne)).toEqual(typed);
    expect(switched({ ...shownOne, start: "" }, shownOne, shownAll).start).toBe(shownAll.start);
  });
});

it("an end before the start is seen", () => {
  expect(backwards({ allDay: false, start: "2026-11-02T10:00", end: "2026-11-02T09:59" })).toBe(true);
  expect(backwards({ allDay: false, start: "2026-11-02T10:00", end: "2026-11-02T10:00" })).toBe(false);
  expect(backwards({ allDay: true, start: "2026-11-02T10:00", end: "2026-11-02T09:00" })).toBe(false);
  expect(backwards({ allDay: true, start: "2026-11-02", end: "2026-11-01" })).toBe(true);
});
