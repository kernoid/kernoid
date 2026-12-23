// SPDX-License-Identifier: AGPL-3.0-or-later
// The instances of an event, computed here: those of an encrypted calendar, which the server cannot tell (KPR 0006, 7).
// Changed, removed and added instances are its `recurrenceOverrides` (RFC 8984, 4.3.5). Of a rule that says more than how
// often, until when or how many times, only the first instance and those overrides are known.

import { compact, instant, localIn } from "../tasks/model.js";
import { step } from "../tasks/repeat.js";
import type { CalendarEvent } from "./model.js";

/** So far a series is followed, whatever it says. */
const MOST = 20_000;
const HOUR = 3_600_000;

type Overrides = NonNullable<CalendarEvent["recurrenceOverrides"]>;

/** A duration in ISO 8601 (`PT1H30M`, `P2D`): its days, and the rest in milliseconds. */
export function lengthOf(value: string | undefined): { days: number; rest: number } {
  const match = /^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(value ?? "");
  if (!match) return { days: 0, rest: value ? HOUR : 0 };
  const [w = 0, d = 0, h = 0, m = 0, s = 0] = match.slice(1).map((part) => Number(part ?? 0));
  return { days: w * 7 + d, rest: ((h * 60 + m) * 60 + s) * 1000 };
}

/** On how many days an all-day event is. */
export const daysOf = (event: Pick<CalendarEvent, "duration">): number => Math.max(1, lengthOf(event.duration).days);

/** A local time moved by days and milliseconds, on the clock. */
const later = (time: string, days: number, rest = 0): string =>
  new Date(Date.parse(`${time}Z`) + days * 24 * HOUR + rest).toISOString().slice(0, 19);

/** When an event begins and ends. A day is one wherever one is: all-day events have no time zone. */
export function span(event: Pick<CalendarEvent, "start" | "timeZone" | "duration" | "showWithoutTime">): [Date, Date] {
  const at = (time: string): Date => {
    try {
      return instant(time, event.showWithoutTime ? null : event.timeZone);
    } catch {
      // A time zone the browser does not know.
      return instant(time, null);
    }
  };
  if (event.showWithoutTime) return [at(event.start), at(later(event.start, daysOf(event)))];
  const { days, rest } = lengthOf(event.duration);
  return [at(event.start), new Date(at(later(event.start, days)).getTime() + rest)];
}

const known = new Set(["@type", "frequency", "interval", "count", "until"]);

type Simple = { frequency: "daily" | "weekly" | "monthly" | "yearly"; interval?: number };

/** Whether a rule is one whose instances are found here. */
export const followed = (rule: CalendarEvent["recurrenceRule"]): rule is NonNullable<CalendarEvent["recurrenceRule"]> & Simple =>
  !!rule &&
  ["daily", "weekly", "monthly", "yearly"].includes(rule.frequency) &&
  Object.entries(rule).every(([key, value]) => known.has(key) || value === null || value === undefined);

/** The times the rule gives between two local ones, the first always (RFC 8984, 4.3.3). */
function recurrences(event: CalendarEvent, from: string, to: string): string[] {
  const { start, recurrenceRule: rule } = event;
  if (!rule || !followed(rule)) return [start];
  const until = typeof rule.until === "string" && rule.until < to ? rule.until : to;
  const most = typeof rule.count === "number" ? rule.count : MOST;
  const out: string[] = [];
  for (let n = 0, told = 0; n < MOST && told < most; n++) {
    const id = step(start, rule, n);
    if (id === undefined) continue;
    if (id > until) break;
    told++;
    if (id >= from) out.push(id);
  }
  return out;
}

/** Applies an override: its keys are properties, or paths to what is in them. */
function patched(event: CalendarEvent, patch: Record<string, unknown>): CalendarEvent {
  const out = structuredClone(event) as unknown as Record<string, unknown>;
  for (const [path, value] of Object.entries(patch)) {
    const keys = path.split("/").map((key) => key.replaceAll("~1", "/").replaceAll("~0", "~"));
    const last = keys.pop() ?? "";
    let at: unknown = out;
    for (const key of keys) at = at && typeof at === "object" && Object.hasOwn(at, key) ? (at as Record<string, unknown>)[key] : undefined;
    // What an override changes is there, or the override does not count.
    if (at && typeof at === "object") Object.defineProperty(at, last, { value, writable: true, enumerable: true, configurable: true });
  }
  return Object.fromEntries(Object.entries(out).filter(([, value]) => value !== null)) as unknown as CalendarEvent;
}

export const repeats = (event: CalendarEvent): boolean =>
  Boolean(event.recurrenceRule) || Object.keys(event.recurrenceOverrides ?? {}).length > 0;

/** One instance of a series, with what was changed in it. */
function instanceOf(series: CalendarEvent, recurrenceId: string): CalendarEvent {
  const { recurrenceRule: _rule, recurrenceOverrides, ...rest } = series;
  const one = patched({ ...rest, start: recurrenceId }, recurrenceOverrides?.[recurrenceId] ?? {});
  return { ...one, id: `${series.id}_${compact(recurrenceId)}`, baseEventId: series.id, recurrenceId };
}

/** An event with when it is, for the views. */
export function timed(event: CalendarEvent): CalendarEvent {
  const [start, end] = span(event);
  return { ...event, utcStart: start.toISOString(), utcEnd: end.toISOString() };
}

/** What of an event is between two moments: itself, or its instances. */
export function between(event: CalendarEvent, after: Date, before: Date): CalendarEvent[] {
  if (Number.isNaN(Date.parse(`${event.start}Z`))) return [];
  let all = [event];
  if (repeats(event)) {
    const overrides = event.recurrenceOverrides ?? {};
    // Two days more, for time zones; and as long as an instance is.
    const local = (date: Date, days: number): string => later(localIn(date, "UTC"), days);
    const { days, rest } = lengthOf(event.duration);
    const times = recurrences(event, local(after, -days - Math.ceil(rest / (24 * HOUR)) - 2), local(before, 2));
    // An override may be at another time, or an instance more.
    all = [...new Set([...times, ...Object.keys(overrides)])]
      .filter((id) => overrides[id]?.excluded !== true)
      .map((id) => instanceOf(event, id));
  }
  return all
    .filter((one) => !Number.isNaN(Date.parse(`${one.start}Z`)))
    .map(timed)
    .filter((one) => new Date(one.utcStart ?? 0) < before && (new Date(one.utcEnd ?? 0) > after || (one.utcStart === one.utcEnd && new Date(one.utcStart ?? 0) >= after)));
}

/** The overrides of a series that begins at another time: each moves along with its instance. */
export function movedAlong(overrides: Overrides, from: string, to: string): Overrides {
  const by = Date.parse(`${to}Z`) - Date.parse(`${from}Z`);
  return Object.fromEntries(
    Object.entries(overrides).map(([id, patch]) => {
      if (Number.isNaN(Date.parse(`${id}Z`))) return [id, patch];
      const moved = later(id, 0, by);
      return [moved, patch.start === id ? { ...patch, start: moved } : patch];
    }),
  );
}

/** The override of an instance, changed: what it said of a property goes with it, what else it says stays. */
export function changedOverride(before: Record<string, unknown> | undefined, patch: Record<string, unknown>): Record<string, unknown> {
  const names = Object.keys(patch);
  const kept = Object.entries(before ?? {}).filter(([path]) => path !== "excluded" && !names.some((name) => path === name || path.startsWith(`${name}/`)));
  return { ...Object.fromEntries(kept), ...patch };
}
