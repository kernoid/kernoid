// SPDX-License-Identifier: AGPL-3.0-or-later
// What becomes of a series, and of what its single instances have of their own, once it is saved with another start or
// rule: the server leaves both where they are. `kit/client/src/instances.rs` decides the same; both are tested with
// `kit/client/tests/data/events-and-their-instances.json`.

import { instant, localIn } from "../tasks/model.js";

/** So far a series is followed, whatever it says. */
const MOST = 20_000;
const DAY = 86_400_000;
const WEEKDAYS = ["su", "mo", "tu", "we", "th", "fr", "sa"];

type Values = Record<string, unknown>;

/** What of an event or a task says when it repeats. */
export interface Series {
  start?: string | null;
  due?: string | null;
  timeZone?: string | null;
  recurrenceRule?: object | null;
  recurrenceOverrides?: Record<string, object> | null;
}

export interface Following {
  /** What to write into the series – the rule, where the day it names goes along with the start, and the overrides. */
  patch: { recurrenceRule?: Values; recurrenceOverrides?: Record<string, Values> | null };
  /** How many single changes are lost. */
  changes: number;
  /** How many instances are to do again: ticked off when they had come, and moved to a time that has not. */
  ticks: number;
}

// Local times are counted as if they were in UTC, where every day has 24 hours.
const read = (time: string): number => Date.parse(`${time}Z`);
const write = (at: number): string => new Date(at).toISOString().slice(0, 19);
const dayOf = (at: number): number => Math.floor(at / DAY);
const clock = (at: number): number => at - dayOf(at) * DAY;

/** A day by its year, month (0 to 11) and day of the month; `undefined` if there is none. */
function dated(month: number, day: number): number | undefined {
  const at = new Date(Date.UTC(Math.floor(month / 12), ((month % 12) + 12) % 12, day));
  return at.getUTCDate() === day ? at.getTime() / DAY : undefined;
}

interface Parts {
  month: number;
  day: number;
  weekday: number;
  /** How many days the month has. */
  length: number;
}

function parts(day: number): Parts {
  const at = new Date(day * DAY);
  const [year, month] = [at.getUTCFullYear(), at.getUTCMonth()];
  return { month: year * 12 + month, day: at.getUTCDate(), weekday: at.getUTCDay(), length: new Date(Date.UTC(year, month + 1, 0)).getUTCDate() };
}

const list = (rule: Values, name: string): unknown[] => (Array.isArray(rule[name]) ? (rule[name] as unknown[]) : []);
const none = (value: unknown): boolean => value === null || value === undefined;

/** Whether a rule goes along with the start to another day: it names none but the start's. */
function goesAlong(rule: Values, from: Parts, to: Parts): boolean {
  const [days, monthDays, months] = [list(rule, "byDay") as Values[], list(rule, "byMonthDay"), list(rule, "byMonth")];
  const named =
    days.length + monthDays.length === 0 ||
    (days.length + monthDays.length === 1 &&
      (days[0] ? none(days[0].nthOfPeriod) && String(days[0].day).toLowerCase() === WEEKDAYS[from.weekday] : Number(monthDays[0]) === from.day));
  const month =
    !["monthly", "yearly"].includes(rule.frequency as string) ||
    months.length === 0 ||
    from.month % 12 === to.month % 12 ||
    (rule.frequency === "yearly" && months.length === 1 && Number(months[0]) === (from.month % 12) + 1);
  return named && month && list(rule, "bySetPosition").length === 0;
}

/** A rule that goes along, for a start on another day. */
function withDay(rule: Values, from: Parts, to: Parts): Values {
  const out = { ...rule };
  const [day] = list(rule, "byDay") as Values[];
  const [month] = list(rule, "byMonth");
  if (day) out.byDay = [{ ...day, day: from.weekday === to.weekday ? day.day : WEEKDAYS[to.weekday] }];
  if (list(rule, "byMonthDay").length > 0) out.byMonthDay = [to.day];
  if (month !== undefined && rule.frequency === "yearly" && from.month % 12 !== to.month % 12) {
    const named = (to.month % 12) + 1;
    out.byMonth = [typeof month === "string" ? String(named) : named];
  }
  return out;
}

const KNOWN = new Set(["@type", "frequency", "interval", "count", "until", "byDay", "byMonthDay", "byMonth", "bySetPosition", "firstDayOfWeek"]);

/** Whether the instances of a rule are found here. */
const known = (rule: Values): boolean =>
  ["daily", "weekly", "monthly", "yearly"].includes(rule.frequency as string) &&
  Object.entries(rule).every(
    ([name, value]) => none(value) || KNOWN.has(name) || (name === "skip" && value === "omit") || (name === "rscale" && String(value).toLowerCase() === "gregorian"),
  );

/** The instances a rule gives from `start` to `last`; without one the start alone. `undefined` for a rule not followed. */
function occurrences(rule: Values | undefined, start: number, last: number): Set<number> | undefined {
  const out = new Set([start]);
  if (!rule) return out;
  if (!known(rule)) return undefined;
  const [first, time] = [dayOf(start), clock(start)];
  const begin = parts(first);
  const interval = Number(rule.interval ?? 1);
  const until = typeof rule.until === "string" ? Math.min(read(rule.until), last) : last;
  if (Number.isNaN(until) || !(interval > 0)) return undefined;
  const count = typeof rule.count === "number" ? rule.count : Number.POSITIVE_INFINITY;
  const months = list(rule, "byMonth").map(Number);
  const monthDays = list(rule, "byMonthDay").map(Number);
  const positions = list(rule, "bySetPosition").map(Number);
  const days = (list(rule, "byDay") as Values[]).map((one) => ({ weekday: WEEKDAYS.indexOf(String(one.day).toLowerCase()), nth: Number(one.nthOfPeriod ?? 0) }));
  const weekBegins = Math.max(0, WEEKDAYS.indexOf(String(rule.firstDayOfWeek ?? "mo").toLowerCase()));
  const nothing = monthDays.length + days.length === 0;

  const inMonth = (at: Parts): boolean => months.length === 0 || months.includes((at.month % 12) + 1);
  const onMonthDay = (at: Parts): boolean => monthDays.length === 0 || monthDays.some((day) => (day > 0 ? day : at.length + 1 + day) === at.day);
  const onWeekday = (at: Parts): boolean => days.length === 0 || days.some(({ weekday }) => weekday === at.weekday);
  /** With "the first" or "the last" of so many days, of which this is the `index`th. */
  const nthOf = (at: Parts, index: number, length: number): boolean =>
    days.length === 0 ||
    days.some(({ weekday, nth }) => weekday === at.weekday && (nth === 0 || nth === (nth > 0 ? Math.floor(index / 7) + 1 : -Math.floor((length - 1 - index) / 7) - 1)));
  const span = (from: number, length: number): number[] => Array.from({ length }, (_, index) => from + index);

  /** The first day of a period, and the days in it the rule means. */
  const period = (n: number): [number, number[]] => {
    const by = n * interval;
    if (rule.frequency === "daily") {
      const at = parts(first + by);
      return [first + by, inMonth(at) && onMonthDay(at) && onWeekday(at) ? [first + by] : []];
    }
    if (rule.frequency === "weekly") {
      const from = first - ((7 + begin.weekday - weekBegins) % 7) + by * 7;
      return [from, span(from, 7).filter((day) => inMonth(parts(day)) && (days.length === 0 ? parts(day).weekday === begin.weekday : onWeekday(parts(day))))];
    }
    if (rule.frequency === "monthly") {
      const from = dated(begin.month + by, 1) ?? 0;
      const wanted = span(from, parts(from).length).filter((day) => {
        const at = parts(day);
        return inMonth(at) && (nothing ? at.day === begin.day : onMonthDay(at) && nthOf(at, at.day - 1, at.length));
      });
      return [from, wanted];
    }
    const year = Math.floor(begin.month / 12) + by;
    const from = dated(year * 12, 1) ?? 0;
    const length = (dated((year + 1) * 12, 1) ?? 0) - from;
    const wanted = span(from, length).filter((day, index) => {
      const at = parts(day);
      if (nothing) return at.day === begin.day && (months.length === 0 ? at.month % 12 === begin.month % 12 : inMonth(at));
      return inMonth(at) && onMonthDay(at) && (months.length === 0 ? nthOf(at, index, length) : nthOf(at, at.day - 1, at.length));
    });
    return [from, wanted];
  };

  for (let n = 0; n < MOST && out.size < count; n++) {
    const [from, found] = period(n);
    if (from * DAY > until) break;
    const chosen = positions.length === 0 ? found : found.filter((_, index) => positions.includes(index + 1) || positions.includes(index - found.length));
    for (const day of chosen) {
      const at = day * DAY + time;
      if (at > start && at <= until && out.size < count) out.add(at);
    }
  }
  return out;
}

/** So many days a rule that stays is followed for its last instance. */
const FOLLOWED = 20_000;

/**
 * When a series ends once its start is at `to`. A rule that goes along keeps as many instances as it had – where not every
 * month has the day, the last one stays in its month –; of one that stays, the last instance stays the last. `rule` is the
 * one with its new day.
 */
function newUntil(old: Values, rule: Values, along: boolean, from: number, to: number): number | undefined {
  const until = typeof old.until === "string" ? read(old.until) : Number.NaN;
  if (Number.isNaN(until) || from === to) return undefined;
  const any = (...names: string[]): boolean => names.some((name) => list(old, name).length > 0);
  if (!["daily", "weekly", "monthly", "yearly"].includes(old.frequency as string)) return along ? until + to - from : undefined;
  const stays = !along || any("byWeekNo", "byYearDay");
  const by = stays ? 0 : dayOf(to) - dayOf(from);
  const shifted = until + by * DAY;
  if (any("byHour", "byMinute", "bySecond")) return shifted;
  /** The last day an instance at that time of day may be on. */
  const lastDay = (end: number, start: number): number => dayOf(end) - (clock(end) < clock(start) ? 1 : 0);
  const last = lastDay(until, from);
  if (!stays && ["monthly", "yearly"].includes(old.frequency as string) && !any("byDay")) {
    const months = parts(dayOf(to)).month - parts(dayOf(from)).month;
    const end = inMonth(lastMonth(old, from, last) + months, parts(dayOf(to)).day) * DAY + clock(to);
    const was = parts(dayOf(until));
    const kept = inMonth(was.month + months, was.day) * DAY + clock(until);
    const told = (at: number): number => lastMonth(rule, to, lastDay(at, to));
    // Until its last instance, it stays so.
    const exact = was.day === parts(dayOf(from)).day && clock(until) === clock(from);
    return !exact && told(kept) === told(end) ? kept : end;
  }
  if (stays && dayOf(from) !== dayOf(to) && last - dayOf(from) <= FOLLOWED) {
    // From another day on, a rule for every other week may mean the other weeks.
    const { until: _, ...endless } = old;
    const newest = (start: number, end: number): number | undefined => {
      const all = occurrences(endless, start, Math.max(start, end));
      return all && [...all].reduce((one, other) => Math.max(one, other));
    };
    const was = newest(from, until);
    if (was !== undefined) {
      const end = Math.max(dayOf(was) * DAY + clock(to), to);
      return newest(to, until) === newest(to, end) ? until : end;
    }
  }
  return lastDay(shifted, to) === last + by ? shifted : (last + by) * DAY + clock(to);
}

/** A day of a month, or its last one if it has fewer. */
function inMonth(month: number, day: number): number {
  const first = dated(month, 1) ?? 0;
  return first + Math.min(day, parts(first).length) - 1;
}

/** The month of the last instance up to a day, of a rule for the start's day every so many months or years. */
function lastMonth(rule: Values, start: number, last: number): number {
  const begin = parts(dayOf(start));
  const interval = Math.max(1, typeof rule.interval === "number" ? rule.interval : 1);
  const yearly = rule.frequency === "yearly";
  const months = list(rule, "byMonth").map(Number);
  const gives = (month: number): boolean => {
    const turn = yearly ? Math.floor(month / 12) - Math.floor(begin.month / 12) : month - begin.month;
    // Every year on "the 6th" is every month.
    const each = !yearly || list(rule, "byMonthDay").length > 0;
    const meant = months.length > 0 ? months.includes((month % 12) + 1) : each || month % 12 === begin.month % 12;
    return turn % interval === 0 && meant && dated(month, begin.day) !== undefined;
  };
  const end = parts(last);
  let month = end.month - (end.day < begin.day ? 1 : 0);
  while (month > begin.month && !gives(month)) month--;
  return Math.max(month, begin.month);
}

/** Whether a property of an override says how far the instance is – its own, or a participant's. */
const isProgress = (path: string): boolean => ["progress", "progressUpdated", "percentComplete"].includes(path.split("/").at(-1) ?? "");

/** What repeats, repeats from its start; a task may have only a due time. */
const firstOf = (series: Series): string | null | undefined => series.start ?? series.due;

/** The moment of a local time in the series' zone; in the browser's where it has none, or one not known. */
function moment(series: Series, time: string): number {
  try {
    return instant(time, series.timeZone).getTime();
  } catch {
    return instant(time, null).getTime();
  }
}

/**
 * What becomes of a series and its single changes once `before` became `after`.
 *
 * A rule that names no day but the start's goes along with the start, and each single change with its instance. One that
 * names several days, or a position among them, stays: its instances keep their days and take the new time of day. What
 * then belongs to no instance is lost – kept, it would be one more date. A series that repeats otherwise, or not at all,
 * has other instances. Where the rule says until when, the series does not end sooner or later by it.
 */
export function following(before: Series, after: Series, now = new Date()): Following {
  const overrides = (before.recurrenceOverrides ?? {}) as Record<string, Values>;
  const entries = Object.entries(overrides);
  const lost = (rule?: Values): Following => ({
    patch: { ...(rule ? { recurrenceRule: rule } : {}), ...(entries.length > 0 ? { recurrenceOverrides: null } : {}) },
    changes: entries.length,
    ticks: 0,
  });
  const [old, given] = [before.recurrenceRule ?? undefined, after.recurrenceRule ?? undefined] as [Values | undefined, Values | undefined];
  const [was, is] = [firstOf(before), firstOf(after)];
  if (old?.frequency !== given?.frequency || !is) return lost();
  const [from, to] = [read(was ?? ""), read(is)];
  if (Number.isNaN(from) || Number.isNaN(to)) return { patch: {}, changes: 0, ticks: 0 };
  const same = JSON.stringify(old) === JSON.stringify(given);
  const zones = before.timeZone && after.timeZone && before.timeZone !== after.timeZone ? [before.timeZone, after.timeZone] : undefined;
  if (from === to && !zones && same) return { patch: {}, changes: 0, ticks: 0 };

  const [begins, begin] = [parts(dayOf(from)), parts(dayOf(to))];
  const along = !old || goesAlong(old, begins, begin);
  // A rule somebody just wrote says itself which day it means, and when it ends.
  const named = old && same ? (along ? withDay(old, begins, begin) : old) : undefined;
  const until = old && named && newUntil(old, named, along, from, to);
  const moved = named && until !== undefined ? { ...named, until: write(until) } : named;
  const rule = moved && JSON.stringify(moved) !== JSON.stringify(old) ? moved : undefined;
  const result: Following = { patch: rule ? { recurrenceRule: rule } : {}, changes: 0, ticks: 0 };
  if (entries.length === 0) return result;

  const byMonth = ["monthly", "yearly"].includes(old?.frequency as string) && list(old ?? {}, "byDay").length === 0;
  /** Where an instance of the rule goes. */
  const instance = (at: number): number | undefined => {
    let day: number | undefined = dayOf(at);
    if (along) day = byMonth ? dated(parts(day).month + begin.month - begins.month, begin.day) : day + dayOf(to) - dayOf(from);
    return day === undefined ? undefined : day * DAY + clock(to);
  };
  /** Where a date that was added goes. */
  const added = (at: number): number => (along ? at + to - from : dayOf(at) * DAY + ((clock(at) + clock(to) - clock(from) + DAY) % DAY));
  const times = entries.map(([key]) => read(key)).filter((at) => !Number.isNaN(at));
  const instances = occurrences(old, from, Math.max(from, ...times));
  const next = occurrences(rule ?? given, to, Math.max(to, ...times.map((at) => instance(at) ?? to)));
  if (!instances || !next) return lost(rule);

  const name = before.start ? "start" : "due";
  const out: Record<string, Values> = {};
  // The rule's instances first: a date that was added does not take the place of one.
  for (const own of [true, false]) {
    for (const [key, patch] of entries) {
      const at = read(key);
      if (Number.isNaN(at)) {
        out[key] = patch;
        continue;
      }
      if (instances.has(at) !== own) continue;
      const there = own ? instance(at) : added(at);
      if (there === undefined || (own && !next.has(there)) || write(there) in out) {
        // A removed one whose instance is gone is as gone as before.
        if (patch.excluded !== true) result.changes++;
        continue;
      }
      const id = write(there);
      const mine = { ...patch };
      for (const time of ["start", "due"]) {
        const value = mine[time];
        if (time === "start" && value === key) mine[time] = id;
        else if (typeof value === "string" && zones && !("timeZone" in patch)) mine[time] = localIn(instant(value, zones[0]), zones[1] ?? "UTC");
      }
      const ownTime = name in patch && patch[name] !== key;
      // Done is what had come, not what comes again.
      if (!ownTime && moment(before, key) <= now.getTime() && moment(after, id) > now.getTime()) {
        const ticked = Object.keys(mine).filter(isProgress);
        for (const path of ticked) delete mine[path];
        if (ticked.length > 0) {
          result.ticks++;
          if (own && Object.keys(mine).length === 0) continue;
        }
      }
      out[id] = mine;
    }
  }
  const kept = Object.keys(out).length === entries.length && entries.every(([key, patch]) => JSON.stringify(out[key]) === JSON.stringify(patch));
  if (!kept) result.patch.recurrenceOverrides = Object.keys(out).length > 0 ? out : null;
  return result;
}
