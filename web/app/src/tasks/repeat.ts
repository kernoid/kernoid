// SPDX-License-Identifier: AGPL-3.0-or-later
// The instances of a task that repeats, computed here: those of an encrypted list, which the server cannot tell (KPR
// 0004, 17). What the form can say is understood – every so many days, weeks, months or years, until a day –, a rule of
// another program that says more is not.

import type { RecurrenceRule, Task } from "@kernoid/sdk";

import { type Entry, compact, instant, isDone, lastDone, local, simple } from "./model.js";

const DAY = 86_400_000;
/** So far a series is followed, whatever it says. */
const MOST = 20_000;

/** The local time `n` steps of the rule after `start`; `undefined` where that day does not exist (31 February). */
export function step(start: string, rule: Pick<RecurrenceRule, "frequency" | "interval">, n: number): string | undefined {
  const at = new Date(`${start}Z`);
  const by = n * (rule.interval ?? 1);
  if (rule.frequency === "daily" || rule.frequency === "weekly") {
    at.setTime(at.getTime() + by * DAY * (rule.frequency === "weekly" ? 7 : 1));
  } else {
    const day = at.getUTCDate();
    if (rule.frequency === "monthly") at.setUTCMonth(at.getUTCMonth() + by);
    else at.setUTCFullYear(at.getUTCFullYear() + by);
    if (at.getUTCDate() !== day) return undefined;
  }
  return at.toISOString().slice(0, 19);
}

/** The recurrence ids of a series up to `end`, in order. */
export function recurrences(series: Task, end: string): string[] {
  const { start, recurrenceRule: rule } = series;
  if (!start || !rule || !simple(rule)) return [];
  const last = rule.until && rule.until < end ? rule.until : end;
  const out: string[] = [];
  for (let n = 0; n < MOST; n++) {
    const id = step(start, rule, n);
    if (id === undefined) continue;
    if (id > last) break;
    out.push(id);
  }
  return out;
}

/** One instance: what the series says, at its own time, with what was changed in it. */
export function instanceOf(series: Task, recurrenceId: string): Task {
  const { recurrenceRule: _rule, recurrenceOverrides, progress: _progress, ...rest } = series;
  const moved = Date.parse(`${recurrenceId}Z`) - Date.parse(`${series.start}Z`);
  const due = series.due && new Date(Date.parse(`${series.due}Z`) + moved).toISOString().slice(0, 19);
  const all = { ...rest, start: recurrenceId, ...(due ? { due } : {}), ...recurrenceOverrides?.[recurrenceId] };
  return {
    ...(Object.fromEntries(Object.entries(all).filter(([, value]) => value !== null)) as unknown as Task),
    id: `${series.id}_${compact(recurrenceId)}`,
    baseTaskId: series.id,
    recurrenceId,
  };
}

/** The recurrence id an instance's id ends in. */
export function recurrenceOf(id: string): string | undefined {
  const match = /_(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)$/.exec(id);
  return match ? `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}` : undefined;
}

/**
 * The instance to show, as `openTasks` picks it on the server: the newest up to today unless it or a later one is done,
 * otherwise the next to come within a year. Of a rule not understood, the series itself.
 */
export function nextInstance(series: Entry, now: Date): Entry | undefined {
  if (!series.recurrenceRule || !simple(series.recurrenceRule)) return series;
  const { accountId, series: _none, ...task } = series;
  const day = (days: number): Date => new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
  // A day more, for a series in another zone.
  const open = recurrences(task, local(day(391)))
    .filter((id) => task.recurrenceOverrides?.[id]?.excluded !== true)
    .map((id) => instanceOf(task, id))
    .filter((entry) => !isDone(entry));
  const begins = (entry: Task): Date => instant(entry.start ?? "", entry.showWithoutTime ? null : entry.timeZone);
  const done = lastDone(task);
  const past = open.filter((entry) => begins(entry) < day(1)).at(-1);
  const chosen = past && (!done || (past.recurrenceId ?? "") > done) ? past : open.find((entry) => begins(entry) >= day(1));
  return chosen && { ...chosen, accountId, series: task };
}

/** The series with one instance changed; nothing given leaves that instance out. */
export function withInstance(series: Task, recurrenceId: string, patch: Record<string, unknown> | undefined): Task {
  const before = series.recurrenceOverrides?.[recurrenceId] ?? {};
  const after = patch ? { ...before, ...patch } : { excluded: true };
  return { ...series, recurrenceOverrides: { ...series.recurrenceOverrides, [recurrenceId]: after } };
}

