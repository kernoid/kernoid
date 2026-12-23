// SPDX-License-Identifier: AGPL-3.0-or-later
// Tasks over JMAP (KPR 0004, 10 to 21): the task lists of every account one reaches, their tasks, and what the form of a
// task changes in it. A task that repeats is shown by the instance that is next to do; it is ticked off by that one.

import { type CalendarAlert, type Progress, type RecurrenceRule, type Task, type TaskList, progressOf } from "@kernoid/sdk";

import { type Following, type Series, following } from "../calendar/following.js";
import { type Seen, seenChange, seenOf } from "../calendar/seen.js";
import { createSealedCollection } from "../e2e/sealed.js";
import { type Jmap, JmapError, TASKS } from "../jmap.js";
import { belowSealed, countSealed, createSealed, destroySealed, doneSealed, isSealed, openSealed, updateSealed } from "./sealed.js";

export interface List extends TaskList {
  accountId: string;
  /** The name of the account that shares it; `null` for one's own. */
  shared: string | null;
  /** Encrypted (KPR 0004, 17): its tasks are entries only its members read (sealed.ts). */
  "kernoid:collectionKey"?: string | null;
}

/** A task, or an instance of one that repeats – with the task it belongs to. */
export interface Entry extends Task {
  accountId: string;
  series?: Task;
}

const USING = [TASKS];
const OPEN: Progress[] = ["needs-action", "in-process"];
const DONE: Progress[] = ["completed", "failed", "cancelled"];
export const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;

export const encrypted = (list: List): boolean => Boolean(list["kernoid:collectionKey"]);
export const isDone = (task: Pick<Task, "progress" | "participants">): boolean => DONE.includes(progressOf(task));
export const repeats = (task: Task): boolean => Boolean(task.recurrenceRule) || Object.keys(task.recurrenceOverrides ?? {}).length > 0;

/** Whether an account's session has tasks: its own, or a list somebody shares. */
export function hasTasks(jmap: Jmap): boolean {
  return Object.values(jmap.session.accounts).some((account) => account.accountCapabilities[TASKS]);
}

// --------------------------------------------------------------------------------------------------------------- times

const pad = (value: number): string => String(value).padStart(2, "0");

/** A local time (`2026-11-02T09:00:00`) of a date in the browser's zone. */
export function local(date: Date): string {
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** What the clocks of a time zone show at an instant. */
export function localIn(date: Date, timeZone: string): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  }).formatToParts(date);
  const part = (type: string): string => parts.find((entry) => entry.type === type)?.value ?? "00";
  return `${part("year").padStart(4, "0")}-${part("month")}-${part("day")}T${part("hour")}:${part("minute")}:${part("second")}`;
}

/** The instant of a local time in a time zone; without one, in the browser's. */
export function instant(time: string, timeZone?: string | null): Date {
  if (!timeZone) return new Date(time);
  const wanted = Date.parse(`${time}Z`);
  let at = wanted;
  // The offset at the first guess may be another than at the time itself.
  for (let round = 0; round < 2; round++) at += wanted - Date.parse(`${localIn(new Date(at), timeZone)}Z`);
  return new Date(at);
}

/** Moves a local time by what lies between two others. */
function shifted(time: string, from: string, to: string): string {
  return new Date(Date.parse(`${time}Z`) + Date.parse(`${to}Z`) - Date.parse(`${from}Z`)).toISOString().slice(0, 19);
}

/** When a task is due – for one that repeats without a due date, when it starts. */
export function dueOf(task: Task): string | undefined {
  return task.due ?? (task.baseTaskId || repeats(task) ? task.start : undefined);
}

/** The due time as an instant; of a task without time, the start of that day here. */
export function dueAt(task: Task): Date | undefined {
  const due = dueOf(task);
  if (!due) return undefined;
  return task.showWithoutTime ? new Date(`${due.slice(0, 10)}T00:00:00`) : instant(due, task.timeZone);
}

function startOfDay(date: Date, days = 0): Date {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate() + days);
}

export function overdue(task: Task, now: Date): boolean {
  const due = dueAt(task);
  if (!due || isDone(task)) return false;
  return task.showWithoutTime ? due < startOfDay(now) : due < now;
}

/** Due today, or before. */
export function dueToday(task: Task, now: Date): boolean {
  const due = dueAt(task);
  return due !== undefined && due < startOfDay(now, 1);
}

/** The days between today and a date: 0 today, 1 tomorrow, -1 yesterday. */
export function daysUntil(date: Date, now: Date): number {
  return Math.round((startOfDay(date).getTime() - startOfDay(now).getTime()) / 86_400_000);
}

/** The seconds of a duration such as `-PT15M` or `P1D`; `undefined` if it is none. */
export function seconds(duration: string): number | undefined {
  const match = /^([+-]?)P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(duration);
  if (!match) return undefined;
  const [w, d, h, m, s] = match.slice(2).map((part) => Number(part ?? 0)) as [number, number, number, number, number];
  const total = (((w * 7 + d) * 24 + h) * 60 + m) * 60 + s;
  return match[1] === "-" ? -total : total;
}

// --------------------------------------------------------------------------------------------------------------- lists

/** The task lists of the account and those shared with it: its own first, the default one on top. */
export async function taskLists(jmap: Jmap): Promise<List[]> {
  const out: List[] = [];
  for (const [accountId, account] of Object.entries(jmap.session.accounts)) {
    if (!account.accountCapabilities[TASKS]) continue;
    const { list } = await jmap.call<{ list: TaskList[] }>(USING, "TaskList/get", { accountId });
    out.push(...list.map((entry) => ({ ...entry, accountId, shared: account.isPersonal ? null : account.name })));
  }
  return out.sort(
    (a, b) =>
      Number(a.shared !== null) - Number(b.shared !== null) ||
      Number(b.isDefault) - Number(a.isDefault) ||
      a.sortOrder - b.sortOrder ||
      a.name.localeCompare(b.name),
  );
}

export const listKey = (list: Pick<List, "accountId" | "id">): string => `${list.accountId}/${list.id}`;

export function listOf(lists: List[], entry: Entry): List | undefined {
  return lists.find((list) => list.accountId === entry.accountId && entry.taskListIds[list.id]);
}

export async function createList(jmap: Jmap, name: string, color: string | null): Promise<string> {
  const accountId = jmap.account(TASKS);
  const result = await jmap.set(USING, "TaskList", accountId, { create: { l: { name, color } } });
  return `${accountId}/${(result.created as Record<string, { id: string }>).l?.id ?? ""}`;
}

/** Makes a list whose tasks only its members can read; the account's key has to be unlocked here. */
export async function createEncryptedList(jmap: Jmap, name: string, color: string | null): Promise<string> {
  const accountId = jmap.account(TASKS);
  return `${accountId}/${await createSealedCollection(jmap, TASKS, "TaskList", accountId, name, { color })}`;
}

export async function updateList(jmap: Jmap, list: List, patch: Partial<TaskList>, makeDefault = false): Promise<void> {
  await jmap.set(USING, "TaskList", list.accountId, { update: { [list.id]: patch } }, makeDefault ? { onSuccessSetIsDefault: list.id } : {});
}

/** How many tasks a list has, those done and those below others included. */
export async function countTasks(jmap: Jmap, list: List): Promise<number> {
  if (encrypted(list)) return countSealed(jmap, list);
  const args = { accountId: list.accountId, filter: { inTaskList: list.id }, limit: 0, calculateTotal: true };
  return (await jmap.call<{ total: number }>(USING, "Task/query", args)).total;
}

/** Destroys a list and the tasks in it. */
export async function removeList(jmap: Jmap, list: List): Promise<void> {
  await jmap.set(USING, "TaskList", list.accountId, { destroy: [list.id] }, { onDestroyRemoveTasks: true });
}

/** The levels a list is shared at (KPR 0004, 14). */
export const LEVELS = {
  read: { mayReadItems: true, mayWrite: false, mayUpdatePrivate: true, mayShare: false, mayDelete: false },
  edit: { mayReadItems: true, mayWrite: true, mayUpdatePrivate: true, mayShare: false, mayDelete: false },
  full: { mayReadItems: true, mayWrite: true, mayUpdatePrivate: true, mayShare: true, mayDelete: false },
} as const;

export function level(rights: { mayWrite: boolean; mayShare: boolean }): keyof typeof LEVELS {
  return rights.mayShare ? "full" : rights.mayWrite ? "edit" : "read";
}

// --------------------------------------------------------------------------------------------------------------- tasks

/** Somebody else's task that is private: all one is told is when it is. */
export function withheld(task: Task, list: List | undefined): boolean {
  return Boolean(list?.shared) && task.privacy !== undefined && task.privacy !== "public";
}

export function mayWrite(entry: Entry, list: List | undefined): boolean {
  return Boolean(list?.myRights.mayWrite) && !withheld(entry, list);
}

/** Tasks by their ids, however many. */
async function get(jmap: Jmap, accountId: string, ids: string[]): Promise<Task[]> {
  const out: Task[] = [];
  for (let at = 0; at < ids.length; at += 500) {
    out.push(...(await jmap.call<{ list: Task[] }>(USING, "Task/get", { accountId, ids: ids.slice(at, at + 500) })).list);
  }
  return out;
}

/** The id of an instance ends in its recurrence id without marks (KPR 0004, 13.4). */
export const compact = (recurrenceId: string): string => recurrenceId.replaceAll(/[-:]/g, "");

/** The instance of a series that was done last, by its recurrence id. */
export function lastDone(series: Task): string | undefined {
  return Object.entries(series.recurrenceOverrides ?? {})
    .filter(([, patch]) => patch.excluded !== true && DONE.includes(patch.progress as Progress))
    .map(([key]) => key)
    .sort()
    .at(-1);
}

/**
 * Of each task that repeats, the instance to show: the newest up to today, unless it or a later one is done – what was
 * skipped before it is not asked for again –, otherwise the next to come. A series that has none within a year is over
 * and left out.
 */
async function nextInstances(jmap: Jmap, accountId: string, all: Task[], now: Date): Promise<Entry[]> {
  const core = jmap.session.capabilities?.["urn:ietf:params:jmap:core"] as { maxCallsInRequest?: number } | undefined;
  const perRequest = Math.max(1, Math.floor((core?.maxCallsInRequest ?? 16) / 2));
  const tomorrow = local(startOfDay(now, 1));
  const chosen = new Map<string, Task>();
  for (let at = 0; at < all.length; at += perRequest) {
    const some = all.slice(at, at + perRequest);
    const query = (task: Task, after: string, before: string, isAscending: boolean) => ({
      accountId,
      expandRecurrences: true,
      timeZone: zone,
      filter: { uid: task.uid, inTaskList: Object.keys(task.taskListIds)[0], after, before, progress: OPEN },
      sort: [{ property: "start", isAscending }],
      limit: 1,
    });
    const answers = await jmap.request(
      USING,
      some.flatMap((task, index) => [
        ["Task/query", query(task, local(startOfDay(now, -390)), tomorrow, false), `p${index}`],
        ["Task/query", query(task, tomorrow, local(startOfDay(now, 390)), true), `n${index}`],
      ]),
    );
    some.forEach((task, index) => {
      const first = (call: string): string | undefined => (answers.get(call)?.[0] as { ids: string[] } | undefined)?.ids[0];
      const done = lastDone(task);
      const past = first(`p${index}`);
      const isNew = past && (!done || past.slice(task.id.length + 1) > compact(done));
      const id = isNew ? past : first(`n${index}`);
      if (id) chosen.set(id, task);
    });
  }
  const found = await get(jmap, accountId, [...chosen.keys()]);
  return found.map((task) => {
    const series = chosen.get(task.id);
    return { ...task, accountId, ...(series && task.baseTaskId ? { series } : {}) };
  });
}

/** Everything still to do in the lists. */
export async function openTasks(jmap: Jmap, lists: List[], now = new Date()): Promise<Entry[]> {
  const sealed = lists.filter(encrypted);
  const out = await openSealed(jmap, sealed, now);
  for (const accountId of new Set(lists.filter((list) => !encrypted(list)).map((list) => list.accountId))) {
    const found = await jmap.find<Task>(USING, "Task", accountId, { filter: { progress: OPEN } });
    out.push(...found.filter((task) => !repeats(task)).map((task) => ({ ...task, accountId })));
    out.push(...(await nextInstances(jmap, accountId, found.filter(repeats), now)));
  }
  return out;
}

/** The tasks of a list that are done, the newest first – of one that repeats, the instance done last. */
export async function doneTasks(jmap: Jmap, list: List, limit: number): Promise<{ entries: Entry[]; total: number }> {
  if (encrypted(list)) return doneSealed(list, limit);
  const { accountId } = list;
  const answers = await jmap.request(USING, [
    ["Task/query", { accountId, filter: { inTaskList: list.id, progress: DONE }, sort: [{ property: "updated", isAscending: false }], limit, calculateTotal: true }, "q"],
    ["Task/get", { accountId, "#ids": { resultOf: "q", name: "Task/query", path: "/ids" } }, "g"],
  ]);
  const { ids, total } = answers.get("q")?.[0] as { ids: string[]; total: number };
  const found = new Map((answers.get("g")?.[0] as { list: Task[] }).list.map((task) => [task.id, task]));
  const instances = new Map<string, Task>();
  for (const task of found.values()) {
    const done = repeats(task) ? lastDone(task) : undefined;
    if (done) instances.set(`${task.id}_${compact(done)}`, task);
  }
  const shown = new Map((await get(jmap, accountId, [...instances.keys()])).map((task) => [task.baseTaskId, task]));
  const entries = ids.flatMap((id): Entry[] => {
    const task = found.get(id);
    if (!task) return [];
    const instance = shown.get(id);
    return [instance ? { ...instance, accountId, series: task } : { ...task, accountId }];
  });
  return { entries, total };
}

/** A task by its id, wherever it is – of one that repeats the instance to show. */
export async function findTask(jmap: Jmap, lists: List[], id: string): Promise<Entry | undefined> {
  for (const accountId of new Set(lists.map((list) => list.accountId))) {
    const [task] = await get(jmap, accountId, [id]);
    if (!task) continue;
    if (task.baseTaskId) {
      const [series] = await get(jmap, accountId, [task.baseTaskId]);
      return { ...task, accountId, ...(series ? { series } : {}) };
    }
    if (!repeats(task)) return { ...task, accountId };
    return (await nextInstances(jmap, accountId, [task], new Date()))[0] ?? { ...task, accountId };
  }
  return undefined;
}

/** The task a subtask names as its parent (KPR 0004, 19). */
export function parentOf(task: Task): string | undefined {
  return Object.entries(task.relatedTo ?? {}).find(([, relation]) => relation.relation?.parent)?.[0];
}

/** The tasks right below one, done or not; those that repeat as the series. */
export async function subtasks(jmap: Jmap, accountId: string, uid: string): Promise<Entry[]> {
  const sealed = belowSealed(accountId, uid);
  if (sealed) return sealed;
  const found = await jmap.find<Task>(USING, "Task", accountId, { filter: { relatedTo: { uid, relation: "parent" } } });
  return found.map((task) => ({ ...task, accountId }));
}

/** All tasks below one, on every level. */
export async function allSubtasks(jmap: Jmap, accountId: string, uid: string): Promise<Entry[]> {
  const seen = new Set([uid]);
  const out: Entry[] = [];
  for (let level = [uid]; level.length > 0; ) {
    const below = (await Promise.all(level.map((parent) => subtasks(jmap, accountId, parent)))).flat().filter((task) => !seen.has(task.uid));
    // A subtask may name two parents.
    const once = [...new Map(below.map((task) => [task.id, task])).values()];
    for (const task of once) seen.add(task.uid);
    out.push(...once);
    level = once.map((task) => task.uid);
  }
  return out;
}

/** What is due first comes first, then what matters more, then what is older. */
export function byUrgency(a: Entry, b: Entry): number {
  const due = (task: Entry): number => dueAt(task)?.getTime() ?? Number.POSITIVE_INFINITY;
  const priority = (task: Entry): number => task.priority || 10;
  const [first, second] = [due(a), due(b)];
  return (
    (first === second ? 0 : first - second) ||
    priority(a) - priority(b) ||
    (a.sortOrder ?? 0) - (b.sortOrder ?? 0) ||
    (a.created ?? "").localeCompare(b.created ?? "") ||
    a.id.localeCompare(b.id)
  );
}

/** The tasks in the order they are shown, each subtask below its parent and one step further in. */
export function tree(entries: Entry[]): { entry: Entry; depth: number }[] {
  const sorted = [...entries].sort(byUrgency);
  const key = (accountId: string, uid: string): string => `${accountId}/${uid}`;
  const known = new Set(sorted.map((entry) => key(entry.accountId, entry.uid)));
  const below = new Map<string, Entry[]>();
  const roots: Entry[] = [];
  for (const entry of sorted) {
    const parent = parentOf(entry);
    if (parent && known.has(key(entry.accountId, parent))) {
      const at = key(entry.accountId, parent);
      below.set(at, [...(below.get(at) ?? []), entry]);
    } else roots.push(entry);
  }
  const out: { entry: Entry; depth: number }[] = [];
  const placed = new Set<Entry>();
  const place = (entry: Entry, depth: number): void => {
    if (placed.has(entry)) return;
    placed.add(entry);
    out.push({ entry, depth });
    for (const child of below.get(key(entry.accountId, entry.uid)) ?? []) place(child, depth + 1);
  };
  for (const entry of roots) place(entry, 0);
  // Tasks that name each other as parents are below none.
  for (const entry of sorted) place(entry, 0);
  return out;
}

/** Sets how far tasks of one account are. */
export async function setProgress(jmap: Jmap, accountId: string, ids: string[], progress: Progress): Promise<void> {
  for (const id of ids.filter(isSealed)) await updateSealed(jmap, id, { progress });
  const plain = ids.filter((id) => !isSealed(id));
  if (plain.length > 0) await jmap.set(USING, "Task", accountId, { update: Object.fromEntries(plain.map((id) => [id, { progress }])) });
}

/**
 * Completes a task, and with it what is still open below it; the ids of all that were, to take it back. One instance of
 * a task that repeats completes alone: what is below belongs to the whole series.
 */
export async function complete(jmap: Jmap, entry: Entry): Promise<string[]> {
  const below = entry.baseTaskId ? [] : (await allSubtasks(jmap, entry.accountId, entry.uid)).filter((task) => !isDone(task) && !repeats(task));
  const ids = [entry.id, ...below.map((task) => task.id)];
  await setProgress(jmap, entry.accountId, ids, "completed");
  return ids;
}

/** Destroys tasks of one account – or, by the id of an instance, that instance. */
export async function removeTasks(jmap: Jmap, accountId: string, ids: string[]): Promise<void> {
  for (const id of ids.filter(isSealed)) await destroySealed(jmap, id);
  const plain = ids.filter((id) => !isSealed(id));
  if (plain.length > 0) await jmap.set(USING, "Task", accountId, { destroy: plain });
}

/** Moves a whole task, and what is below it, to another list – of another account by copying it there. */
export async function moveTask(jmap: Jmap, entry: Entry, to: List): Promise<void> {
  const id = entry.baseTaskId ?? entry.id;
  const ids = [id, ...(await allSubtasks(jmap, entry.accountId, entry.uid)).map((task) => task.id)];
  const taskListIds = { [to.id]: true };
  if (to.accountId === entry.accountId) {
    await jmap.set(USING, "Task", entry.accountId, { update: Object.fromEntries(ids.map((one) => [one, { taskListIds }])) });
    return;
  }
  // Refused if a single one is: `onSuccessDestroyOriginal` only destroys what was copied.
  const copied = await jmap.call<{ notCreated?: Record<string, { type: string; description?: string }> | null }>(USING, "Task/copy", {
    fromAccountId: entry.accountId,
    accountId: to.accountId,
    create: Object.fromEntries(ids.map((one, index) => [`c${index}`, { id: one, taskListIds }])),
    onSuccessDestroyOriginal: true,
  });
  const failed = Object.values(copied.notCreated ?? {})[0];
  if (failed) throw new JmapError(failed.type, failed.description);
}

// ---------------------------------------------------------------------------------------------------------- the form

export type Repeat = "" | "daily" | "weekly" | "monthly" | "yearly" | "other";

export interface TaskForm {
  title: string;
  description: string;
  /** `YYYY-MM-DD`, or empty. */
  date: string;
  /** `HH:MM` in the browser's zone; empty for a whole day. */
  time: string;
  /** 1 the highest, 9 the lowest, 0 none. */
  priority: number;
  /** An offset to the due time, empty for none, `other` for what another program set. */
  reminder: string;
  reminderEmail: boolean;
  repeat: Repeat;
  interval: number;
  /** `YYYY-MM-DD`, or empty. */
  until: string;
  /** What others see of it in a list one shares. */
  seen: Seen;
}

export const EMPTY: TaskForm = {
  title: "", description: "", date: "", time: "", priority: 0, reminder: "", reminderEmail: false, repeat: "", interval: 1, until: "", seen: "public",
};

/** The reminders on offer: for a time, and for a whole day – at nine in the morning. */
export const REMINDERS: { timed: [string, string][]; day: [string, string][] } = {
  timed: [
    ["PT0S", "When it is due"],
    ["-PT10M", "10 minutes before"],
    ["-PT1H", "1 hour before"],
    ["-P1D", "1 day before"],
  ],
  day: [
    ["PT9H", "On the day at 9:00"],
    ["-PT15H", "The day before at 9:00"],
  ],
};

function reminderOf(task: Task): Pick<TaskForm, "reminder" | "reminderEmail"> {
  const alerts = Object.values(task.alerts ?? {});
  if (task.useDefaultAlerts) return { reminder: "other", reminderEmail: false };
  const [alert] = alerts;
  if (!alert) return { reminder: "", reminderEmail: false };
  const reminderEmail = alert.action === "email";
  const { trigger } = alert;
  if (alerts.length === 1 && "offset" in trigger && (trigger.relativeTo === "end" || task.start === task.due)) {
    const wanted = seconds(trigger.offset);
    const known = REMINDERS[task.showWithoutTime ? "day" : "timed"].find(([offset]) => seconds(offset) === wanted);
    if (known) return { reminder: known[0], reminderEmail };
  }
  return { reminder: "other", reminderEmail };
}

/** Whether a rule says no more than the form can. */
export function simple(rule: RecurrenceRule): boolean {
  const known = ["@type", "frequency", "interval", "until"];
  return (
    ["daily", "weekly", "monthly", "yearly"].includes(rule.frequency) &&
    Object.entries(rule).every(([key, value]) => known.includes(key) || value === null || value === undefined)
  );
}

/** What the form shows of a task – or of an instance, with the rule of its series. */
export function formOf(entry: Entry): TaskForm {
  const due = dueAt(entry);
  const shown = due ? local(due) : "";
  const rule = (entry.series ?? entry).recurrenceRule;
  const repeat: Repeat = rule ? (simple(rule) ? (rule.frequency as Repeat) : "other") : repeats(entry.series ?? entry) ? "other" : "";
  return {
    title: entry.title ?? "",
    description: entry.description ?? "",
    date: shown.slice(0, 10),
    time: due && !entry.showWithoutTime ? shown.slice(11, 16) : "",
    priority: entry.priority ?? 0,
    ...reminderOf(entry),
    repeat,
    interval: rule?.interval ?? 1,
    until: rule?.until?.slice(0, 10) ?? "",
    seen: seenOf(entry.series ?? entry),
  };
}

type Patch = Record<string, unknown>;

/** The start and due of the form, in `keep`'s zone for one instance, otherwise in the browser's. */
function schedule(form: TaskForm, task: Task | undefined, repeating: boolean, single: boolean): Patch {
  if (!form.date) return { due: null, showWithoutTime: null, ...(task?.start ? {} : { timeZone: null }) };
  const day = !form.time;
  const target = single ? (task?.timeZone ?? null) : zone;
  const at = `${form.date}T${form.time || "00:00"}:00`;
  const due = day || !target ? at : localIn(new Date(at), target);
  const patch: Patch = { due };
  // An instance keeps whether it has a time, and its zone: both are its series'.
  if (!single) Object.assign(patch, { showWithoutTime: day, timeZone: day ? null : zone });
  const inTarget = (time: string): string => (day ? `${time.slice(0, 10)}T00:00:00` : single ? time : local(instant(time, task?.timeZone)));
  const before = { start: task?.start && inTarget(task.start), due: task?.due && inTarget(task.due) };
  if (repeating || single) {
    // What repeats, repeats from its start; the time between start and due stays.
    patch.start = before.start && before.due ? shifted(before.start, before.due, due) : due;
    if (!task?.due && task?.start) patch.due = null;
  } else if (before.start) {
    patch.start = before.start > due ? due : before.start;
  }
  return patch;
}

/**
 * What changes in a task when its form goes from `before` to `after`: only what was touched, so that nothing another
 * program wrote is lost. `single` changes one instance of a series. What single tasks of a series have of their own goes
 * along to other dates, as far as it can (`loses`).
 */
export function changes(before: TaskForm, after: TaskForm, task?: Entry, single = false, now?: Date): Patch {
  const patch: Patch = {};
  const differ = (...keys: (keyof TaskForm)[]): boolean => keys.some((key) => before[key] !== after[key]);
  if (differ("title")) patch.title = after.title.trim();
  if (differ("description")) patch.description = after.description.trim() ? after.description : null;
  if (differ("priority")) patch.priority = after.priority;
  if (!single) Object.assign(patch, seenChange(before.seen, after.seen));
  const dates = differ("date", "time");
  const rule = !single && differ("repeat", "interval", "until");
  const repeating = !single && Boolean(after.repeat) && Boolean(after.date);
  // Instances are counted from the start.
  if (dates || (rule && repeating && !task?.start)) Object.assign(patch, schedule(after, task, repeating, single));
  if (rule || (dates && !after.date && before.repeat)) {
    patch.recurrenceRule = repeating
      ? {
          "@type": "RecurrenceRule",
          frequency: after.repeat,
          ...(after.interval > 1 ? { interval: after.interval } : {}),
          ...(after.until ? { until: `${after.until}T${after.time ? "23:59:59" : "00:00:00"}` } : {}),
        }
      : null;
    if (!repeating && task?.start && task.start === task.due) patch.start = null;
  }
  if (!single && task) Object.assign(patch, following(task, { ...task, ...patch } as Series, now).patch);
  if (differ("reminder", "reminderEmail") && after.reminder !== "other") {
    const alert: CalendarAlert = {
      "@type": "Alert",
      trigger: { "@type": "OffsetTrigger", offset: after.reminder, relativeTo: "end" },
      action: after.reminderEmail ? "email" : "display",
    };
    patch.alerts = after.reminder && after.date ? { r1: alert } : null;
    patch.useDefaultAlerts = false;
  } else if (!after.date && before.date && task?.alerts) patch.alerts = null;
  return patch;
}

/** What single tasks of a series lose with these changes: how many were changed, ticked off, removed or added on their own
 * for nothing, and how many are to do again. */
export function loses(task: Task, patch: Patch, now?: Date): Pick<Following, "changes" | "ticks"> {
  return following(task, { ...task, ...patch } as Series, now);
}

/** Makes a task in a list – below another if given; its id. */
export async function createTask(jmap: Jmap, list: List, form: TaskForm, parent?: string): Promise<string> {
  const task = Object.fromEntries(Object.entries(changes(EMPTY, form)).filter(([, value]) => value !== null));
  const relatedTo = parent ? { relatedTo: { [parent]: { "@type": "Relation", relation: { parent: true } } } } : {};
  if (encrypted(list)) return createSealed(jmap, list, { ...task, ...relatedTo });
  const create = { t: { "@type": "Task", ...task, ...relatedTo, taskListIds: { [list.id]: true } } };
  const result = await jmap.set(USING, "Task", list.accountId, { create });
  return (result.created as Record<string, { id: string }>).t?.id ?? "";
}

/** Changes a task, or – by the id of an instance – that instance. */
export async function updateTask(jmap: Jmap, accountId: string, id: string, patch: Patch): Promise<void> {
  if (Object.keys(patch).length === 0) return;
  if (isSealed(id)) await updateSealed(jmap, id, patch);
  else await jmap.set(USING, "Task", accountId, { update: { [id]: patch } });
}
