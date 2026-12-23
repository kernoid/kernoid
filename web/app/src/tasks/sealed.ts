// SPDX-License-Identifier: AGPL-3.0-or-later
// The tasks of encrypted lists (KPR 0004, 17): entries only this page can read, once the account's key is unlocked here.
// What the server does for others – telling instances, what is below what, changing a part – is done on what was read
// last; a change reads the entry anew first and is refused if another device was faster, then tried again.

import type { Task } from "@kernoid/sdk";

import { changeSealed, putSealed, removeSealed, sealedEntries, sealedSize } from "../e2e/sealed.js";
import { type Jmap, TASKS } from "../jmap.js";
import { type Entry, type List, isDone, lastDone, parentOf, repeats } from "./model.js";
import { instanceOf, nextInstance, recurrenceOf, withInstance } from "./repeat.js";

interface Held {
  accountId: string;
  list: string;
  task: Task;
}

/** What was read last: the id of an entry → its task. In memory only, like the key. */
const held = new Map<string, Held>();
/** The lists whose tasks cannot be read here. */
const locked = new Set<string>();

const base = (id: string): string => id.split("_")[0] ?? id;
const stamp = (): string => new Date().toISOString().replace(/\.\d+Z$/, "Z");

function hold(id: string, accountId: string, list: string, value: object): Task {
  const task = { ...value, id, taskListIds: { [list]: true } } as unknown as Task;
  held.set(id, { accountId, list, task });
  return task;
}

/** Whether an id is that of a task – or of an instance – of an encrypted list. */
export const isSealed = (id: string): boolean => held.has(base(id));

/** Whether the tasks of an encrypted list could not be read: the key is locked here, or nobody gave it. */
export const isLocked = (list: Pick<List, "id">): boolean => locked.has(list.id);

/** Reads the encrypted lists; what is still to do in them. */
export async function openSealed(jmap: Jmap, lists: List[], now: Date): Promise<Entry[]> {
  const read = await Promise.all(
    lists.map(async (list) => ({ list, ...(await sealedEntries<Omit<Task, "id" | "taskListIds">>(jmap, TASKS, list.accountId, list.id)) })),
  );
  held.clear();
  locked.clear();
  const out: Entry[] = [];
  for (const { list, locked: shut, entries } of read) {
    if (shut) locked.add(list.id);
    for (const { id, value } of entries) {
      const task = hold(id, list.accountId, list.id, value);
      const entry = { ...task, accountId: list.accountId };
      const shown = repeats(task) ? nextInstance(entry, now) : isDone(task) ? undefined : entry;
      if (shown) out.push(shown);
    }
  }
  return out;
}

/** What is done in an encrypted list, the newest first, as read last. */
export function doneSealed(list: List, limit: number): { entries: Entry[]; total: number } {
  const all = [...held.values()].filter((one) => one.list === list.id);
  const done = all.flatMap(({ accountId, task }): Entry[] => {
    const last = repeats(task) ? lastDone(task) : undefined;
    if (last) return [{ ...instanceOf(task, last), accountId, series: task }];
    return isDone(task) ? [{ ...task, accountId }] : [];
  });
  done.sort((a, b) => (b.updated ?? "").localeCompare(a.updated ?? ""));
  return { entries: done.slice(0, limit), total: done.length };
}

/** The tasks right below one of an encrypted list; `undefined` if no such list has it. */
export function belowSealed(accountId: string, uid: string): Entry[] | undefined {
  const all = [...held.values()].filter((one) => one.accountId === accountId);
  const list = all.find((one) => one.task.uid === uid)?.list;
  if (list === undefined) return undefined;
  return all.filter((one) => one.list === list && parentOf(one.task) === uid).map((one) => ({ ...one.task, accountId }));
}

export async function createSealed(jmap: Jmap, list: List, task: Record<string, unknown>): Promise<string> {
  const at = stamp();
  const value = { "@type": "Task", uid: crypto.randomUUID(), created: at, updated: at, ...task };
  const id = await putSealed(jmap, TASKS, list.accountId, list.id, undefined, value);
  hold(id, list.accountId, list.id, value);
  return id;
}

/** Changes a task, or by the id of an instance that instance: `null` takes a property away. */
export async function updateSealed(jmap: Jmap, id: string, patch: Record<string, unknown>): Promise<void> {
  await change(jmap, id, (task) => {
    const recurrenceId = recurrenceOf(id);
    if (recurrenceId) return withInstance(task, recurrenceId, patch);
    return Object.fromEntries(Object.entries({ ...task, ...patch }).filter(([, value]) => value !== null)) as unknown as Task;
  });
}

/** Destroys a task; of one that repeats, by the id of an instance, that one. */
export async function destroySealed(jmap: Jmap, id: string): Promise<void> {
  const recurrenceId = recurrenceOf(id);
  if (recurrenceId) return change(jmap, id, (task) => withInstance(task, recurrenceId, undefined));
  const one = held.get(id);
  if (!one) return;
  await removeSealed(jmap, TASKS, one.accountId, one.list, id);
  held.delete(id);
}

async function change(jmap: Jmap, id: string, how: (task: Task) => Task): Promise<void> {
  const one = held.get(base(id));
  if (!one) return;
  const { accountId, list } = one;
  const value = await changeSealed<Task>(jmap, TASKS, accountId, list, base(id), (task) => {
    // The id and the list are the server's to say, and not part of the entry.
    const { id: _id, taskListIds: _lists, ...rest } = how(task);
    return { ...rest, updated: stamp() } as Task;
  });
  hold(base(id), accountId, list, value);
}

/** How many tasks an encrypted list has; also of one that cannot be read here. */
export const countSealed = (jmap: Jmap, list: List): Promise<number> => sealedSize(jmap, TASKS, list.accountId, list.id);
