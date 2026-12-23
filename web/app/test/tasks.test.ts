// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import {
  EMPTY,
  type Entry,
  type List,
  byUrgency,
  changes,
  daysUntil,
  dueAt,
  dueToday,
  formOf,
  instant,
  lastDone,
  level,
  LEVELS,
  localIn,
  loses,
  overdue,
  parentOf,
  seconds,
  tree,
  withheld,
  zone,
} from "../src/tasks/model.js";

const task = (id: string, more: Partial<Entry> = {}): Entry =>
  ({ "@type": "Task", id, uid: `u-${id}`, accountId: "a", title: id, taskListIds: { l: true }, ...more }) as Entry;
const child = (id: string, parent: string, more: Partial<Entry> = {}): Entry =>
  task(id, { relatedTo: { [`u-${parent}`]: { "@type": "Relation", relation: { parent: true } } }, ...more });

describe("times of tasks", () => {
  it("are read in their own zone, over a change of the clocks too", () => {
    expect(instant("2026-07-01T09:00:00", "Europe/Berlin").toISOString()).toBe("2026-07-01T07:00:00.000Z");
    expect(instant("2026-03-29T03:30:00", "Europe/Berlin").toISOString()).toBe("2026-03-29T01:30:00.000Z");
    expect(instant("2026-10-25T04:00:00", "Europe/Berlin").toISOString()).toBe("2026-10-25T03:00:00.000Z");
    expect(localIn(new Date("2026-12-31T23:30:00Z"), "Asia/Tokyo")).toBe("2027-01-01T08:30:00");
  });

  it("make a day overdue when it is over, a time when it is past", () => {
    const now = new Date(2026, 10, 2, 15, 0);
    const day = task("d", { due: "2026-11-02T00:00:00", showWithoutTime: true });
    const time = task("t", { due: "2026-11-02T14:00:00", timeZone: zone });
    expect(overdue(day, now)).toBe(false);
    expect(dueToday(day, now)).toBe(true);
    expect(overdue(time, now)).toBe(true);
    expect(overdue({ ...time, progress: "completed" }, now)).toBe(false);
    expect(overdue(day, new Date(2026, 10, 3, 0, 1))).toBe(true);
    expect(dueToday(task("n"), now)).toBe(false);
    expect(daysUntil(new Date(2026, 10, 3, 1, 0), now)).toBe(1);
  });

  it("have a due time only from the start of what repeats", () => {
    expect(dueAt(task("s", { start: "2026-11-02T09:00:00" }))).toBeUndefined();
    expect(dueAt(task("r", { start: "2026-11-02T09:00:00", recurrenceRule: { "@type": "RecurrenceRule", frequency: "daily" } }))).toBeDefined();
  });

  it("know durations", () => {
    expect(seconds("-PT15M")).toBe(-900);
    expect(seconds("P1DT1H")).toBe(90_000);
    expect(seconds("-P1W")).toBe(-604_800);
    expect(seconds("later")).toBeUndefined();
  });
});

describe("the order of tasks", () => {
  it("is what is due first, then what matters more", () => {
    const list = [
      task("none"),
      task("low", { due: "2026-11-03T00:00:00", showWithoutTime: true, priority: 9 }),
      task("high", { due: "2026-11-03T00:00:00", showWithoutTime: true, priority: 1 }),
      task("first", { due: "2026-11-02T00:00:00", showWithoutTime: true }),
      task("urgent", { priority: 1 }),
    ];
    expect([...list].sort(byUrgency).map((entry) => entry.id)).toEqual(["first", "high", "low", "urgent", "none"]);
  });

  it("puts subtasks below their parents and loses none", () => {
    const list = [child("b", "a"), child("c", "b"), task("a"), child("orphan", "gone"), child("x", "y"), child("y", "x")];
    const rows = tree(list);
    expect(rows.slice(0, 3).map(({ entry, depth }) => [entry.id, depth])).toEqual([["a", 0], ["b", 1], ["c", 2]]);
    expect(rows.map(({ entry }) => entry.id).sort()).toEqual(["a", "b", "c", "orphan", "x", "y"]);
    expect(parentOf(list[0]!)).toBe("u-a");
  });

  it("knows the instance of a series done last", () => {
    const recurrenceOverrides = {
      "2026-11-02T09:00:00": { progress: "completed" },
      "2026-11-04T09:00:00": { title: "moved" },
      "2026-11-03T09:00:00": { progress: "cancelled" },
      "2026-11-05T09:00:00": { excluded: true },
    };
    expect(lastDone(task("s", { recurrenceOverrides }))).toBe("2026-11-03T09:00:00");
  });
});

describe("the form of a task", () => {
  const filled = { ...EMPTY, title: "Water the plants", date: "2026-11-02" };

  it("writes only what was filled in", () => {
    expect(changes(EMPTY, { ...EMPTY, title: " Milk " })).toEqual({ title: "Milk" });
    expect(changes(EMPTY, filled)).toMatchObject({ due: "2026-11-02T00:00:00", showWithoutTime: true, timeZone: null });
    expect(changes(EMPTY, { ...filled, time: "09:30" })).toMatchObject({ due: "2026-11-02T09:30:00", showWithoutTime: false, timeZone: zone });
  });

  it("starts what repeats when it is first due", () => {
    const patch = changes(EMPTY, { ...filled, repeat: "weekly", interval: 2, until: "2026-12-31" });
    expect(patch).toMatchObject({
      start: "2026-11-02T00:00:00",
      recurrenceRule: { frequency: "weekly", interval: 2, until: "2026-12-31T00:00:00" },
    });
  });

  it("reads back what it wrote", () => {
    const form = { ...filled, time: "09:30", priority: 1, reminder: "-PT1H", reminderEmail: true, repeat: "daily" as const, description: "All" };
    const written = Object.fromEntries(Object.entries(changes(EMPTY, form)).filter(([, value]) => value !== null));
    expect(formOf(task("t", written))).toEqual(form);
  });

  it("leaves alone what was not touched", () => {
    const foreign = task("t", {
      due: "2026-11-02T09:30:00",
      timeZone: zone,
      recurrenceRule: { "@type": "RecurrenceRule", frequency: "monthly", byDay: [{ "@type": "NDay", day: "mo", nthOfPeriod: 1 }] },
      alerts: { a: { "@type": "Alert", trigger: { "@type": "OffsetTrigger", offset: "-PT7M", relativeTo: "end" } } },
    });
    const form = formOf(foreign);
    expect(form).toMatchObject({ repeat: "other", reminder: "other" });
    expect(changes(form, { ...form, title: "New" }, foreign)).toEqual({ title: "New" });
  });

  it("moves one instance in the zone of its series, the start along with it", () => {
    const instance = task("s_20261102T090000", {
      baseTaskId: "s",
      start: "2026-11-02T08:00:00",
      due: "2026-11-02T09:00:00",
      timeZone: "Asia/Tokyo",
      series: task("s"),
    });
    const form = formOf(instance);
    const next = new Date(`${form.date}T${form.time}:00`);
    next.setDate(next.getDate() + 1);
    const date = `${next.getFullYear()}-${String(next.getMonth() + 1).padStart(2, "0")}-${String(next.getDate()).padStart(2, "0")}`;
    expect(changes(form, { ...form, date }, instance, true)).toEqual({ due: "2026-11-03T09:00:00", start: "2026-11-03T08:00:00" });
  });

  it("takes the single tasks of a series along to other dates, and ends it with its date", () => {
    const series = task("s", {
      start: "2026-11-02T00:00:00",
      due: "2026-11-02T00:00:00",
      showWithoutTime: true,
      recurrenceRule: { "@type": "RecurrenceRule", frequency: "daily" },
      recurrenceOverrides: { "2026-11-02T00:00:00": { progress: "completed" }, "2026-11-04T00:00:00": { title: "Twice" } },
    });
    const form = formOf(series);
    const later = changes(form, { ...form, date: "2026-11-09" }, series, false, new Date("2026-11-20T12:00:00Z"));
    expect(later).toMatchObject({
      start: "2026-11-09T00:00:00", due: "2026-11-09T00:00:00",
      recurrenceOverrides: { "2026-11-09T00:00:00": { progress: "completed" }, "2026-11-11T00:00:00": { title: "Twice" } },
    });
    expect(later).not.toHaveProperty("recurrenceRule");
    expect(loses(series, later, new Date("2026-11-20T12:00:00Z"))).toMatchObject({ changes: 0, ticks: 0 });
    // Ticked off when it had come, not when it comes again.
    const now = new Date("2026-11-03T12:00:00Z");
    const again = changes(form, { ...form, date: "2026-11-09" }, series, false, now);
    expect(again.recurrenceOverrides).toEqual({ "2026-11-11T00:00:00": { title: "Twice" } });
    expect(loses(series, again, now)).toMatchObject({ changes: 0, ticks: 1 });
    // Every third day leaves the fourth of November out, every week is another series.
    const seldom = changes(form, { ...form, interval: 3 }, series);
    expect(seldom).toEqual({ recurrenceRule: { "@type": "RecurrenceRule", frequency: "daily", interval: 3 }, recurrenceOverrides: { "2026-11-02T00:00:00": { progress: "completed" } } });
    expect(loses(series, seldom).changes).toBe(1);
    expect(loses(series, changes(form, { ...form, repeat: "weekly" }, series)).changes).toBe(2);
    expect(changes(form, { ...form, date: "", repeat: "" }, series)).toMatchObject({
      due: null, start: null, recurrenceRule: null, recurrenceOverrides: null,
    });
    expect(changes(form, { ...form, title: "x" }, series)).toEqual({ title: "x" });
  });

  it("takes a reminder away", () => {
    const form = { ...filled, reminder: "PT9H" };
    expect(changes(form, filled)).toEqual({ alerts: null, useDefaultAlerts: false });
  });
});

describe("shared lists", () => {
  it("have the levels of KPR 0004", () => {
    for (const name of ["read", "edit", "full"] as const) expect(level(LEVELS[name])).toBe(name);
  });

  it("withhold what is private from others only", () => {
    const own = { shared: null } as List;
    const others = { shared: "bob" } as List;
    expect(withheld(task("t", { privacy: "private" }), own)).toBe(false);
    expect(withheld(task("t", { privacy: "private" }), others)).toBe(true);
    expect(withheld(task("t", { privacy: "public" }), others)).toBe(false);
    expect(withheld(task("t"), others)).toBe(false);
  });
});

describe("what others see of a task", () => {
  it("is written only when it changes, and for a series as a whole", () => {
    const before = formOf(task("p"));
    expect(before.seen).toBe("public");
    expect(changes(before, { ...before, seen: "private" })).toEqual({ privacy: "private" });
    expect(changes(before, { ...before, seen: "private" }, task("p"), true)).toEqual({});
    const hidden = formOf(task("p", { privacy: "secret" }));
    expect(hidden.seen).toBe("secret");
    expect(changes(hidden, { ...hidden, seen: "public" })).toEqual({ privacy: null });
    // A value nobody knows is private, and stays as it is unless one chooses.
    const unknown = formOf(task("p", { privacy: "x-odd" }));
    expect(unknown.seen).toBe("private");
    expect(changes(unknown, { ...unknown, title: "new" })).toEqual({ title: "new" });
  });
});
