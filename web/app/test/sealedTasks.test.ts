// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import type { Entry } from "../src/tasks/model.js";
import { instanceOf, nextInstance, recurrenceOf, recurrences, withInstance } from "../src/tasks/repeat.js";

const series = (more: Partial<Entry> = {}): Entry =>
  ({
    "@type": "Task", id: "s", uid: "u", accountId: "a", title: "Water", taskListIds: { l: true }, showWithoutTime: true,
    start: "2026-11-02T00:00:00", due: "2026-11-02T00:00:00", recurrenceRule: { "@type": "RecurrenceRule", frequency: "daily" }, ...more,
  }) as Entry;
const rule = (frequency: string, more = {}) => ({ recurrenceRule: { "@type": "RecurrenceRule" as const, frequency, ...more } }) as Partial<Entry>;
const now = new Date(2026, 10, 5, 15, 0);
const due = (entry: Entry | undefined) => entry?.due?.slice(0, 10);

describe("a task that repeats in an encrypted list", () => {
  it("repeats by its rule", () => {
    const days = (task: Entry, end: string) => recurrences(task, end).map((id) => id.slice(0, 10));
    expect(days(series(rule("daily", { interval: 2 })), "2026-11-07T00:00:00")).toEqual(["2026-11-02", "2026-11-04", "2026-11-06"]);
    expect(days(series(rule("weekly", { until: "2026-11-16T00:00:00" })), "2027-01-01T00:00:00")).toEqual(["2026-11-02", "2026-11-09", "2026-11-16"]);
    // A month without that day is left out (RFC 8984, 4.3.3: `skip` is `omit`).
    const last = { start: "2026-12-31T00:00:00", due: "2026-12-31T00:00:00" };
    expect(days(series({ ...last, ...rule("monthly") }), "2027-04-01T00:00:00")).toEqual(["2026-12-31", "2027-01-31", "2027-03-31"]);
    expect(days(series({ ...last, start: "2028-02-29T00:00:00", ...rule("yearly") }), "2032-12-31T00:00:00")).toEqual(["2028-02-29", "2032-02-29"]);
    expect(days(series(rule("weekly", { byDay: [{ day: "mo" }] })), "2026-12-01T00:00:00")).toEqual([]);
  });

  it("shows the newest instance up to today, once done the next", () => {
    expect(due(nextInstance(series(), now))).toBe("2026-11-05");
    const done = (day: string) => ({ recurrenceOverrides: { [`${day}T00:00:00`]: { progress: "completed" } } }) as unknown as Partial<Entry>;
    expect(due(nextInstance(series(done("2026-11-05")), now))).toBe("2026-11-06");
    // Done ahead of time: what was skipped before is not asked for again.
    expect(due(nextInstance(series(done("2026-11-06")), now))).toBe("2026-11-07");
    expect(nextInstance(series(rule("daily", { until: "2026-11-03T00:00:00" })), now)?.recurrenceId).toBe("2026-11-03T00:00:00");
    const over = series({ ...rule("daily", { until: "2026-11-03T00:00:00" }), ...done("2026-11-03") });
    expect(nextInstance(over, now)).toBeUndefined();
    // A rule of another program: the series itself.
    const other = series(rule("weekly", { byDay: [{ day: "mo" }] }));
    expect(nextInstance(other, now)).toBe(other);
  });

  it("changes one instance, or leaves it out", () => {
    const id = "2026-11-05T00:00:00";
    const changed = withInstance(series(), id, { title: "Water twice", description: null });
    const one = instanceOf(changed, id);
    expect(one).toMatchObject({ id: "s_20261105T000000", baseTaskId: "s", recurrenceId: id, title: "Water twice", due: id });
    expect(one.recurrenceRule).toBeUndefined();
    expect("description" in one).toBe(false);
    expect(recurrenceOf(one.id)).toBe(id);
    expect(recurrenceOf("s")).toBeUndefined();
    // Done and opened again keeps what else was changed.
    expect(withInstance(changed, id, { progress: "completed" }).recurrenceOverrides?.[id]).toEqual({ title: "Water twice", description: null, progress: "completed" });
    expect(due(nextInstance({ ...withInstance(series(), id, undefined), accountId: "a" }, now))).toBe("2026-11-04");
  });
});
