// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it, vi } from "vitest";

const store = vi.hoisted(() => ({ value: {} as Record<string, unknown> }));
vi.mock("../src/e2e/sealed.js", () => ({
  changeSealed: async (...args: unknown[]) => void (store.value = (args[5] as (value: unknown) => Record<string, unknown>)(store.value)),
}));

import { type Calendar, type CalendarEvent, type EventForm, removeInstance, times, update, updateInstance, withChanges } from "../src/calendar/model.js";
import { following } from "../src/calendar/following.js";
import { between, span, timed } from "../src/calendar/series.js";
import file from "../../../kit/client/tests/data/events-and-their-instances.json?raw";
import type { Jmap } from "../src/jmap.js";

interface Known {
  after: string;
  before: string;
  events: { about: string; entry: object; instances: { recurrenceId?: string; title: string; start: string; utcStart?: string; place?: string }[] }[];
  changes: { about: string; entry: object; change: Record<string, unknown>; overrides: object | null; rule?: object; now?: string; lost?: number; ticks?: number }[];
}
// kit/client reads the same file: what one program writes, the other shows.
const known = JSON.parse(file) as Known;
const event = (entry: object, id = "e"): CalendarEvent => ({ ...entry, id, accountId: "a", calendarIds: { c: true } }) as unknown as CalendarEvent;
const shown = (one: CalendarEvent) => between(one, new Date(known.after), new Date(known.before)).sort((a, b) => (a.utcStart ?? "").localeCompare(b.utcStart ?? ""));

describe("the instances of an encrypted calendar's event", () => {
  for (const { about, entry, instances } of known.events)
    it(`are found: ${about}`, () => {
      const found = shown(event(entry));
      expect(found.map((one) => [one.recurrenceId, one.title, one.start])).toEqual(instances.map((one) => [one.recurrenceId, one.title, one.start]));
      instances.forEach((one, index) => {
        if (one.utcStart) expect(found[index]?.utcStart).toBe(one.utcStart.replace("Z", ".000Z"));
        if (one.place) expect(Object.values(found[index]?.locations ?? {})[0]?.name).toBe(one.place);
      });
    });

  it("all day are on their date here, whatever zone they name", () => {
    const day = { start: "2026-11-02T00:00:00", duration: "P1W", showWithoutTime: true, timeZone: "Pacific/Auckland" };
    expect(span(day)).toEqual([new Date(2026, 10, 2), new Date(2026, 10, 9)]);
    expect(times(event(day))).toEqual(["2026-11-02", "2026-11-08"]);
  });

  it("of a rule not understood are the first and those changed", () => {
    const entry = { start: "2026-11-02T00:00:00", showWithoutTime: true, duration: "P1D", recurrenceRule: { frequency: "monthly", byDay: [{ day: "mo" }] }, recurrenceOverrides: { "2026-11-09T00:00:00": { title: "x" } } };
    expect(shown(event(entry)).map((one) => one.start.slice(0, 10))).toEqual(["2026-11-02", "2026-11-09"]);
  });

  it("do not reach outside the event, and a broken entry shows nothing", () => {
    shown(event({ start: "2026-11-02T00:00:00", recurrenceOverrides: { "2026-11-02T00:00:00": { "__proto__/polluted": true } } }));
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(shown(event({ start: "soon", recurrenceRule: { frequency: "daily" } }))).toEqual([]);
    expect(shown(event({ start: "2026-11-02T10:00:00", timeZone: "Nowhere/Land" }))).toHaveLength(1);
  });
});

describe("what single instances have, once their series is changed", () => {
  for (const { about, entry, change, overrides, rule, now, lost, ticks } of known.changes)
    it(about, () => {
      const at = new Date(now ?? 0);
      const after = withChanges(event(entry), change, at);
      expect(after.recurrenceOverrides ?? null).toEqual(overrides);
      if (rule) expect(after.recurrenceRule).toEqual(rule);
      expect(following(entry, { ...entry, ...change }, at)).toMatchObject({ changes: lost ?? 0, ticks: ticks ?? 0 });
    });
});

describe("a series the server keeps", () => {
  it("takes its changed and removed instances along to another time", async () => {
    let sent: { update: Record<string, Record<string, unknown>> } | undefined;
    const jmap = { session: { accounts: { a: { isPersonal: false } } }, set: async (...args: unknown[]) => void (sent = args[3] as typeof sent) } as unknown as Jmap;
    const shown = timed(event({ title: "Water", start: "2026-11-02T00:00:00", duration: "P1D", showWithoutTime: true, recurrenceRule: { frequency: "daily" }, recurrenceOverrides: { "2026-11-04T00:00:00": { excluded: true } } }));
    const form = {
      calendar: { id: "c", accountId: "a" }, title: "Water", allDay: true, start: "2026-11-03", end: "2026-11-03", location: "", meeting: "", description: "", participants: [], repeat: "daily", seen: {}, rule: shown.recurrenceRule,
    } as unknown as EventForm;
    await update(jmap, shown, form, "a@x");
    expect(sent?.update.e).toEqual({
      start: "2026-11-03T00:00:00", duration: "P1D", showWithoutTime: true, timeZone: null, recurrenceOverrides: { "2026-11-05T00:00:00": { excluded: true } },
      participants: null, organizerCalendarAddress: null, calendarIds: { c: true },
    });
    await update(jmap, shown, { ...form, start: "2026-11-02", end: "2026-11-02", repeat: "weekly" }, "a@x");
    expect(sent?.update.e).toMatchObject({ recurrenceRule: { frequency: "weekly" }, recurrenceOverrides: null });
  });
});

describe("an event of an encrypted calendar, saved", () => {
  const calendar = { id: "c", accountId: "a", "kernoid:collectionKey": "key" } as Calendar;
  const lunch = known.events[0]!.entry as Record<string, unknown>;
  const jmap = {} as Jmap;
  const form = (one: CalendarEvent, more: Partial<EventForm> = {}): EventForm => {
    const [start, end] = times(one);
    return {
      calendar, start, end, title: one.title ?? "", allDay: one.showWithoutTime ?? false, location: Object.values(one.locations ?? {})[0]?.name ?? "", meeting: "",
      description: one.description ?? "", participants: [], repeat: (one.recurrenceRule?.frequency ?? "") as EventForm["repeat"], seen: {}, rule: one.recurrenceRule, ...more,
    };
  };
  const whole = () => timed(event(lunch));

  it("keeps everything else, single instances too", async () => {
    store.value = { ...lunch, color: "red" };
    await update(jmap, whole(), form(whole()), "a@x");
    expect(store.value).toEqual({ ...lunch, color: "red" });
    await update(jmap, whole(), form(whole(), { title: "Dinner" }), "a@x");
    expect(store.value).toEqual({ ...lunch, color: "red", title: "Dinner" });
  });

  it("takes its instances along to another time, in its own time zone", async () => {
    store.value = lunch;
    const [start, end] = times(whole()).map((time) => {
      const at = new Date(time);
      at.setHours(at.getHours() + 1);
      const pad = (value: number) => String(value).padStart(2, "0");
      return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}T${pad(at.getHours())}:${pad(at.getMinutes())}`;
    }) as [string, string];
    await update(jmap, whole(), form(whole(), { start, end }), "a@x");
    expect(store.value).toMatchObject({ start: "2026-10-19T13:00:00", timeZone: "Europe/Berlin", duration: "PT1H", recurrenceRule: { count: 6 } });
    expect(Object.keys(store.value.recurrenceOverrides as object)).toEqual(["2026-10-26T13:00:00", "2026-11-02T13:00:00", "2026-11-09T13:00:00"]);
  });

  it("has other instances when it repeats otherwise", async () => {
    store.value = lunch;
    await update(jmap, whole(), form(whole(), { repeat: "daily" }), "a@x");
    expect(store.value.recurrenceRule).toEqual({ "@type": "RecurrenceRule", frequency: "daily" });
    expect(store.value).not.toHaveProperty("recurrenceOverrides");
  });

  it("changes one instance, and keeps what else it says", async () => {
    store.value = lunch;
    const one = shown(whole())[0]!;
    await updateInstance(jmap, whole(), one, form(one, { repeat: "weekly", description: "Bring bread" }), "a@x");
    expect(store.value).toEqual({
      ...lunch,
      recurrenceOverrides: { ...(lunch.recurrenceOverrides as object), "2026-10-26T12:00:00": { title: "Late lunch", start: "2026-10-27T14:00:00", description: "Bring bread" } },
    });
    const garden = shown(event(store.value))[1]!;
    await updateInstance(jmap, whole(), garden, form(garden, { repeat: "weekly", location: "Roof" }), "a@x");
    expect((store.value.recurrenceOverrides as Record<string, object>)["2026-11-09T12:00:00"]).toEqual({ locations: { l1: { "@type": "Location", name: "Roof" } } });
  });

  it("leaves one instance out", async () => {
    store.value = lunch;
    await removeInstance(jmap, whole(), "2026-11-16T12:00:00", calendar);
    expect(shown(event(store.value)).map((one) => one.recurrenceId?.slice(0, 10))).toEqual(["2026-10-26", "2026-11-09", "2026-11-23"]);
  });
});
