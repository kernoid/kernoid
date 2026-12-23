// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type Calendar, type CalendarEvent, type EventForm, carried, elsewhere, move, places } from "../src/calendar/model.js";
import { JmapError, type Jmap } from "../src/jmap.js";

const calendar = (accountId: string, id: string, more: Partial<Calendar> = {}): Calendar => ({
  id, accountId, name: id, color: null, isDefault: false, isVisible: true, shared: null, myRights: { mayWriteAll: true, mayRSVP: true, mayAdmin: true }, ...more,
});
const own = calendar("a", "own");
const work = calendar("a", "work");
const team = calendar("b", "team", { shared: "bob@firma.example" });
const vault = calendar("a", "vault", { "kernoid:collectionKey": "key" });
const all = [own, work, team, vault];
const event = (more: Partial<CalendarEvent> = {}): CalendarEvent => ({
  id: "e", accountId: "a", calendarIds: { own: true }, title: "Lunch", start: "2026-11-02T12:00:00", utcStart: "2026-11-02T11:00:00Z", ...more,
});
const form = (to: Calendar, more: Partial<EventForm> = {}): EventForm => ({
  calendar: to, title: "Lunch", allDay: false, start: "2026-11-02T12:00", end: "2026-11-02T13:00", location: "", meeting: "", description: "",
  participants: [], repeat: "", seen: {}, ...more,
});

/** A server that notes what is asked of it, and refuses to destroy in `refuses`. */
function server(refuses?: string): { jmap: Jmap; asked: [string, unknown][] } {
  const asked: [string, unknown][] = [];
  const set = async (_using: string[], _type: string, account: string, change: { create?: unknown }) => {
    asked.push([account, change]);
    if (!change.create && account === refuses) throw new JmapError("forbidden");
    return change.create ? { created: { e: { id: "new" } } } : {};
  };
  return { jmap: { set, session: { accounts: {} } } as unknown as Jmap, asked };
}

describe("an event that goes to another calendar", () => {
  const names = (one: CalendarEvent, from = own) => places(one, from, all).map((to) => to.id);

  it("is offered those that can take it as it is", () => {
    expect(names(event())).toEqual(["own", "work", "team", "vault"]);
    expect(names(event({ participants: { p: {} } }))).toEqual(["own", "work"]);
    expect(names(event({ privacy: "private" }))).toEqual(["own", "work", "vault"]);
    expect(names(event({ recurrenceRule: { frequency: "daily" } }))).toContain("vault");
    expect(names(event({ recurrenceRule: { frequency: "daily", interval: 2, count: 3 }, recurrenceOverrides: { "2026-11-04T12:00:00": { excluded: true } } }))).toContain("vault");
    expect(names(event({ recurrenceRule: { frequency: "weekly", byDay: [{ day: "mo" }] } }))).not.toContain("vault");
    expect(names(event(), vault)).toEqual(["own", "work", "team", "vault"]);
  });

  it("is made anew only where it is stored elsewhere", () => {
    expect([elsewhere(own, own), elsewhere(own, work), elsewhere(own, team), elsewhere(own, vault), elsewhere(vault, own)]).toEqual([false, false, true, true, true]);
  });

  it("keeps what the form does not show", () => {
    const rich = event({ recurrenceRule: { frequency: "weekly", interval: 2 }, recurrenceOverrides: { x: { title: "Late" } }, ...{ keywords: { k: true }, uid: "u" } });
    const value = carried(rich, form(team, { repeat: "weekly", rule: rich.recurrenceRule, title: "Dinner" }), "a@x");
    expect(value).toMatchObject({ uid: "u", keywords: { k: true }, title: "Dinner", recurrenceRule: { frequency: "weekly", interval: 2 }, recurrenceOverrides: { x: { title: "Late" } } });
    for (const key of ["id", "accountId", "calendarIds", "utcStart"]) expect(value).not.toHaveProperty(key);
  });

  it("is made there first, then removed here", async () => {
    const { jmap, asked } = server();
    await move(jmap, event(), own, form(team), "a@x");
    expect(asked.map(([account]) => account)).toEqual(["b", "a"]);
    expect(asked[0]?.[1]).toMatchObject({ create: { e: { calendarIds: { team: true } } } });
    expect(asked[1]?.[1]).toEqual({ destroy: ["e"] });
  });

  it("stays where it was if it cannot be removed there", async () => {
    const { jmap, asked } = server("a");
    await expect(move(jmap, event(), own, form(team), "a@x")).rejects.toThrow("forbidden");
    expect(asked.at(-1)).toEqual(["b", { destroy: ["new"] }]);
  });
});
