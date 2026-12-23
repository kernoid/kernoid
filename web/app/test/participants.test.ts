// SPDX-License-Identifier: AGPL-3.0-or-later
// Changing an event that others are invited to: their answers, names and roles are not the form's to write.
import { describe, expect, it } from "vitest";

import { type Calendar, type CalendarEvent, type EventForm, update } from "../src/calendar/model.js";
import { type Jmap, MAIL } from "../src/jmap.js";
import { patched } from "../src/patch.js";

const calendar = { id: "c", accountId: "a", name: "c" } as Calendar;
const participants = {
  "alice-x": { calendarAddress: "mailto:Alice@x", name: "Alice", roles: { owner: true, attendee: true }, participationStatus: "accepted" },
  "bob-x": { calendarAddress: "mailto:bob@x", name: "Bob", roles: { attendee: true }, participationStatus: "accepted" },
  "carol-x": { calendarAddress: "mailto:carol@x", name: "Carol", roles: { attendee: true, optional: true }, participationStatus: "declined", delegatedTo: { "mailto:dan@x": true } },
  "eve-x": { calendarAddress: "mailto:eve@x", roles: { attendee: true }, participationStatus: "needs-action" },
};
const meeting = {
  id: "e", accountId: "a", calendarIds: { c: true }, title: "Planning", start: "2026-11-02T12:00:00",
  utcStart: new Date("2026-11-02T12:00").toISOString(), utcEnd: new Date("2026-11-02T13:00").toISOString(),
  organizerCalendarAddress: "mailto:Alice@x", participants,
} as CalendarEvent;
const form = (more: Partial<EventForm> = {}): EventForm => ({
  calendar, title: "Planning", allDay: false, start: "2026-11-02T12:00", end: "2026-11-02T13:00", location: "", meeting: "", description: "",
  participants: ["bob@x", "carol@x", "eve@x"], repeat: "", seen: {}, ...more,
});

/** What is written of a form, and the participants after it. */
async function saved(more: Partial<EventForm>, event = meeting, own = "alice@x", mail = true) {
  let patch: Record<string, unknown> = {};
  const jmap = {
    session: { accounts: { a: { isPersonal: true, accountCapabilities: mail ? { [MAIL]: {} } : {} } } },
    call: async () => ({ list: [event] }),
    set: async (_using: string[], _type: string, _account: string, change: { update: { e: Record<string, unknown> } }) => {
      patch = change.update.e;
      return {};
    },
  } as unknown as Jmap;
  await update(jmap, event, form(more), own);
  return { patch, after: patched(event, patch) };
}

describe("an event with participants", () => {
  it("keeps their answers when something else changes", async () => {
    const { patch, after } = await saved({ title: "Plans" });
    expect(after.participants).toEqual(participants);
    expect(patch).toEqual({ title: "Plans", calendarIds: { c: true } });
  });

  it("asks all anew at another time, but for the organizer", async () => {
    const { after } = await saved({ start: "2026-11-02T11:00" });
    expect(after.participants).toEqual({
      ...participants,
      "bob-x": { ...participants["bob-x"], participationStatus: "needs-action", expectReply: true },
      "carol-x": { ...participants["carol-x"], participationStatus: "needs-action", expectReply: true },
    });
  });

  it("takes in and out only whom the form names", async () => {
    const { after } = await saved({ participants: ["BOB@x", "eve@x", "frank@x", "frank@x"] });
    const { "carol-x": _, ...others } = participants;
    expect(after.participants).toEqual({ ...others, p1: { calendarAddress: "mailto:frank@x", roles: { attendee: true }, participationStatus: "needs-action", expectReply: true } });
    expect(after.organizerCalendarAddress).toBe("mailto:Alice@x");
  });

  it("keeps its organizer, whichever own address comes first now", async () => {
    const { after } = await saved({ participants: ["bob@x", "carol@x", "eve@x", "alice@x"] }, meeting, "a.smith@x");
    expect(after.participants).toEqual(participants);
    expect(after.organizerCalendarAddress).toBe("mailto:Alice@x");
  });

  it("is nobody's meeting any more without them", async () => {
    const { patch } = await saved({ participants: [] });
    expect(patch).toMatchObject({ participants: null, organizerCalendarAddress: null });
  });

  it("becomes a meeting with the first", async () => {
    const { after } = await saved({ participants: ["bob@x"] }, { ...meeting, participants: undefined, organizerCalendarAddress: undefined } as unknown as CalendarEvent);
    expect(after.organizerCalendarAddress).toBe("mailto:alice@x");
    expect(Object.values(after.participants ?? {}).map((one) => [one.calendarAddress, one.participationStatus])).toEqual([["mailto:alice@x", "accepted"], ["mailto:bob@x", "needs-action"]]);
  });

  it("takes nobody new where no invitation can be sent, and goes on with those there", async () => {
    await expect(saved({ participants: ["bob@x", "carol@x", "eve@x", "frank@x"] }, meeting, "alice@x", false)).rejects.toThrow();
    expect((await saved({ title: "Plans" }, meeting, "alice@x", false)).after.title).toBe("Plans");
  });
});
