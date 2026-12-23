// SPDX-License-Identifier: AGPL-3.0-or-later
// What is attached to events, tasks and contacts (KPR 0004, 20).

import { describe, expect, it, vi } from "vitest";

import { type Calendar, type CalendarEvent, type EventForm, changes, places, times, updateInstance } from "../src/calendar/model.js";
import { type Card, photoOf, withPhoto } from "../src/contacts/model.js";
import { explain, JmapError, problemOf } from "../src/errors.js";
import { Jmap } from "../src/jmap.js";
import { changes as taskChanges, formOf } from "../src/tasks/model.js";
import { brought, followable, sameLinks, showable, upload, withFile } from "../src/ui/attachments.js";

const calendar = (id: string, more: Partial<Calendar> = {}): Calendar => ({
  id, name: id, color: null, isDefault: false, isVisible: true, accountId: "a", shared: null,
  myRights: { mayRSVP: true, mayWriteAll: true, mayAdmin: true }, ...more,
});
const plan = { "@type": "Link", rel: "enclosure", blobId: "a-1", title: "Plan.pdf", contentType: "application/pdf", size: 3 } as const;
const event: CalendarEvent = {
  id: "e", accountId: "a", calendarIds: { c: true }, title: "Talk", start: "2027-01-08T10:00:00", timeZone: "UTC", duration: "PT1H",
  utcStart: "2027-01-08T10:00:00Z", utcEnd: "2027-01-08T11:00:00Z", links: { a1: plan },
};
const [start, end] = times(event);
const form = (links: EventForm["links"]): EventForm => ({
  calendar: calendar("c"), title: "Talk", allDay: false, start, end, location: "", meeting: "", description: "", participants: [], repeat: "", seen: {},
  ...(links ? { links } : {}),
});
const file = { name: "Notes.txt", type: "text/plain", size: 5 };

describe("attachments", () => {
  it("are written only when they changed, and taken away with the last", () => {
    expect(changes(event, form({ a1: { ...plan } }), "")).not.toHaveProperty("links");
    expect(changes(event, form(undefined), "")).not.toHaveProperty("links");
    expect(changes(event, form({}), "").links).toBeNull();
    const more = withFile({ a1: plan }, "u-2", file);
    expect(changes(event, form(more), "").links).toEqual({ a1: plan, a2: { ...plan, blobId: "u-2", title: "Notes.txt", contentType: "text/plain", size: 5 } });
    expect(sameLinks(null, {})).toBe(true);

    const task = { "@type": "Task", id: "t", uid: "u", accountId: "a", taskListIds: { l: true }, title: "T", links: { a1: plan } } as unknown as Parameters<typeof formOf>[0];
    const before = formOf(task);
    expect(taskChanges(before, { ...before, links: { a1: { ...plan } } }, task)).toEqual({});
    expect(taskChanges(before, { ...before, links: {} }, task)).toEqual({ links: null });
  });

  it("of one instance stay with it", async () => {
    const set = vi.fn(async () => ({}));
    const jmap = { set, session: { accounts: { a: { isPersonal: false, accountCapabilities: {} } } } } as unknown as Jmap;
    const id = "2027-01-15T10:00:00";
    const series = { ...event, recurrenceRule: { frequency: "weekly" }, recurrenceOverrides: { [id]: { title: "Other", "links/a9": plan } } };
    const shown = { ...event, recurrenceId: id, baseEventId: "e", recurrenceRule: null };
    await updateInstance(jmap, series, shown, { ...form(withFile({ a1: plan }, "u-3", file)), repeat: "weekly" }, "");
    const [, , , change] = set.mock.calls[0] as unknown as [unknown, unknown, unknown, { update: Record<string, { recurrenceOverrides: Record<string, Record<string, unknown>> }> }];
    const override = change.update.e?.recurrenceOverrides[id] ?? {};
    expect(Object.keys(override.links as object)).toEqual(["a1", "a2"]);
    expect(override).not.toHaveProperty("links/a9");
  });

  it("do not go into an encrypted calendar", () => {
    const from = calendar("c");
    const sealed = calendar("s", { "kernoid:collectionKey": "key" });
    expect(places({ ...event, links: null }, from, [from, sealed])).toHaveLength(2);
    expect(places(event, from, [from, sealed])).toEqual([from]);
    const alone = { ...event, links: null, recurrenceOverrides: { "2027-01-15T10:00:00": { links: { a1: plan } } } };
    expect(places(alone, from, [from, sealed])).toEqual([from]);
  });

  it("are sent to the account the object goes to, each once", async () => {
    const copied = vi.fn(async (_from: string, to: string, ids: string[]) => Object.fromEntries(ids.map((id, n) => [id, `${to}-${n + 1}`])));
    const jmap = { copyBlobs: copied, uploadInPieces: async () => ({ blobId: "fresh", size: 5 }) } as unknown as Jmap;
    await upload(jmap, "b", new File(["12345"], "x"), 5, () => undefined);
    await expect(upload(jmap, "b", new File(["123456"], "x"), 5, () => undefined)).rejects.toMatchObject({ type: "tooLarge" });
    const value = { blobId: "whole", links: { a: plan, b: { href: "https://x.example" }, c: { ...plan, blobId: "fresh" } }, recurrenceOverrides: { x: { links: { a: plan } } } };
    const there = await brought(jmap, value, "a", "b");
    expect(there).toMatchObject({ blobId: "whole", links: { a: { blobId: "b-1" }, c: { blobId: "fresh" } }, recurrenceOverrides: { x: { links: { a: { blobId: "b-1" } } } } });
    expect(copied.mock.calls).toEqual([["a", "b", ["a-1"]]]);
    expect(value.links.a.blobId).toBe("a-1");
    expect(await brought(jmap, value, "b", "b")).toEqual(value);
    expect(copied).toHaveBeenCalledTimes(1);
  });

  it("are not taken along when the server refuses one", async () => {
    const jmap = Object.assign(Object.create(Jmap.prototype) as Jmap, {
      call: async () => ({ copied: { x: "u" }, notCopied: { y: { type: "notFound" } } }),
    });
    await expect(jmap.copyBlobs("a", "b", ["x", "y"])).rejects.toMatchObject({ type: "blobNotFound" });
  });

  it("are links to follow only where that is safe", () => {
    expect(followable({ href: "https://x.example" })).toBe("https://x.example");
    expect(followable({ href: "javascript:alert(1)" })).toBeUndefined();
    expect(followable({ href: "data:text/html,x" })).toBeUndefined();
  });

  it("are shown in place unless scripts may be in them", () => {
    expect(["a.png", "a.pdf", "a.txt"].map((name) => showable(name, ""))).toEqual([true, true, true]);
    expect(showable("a.html", "text/plain") || showable("a", "text/html") || showable("a.svg", "") || showable("a", "image/svg+xml")).toBe(false);
  });

  it("are refused in the person's words", () => {
    const many = new JmapError("invalidProperties", "links: an object has at most 20 attachments");
    expect(explain(many)).toEqual({ text: "At most 20 files can be attached." });
    expect(explain(problemOf(422, JSON.stringify({ detail: "the content contains malware (Eicar)" }))).text).toMatch(/virus scan/);
    expect(explain(new JmapError("overQuota", "…"))).toEqual({ text: "There is no room left for it." });
  });
});

describe("the photo of a contact", () => {
  const card = { media: { p1: { kind: "logo", blobId: "l" }, p2: { kind: "photo", blobId: "a-1" } } } as Pick<Card, "media">;
  it("takes the place of the one before, and leaves the rest", () => {
    expect(photoOf(card)?.blobId).toBe("a-1");
    expect(photoOf({ media: { p: { kind: "photo", uri: "https://x.example/me.png" } } })).toBeUndefined();
    const other = withPhoto(card.media, { blobId: "u-2", mediaType: "image/png" });
    expect(Object.values(other ?? {}).map((medium) => medium.blobId)).toEqual(["l", "u-2"]);
    expect(withPhoto({ p: { kind: "photo", blobId: "x" } }, null)).toBeNull();
  });
});
