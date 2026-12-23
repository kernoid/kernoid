// SPDX-License-Identifier: AGPL-3.0-or-later
// Events that emails bring: what is shown of them, what is added to the calendar, and that nobody is told.
import { expect, it } from "vitest";

import { CALENDARS, type Jmap } from "../src/jmap.js";
import { add, added, offered, offers, organized, organizerOf, place, short, whenOf } from "../src/mail/invitation.js";
import type { BodyPart, Email } from "../src/mail/model.js";

const meeting = {
  "@type": "Event",
  uid: "u1",
  method: "request",
  title: "Planning",
  start: "2026-11-02T12:00:00",
  timeZone: "Europe/Berlin",
  duration: "PT1H",
  organizerCalendarAddress: "mailto:Eve@Elsewhere.example",
  participants: {
    eve: { calendarAddress: "mailto:eve@elsewhere.example", name: "Eve", roles: { owner: true } },
    alice: { calendarAddress: "MAILTO:Alice@x.example", roles: { attendee: true }, participationStatus: "accepted" },
    bob: { calendarAddress: "mailto:bob@x.example", roles: { attendee: true }, participationStatus: "accepted" },
  },
  alerts: { a: { trigger: { offset: "-PT5M" } } },
};
const own = ["alice@x.example", "al@x.example"];

const part = (more: Partial<BodyPart> = {}): BodyPart => ({ partId: "2", blobId: "b1", type: "text/calendar", name: null, size: 100, ...more });

/** A server that has `parsed` in the blobs, and the events of `known`. */
function server(parsed: Record<string, unknown[]>, known: string[] = [], calendars: object[] = []) {
  const calls: [string, Record<string, unknown>][] = [];
  const sets: { change: unknown; extra: unknown }[] = [];
  const jmap = {
    session: { accounts: { a: { isPersonal: true, accountCapabilities: { [CALENDARS]: {} } } }, primaryAccounts: { [CALENDARS]: "a" } },
    account: () => "a",
    copyBlobs: async (from: string, _to: string, ids: string[]) => Object.fromEntries(ids.map((id) => [id, `${from}:${id}`])),
    call: async (_using: string[], name: string, args: Record<string, unknown>) => {
      calls.push([name, args]);
      if (name === "CalendarEvent/parse") return { parsed: Object.fromEntries(Object.entries(parsed).filter(([id]) => (args.blobIds as string[]).includes(id))) };
      if (name === "CalendarEvent/query") return { ids: known.includes((args.filter as { uid: string }).uid) ? ["e"] : [] };
      if (name === "ParticipantIdentity/get") return { list: own.map((address) => ({ calendarAddress: `mailto:${address}` })) };
      return { list: calendars };
    },
    set: async (_using: string[], _type: string, _account: string, change: unknown, extra: unknown) => {
      sets.push({ change, extra });
      return {};
    },
  } as unknown as Jmap;
  return { jmap, calls, sets };
}

const email = (attachments: BodyPart[], more: Partial<Email> = {}) => ({ attachments, ...more }) as Email;

it("shows an event once, though the email has it twice", async () => {
  const { jmap } = server({ b1: [meeting], b2: [meeting] });
  const found = await offers(jmap, "a", email([part(), part({ blobId: "b2", type: "application/ics", name: "invite.ics" }), part({ blobId: "b3", type: "image/png" })]));
  expect(found.list).toHaveLength(1);
  expect(found.list[0]).toMatchObject({ uid: "u1", addable: true, cancelled: false });
});

it("offers invitations and published events alone", () => {
  const addable = (more: object) => offered([{ ...meeting, ...more }])[0]?.addable;
  expect([undefined, "request", "PUBLISH"].map((method) => addable({ method }))).toEqual([true, true, true]);
  for (const method of ["cancel", "reply", "counter", "declinecounter", "refresh", "add"]) expect(addable({ method }), method).toBe(false);
  expect(offered([{ ...meeting, status: "cancelled" }])[0]).toMatchObject({ addable: false, cancelled: true });
  // Dates of a series without it cannot be one event of the calendar.
  const pieces = offered(["2026-11-02T12:00:00", "2026-11-09T12:00:00"].map((recurrenceId) => ({ ...meeting, recurrenceId })));
  expect(pieces.map((offer) => offer.addable)).toEqual([false, false]);
});

it("copes with what is broken, too much or too large", async () => {
  expect(offered([{ start: "2026-11-02T12:00:00" }, { uid: "x", start: "soon" }, { uid: "y" } as never])).toEqual([]);
  expect(await offers(server({}).jmap, "a", email([part()]))).toMatchObject({ list: [], problem: "unreadable" });
  const large = server({ b1: [meeting] });
  expect(await offers(large.jmap, "a", email([part({ size: 50_000_000 })]))).toMatchObject({ list: [], problem: "tooLarge" });
  expect(large.calls).toEqual([]);
  const many = Array.from({ length: 25 }, (_, n) => ({ ...meeting, uid: `u${n}` }));
  const found = await offers(server({ b1: many }).jmap, "a", email([part()]));
  expect([found.list.length, found.more]).toEqual([10, 15]);
  expect(whenOf({ ...meeting, duration: "nonsense", timeZone: "Nowhere/None" }, "en-GB")).toContain("2026");
  expect(short("a\n\n".repeat(500)).length).toBeLessThan(202);
});

it("never gives the server the event of an encrypted email", async () => {
  const { jmap, calls } = server({ b1: [meeting] });
  const sealed = { locked: false, signed: true, verified: true, claimed: null };
  expect(await offers(jmap, "a", email([part()], { sealed }))).toEqual({ list: [], more: 0 });
  expect(calls).toEqual([]);
});

it("reads the event of a shared mailbox in the own account", async () => {
  const { jmap, calls } = server({ "shared:b1": [meeting] });
  expect((await offers(jmap, "shared", email([part()]))).list).toHaveLength(1);
  expect(calls[0]?.[1]).toEqual({ accountId: "a", blobIds: ["shared:b1"] });
});

it("adds somebody else's meeting with its organizer, unanswered and without alarms, and tells nobody", async () => {
  const { jmap, sets } = server({});
  const [offer] = offered([{ ...meeting, recurrenceOverrides: { "2026-11-09T12:00:00": { title: "x", "alerts/a": null } } }]);
  if (!offer) throw new Error("no offer");
  await add(jmap, offer, { id: "c", accountId: "a" } as never, own);
  expect(sets).toHaveLength(1);
  expect(sets[0]?.extra).toEqual({ sendSchedulingMessages: false });
  const made = (sets[0]?.change as { create: { e: Record<string, unknown> } }).create.e;
  expect(made).toMatchObject({ uid: "u1", calendarIds: { c: true }, organizerCalendarAddress: meeting.organizerCalendarAddress });
  expect(made).not.toHaveProperty("method");
  expect(made).not.toHaveProperty("alerts");
  expect(made.participants).toMatchObject({ alice: { participationStatus: "needs-action" }, bob: { participationStatus: "accepted" } });
  expect(made.recurrenceOverrides).toEqual({ "2026-11-09T12:00:00": { title: "x" } });
});

it("makes no meeting of the reader's out of an email that says it is theirs", () => {
  const overrides = { "2026-11-09T12:00:00": { title: "x", participants: {}, "participants/bob/name": "B" } };
  // By any of their addresses, however it is written, and where nobody organizes it.
  for (const organizerCalendarAddress of ["mailto:alice@x.example", " MAILTO: AL@X.example ", "", undefined]) {
    const made = added({ ...meeting, organizerCalendarAddress, recurrenceOverrides: overrides } as never, own);
    expect(made).not.toHaveProperty("organizerCalendarAddress");
    expect(made).not.toHaveProperty("participants");
    expect(made).toMatchObject({ uid: "u1", title: "Planning", recurrenceOverrides: { "2026-11-09T12:00:00": { title: "x" } } });
  }
});

it("takes links to the web and files of the email, no others", () => {
  const links = { a: { href: "https://x.example/" }, b: { href: "data:text/plain,x" }, c: { href: "javascript:alert(1)" }, d: { href: "kernoid:content/1" }, e: {} };
  expect(Object.keys(added({ ...meeting, links } as never, own).links as object)).toEqual(["a", "b"]);
});

it("does not add what is there already", async () => {
  const { jmap, sets } = server({}, ["u1"]);
  const [offer] = offered([meeting]);
  if (!offer) throw new Error("no offer");
  await add(jmap, offer, { id: "c", accountId: "a" } as never, own);
  expect(sets).toEqual([]);
  expect((await place(jmap, ["u1", "u2"])).known).toEqual(new Set(["u1"]));
});

it("offers the own calendars that can take it, the default one first", async () => {
  const mayWriteAll = { mayWriteAll: true };
  const { jmap } = server({}, [], [
    { id: "work", isDefault: false, myRights: mayWriteAll },
    { id: "sealed", isDefault: false, myRights: mayWriteAll, "kernoid:collectionKey": "k" },
    { id: "main", isDefault: true, myRights: mayWriteAll },
    { id: "read", isDefault: false, myRights: { mayWriteAll: false } },
  ]);
  const at = await place(jmap, []);
  expect(at.calendars.map(({ id }) => id)).toEqual(["main", "work"]);
  expect(at.own).toEqual(own);
});

it("shows the organizer's address, whatever name it gives itself", () => {
  expect(organizerOf(meeting)).toBe("Eve <eve@elsewhere.example>");
  expect(organizerOf({ ...meeting, participants: {} })).toBe("eve@elsewhere.example");
});

it("knows when the reader forwards an email about an event they organize", async () => {
  // Bob's answer to Alice's meeting: the calendar says whose it is, not the email.
  const answer = { ...meeting, method: "reply", organizerCalendarAddress: "mailto:alice@x.example" };
  const calendars = [{ id: "c", isDefault: true, myRights: { mayWriteAll: true } }];
  const about = async (known: string[], stored: object) => {
    const { jmap } = server({ b1: [answer] }, known, calendars);
    const call = jmap.call.bind(jmap);
    jmap.call = (async (using: string[], name: string, args: Record<string, unknown>) =>
      name === "CalendarEvent/get" ? { list: [{ ...meeting, ...stored, id: "e", calendarIds: { c: true } }] } : call(using, name, args)) as typeof jmap.call;
    return organized(jmap, "a", email([part()]));
  };
  expect((await about(["u1"], { organizerCalendarAddress: "mailto:al@x.example" }))?.event).toMatchObject({ id: "e", accountId: "a" });
  expect(await about(["u1"], {})).toBeUndefined();
  expect(await about([], { organizerCalendarAddress: "mailto:al@x.example" })).toBeUndefined();
});
