// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { answer, type CalendarEvent, create, type EventForm, localInput, me, update, withheld } from "../src/calendar/model.js";
import { address } from "../src/calendar/participants.js";
import { LEVELS, formatSize, level, sortNodes } from "../src/files/model.js";
import { type Jmap, JmapError, MAIL } from "../src/jmap.js";
import { formatAddresses, parseAddresses } from "../src/mail/model.js";

describe("addresses", () => {
  it("keep a name with a comma, a semicolon or brackets in one piece", () => {
    const list = [
      { name: "Smith, John", email: "john@example.org" },
      { name: "Sales; Berlin", email: "sales@example.org" },
      { name: "eve@evil.example>, x <y", email: "bob@example.org" },
      { name: null, email: "carol@example.org" },
    ];
    expect(formatAddresses(list)).toBe('"Smith, John" <john@example.org>, "Sales; Berlin" <sales@example.org>, "eve@evil.example>, x <y" <bob@example.org>, carol@example.org');
    expect(parseAddresses(formatAddresses(list))).toEqual(list);
    expect(parseAddresses(formatAddresses([{ name: 'The "Boss", Ann', email: "ann@example.org" }]))).toEqual([{ name: "The Boss, Ann", email: "ann@example.org" }]);
    expect(parseAddresses("; ,")).toEqual([]);
  });

  it("are read and written back", () => {
    const list = parseAddresses('Bob <bob@firma.example>, carol@example.org; "Dave D." <dave@example.org>');
    expect(list).toEqual([
      { name: "Bob", email: "bob@firma.example" },
      { name: null, email: "carol@example.org" },
      { name: "Dave D.", email: "dave@example.org" },
    ]);
    expect(formatAddresses(list)).toBe("Bob <bob@firma.example>, carol@example.org, Dave D. <dave@example.org>");
  });
});

describe("calendar helpers", () => {
  it("find the user among the participants", () => {
    const event = {
      id: "e",
      calendarIds: {},
      start: "2026-11-02T09:00:00",
      accountId: "a",
      participants: { p1: { calendarAddress: "mailto:Bob@Firma.example" }, p2: { calendarAddress: "mailto:carol@example.org" } },
    };
    expect(me(event, ["bob@firma.example"])?.[0]).toBe("p1");
    expect(address({ calendarAddress: "mailto:carol@example.org" })).toBe("carol@example.org");
    expect(localInput(new Date(2026, 10, 2, 9, 5))).toBe("2026-11-02T09:05");
  });
});

describe("events with participants", () => {
  const form = (participants: string[]) =>
    ({ calendar: { id: "c", accountId: "a" }, title: "Plans", allDay: false, start: "2026-11-02T09:00", end: "2026-11-02T10:00",
      location: "", meeting: "", description: "", participants, repeat: "", seen: {} }) as unknown as EventForm;
  const jmap = (capabilities: object, isPersonal = true, refuse = false) => {
    const sent: { change: unknown; extra: unknown }[] = [];
    const fake = {
      session: { accounts: { a: { name: "a", isPersonal, isReadOnly: false, accountCapabilities: capabilities } } },
      call: () => Promise.resolve({ list: [{ participants: { p: { calendarAddress: "mailto:bob@firma.example" }, q: { calendarAddress: "mailto:me@x.example" } } }] }),
      set: (_using: string[], _type: string, _account: string, change: unknown, extra: unknown) => {
        sent.push({ change, extra });
        return refuse ? Promise.reject(new JmapError("noSupportedScheduleMethods")) : Promise.resolve({});
      },
    };
    return { sent, jmap: fake as unknown as Jmap };
  };
  const nobody = /Nobody can be invited/;

  it("are sent out from an account with mail", async () => {
    const { sent, jmap: client } = jmap({ [MAIL]: {} });
    await create(client, form(["bob@firma.example"]), "me@x.example");
    expect(sent[0]?.extra).toEqual({ sendSchedulingMessages: true });
  });

  it("name nobody new without mail, and say why", async () => {
    const { sent, jmap: client } = jmap({});
    await expect(create(client, form(["bob@firma.example"]), "me@x.example")).rejects.toThrow(nobody);
    await expect(update(client, { id: "e" } as CalendarEvent, form(["bob@firma.example", "eve@x.example"]), "me@x.example")).rejects.toThrow(nobody);
    expect(sent).toEqual([]);
    await create(client, form([]), "me@x.example");
    await update(client, { id: "e" } as CalendarEvent, form(["bob@firma.example"]), "me@x.example");
    await answer(client, "a", "e", "p", "accepted");
    expect(sent.map((one) => one.extra)).toEqual(Array(3).fill({ sendSchedulingMessages: false }));
  });

  it("are the server's to refuse in a shared calendar", async () => {
    const { sent, jmap: client } = jmap({}, false, true);
    await expect(create(client, form(["bob@firma.example"]), "me@x.example")).rejects.toThrow(nobody);
    expect(sent[0]?.extra).toEqual({ sendSchedulingMessages: true });
  });
});

describe("private events", () => {
  it("are withheld from those the calendar is shared with, unknown privacy too", () => {
    expect(withheld({ privacy: "private" }, { shared: "bob" })).toBe(true);
    expect(withheld({ privacy: "x-unknown" }, { shared: "bob" })).toBe(true);
    expect(withheld({ privacy: "public" }, { shared: "bob" })).toBe(false);
    expect(withheld({}, { shared: "bob" })).toBe(false);
    expect(withheld({ privacy: "private" }, { shared: null })).toBe(false);
    expect(withheld({ privacy: "private" }, undefined)).toBe(false);
  });
});

describe("file helpers", () => {
  it("show sizes and sort directories first", () => {
    expect(formatSize(0, "en-GB")).toBe("0 B");
    expect(formatSize(1234, "en-GB")).toBe("1.2 kB");
    expect(formatSize(56_700_000, "de-DE")).toBe("56,7 MB");
    expect(formatSize(123_400_000, "en-GB")).toBe("123 MB");
    const node = (type: "Directory" | "File", name: string) => ({ "@type": type, id: name, parentId: null, name, modified: "" });
    const sorted = sortNodes([node("File", "b"), node("Directory", "z"), node("File", "a")], "en-GB");
    expect(sorted.map((entry) => entry.name)).toEqual(["z", "a", "b"]);
  });

  it("name the level of rights", () => {
    expect(level(LEVELS.read)).toBe("read");
    expect(level(LEVELS.edit)).toBe("edit");
    expect(level(LEVELS.full)).toBe("full");
    expect(level({ ...LEVELS.read, mayAddChildren: true })).toBe("edit");
  });
});
