// SPDX-License-Identifier: AGPL-3.0-or-later
// An email may be in several mailboxes (KPR 0002): what is done in one of them leaves it in the others.
import { describe, expect, it } from "vitest";

import type { Jmap } from "../src/jmap.js";
import { type Mailbox, PAGE, destroy, destroyMailbox, emails, emptyMailbox, moveMany } from "../src/mail/model.js";
import { patched } from "../src/patch.js";

/** A server with emails, by the mailboxes each is in. */
function server(emails: Record<string, string[]>) {
  const of = new Map(Object.entries(emails).map(([id, boxes]) => [id, Object.fromEntries(boxes.map((box) => [box, true]))]));
  const jmap = {
    call: async (_using: string[], method: string, args: { ids?: string[]; filter?: { inMailbox: string }; position?: number }) => {
      if (method === "Email/get") return { list: (args.ids ?? []).filter((id) => of.has(id)).map((id) => ({ id, mailboxIds: of.get(id) })) };
      return { ids: args.position ? [] : [...of].filter(([, boxes]) => boxes[args.filter?.inMailbox ?? ""]).map(([id]) => id) };
    },
    set: async (_using: string[], _type: string, _account: string, { update }: { update: Record<string, object> }) => {
      for (const [id, patch] of Object.entries(update)) of.set(id, patched({ mailboxIds: of.get(id) ?? {} }, patch as Record<string, unknown>).mailboxIds);
    },
    destroy: async (_using: string[], _type: string, _account: string, ids: string[]) => ids.forEach((id) => of.delete(id)),
  } as unknown as Jmap;
  return { jmap, now: () => Object.fromEntries([...of].map(([id, boxes]) => [id, Object.keys(boxes).sort()])) };
}
const box = (id: string) => ({ id, totalEmails: 1 }) as Mailbox;

describe("an email in several mailboxes", () => {
  it("is moved out of the one it was taken from", async () => {
    const { jmap, now } = server({ both: ["inbox", "project"], one: ["inbox"] });
    await moveMany(jmap, "a", ["both", "one"], "inbox", "archive");
    expect(now()).toEqual({ both: ["archive", "project"], one: ["archive"] });
    await moveMany(jmap, "a", ["one"], "archive", "archive");
    expect(now().one).toEqual(["archive"]);
  });

  it("outlives the emptying of one, and being deleted there for good", async () => {
    const { jmap, now } = server({ both: ["project", "trash"], one: ["trash"], other: ["inbox"] });
    await emptyMailbox(jmap, "a", "trash");
    expect(now()).toEqual({ both: ["project"], other: ["inbox"] });
    await destroy(jmap, "a", ["both"], "project");
    expect(now()).toEqual({ other: ["inbox"] });
  });

  it("stays elsewhere when a folder is deleted", async () => {
    const { jmap, now } = server({ both: ["inbox", "old"], one: ["old"] });
    await destroyMailbox(jmap, "a", box("old"), box("trash"));
    expect(now()).toEqual({ both: ["inbox", "trash"], one: ["trash"] });
  });
});

describe("a mailbox with more emails than a page", () => {
  const all = Array.from({ length: 250 }, (_, index) => `m${index}`);
  const paged = (ids: () => string[]) => {
    let asked = 0;
    const request = async (_using: string[], [[, args]]: [[string, { position: number; limit: number }]]) => {
      asked += 1;
      const now = ids();
      const page = now.slice(args.position, args.position + args.limit);
      return new Map([["q", [{ ids: page, total: now.length }]], ["g", [{ list: page.map((id) => ({ id })) }]]]);
    };
    return { jmap: { request, session: {} } as unknown as Jmap, asked: () => asked };
  };

  it("shows them page by page, down to the last", async () => {
    const { jmap, asked } = paged(() => all);
    const first = await emails(jmap, "a", "inbox", "", PAGE);
    expect([first.list.length, first.total, asked()]).toEqual([PAGE, 250, 1]);
    expect((await emails(jmap, "a", "inbox", "", 3 * PAGE)).list.map((one) => one.id)).toEqual(all);
    expect(asked()).toBe(4);
    expect((await emails(jmap, "a", "inbox", "", 9 * PAGE)).list).toHaveLength(250);
    expect(asked()).toBe(7);
  });

  it("shows none twice when one comes in meanwhile", async () => {
    let more = all;
    const { jmap } = paged(() => {
      const now = more;
      more = ["new", ...all];
      return now;
    });
    expect((await emails(jmap, "a", "inbox", "", 2 * PAGE)).list.map((one) => one.id)).toEqual(all.slice(0, 199));
  });
});
