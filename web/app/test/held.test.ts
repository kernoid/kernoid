// SPDX-License-Identifier: AGPL-3.0-or-later
// What a hold keeps (KPR 0020, 5.2): the rest goes, it stays where it was, and the person is told.
import { describe, expect, it } from "vitest";

import { counted } from "../src/i18n.js";
import type { NotDestroyed } from "../src/errors.js";
import { Jmap, type Invocation, type JmapSession } from "../src/jmap.js";
import { type Mailbox, destroyMailbox, emptyMailbox, unsend } from "../src/mail/model.js";
import { removeSealed } from "../src/e2e/sealed.js";

type Answer = Record<string, unknown>;

/** A server that answers each call by its name, and what it was asked. */
function server(answers: Record<string, (args: Record<string, any>) => Answer | Answer[]>): { jmap: Jmap; calls: Invocation[] } {
  const calls: Invocation[] = [];
  const jmap = new Jmap({ capabilities: {} } as unknown as JmapSession);
  jmap.request = (_using, asked) => {
    calls.push(...asked);
    return Promise.resolve(new Map(asked.map(([name, args, id]) => [id, [answers[name]?.(args) ?? {}].flat() as Answer[]])));
  };
  return { jmap, calls };
}

const refusal = { type: "forbidden", description: "a hold is in force: this cannot be deleted for good" };
const refuse = (held: string[]) => (args: Record<string, any>) => {
  const kept = ((args.destroy ?? []) as string[]).filter((id) => held.includes(id));
  return { notDestroyed: kept.length ? Object.fromEntries(kept.map((id) => [id, refusal])) : null };
};

describe("under a hold", () => {
  it("emptying a mailbox deletes all but what is kept", async () => {
    const ids = Array.from({ length: 1200 }, (_, index) => `m${index}`);
    const { jmap, calls } = server({
      "Email/query": ({ position, limit }) => ({ ids: ids.slice(position, position + limit) }),
      "Email/get": (args) => ({ list: (args.ids as string[]).map((id) => ({ id, mailboxIds: { trash: true } })) }),
      "Email/set": refuse(["m3", "m1100"]),
    });
    const failure = await emptyMailbox(jmap, "a", "trash").catch((error: unknown) => error as NotDestroyed);
    expect(failure).toMatchObject({ type: "forbidden", ids: ["m3", "m1100"] });
    expect(calls.filter(([name]) => name === "Email/set").flatMap(([, args]) => args.destroy as string[])).toEqual(ids);
  });

  it("a folder that stays has its emails again", async () => {
    const { jmap, calls } = server({ "Email/query": ({ position }) => ({ ids: position ? [] : ["m"] }), "Mailbox/set": refuse(["box"]) });
    const box = (id: string) => ({ id, totalEmails: 1 }) as Mailbox;
    await expect(destroyMailbox(jmap, "a", box("box"), box("trash"))).rejects.toMatchObject({ type: "forbidden" });
    const moves = calls.filter(([name]) => name === "Email/set").map(([, args]) => (args.update as Record<string, unknown>).m);
    expect(moves).toEqual([{ "mailboxIds/box": null, "mailboxIds/trash": true }, { "mailboxIds/trash": null, "mailboxIds/box": true }]);
  });

  it("an email taken back goes to the Trash", async () => {
    const { jmap, calls } = server({ "Mailbox/get": () => ({ list: [{ id: "bin", role: "trash" }] }), "Email/set": refuse(["m"]) });
    await unsend(jmap, { accountId: "a", emailId: "m", submissionId: "s", pending: true });
    expect(calls.at(-1)?.[1].update).toEqual({ m: { mailboxIds: { bin: true } } });
  });

  it("an encrypted entry is not said to be gone", async () => {
    const { jmap } = server({ "SealedItem/set": refuse(["e"]) });
    await expect(removeSealed(jmap, "urn:x", "a", "c", "e")).rejects.toMatchObject({ type: "forbidden", ids: ["e"] });
  });

  it("what moves into another account stays here alone", async () => {
    const { jmap, calls } = server({
      "Task/copy": () => [{ created: { c0: { id: "n0" }, c1: { id: "n1" } } }, { destroyed: ["t0"], notDestroyed: { t1: refusal } }],
    });
    await expect(jmap.moveOver([], "Task", "a", "b", { c0: { id: "t0" }, c1: { id: "t1" } })).rejects.toMatchObject({ ids: ["t1"] });
    expect(calls.at(-1)).toEqual(["Task/set", { accountId: "b", destroy: ["n1"] }, "0"]);
  });
});

it("what was gone already is no failure among several", async () => {
  const { jmap } = server({ "Email/set": () => ({ notDestroyed: { x: { type: "notFound" } } }) });
  await jmap.destroy([], "Email", "a", ["x", "y"]);
  await expect(jmap.destroy([], "Email", "a", ["x"])).rejects.toMatchObject({ type: "notFound" });
});

it("one is told as one", () => {
  expect(counted(1, "1 email", "{count} emails")).toBe("1 email");
  expect(counted(0, "1 email", "{count} emails")).toBe("0 emails");
  expect(counted(2, "one in {name}", "{count} in {name}", { name: "Trash" })).toBe("2 in Trash");
});
