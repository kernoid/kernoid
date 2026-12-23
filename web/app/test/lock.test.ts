// SPDX-License-Identifier: AGPL-3.0-or-later
// What the window says about encryption when Send is pressed holds, or nothing goes out.
import { describe, expect, it, vi } from "vitest";

const keys = vi.hoisted(() => ({ of: {} as Record<string, string[]> }));
vi.mock("../src/e2e/e2e.svelte.js", () => ({
  OPENPGP: "openpgp",
  base64: () => "",
  e2e: { unlocked: "own" },
  unlockedRing: async () => ({ addresses: () => ["ann@x.example"] }),
  lookup: async (_jmap: unknown, addresses: string[]) => new Map(addresses.map((address) => [address, keys.of[address] ?? []])),
}));

import { type Jmap, MAIL } from "../src/jmap.js";
import { type Draft, NotSealed, send } from "../src/mail/model.js";

const draft: Draft = {
  identity: { id: "i", name: "Ann", email: "ann@x.example", accountId: "a" },
  files: [{ file: new File(["x"], "x.txt") }],
  to: [{ name: null, email: "bob@x.example" }, { name: null, email: "carol@x.example" }],
  cc: [],
  subject: "Plans",
  body: "Text",
};

function server() {
  const asked: string[] = [];
  const jmap = {
    account: (capability: string) => (capability === MAIL ? "a" : ""),
    call: async (_using: string[], method: string) => (asked.push(method), { list: [{ id: "d", role: "drafts" }] }),
    upload: async () => (asked.push("upload"), { blobId: "b", type: "text/plain", size: 1 }),
    request: async (_using: string[], calls: [string, object, string][]) => {
      asked.push(...calls.map(([name]) => name));
      return new Map([["e", [{ created: { draft: { id: "m" } } }]], ["s", [{ created: { send: { id: "s" } } }]]]);
    },
  } as unknown as Jmap;
  return { jmap, asked };
}

describe("an email shown as end-to-end encrypted", () => {
  it("does not leave the page, nor what is attached, when a recipient has no key", async () => {
    keys.of = { "bob@x.example": ["b"] };
    const { jmap, asked } = server();
    await expect(send(jmap, { ...draft, sealed: true })).rejects.toBeInstanceOf(NotSealed);
    expect(asked).toEqual([]);
  });

  it("goes out plain once that is what one wants", async () => {
    keys.of = { "bob@x.example": ["b"] };
    const { jmap, asked } = server();
    expect(await send(jmap, draft)).toMatchObject({ emailId: "m" });
    expect(asked).toEqual(["Mailbox/get", "upload", "Email/set", "EmailSubmission/set"]);
  });
});
