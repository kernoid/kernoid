// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ unlocked: "own" as string | undefined }));
vi.mock("../src/e2e/e2e.svelte.js", () => {
  const ring = {
    decrypt: (data: Uint8Array) => ({ data }),
    importSecret: () => "collection",
    exportSecret: () => "secret",
    encrypt: (data: Uint8Array, keys: string[]) => new TextEncoder().encode(`${new TextDecoder().decode(data)} for ${keys.join()}`),
  };
  return {
    OPENPGP: "openpgp",
    base64: (data: Uint8Array) => btoa(String.fromCharCode(...data)),
    e2e: mocks,
    unlockedRing: async () => (mocks.unlocked ? ring : undefined),
    // Dave has no key.
    lookup: async (_jmap: unknown, [address]: string[]) => new Map([[address, address === "dave@x" ? [] : [`key of ${address}`]]]),
  };
});

import { shareSealed } from "../src/e2e/sealed.js";
import type { Principal } from "../src/files/model.js";
import type { Jmap } from "../src/jmap.js";

const person = (id: string): Principal => ({ id, type: "individual", name: id, email: `${id}@x` });
const group = (members: string[] | null): Principal => ({ id: "g", type: "group", name: "g", email: null, "kernoid:members": members });

/** Alice's collection, of which `members` have the key; notes what is changed, in order. */
function server(members: string[]) {
  const log: unknown[] = [];
  const jmap = {
    account: () => "alice",
    call: async (_using: string[], method: string, args: { ids: string[] }) =>
      method === "Principal/get" ? { list: args.ids.map(person) } : { list: [{ sealed: btoa("wrapped"), members }] },
    set: async (_using: string[], _type: string, _account: string, change: unknown) => void log.push(change),
  } as unknown as Jmap;
  const give = (people: Principal[], id = "c") => shareSealed(jmap, "tasks", "alice", id, people, async () => void log.push("granted"));
  return { log, give };
}

describe("sharing an encrypted collection", () => {
  beforeEach(() => void (mocks.unlocked = "own"));

  it("gives the key to those without it, after access", async () => {
    const { log, give } = server(["alice", "bob"]);
    expect(await give([person("bob"), person("carol")])).toEqual([]);
    expect(log).toEqual(["granted", { update: { c: { "members/carol": btoa("secret for key of carol@x") } } }]);
  });

  it("gives it to the members of a group, and says who waits", async () => {
    const { log, give } = server(["alice"]);
    expect((await give([group(["bob", "dave"])])).map((one) => one.id)).toEqual(["dave"]);
    expect(log[1]).toEqual({ update: { c: { "members/bob": btoa("secret for key of bob@x") } } });
  });

  it("takes it from those taken out, never from the owner", async () => {
    mocks.unlocked = undefined;
    const { log, give } = server(["alice", "bob", "carol"]);
    await give([person("carol")]);
    expect(log).toEqual(["granted", { update: { c: { "members/bob": null } } }]);
  });

  it("takes it from nobody while a group does not say who is in it", async () => {
    const { log, give } = server(["alice", "bob"]);
    await give([group(null)]);
    expect(log).toEqual(["granted"]);
  });

  it("changes nothing if the key cannot be given", async () => {
    mocks.unlocked = undefined;
    const { log, give } = server(["alice"]);
    await expect(give([person("bob")], "other")).rejects.toThrow();
    expect(log).toEqual([]);
  });
});
