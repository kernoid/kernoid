// SPDX-License-Identifier: AGPL-3.0-or-later
// Saving with whom something is shared takes nobody out who was not taken out.
import { expect, it, vi } from "vitest";

vi.mock("../src/files/vault.js", () => ({ openNames: async (_jmap: unknown, _account: string, nodes: object[]) => nodes }));

import { LEVELS, NO_RIGHTS, level, rightsAt, sharedWith } from "../src/files/model.js";
import type { Jmap } from "../src/jmap.js";

const bob = { id: "bob", type: "individual", name: "Bob", email: "bob@x.example" };
const jmap = { account: () => "a", call: async (_using: string[], _method: string, { ids }: { ids: string[] }) => ({ list: [bob].filter((one) => ids.includes(one.id)) }) } as unknown as Jmap;

it("one the server does not tell of stays, and is listed", async () => {
  const before = { gone: LEVELS.full, bob: LEVELS.read };
  const entries = await sharedWith(jmap, before, (id) => level(before[id as "bob"]));
  expect(entries).toMatchObject([{ principal: { id: "gone", name: "Unknown (gone)" }, level: "full" }, { principal: bob, level: "read" }]);
  expect(rightsAt(entries, before)).toEqual(before);
  expect(await sharedWith(jmap, null, () => "read")).toEqual([]);
});

it("rights another program gave stay as they are until the level is changed", () => {
  const dropBox = { ...NO_RIGHTS, mayRead: true, mayAddChildren: true };
  expect(rightsAt([{ principal: bob, level: level(dropBox) }], { bob: dropBox })).toEqual({ bob: dropBox });
  expect(rightsAt([{ principal: bob, level: "read" }], { bob: dropBox })).toEqual({ bob: LEVELS.read });
  expect(rightsAt([{ principal: bob, level: "edit" }], undefined)).toEqual({ bob: LEVELS.edit });
});
