// SPDX-License-Identifier: AGPL-3.0-or-later
// Files go where they were dropped, and into a vault only encrypted, whatever the page shows meanwhile.
import { beforeEach, describe, expect, it, vi } from "vitest";

const vault = vi.hoisted(() => ({ uploads: [] as unknown[][], directories: [] as unknown[][] }));
vi.mock("../src/files/vault.js", () => ({
  openNames: async (_jmap: unknown, _account: string, nodes: object[]) => nodes,
  uploadInto: async (_jmap: unknown, account: string, id: string, parent: string, file: File, _progress: unknown, existing?: { id: string }) =>
    void vault.uploads.push([account, id, parent, file.name, existing?.id]),
  createDirectoryIn: async (_jmap: unknown, ...how: unknown[]) => void vault.directories.push(how),
}));

import { type Place, newDirectoryIn, uploadAll } from "../src/files/into.js";
import type { Jmap } from "../src/jmap.js";

beforeEach(() => Object.assign(vault, { uploads: [], directories: [] }));

const nodes = [
  { id: "plans", "@type": "Directory", parentId: null, name: "Plans" },
  { id: "safe", "@type": "Directory", parentId: null, name: "Safe", "kernoid:vault": "safe" },
  { id: "inner", "@type": "Directory", parentId: "safe", name: "Inner", "kernoid:vault": "safe" },
  { id: "f1", "@type": "File", parentId: "plans", name: "a.txt" },
  { id: "f2", "@type": "File", parentId: null, name: "a.txt" },
  { id: "d1", "@type": "Directory", parentId: "plans", name: "b.txt" },
  { id: "f3", "@type": "File", parentId: "inner", name: "b.txt" },
];

function server(meanwhile: () => void = () => undefined) {
  const written: unknown[][] = [];
  const jmap = {
    find: async (_using: string[], _type: string, account: string, { filter }: { filter: { parentId?: string } }) =>
      account === "a" ? nodes.filter((node) => node.parentId === (filter.parentId ?? null)) : [],
    call: async (_using: string[], _method: string, { accountId }: { accountId: string }) => ({ list: accountId === "a" ? nodes : [] }),
    uploadInPieces: async (account: string, file: File, progress: (sent: number, total: number) => void) => {
      progress(1, 1);
      meanwhile();
      return { blobId: `${account}/${file.name}` };
    },
    set: async (_using: string[], _type: string, account: string, change: object) => void written.push([account, change]),
  };
  return { jmap: jmap as unknown as Jmap, written };
}
const files = [new File(["a"], "a.txt"), new File(["b"], "b.txt"), new File(["c"], "c.txt")];
const nothing = () => undefined;

describe("files that are uploaded", () => {
  it("all go where they were dropped, though the page goes elsewhere", async () => {
    const place: Place = { account: "a", directory: "plans" };
    const { jmap, written } = server(() => Object.assign(place, { account: "b", directory: "other" }));
    const told: number[] = [];
    await uploadAll(jmap, place, files, (index) => told.push(index));
    expect(told).toEqual([0, 1, 2]);
    expect(written).toMatchObject([
      ["a", { update: { f1: { blobId: "a/a.txt" } } }],
      // A folder is not replaced by a file of its name.
      ["a", { create: { f: { parentId: "plans", name: "b.txt" } } }],
      ["a", { create: { f: { parentId: "plans", name: "c.txt" } } }],
    ]);
    expect(vault.uploads).toEqual([]);
  });

  it("go into a vault encrypted, which the server says it is", async () => {
    const { jmap, written } = server();
    await uploadAll(jmap, { account: "a", directory: "inner" }, files, nothing);
    expect(vault.uploads).toEqual([["a", "safe", "inner", "a.txt", undefined], ["a", "safe", "inner", "b.txt", "f3"], ["a", "safe", "inner", "c.txt", undefined]]);
    await newDirectoryIn(jmap, { account: "a", directory: "safe" }, "New");
    expect(vault.directories).toEqual([["a", "safe", "safe", "New"]]);
    expect(written).toEqual([]);
  });

  it("go nowhere if the directory is gone", async () => {
    const { jmap, written } = server();
    await expect(uploadAll(jmap, { account: "a", directory: "gone" }, files, nothing)).rejects.toThrow("notFound");
    expect(written).toEqual([]);
  });

  it("replace at the top what is at the top", async () => {
    const { jmap, written } = server();
    await uploadAll(jmap, { account: "a", directory: null }, files.slice(0, 1), nothing);
    expect(written).toMatchObject([["a", { update: { f2: {} } }]]);
    await newDirectoryIn(jmap, { account: "a", directory: null }, "New");
    expect(written[1]).toEqual(["a", { create: { d: { "@type": "Directory", parentId: null, name: "New" } } }]);
  });
});
