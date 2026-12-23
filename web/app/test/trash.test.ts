// SPDX-License-Identifier: AGPL-3.0-or-later
// What is deleted goes into the trash of its store, seen or not; for good only where the page asks first.
import { expect, it, vi } from "vitest";

vi.mock("../src/files/vault.js", () => ({}));

import { JmapError } from "../src/errors.js";
import { type FileNode, type Store, deletesForGood, stores, toTrash } from "../src/files/model.js";
import { FILENODE, type Jmap } from "../src/jmap.js";

const node = { id: "n", name: "plan.txt" } as FileNode;
const trash = { id: "t", name: "Trash", role: "trash" } as FileNode;
const store = (trashesUnseen: boolean): Store => ({ id: "s", name: "Bob", kind: "shared", mayCreateTopLevel: false, trashesUnseen });

function server(refusal?: JmapError) {
  const set = vi.fn(async (..._: unknown[]) => {
    if (refusal) throw refusal;
    return {};
  });
  return { set, jmap: { set } as unknown as Jmap };
}

it("a store says whether its server finds the trash by itself", () => {
  const account = (capability: object) => ({ name: "x", accountCapabilities: { [FILENODE]: capability } });
  const session = { primaryAccounts: { [FILENODE]: "a" }, accounts: { a: account({ "kernoid:trash": true }), b: account({}) } };
  expect(stores({ session } as unknown as Jmap).map((one) => one.trashesUnseen)).toEqual([true, false]);
});

it("for good only from the trash, or where nothing else can be done", () => {
  expect(deletesForGood(node, store(true), false, undefined)).toBe(false);
  expect(deletesForGood(node, store(false), false, trash)).toBe(false);
  expect(deletesForGood(node, store(false), false, undefined)).toBe(true);
  expect(deletesForGood(node, store(true), true, trash)).toBe(true);
  expect(deletesForGood(trash, store(true), false, trash)).toBe(true);
});

it("into the trash that does not show, or the one that does on an older server", async () => {
  const { set, jmap } = server();
  await toTrash(jmap, store(true), node, undefined);
  expect(set).toHaveBeenLastCalledWith(expect.anything(), "FileNode", "s", { update: { n: { "kernoid:trash": true } } }, {});
  await toTrash(jmap, store(false), node, trash);
  expect(set).toHaveBeenLastCalledWith(expect.anything(), "FileNode", "s", { update: { n: { parentId: "t" } } }, { onExists: "rename" });
  await expect(toTrash(jmap, store(false), node, undefined)).rejects.toThrow(JmapError);
  expect(set).toHaveBeenCalledTimes(2);
});

it("gone already is done, refused is not", async () => {
  await toTrash(server(new JmapError("notFound")).jmap, store(true), node, undefined);
  await expect(toTrash(server(new JmapError("forbidden")).jmap, store(true), node, undefined)).rejects.toThrow("forbidden");
});
