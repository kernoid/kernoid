// SPDX-License-Identifier: AGPL-3.0-or-later
// What is deleted goes into the trash of its store, seen or not; for good only where the page asks first.
import { expect, it, vi } from "vitest";

vi.mock("../src/files/vault.js", () => ({}));

import { JmapError } from "../src/errors.js";
import { type FileNode, deletesForGood, toTrash } from "../src/files/model.js";
import type { Jmap } from "../src/jmap.js";

const node = { id: "n", name: "plan.txt" } as FileNode;
const trash = { id: "t", name: "Trash", role: "trash" } as FileNode;

function server(refusal?: JmapError) {
  const set = vi.fn(async (..._: unknown[]) => {
    if (refusal) throw refusal;
    return {};
  });
  return { set, jmap: { set } as unknown as Jmap };
}

it("for good only from the trash", () => {
  expect(deletesForGood(node, false)).toBe(false);
  expect(deletesForGood(node, true)).toBe(true);
  expect(deletesForGood(trash, false)).toBe(true);
});

it("into the trash, whether it shows or not", async () => {
  const { set, jmap } = server();
  await toTrash(jmap, "s", node);
  expect(set).toHaveBeenLastCalledWith(expect.anything(), "FileNode", "s", { update: { n: { "kernoid:trash": true } } }, {});
});

it("gone already is done, refused is not", async () => {
  await toTrash(server(new JmapError("notFound")).jmap, "s", node);
  await expect(toTrash(server(new JmapError("forbidden")).jmap, "s", node)).rejects.toThrow("forbidden");
});
