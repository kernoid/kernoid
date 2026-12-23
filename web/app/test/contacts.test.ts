// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type AddressBook, LEVELS, level, shareBook } from "../src/contacts/model.js";
import type { Jmap } from "../src/jmap.js";

describe("shared address books", () => {
  it("are at the level whose rights they give", () => {
    for (const [name, rights] of Object.entries(LEVELS)) expect(level(rights)).toBe(name);
    // The owner's own rights.
    expect(level({ ...LEVELS.full, mayDelete: true })).toBe("full");
  });

  it("are shared with those named and no one else", async () => {
    const sent: unknown[] = [];
    const jmap = { set: async (...args: unknown[]) => void sent.push(args.slice(1)) } as unknown as Jmap;
    await shareBook(jmap, { id: "b", accountId: "a" } as AddressBook, { bob: LEVELS.read });
    expect(sent).toEqual([["AddressBook", "a", { update: { b: { shareWith: { bob: LEVELS.read } } } }]]);
  });
});
