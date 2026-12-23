// SPDX-License-Identifier: AGPL-3.0-or-later
// Files dropped while a vault is open never go into the directory around it, which is not encrypted.
import { expect, it, vi } from "vitest";

vi.mock("../src/files/vault.js", () => ({}));

import { type OpenVault, drop } from "../src/files/into.js";

const files = [new File(["x"], "secret.txt")];

function page(vault?: Partial<OpenVault>, mayAdd = true) {
  const [inVault, around] = [vi.fn(), vi.fn()];
  const open = vault && { entered: true, reader: false, trash: false, busy: false, upload: inVault, ...vault };
  return { said: drop(files, open, { mayAdd, upload: around }), inVault, around };
}

it("an open vault takes them, whether one may add around it or not", () => {
  for (const mayAdd of [true, false]) {
    const { said, inVault, around } = page({}, mayAdd);
    expect(said).toBeUndefined();
    expect(inVault).toHaveBeenCalledExactlyOnceWith(files);
    expect(around).not.toHaveBeenCalled();
  }
});

it("a vault that does not take them says so, and nothing else takes them", () => {
  const said = [{ entered: undefined }, { entered: false }, { reader: true }, { trash: true }, { busy: true }].map((state) => {
    const { said, inVault, around } = page(state as Partial<OpenVault>);
    expect(inVault).not.toHaveBeenCalled();
    expect(around).not.toHaveBeenCalled();
    return said;
  });
  expect(said).toEqual([
    "Nothing was uploaded: the vault is not open yet.",
    "Nothing was uploaded: the vault is not open yet.",
    "Nothing was uploaded: you may only read this vault.",
    "Nothing was uploaded: this is the trash of the vault.",
    "Nothing was uploaded: the vault is still busy. Try again in a moment.",
  ]);
});

it("without a vault the directory shown takes them, if one may add there", () => {
  const taken = page();
  expect(taken.said).toBeUndefined();
  expect(taken.around).toHaveBeenCalledExactlyOnceWith(files);
  const refused = page(undefined, false);
  expect(refused.said).toBe("Nothing was uploaded: you may not add files here.");
  expect(refused.around).not.toHaveBeenCalled();
});
