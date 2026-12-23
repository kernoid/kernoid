// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { ownPage } from "../src/next.js";

const origin = "https://id.example.org";

describe("where a login goes on", () => {
  it("is a page of this origin", () => {
    expect(ownPage("/app/", origin)).toBe(`${origin}/app/`);
    expect(ownPage("/app/?a=1#/files/x", origin)).toBe(`${origin}/app/?a=1#/files/x`);
    expect(ownPage("/app/?back=https://evil.example/", origin)).toBe(`${origin}/app/?back=https://evil.example/`);
  });

  it.each([
    "//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "/\t\\evil.example", "\t//evil.example",
    "https://evil.example/", "javascript:alert(1)", "app/", "", "//", "/\\[", "//id.example.org:444/", "//id.example.org@evil.example/",
  ])("is not %j", (next) => {
    expect(ownPage(next, origin)).toBeUndefined();
  });

  it("is on this origin even if the path looks like another host", () => {
    for (const next of ["/.//evil.example", "/x/..//evil.example"]) {
      const address = ownPage(next, origin);
      expect(address && new URL(address, `${origin}/login/account`).origin).toBe(origin);
    }
    expect(ownPage(null, origin)).toBeUndefined();
  });
});
