// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test } from "vitest";
import { fetched, scaleFor, why } from "../src/files/pdf.js";

test("a page is drawn as wide as it is shown, but not larger than a canvas may be", () => {
  expect(scaleFor(600, 800, 1200)).toBe(2);
  const [across, down] = [3000, 4000];
  const scale = scaleFor(across, down, 9000);
  expect(across * scale * down * scale).toBeLessThanOrEqual(16_000_001);
  expect(100_000 * scaleFor(10, 100_000, 1000)).toBeLessThanOrEqual(16_384);
});

test("bytes at hand are copied, not fetched: a part of a larger buffer stays that part", async () => {
  const part = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
  expect([...new Uint8Array(await fetched(part))]).toEqual([2, 3]);
});

test("a reason becomes a sentence, any other failure stays", () => {
  const other = new Error("offline");
  expect(why(other)).toBe(other);
  expect((why({ reason: "password" }) as Error).message).toContain("password");
  expect((why({ reason: "too-slow" }) as Error).message).toContain("cannot be shown");
});
