// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type Request, canWithdrawOwn, inLanguage, isOpen, isReady, objectId, stateText } from "../src/privacy/model.js";

const request = (change: Partial<Request>): Request => ({
  id: "r",
  account: "a",
  kind: "erase",
  state: "requested",
  state_since: "2026-12-01T10:00:00Z",
  requested_at: "2026-12-01T10:00:00Z",
  requested_by: "account:a",
  standing: "on_time",
  can_withdraw: true,
  attempts: 0,
  ...change,
});
const now = Date.parse("2026-12-10T00:00:00Z");

describe("a request about one's data", () => {
  it("is withdrawn by oneself if one made it and can still log in", () => {
    expect(canWithdrawOwn(request({}), "a")).toBe(true);
    expect(canWithdrawOwn(request({ state: "waiting" }), "a")).toBe(false);
    expect(canWithdrawOwn(request({ requested_by: "account:b" }), "a")).toBe(false);
    // Without a grace period it never is: the server says so.
    expect(canWithdrawOwn(request({ can_withdraw: false }), "a")).toBe(false);
  });

  it("gives its archive until that expires", () => {
    const done = request({ kind: "export", state: "done", export_expires: "2026-12-12T00:00:00Z" });
    expect(isReady(done, now)).toBe(true);
    expect(isReady({ ...done, export_expires: "2026-12-09T00:00:00Z" }, now)).toBe(false);
    expect(isReady({ ...done, state: "working" }, now)).toBe(false);
    expect(stateText({ ...done, export_expires: "2026-12-09T00:00:00Z" }, now)).toBe("no longer kept");
  });

  it("says how far it is", () => {
    expect(isOpen(request({ state: "restricted" }))).toBe(true);
    expect(isOpen(request({ state: "done" }))).toBe(false);
    expect(stateText(request({ state: "restricted" }))).toBe("kept by a hold, out of use");
    const waiting = request({ state: "waiting", grace_ends: "2026-12-15T10:00:00Z" });
    expect(stateText(waiting, Date.parse("2026-12-15T10:00:00Z"))).toBe("out of use; erased for good within minutes");
    expect(stateText(waiting, Date.parse("2026-12-14T10:00:00Z"))).toMatch(/^out of use; erased for good on .*2026/);
    expect(stateText(request({ kind: "restrict", state: "done" }))).toBe("out of use");
  });
});

it("a consent text is shown in one's language, else in English, else in any", () => {
  expect(inLanguage({ de: "Hallo", en: "Hello" }, "de")).toBe("Hallo");
  expect(inLanguage({ de: "Hallo", en: "Hello" }, "fr")).toBe("Hello");
  expect(inLanguage({ de: "Hallo" }, "fr")).toBe("Hallo");
});

it("what a hold covers is named by its id or a link to it", () => {
  const [list, task] = ["01a1930b-007d-7000-8000-000000000001", "01a1930b-007d-7000-8000-000000000002"];
  expect(objectId(` ${task} `)).toBe(task);
  expect(objectId("mZ4_space-id")).toBe("mZ4_space-id");
  expect(objectId(`https://mail.example.org/app/#/files/${list}/${task}`)).toBe(task);
  expect(objectId("https://mail.example.org/app/#/files")).toBeUndefined();
  expect(objectId(" ")).toBeUndefined();
});
