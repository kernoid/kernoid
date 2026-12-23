// SPDX-License-Identifier: AGPL-3.0-or-later
// Events lie where the clock says, also on the day it is changed.
import { afterAll, beforeAll, expect, it, vi } from "vitest";

import { minutesOn } from "../src/calendar/series.js";

beforeAll(() => void vi.stubEnv("TZ", "Europe/Berlin"));
afterAll(() => void vi.unstubAllEnvs());

const event = (utcStart: string, utcEnd: string) => ({ start: utcStart, utcStart, utcEnd });

it("an event at ten is at ten when the day has 23 or 25 hours", () => {
  expect(minutesOn(event("2026-03-29T08:00:00Z", "2026-03-29T09:00:00Z"), new Date(2026, 2, 29))).toEqual([600, 660]);
  expect(minutesOn(event("2026-10-25T09:00:00Z", "2026-10-25T10:00:00Z"), new Date(2026, 9, 25))).toEqual([600, 660]);
});

it("an event over midnight is cut to the day, a short one keeps a height", () => {
  const night = event("2026-10-24T20:00:00Z", "2026-10-25T09:00:00Z");
  expect(minutesOn(night, new Date(2026, 9, 24))).toEqual([1320, 1440]);
  expect(minutesOn(night, new Date(2026, 9, 25))).toEqual([0, 600]);
  expect(minutesOn(event("2026-10-26T09:00:00Z", "2026-10-26T09:00:00Z"), new Date(2026, 9, 26))).toEqual([600, 620]);
});
