// SPDX-License-Identifier: AGPL-3.0-or-later
// What lies over what, and what may be squeezed: things only the style sheet says.

import { expect, test } from "vitest";
import source from "../src/style.css?raw";

const css = source.replace(/\/\*[^]*?\*\//g, "");

/** The declarations of every rule with exactly this selector, in and out of media queries. */
const rules = (selector: string) =>
  [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].filter(([, name]) => name?.trim() === selector).map(([, , body]) => body ?? "");

const layer = (selector: string) => Math.max(...rules(selector).map((body) => Number(/z-index:\s*(\d+)/.exec(body)?.[1] ?? 0)));

test("a dialog lies over the sections' bar at the bottom of a phone", () => {
  expect(layer(".sections")).toBeGreaterThan(0);
  expect(layer(".overlay")).toBeGreaterThan(layer(".sections"));
  expect(layer(".toasts")).toBeGreaterThan(layer(".overlay"));
});

test("the weekdays keep their height and stay above the days, however little room the month has", () => {
  const [weekday = ""] = rules(".weekday");
  expect(weekday).toContain("position: sticky");
  expect(weekday).not.toContain("min-height: 0");
  // As many things may stand above the days as there are.
  expect(rules(".calendar").join()).not.toContain("grid-template-rows");
});
