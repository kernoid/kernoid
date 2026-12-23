// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, it } from "vitest";

import { beside } from "../src/ui/beside.js";

it("closes for a click that began beside the dialog, not for a selection that ends there", () => {
  const heard = new Map<string, (event: { target: unknown }) => void>();
  const overlay = {
    addEventListener: (type: string, listener: (event: { target: unknown }) => void) => heard.set(type, listener),
    removeEventListener: (type: string) => heard.delete(type),
  };
  let closed = 0;
  const stop = beside(() => closed++)(overlay as unknown as HTMLElement);
  const input = {};
  const click = (from: unknown, to: unknown) => {
    heard.get("pointerdown")?.({ target: from });
    // The browser tells of the click where both have in common: on the overlay.
    heard.get("click")?.({ target: from === to ? to : overlay });
  };
  click(input, overlay);
  click(input, input);
  expect(closed).toBe(0);
  click(overlay, overlay);
  expect(closed).toBe(1);
  stop();
  expect(heard.size).toBe(0);
});
