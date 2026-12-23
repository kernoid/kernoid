// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { answerText, canRedeliver, eventGroups, eventsText, pretty } from "../src/admin/webhooks.js";

const TYPES = ["account.added", "account.erased", "group.member_added", "gadget.bent", "tenant.changed", "instance.changed", "webhook.test"];

describe("webhooks", () => {
  it("offer the types of events by what they are about", () => {
    const groups = eventGroups(TYPES, "instance");
    expect(groups.map((group) => group.types.map((entry) => entry.type))).toEqual([
      ["account.added", "account.erased"],
      ["group.member_added"],
      ["gadget.bent"],
      ["tenant.changed"],
      ["instance.changed"],
    ]);
    // One this version does not know goes by its name.
    expect(groups[2]).toEqual({ name: "gadget", types: [{ type: "gadget.bent", text: "gadget.bent" }] });
  });

  it("offer a tenant nothing of the instance, and nobody the test", () => {
    const offered = eventGroups(TYPES, "tenant").flatMap((group) => group.types.map((entry) => entry.type));
    expect(offered).toContain("tenant.changed");
    expect(offered).not.toContain("instance.changed");
    expect(offered).not.toContain("webhook.test");
  });

  it("say what they hear of", () => {
    expect(eventsText(["*"])).toBe("all events");
    expect(eventsText(["account.added"])).toBe("account.added");
    expect(eventsText(["account.added", "account.erased"])).toBe("2 types of events");
  });

  it("say what became of a delivery", () => {
    expect(answerText({})).toBe("");
    expect(answerText({ status: 500, error: null })).toBe("answer 500");
    expect(answerText({ status: null, error: "timeout" })).toBe("no answer within 15 seconds");
    expect(answerText({ error: "io" })).toBe("no usable answer (io)");
    expect(canRedeliver({ state: "waiting" })).toBe(false);
    expect(canRedeliver({ state: "failed" })).toBe(true);
    expect(pretty('{"a":1}')).toBe('{\n  "a": 1\n}');
    expect(pretty("no json")).toBe("no json");
  });
});
