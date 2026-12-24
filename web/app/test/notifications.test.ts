// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type Kind, type Notice, badge, kindName, readable, targetOf, targetOfLink, withChannel, withDelivery } from "../src/notifications/model.js";

const origin = "https://id.example.org";
const notice = (more: Partial<Notice>): Notice => ({
  id: "n", program: "kernoid", kind: "k", subject: "x", urgency: "normal", title: "T", text: null, link: null, actions: [], sealed: null,
  created: "2026-11-02T09:00:00Z", isRead: false, ...more,
});
const kind: Kind = { program: "p", program_name: "P", spec: { name: "k", channels: ["push", "mail"], delivery: { every: "now" }, security: false }, required: [] };

describe("where a notice leads", () => {
  it("is its link: in the app, or outside over https", () => {
    expect(targetOfLink(`${origin}/app/#/mail`, origin)).toEqual({ href: "#/mail", outside: false });
    expect(targetOfLink(`${origin}/elsewhere?x=1`, origin)).toEqual({ href: "/elsewhere?x=1", outside: true });
    expect(targetOfLink("https://program.example/a", origin)).toEqual({ href: "https://program.example/a", outside: true });
  });

  it("is never a script or an unprotected page", () => {
    for (const link of ["javascript:alert(1)", "data:text/html,x", "http://program.example/", "/relative", "", null]) {
      expect(targetOfLink(link, origin)).toBeUndefined();
    }
  });

  it("is what kernoid's own subjects name, not those of other programs", () => {
    expect(targetOf(notice({ subject: "task:0190-ab_20261102T090000" }), origin)).toEqual({ href: "#/tasks/0190-ab_20261102T090000", outside: false });
    expect(targetOf(notice({ subject: "task:../../x" }), origin)).toBeUndefined();
    expect(targetOf(notice({ subject: "task:1", program: "other" }), origin)).toBeUndefined();
  });
});

describe("the inbox", () => {
  it("leaves sealed notices out and caps the badge", () => {
    expect(readable(notice({ sealed: "abc", title: null }))).toBe(false);
    expect(readable(notice({}))).toBe(true);
    expect([badge(3), badge(100)]).toEqual(["3", "99+"]);
  });
});

describe("preferences by kind", () => {
  it("keep what they do not show", () => {
    const setting = { channels: ["mail" as const], quiet: { from: "22:00:00" }, timeZone: "Asia/Tokyo" };
    expect(withChannel(setting, kind, "push", true)).toEqual({ ...setting, channels: ["mail", "push"] });
    expect(withDelivery(setting, "daily", "Europe/Berlin")).toEqual({ ...setting, delivery: { every: "daily", at: "08:00:00" } });
  });

  it("begin with what the kind does by itself", () => {
    expect(withChannel({}, kind, "mail", false)).toEqual({ channels: ["push"] });
  });

  it("keep what the organisation requires", () => {
    const required: Kind = { ...kind, spec: { ...kind.spec, channels: [] }, required: ["mail"] };
    expect(withChannel({}, required)).toEqual({ channels: ["mail"] });
    expect(withChannel({ channels: ["mail", "push"] }, required, "mail", false)).toEqual({ channels: ["push", "mail"] });
  });

  it("are named by the title their program gave", () => {
    const titled = { ...kind, spec: { ...kind.spec, title: { en: "Tickets", de: "Vorgänge" } } };
    expect([kindName(titled, "de"), kindName(titled, "fr"), kindName(kind, "de")]).toEqual(["Vorgänge", "Tickets", "P: k"]);
  });
});
