// SPDX-License-Identifier: AGPL-3.0-or-later
// Policies as the administration shows them (KPR 0027): only what may be set under the level above is offered.
import { describe, expect, it } from "vitest";

import { type PolicyView, choices, closed, grouped, touched, valueText } from "../src/admin/policies/policy.js";
import { isPage } from "../src/files/kind.js";

const policy = (name: string, kind: object, above: unknown, program?: string) =>
  ({ name, kind, program, above: { value: above }, effective: { value: above, origin: null } }) as unknown as PolicyView;
const active = { type: "one_of", words: ["show", "download", "hide"] };
const methods = { type: "only", words: ["password", "passkey", "provider"] };

describe("a policy under the level above", () => {
  it("offers what is as strict or stricter, and everything to the operator", () => {
    expect(choices(policy("files.active_content", active, "download"), "tenant")).toEqual(["download", "hide"]);
    expect(choices(policy("files.active_content", active, "download"), "operator")).toEqual(["show", "download", "hide"]);
    expect(choices(policy("login.methods", methods, ["passkey", "provider"]), "tenant")).toEqual(["passkey", "provider"]);
  });

  it("is closed where nothing stricter is left", () => {
    const days = { type: "at_most", unit: "days", least: 1, most: 3650 };
    expect(closed(policy("links.allowed", { type: "allowed" }, false), "tenant")).toBe(true);
    expect(closed(policy("links.allowed", { type: "allowed" }, false), "operator")).toBe(false);
    expect(closed(policy("links.password_required", { type: "required" }, false), "tenant")).toBe(false);
    expect(closed(policy("links.max_days", days, null), "place")).toBe(false);
    expect(closed(policy("links.max_days", days, 1), "place")).toBe(true);
    expect(closed(policy("files.active_content", active, "hide"), "tenant")).toBe(true);
  });
});

describe("a file that can carry programs", () => {
  it("is shown as a page only where the server wrote it anew", () => {
    const page = (type: string, disposition: string) => isPage(new Headers({ "content-type": type, "content-disposition": disposition }));
    expect(page("text/html; charset=utf-8", 'inline; filename="a.html"')).toBe(true);
    expect(page("text/html", 'attachment; filename="a.html"')).toBe(false);
    expect(page("text/plain; charset=utf-8", "inline")).toBe(false);
    expect(isPage(new Headers({ "content-type": "text/html" }))).toBe(false);
  });
});

describe("the list of policies", () => {
  it("keeps kernoid's order and puts a program's under its name", () => {
    const all = [
      policy("todo.boards", { type: "allowed" }, true, "todo"),
      policy("links.max_days", { type: "at_most", unit: "days", least: 1, most: 3650 }, null),
      policy("links.allowed", { type: "allowed" }, true),
    ];
    const groups = grouped(all);
    expect(groups.map(([, policies]) => policies.map(({ name }) => name))).toEqual([["links.allowed", "links.max_days"], ["todo.boards"]]);
    expect(groups[1]?.[0]).toBe("todo");
  });

  it("says what a value means", () => {
    const days = policy("links.max_days", { type: "at_most", unit: "days", least: 1, most: 3650 }, null);
    expect(valueText(days, null)).toBe("no limit");
    expect(valueText(days, 30)).toBe("at most 30 days");
    expect(valueText(policy("login.methods", methods, []), ["password", "passkey", "provider"])).toBe("all");
  });

  it("says which links a change touches", () => {
    expect(touched(undefined)).toEqual([]);
    expect(touched({ closed: 0, shortened: 0, narrowed: 0, opened: 0 } as never)).toHaveLength(1);
    expect(touched({ closed: 2, shortened: 1, narrowed: 0, opened: 0 } as never)).toEqual(["2 links close.", "One link ends earlier."]);
  });
});
