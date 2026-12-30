// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type Preview, changesText, failureText, isOff, mappingOf, mappingText, settingsOf } from "../src/admin/scimTargets.js";

const affected = (count: number) => ({ count, first: [] });
const none = affected(0);

describe("connected services", () => {
  it("say why something failed", () => {
    expect(failureText(null, null)).toBe("");
    expect(failureText(401, "unauthorized")).toBe("it does not accept the secret");
    expect(failureText(503, "status")).toBe("answer 503");
    expect(failureText(null, "io")).toBe("no usable answer (io)");
    expect(["draft", "off", "on", "held", "failing"].map((state) => isOff({ state }))).toEqual([true, true, false, false, false]);
  });

  it("say what a preview found", () => {
    const accounts: Preview["accounts"] = {
      create: affected(3),
      adopt: none,
      change: none,
      unchanged: none,
      deactivate: affected(1),
      delete: none,
      conflict: none,
      unusable: none,
    };
    expect(changesText(accounts)).toBe("3 to create, 1 to deactivate");
    expect(changesText({ ...accounts, create: none, deactivate: none })).toBe("none");
    expect(changesText(null)).toBe("none");
  });

  it("read a mapping as it is written", () => {
    const urn = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department";
    const mapping = [
      { attribute: "displayName", source: "display_name" },
      { attribute: "title", source: "fixed", value: "Guest: a = b" },
      { attribute: urn, source: "groups" },
    ];
    expect(mappingOf(mappingText(mapping))).toEqual(mapping);
    expect(mappingOf("\n title=fixed: \n\n")).toEqual([{ attribute: "title", source: "fixed", value: "" }]);
    expect(() => mappingOf("title")).toThrow("title");
  });

  it("send only what the login has", () => {
    const form: Record<string, string> = {
      name: "Tickets",
      base_url: "https://scim.example",
      auth: "bearer",
      user: "left over",
      token_url: "https://left.example",
      everyone: "yes",
      removal: "delete",
      adopt: "on",
      mapping: "",
      removal_limit: "7",
    };
    const settings = settingsOf((name) => form[name] ?? "");
    expect(settings.auth).toEqual({ type: "bearer" });
    expect(settings).toMatchObject({ everyone: true, adopt: true, removal: "delete", removal_limit: 7, mapping: [] });
    expect(settingsOf((name) => (name === "auth" ? "basic" : (form[name] ?? ""))).auth).toEqual({ type: "basic", user: "left over" });
    const oauth = settingsOf((name) => (name === "auth" ? "oauth" : (form[name] ?? "")));
    expect(oauth.auth).toEqual({ type: "oauth", user: "left over", token_url: "https://left.example" });
  });
});
