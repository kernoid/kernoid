// SPDX-License-Identifier: AGPL-3.0-or-later
import { KernoidError } from "@kernoid/sdk";
import { describe, expect, it } from "vitest";

import source from "../src/errors.ts?raw";
import { explain, JmapError, message, problemOf } from "../src/errors.js";
import german from "../src/i18n.ts?raw";

const problem = (type: string, status: number, detail?: string) => problemOf(status, JSON.stringify({ type: `urn:kernoid:problem:${type}`, title: "Title", status, detail }));

describe("what the server refused", () => {
  it("is told by its type, with the server's words where they say more", () => {
    expect(explain(problem("refused", 400, "the last administrator stays"))).toEqual({ text: "This is not possible as things are.", detail: "the last administrator stays" });
    expect(explain(problem("changed", 412, "the version has moved"))).toEqual({ text: "Somebody else changed this in the meantime. Load it again." });
    expect(explain(new JmapError("overQuota", "the account's quota does not leave room for it"))).toEqual({ text: "There is no room left for it." });
    expect(message(new JmapError("forbidden", "the task list may not be written"))).toBe("You are not allowed to do this. (the task list may not be written)");
  });

  it("is told by the rule of the administration that does not allow it", () => {
    expect(explain(new JmapError("forbidden", "a link has a password here", "links.password_required"))).toEqual({ text: "Your organisation wants every link to have a password." });
    const refused = { type: "urn:kernoid:problem:policy", title: "Title", status: 403 };
    expect(message(problemOf(403, JSON.stringify({ ...refused, detail: "no zip", policy: "uploads.blocked_types" })))).toBe("Your organisation does not take files of this type. (no zip)");
    // Not the twelve characters kernoid itself wants.
    expect(message(new KernoidError({ ...refused, detail: "a password has at least 16 characters here", policy: "passwords.min_length" }))).toBe(
      "The password is too short: your organisation wants at least 16 characters.",
    );
    expect(message(problemOf(403, JSON.stringify({ ...refused, detail: "not on Sundays", policy: "aktujo.sundays" })))).toBe("A rule of your organisation does not allow this. (not on Sundays)");
  });

  it("is told by its status if the type is new or the answer another server's", () => {
    expect(explain(problem("brand-new", 409, "taken")).text).toBe("This exists already, or the name is taken.");
    expect(message(problemOf(503, "<html>"))).toBe("The server cannot reach its data right now. Try again later.");
  });

  it("is not a matter of permissions where a hold is in force", () => {
    expect(message(new JmapError("forbidden", "a hold is in force: this cannot be deleted for good"))).toBe(
      "Your organisation has to keep this for now: a hold is in force. It cannot be deleted for good.",
    );
    expect(message(new JmapError("forbidden", "another reason"))).toBe("You are not allowed to do this. (another reason)");
  });

  it("is told of the account page's calls, too, and of the browser's passkeys", () => {
    const refused = (type: string, status: number, detail: string) => new KernoidError({ type: `urn:kernoid:problem:${type}`, title: "Title", status, detail });
    expect(explain(refused("unauthenticated", 401, "the code is not valid or was used already"))).toEqual({ text: "The code is not valid, or was used already." });
    expect(explain(refused("unauthenticated", 401, "the session is not valid"))).toEqual({ text: "You are not logged in any more. Log in again." });
    expect(explain(refused("refused", 400, "something new"))).toEqual({ text: "This is not possible as things are.", detail: "something new" });
    expect(message(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"))).toBe("The passkey was not used.");
  });

  it("is told in the server's words if nothing is known of it", () => {
    expect(message(problem("brand-new", 418, "a teapot"))).toBe("a teapot");
    expect(message(problemOf(502, "Bad Gateway"))).toBe("502");
    expect(message(new JmapError("brandNew", "why"))).toBe("brandNew: why");
    expect(message(new Error("plain"))).toBe("plain");
  });

  it("has a German text for every meaning", () => {
    const texts = [...source.matchAll(/\["([^"]+)"[,\]]/g)].map((match) => match[1] ?? "").filter((text) => text.includes(" "));
    expect(texts.length).toBeGreaterThan(30);
    expect(texts.filter((text) => !german.includes(`  "${text}": `))).toEqual([]);
  });
});
