// SPDX-License-Identifier: AGPL-3.0-or-later
// Links of others: no address elsewhere in the page, and what the page before them says (src/leave/leave.ts).

import { describe, expect, it, vi } from "vitest";

import { asked, leaving, openAway, targetOf } from "../src/leave/leave.js";
import { safeLink, safePicture } from "../src/mail/html.js";

describe("a link of someone else", () => {
  it("leads to the page that says where it goes, and that page reads it back", () => {
    const address = "https://a.example/ä?a=1&b=2#part";
    const link = safeLink(` ${address}`);
    expect(link).toBe("/app/leave.html#https%3A%2F%2Fa.example%2F%25C3%25A4%3Fa%3D1%26b%3D2%23part");
    expect(asked(new URL(link!, "https://kernoid.example").hash)).toMatchObject({ host: "a.example", address: "https://a.example/%C3%A4?a=1&b=2#part" });
    // As the server writes it.
    expect(asked("#https%3A%2F%2Fa.example%2F%C3%A4")?.address).toBe("https://a.example/%C3%A4");
  });

  it("is none unless it leads to the web, to mail or within the text", () => {
    expect(safeLink("mailto:a@b.example")).toBe("mailto:a@b.example");
    expect(safeLink("#part")).toBe("#part");
    for (const none of ["javascript:x()", "data:text/html,x", "//a.example", "/login", "file:///etc", "", "https://"]) expect(safeLink(none), none).toBeUndefined();
    for (const none of ["", "#", "#javascript%3Ax()", "#%", "#%2Flogin"]) expect(asked(none), none).toBeUndefined();
    expect(leaving("blob:https://a.example/x")).toBeUndefined();
  });

  it("is named for what deceives about it", () => {
    expect(targetOf("https://bank.example@evil.example/")).toMatchObject({ host: "evil.example", hasUser: true });
    expect(targetOf("https://bänk.example/")).toMatchObject({ host: "xn--bnk-qla.example", isInternational: true });
    expect(targetOf("https://bank.example/")).toMatchObject({ hasUser: false, isInternational: false });
  });

  it("opens apart from this page", () => {
    const open = vi.fn();
    vi.stubGlobal("window", { open });
    openAway("javascript:x()");
    expect(open).not.toHaveBeenCalled();
    openAway("https://meet.example/room");
    expect(open).toHaveBeenCalledWith("https://meet.example/room", "_blank", "noopener,noreferrer");
    vi.unstubAllGlobals();
  });
});

describe("a picture in a mail", () => {
  it("is only one of pixels, in the mail itself", () => {
    expect(safePicture("data:image/png;base64,AA==")).toBe("data:image/png;base64,AA==");
    for (const none of ["data:image/svg+xml,<svg/>", "https://a.example/p.gif", "cid:x", "data:text/html,x", "data:image/pngx,"]) expect(safePicture(none), none).toBeUndefined();
  });
});
