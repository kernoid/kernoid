// SPDX-License-Identifier: AGPL-3.0-or-later
import { KernoidError } from "@kernoid/sdk";
import { afterEach, describe, expect, it, vi } from "vitest";

const loginWithPasskey = vi.fn();
vi.mock("../src/session.js", () => ({ client: { loginWithPasskey }, currentSession: vi.fn() }));
vi.mock("@kernoid/sdk", async (original) => ({ ...(await original<object>()), passkeyAutofillAvailable: () => Promise.resolve(true) }));

vi.stubGlobal("window", { location: { search: "?lang=en" } });
const { describe: say } = await import("../src/describe.js");
const { offerPasskeys } = await import("../src/factors.js");

const refused = (status: number, detail: string) => new KernoidError({ type: "urn:kernoid:problem:unauthenticated", title: "Title", status, detail });

describe("what went wrong at the login", () => {
  it("is told in the page's words, not the browser's", () => {
    expect(say(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"))).toBe("The passkey was not used.");
    expect(say(new DOMException("The relying party ID is not a registrable domain suffix", "SecurityError"))).toBe("The passkey was not used.");
    expect(say(refused(401, "the code is not valid or was used already"))).toBe("The code is not valid or was used already.");
    expect(say(refused(400, "a password has at least 12 characters and at most 512 bytes"))).toBe("A password has at least 12 characters.");
  });
});

describe("passkeys offered in the autofill", () => {
  afterEach(() => loginWithPasskey.mockReset());

  it.each([
    new DOMException("The relying party ID is not a registrable domain suffix", "SecurityError"),
    new DOMException("Only one navigator.credentials.get request may be pending", "OperationError"),
    new TypeError("Failed to fetch"),
    KernoidError.unreachable("offline"),
  ])("say nothing when the browser cannot: %s", async (failure) => {
    loginWithPasskey.mockRejectedValue(failure);
    const report = vi.fn();
    await offerPasskeys(() => Promise.resolve(), report);
    expect(loginWithPasskey).toHaveBeenCalledOnce();
    expect(report).not.toHaveBeenCalled();
  });

  it("say so when kernoid refuses the one picked", async () => {
    loginWithPasskey.mockRejectedValue(refused(401, "the passkey was not accepted"));
    const report = vi.fn();
    await offerPasskeys(() => Promise.resolve(), report);
    expect(report).toHaveBeenCalledWith("The passkey was not accepted.");
  });
});
