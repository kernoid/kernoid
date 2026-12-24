// SPDX-License-Identifier: MIT
// A web app's login in a browser made of stubs: several pages of one origin against a kernoid that, like the real one,
// ends the login when a refresh token is used twice.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { base64urlEncode, BrowserLogin, type BrowserLoginOptions, LoginRequiredError, OidcError } from "../src/index.js";

const ISSUER = "https://login.example.org";
const APP = "https://app.example.org";
let keys: CryptoKeyPair;

beforeAll(async () => {
  keys = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
});

class FakeStorage {
  private readonly values = new Map<string, string>();
  constructor(from?: FakeStorage) {
    for (const [key, value] of from?.values ?? []) this.values.set(key, value);
  }
  getItem = (key: string) => this.values.get(key) ?? null;
  setItem = (key: string, value: string) => void this.values.set(key, value);
  removeItem = (key: string) => void this.values.delete(key);
  get size() {
    return this.values.size;
  }
}

/** kernoid's token endpoint with rotating refresh tokens. */
class FakeLogin {
  nonce = "";
  sub = "account-1";
  ended = false;
  endsWith = "invalid_grant";
  refreshes = 0;
  offline = false;
  revoked: string[] = [];
  expiresIn = 3600;
  private counter = 0;
  private current = "";

  fetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (this.offline) throw new TypeError("Failed to fetch");
    if (url.endsWith("/openid-configuration")) {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        end_session_endpoint: `${ISSUER}/end_session`,
        revocation_endpoint: `${ISSUER}/revoke`,
        jwks_uri: `${ISSUER}/keys`,
      });
    }
    if (url.endsWith("/keys")) {
      return Response.json({ keys: [{ ...(await crypto.subtle.exportKey("jwk", keys.publicKey)), kid: "k1" }] });
    }
    const form = new URLSearchParams(String(init?.body));
    if (url.endsWith("/revoke")) {
      this.revoked.push(form.get("token") ?? "");
      return new Response(null, { status: 200 });
    }
    if (form.get("grant_type") === "refresh_token") {
      this.refreshes++;
      if (this.ended || form.get("refresh_token") !== this.current) {
        this.ended = true;
        return Response.json({ error: this.endsWith, error_description: "why" }, { status: 400 });
      }
    }
    this.current = `krt1.${++this.counter}`;
    return Response.json({
      access_token: `kat1.${this.counter}`,
      refresh_token: this.current,
      expires_in: this.expiresIn,
      scope: "openid urn:kernoid:data",
      id_token: await this.idToken(),
    });
  };

  private async idToken(): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: ISSUER, sub: this.sub, aud: "app", iat: now, exp: now + 3600, nonce: this.nonce };
    const part = (value: unknown) => base64urlEncode(new TextEncoder().encode(JSON.stringify(value)));
    const input = `${part({ alg: "RS256", kid: "k1" })}.${part(claims)}`;
    const signed = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keys.privateKey, new TextEncoder().encode(input));
    return `${input}.${base64urlEncode(signed)}`;
  }
}

let kernoid: FakeLogin;
let left: URL | undefined;

/** Loads a page: what the login is made of there. */
function page(more: Partial<BrowserLoginOptions> = {}): BrowserLogin {
  return new BrowserLogin({ issuer: ISSUER, clientId: "app", redirectUri: `${APP}/`, fetch: kernoid.fetch, ...more });
}

function at(url: string): void {
  vi.stubGlobal("location", { href: url, assign: (to: string | URL) => (left = new URL(to)) });
}

/** Goes through kernoid and back to the app. */
async function comeBack(login: BrowserLogin, appState?: string): Promise<void> {
  await login.login(appState === undefined ? {} : { appState });
  kernoid.nonce = left?.searchParams.get("nonce") ?? "";
  at(`${APP}/?view=1&code=c&state=${left?.searchParams.get("state")}&iss=${encodeURIComponent(ISSUER)}`);
}

async function loggedIn(more?: Partial<BrowserLoginOptions>): Promise<BrowserLogin> {
  await comeBack(page(more));
  const login = page(more);
  await login.start();
  return login;
}

beforeEach(() => {
  kernoid = new FakeLogin();
  left = undefined;
  vi.stubGlobal("sessionStorage", new FakeStorage());
  vi.stubGlobal("localStorage", new FakeStorage());
  vi.stubGlobal("addEventListener", () => undefined);
  vi.stubGlobal("history", { state: null, replaceState: (_: unknown, __: string, url: URL) => at(url.href) });
  at(`${APP}/`);
});
afterEach(() => vi.unstubAllGlobals());

describe("the way in and out", () => {
  it("comes back logged in, with a clean address", async () => {
    const first = page();
    expect(await first.start()).toEqual({ loggedIn: false });
    await comeBack(first, "/lists/1");
    const second = page();
    const changes = vi.fn();
    second.onChange(changes);
    expect(await second.start()).toEqual({ loggedIn: true, appState: "/lists/1" });
    expect(location.href).toBe(`${APP}/?view=1`);
    expect(changes).toHaveBeenCalledExactlyOnceWith(true);
    expect(second.claims?.sub).toBe("account-1");
    expect(second.scopes).toContain("urn:kernoid:data");
    expect(await second.header()).toBe("Bearer kat1.1");
    // A reload finds the login kept.
    expect(await page().start()).toEqual({ loggedIn: true });
  });

  it("says when the login was declined", async () => {
    await page().login();
    at(`${APP}/?error=access_denied&state=${left?.searchParams.get("state")}`);
    const login = page();
    await expect(login.start()).rejects.toMatchObject({ error: "access_denied" });
    expect(OidcError).toBeDefined();
    expect(location.href).toBe(`${APP}/`);
    expect(login.loggedIn).toBe(false);
  });

  it("does not take another page's parameters for a callback", async () => {
    at(`${APP}/other?code=c&state=s`);
    expect(await page().start()).toEqual({ loggedIn: false });
  });

  it("logs out here, or at kernoid too", async () => {
    const here = await loggedIn();
    left = undefined;
    await here.logout({ here: true });
    expect(kernoid.revoked).toEqual(["krt1.1"]);
    expect(left).toBeUndefined();
    await expect(here.accessToken()).rejects.toBeInstanceOf(LoginRequiredError);

    const everywhere = await loggedIn({ postLogoutRedirectUri: `${APP}/bye` });
    await everywhere.logout();
    expect((left as URL | undefined)?.pathname).toBe("/end_session");
    expect((left as URL | undefined)?.searchParams.get("post_logout_redirect_uri")).toBe(`${APP}/bye`);
  });

  it("keeps the tokens where it was told", async () => {
    await loggedIn({ keep: "memory" });
    expect((sessionStorage as unknown as FakeStorage).size).toBe(0);
    expect((localStorage as unknown as FakeStorage).size).toBe(0);
    await loggedIn({ keep: "browser" });
    expect((sessionStorage as unknown as FakeStorage).size).toBe(0);
    expect((localStorage as unknown as FakeStorage).size).toBe(1);
  });
});

describe("renewing", () => {
  it("happens before the token expires, once for all who ask", async () => {
    kernoid.expiresIn = 30;
    const login = await loggedIn();
    kernoid.expiresIn = 3600;
    expect(await Promise.all([login.header(), login.header(), login.accessToken()])).toEqual([
      "Bearer kat1.2",
      "Bearer kat1.2",
      "kat1.2",
    ]);
    expect(kernoid.refreshes).toBe(1);
  });

  it("happens once in all tabs that share the login", async () => {
    await loggedIn({ keep: "browser" });
    const tabs = Array.from({ length: 5 }, () => page({ keep: "browser" }));
    expect(await Promise.all(tabs.map((tab) => tab.refused("Bearer kat1.1")))).toEqual(Array(5).fill(true));
    expect(kernoid.refreshes).toBe(1);
    expect(await tabs[4]?.accessToken()).toBe("kat1.2");
    expect(kernoid.ended).toBe(false);
  });

  it("does not use a duplicated tab's copy of a used token", async () => {
    const original = await loggedIn();
    const copy = new FakeStorage(sessionStorage as unknown as FakeStorage);
    await original.refused("Bearer kat1.1");
    vi.stubGlobal("sessionStorage", copy);
    const duplicate = page();
    expect(duplicate.loggedIn).toBe(true);
    await expect(duplicate.refused("Bearer kat1.1")).rejects.toBeInstanceOf(LoginRequiredError);
    expect(duplicate.loggedIn).toBe(false);
    expect(kernoid).toMatchObject({ ended: false, refreshes: 1 });
    expect(await original.accessToken()).toBe("kat1.2");
  });

  it("keeps the login through a broken network, and drops it when kernoid has ended it", async () => {
    kernoid.expiresIn = 30;
    const login = await loggedIn();
    kernoid.offline = true;
    // Still good for some seconds.
    expect(await login.accessToken()).toBe("kat1.1");
    await expect(login.refused("Bearer kat1.1")).rejects.toMatchObject({ kind: "unavailable" });
    expect(login.loggedIn).toBe(true);
    kernoid.offline = false;
    kernoid.ended = true;
    const changes = vi.fn();
    login.onChange(changes);
    await expect(login.accessToken()).rejects.toMatchObject({
      name: "LoginRequiredError",
      cause: { error: "invalid_grant" },
    });
    expect(changes).toHaveBeenCalledExactlyOnceWith(false);
  });

  it("ends with its application", async () => {
    const login = await loggedIn();
    kernoid.ended = true;
    kernoid.endsWith = "invalid_client";
    await expect(login.refused("Bearer kat1.1")).rejects.toBeInstanceOf(LoginRequiredError);
    expect(login.loggedIn).toBe(false);
  });

  it("refuses tokens of someone else", async () => {
    const login = await loggedIn();
    kernoid.sub = "account-2";
    await expect(login.refused("Bearer kat1.1")).rejects.toThrow("someone else");
    expect(login.loggedIn).toBe(false);
  });
});
