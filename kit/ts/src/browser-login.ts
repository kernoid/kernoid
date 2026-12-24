// SPDX-License-Identifier: MIT
// The login of a web app: the redirects of `OidcClient`, and tokens that are kept, renewed and given to `JmapClient`.
//
// kernoid replaces a refresh token each time it is used, and takes one used twice for stolen: it ends the login. Tabs
// that share the tokens therefore take turns (Web Locks) and look first whether another has renewed them already. A
// duplicated tab has a copy of the first one's `sessionStorage` – and so of its refresh token; which tokens were used is
// noted, as hashes, for the whole origin.

import { type Authorization, LoginRequiredError } from "./auth.js";
import { encode } from "./base64url.js";
import { KernoidError } from "./errors.js";
import {
  type AuthorizeOptions,
  type FlowStorage,
  type IdTokenClaims,
  OidcClient,
  OidcError,
  type OidcOptions,
  type Tokens,
} from "./oidc.js";

/**
 * Where the tokens are kept. Whatever script runs in the page can use them in every case; what differs is how long
 * they lie there and who else gets them:
 *
 * - `memory`: gone with the page. A reload goes through kernoid again – without a prompt while the person's session
 *   there lasts.
 * - `tab` (the default): `sessionStorage`. Survives a reload, ends with the tab.
 * - `browser`: `localStorage`. All tabs share the login, and it outlives the browser. Not for shared computers.
 * - a storage of one's own.
 */
export type Keep = "memory" | "tab" | "browser" | FlowStorage;

export interface BrowserLoginOptions extends Omit<OidcOptions, "storage"> {
  keep?: Keep;
  /** Where kernoid sends the person after logging out; registered at the application. Absent: they stay at kernoid. */
  postLogoutRedirectUri?: string;
}

export interface Started {
  loggedIn: boolean;
  /** What `login({ appState })` was given, when this page load completed a login. */
  appState?: string;
}

/** Renew an access token this long before it expires. */
const EARLY = 60_000;
/** How many used refresh tokens to remember. */
const USED = 20;

export class BrowserLogin implements Authorization {
  readonly oidc: OidcClient;
  private readonly key: string;
  private readonly usedKey: string;
  private readonly store: FlowStorage;
  private readonly listeners = new Set<(loggedIn: boolean) => void>();
  private renewing: Promise<Tokens> | undefined;

  constructor(private readonly options: BrowserLoginOptions) {
    // The flow's own state has to survive the redirect, wherever the tokens go.
    this.oidc = new OidcClient(options);
    this.key = `kernoid:login:${this.oidc.options.issuer}:${options.clientId}`;
    this.usedKey = `${this.key}:used`;
    this.store = storageOf(options.keep ?? "tab");
    if (options.keep === "browser") {
      addEventListener("storage", (event) => {
        // Renewed tokens are no news; a login or logout in another tab is.
        if (event.key === this.key && (event.oldValue === null) !== (event.newValue === null)) this.tell();
      });
    }
  }

  /** The verified claims of the person logged in: `sub` is the account's id. */
  get claims(): IdTokenClaims | undefined {
    return this.read()?.claims;
  }

  get loggedIn(): boolean {
    return this.read() !== undefined;
  }

  /** The scopes that were granted; an app may get fewer than it asked for. */
  get scopes(): string[] {
    return this.read()?.scope.split(" ") ?? [];
  }

  /** Is told when someone logs in or out – in another tab, too, with `keep: "browser"`. Returns what stops it. */
  onChange(listener: (loggedIn: boolean) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * To call once when the page loads: completes a login if this is its callback – and takes the code out of the
   * address bar –, or finds the one kept. Throws an `OidcError` if the login was declined.
   */
  async start(): Promise<Started> {
    const url = new URL(location.href);
    const redirect = new URL(this.options.redirectUri);
    const { searchParams: params } = url;
    const isCallback = params.has("state") && (params.has("code") || params.has("error"));
    if (!isCallback || url.origin !== redirect.origin || url.pathname !== redirect.pathname) {
      return { loggedIn: this.loggedIn };
    }
    const callback = url.href;
    for (const name of ["code", "state", "iss", "error", "error_description", "session_state"]) params.delete(name);
    history.replaceState(history.state, "", url);
    const { tokens, appState } = await this.oidc.handleCallback(callback);
    this.write(tokens);
    this.tell();
    return { loggedIn: true, ...(appState === undefined ? {} : { appState }) };
  }

  /** Sends the person to kernoid to log in. The page is left; `start` goes on when they come back. */
  async login(options?: AuthorizeOptions): Promise<void> {
    location.assign(await this.oidc.authorizationUrl(options));
  }

  /**
   * Logs out: gives the tokens back and leaves the page for kernoid, to end the session there. With `here`, only this
   * app forgets the login, and the page stays.
   */
  async logout(options: { here?: boolean } = {}): Promise<void> {
    const tokens = this.read();
    this.clear();
    if (!tokens) return;
    // Best effort: they expire by themselves.
    await this.oidc.revoke(tokens.refreshToken ?? tokens.accessToken).catch(() => undefined);
    if (options.here) return;
    const { postLogoutRedirectUri } = this.options;
    const url = await this.oidc.logoutUrl({
      idToken: tokens.idToken,
      ...(postLogoutRedirectUri ? { postLogoutRedirectUri } : {}),
    });
    location.assign(url);
  }

  /** An access token that is still good, renewed if need be. Throws a `LoginRequiredError` when the login has ended. */
  async accessToken(): Promise<string> {
    const tokens = this.read();
    if (!tokens) throw new LoginRequiredError();
    if (tokens.expiresAt - EARLY > Date.now()) return tokens.accessToken;
    try {
      return (await this.renew(tokens.accessToken)).accessToken;
    } catch (error) {
      // Not reachable right now, but the token has a few seconds left.
      if (!(error instanceof LoginRequiredError) && tokens.expiresAt > Date.now()) return tokens.accessToken;
      throw error;
    }
  }

  async header(): Promise<string> {
    return `Bearer ${await this.accessToken()}`;
  }

  async refused(header: string): Promise<boolean> {
    await this.renew(header.slice("Bearer ".length));
    return true;
  }

  /** New tokens in place of those with this access token – by whichever tab comes first. */
  private renew(accessToken: string): Promise<Tokens> {
    this.renewing ??= this.alone(async () => {
      const tokens = this.read();
      if (!tokens) throw new LoginRequiredError();
      if (tokens.accessToken !== accessToken) return tokens;
      const { refreshToken } = tokens;
      if (!refreshToken) return this.ended("the login has expired");
      const hash = await digest(refreshToken);
      const used = this.used();
      if (used.includes(hash)) return this.ended("the login went on in another tab");
      let renewed: Tokens;
      try {
        renewed = await this.oidc.refresh(refreshToken);
      } catch (error) {
        // The second: the application was switched off or removed.
        if (error instanceof OidcError && ["invalid_grant", "invalid_client"].includes(error.error)) {
          return this.ended("the login has ended", error);
        }
        // `fetch` says no more than "failed".
        throw error instanceof TypeError ? KernoidError.unreachable(error) : error;
      }
      this.remember([...used, hash]);
      if (renewed.claims.sub !== tokens.claims.sub) return this.ended("the login is someone else's now");
      renewed.refreshToken ??= refreshToken;
      // Logged out meanwhile: stay so.
      if (!this.read()) {
        await this.oidc.revoke(renewed.refreshToken).catch(() => undefined);
        throw new LoginRequiredError();
      }
      this.write(renewed);
      return renewed;
    }).finally(() => {
      this.renewing = undefined;
    });
    return this.renewing;
  }

  /** One at a time in the whole origin – or, where there are no Web Locks (a page without HTTPS), in this page. */
  private alone<T>(work: () => Promise<T>): Promise<T> {
    const locks = (globalThis.navigator as Navigator | undefined)?.locks as LockManager | undefined;
    return locks ? (locks.request(this.key, work) as Promise<T>) : work();
  }

  private ended(message: string, cause?: OidcError): never {
    this.clear();
    throw new LoginRequiredError(message, cause);
  }

  private read(): Tokens | undefined {
    const text = this.store.getItem(this.key);
    if (text === null) return undefined;
    try {
      return JSON.parse(text) as Tokens;
    } catch {
      return undefined;
    }
  }

  private write(tokens: Tokens): void {
    this.store.setItem(this.key, JSON.stringify(tokens));
  }

  private clear(): void {
    const was = this.loggedIn;
    this.store.removeItem(this.key);
    if (was) this.tell();
  }

  private tell(): void {
    for (const listener of this.listeners) listener(this.loggedIn);
  }

  private used(): string[] {
    try {
      return JSON.parse(localStorage.getItem(this.usedKey) ?? "[]") as string[];
    } catch {
      return [];
    }
  }

  private remember(hashes: string[]): void {
    try {
      localStorage.setItem(this.usedKey, JSON.stringify(hashes.slice(-USED)));
    } catch {
      // Storage is full or forbidden: a duplicated tab may then end the login, nothing worse.
    }
  }
}

async function digest(text: string): Promise<string> {
  return encode(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

function storageOf(keep: Keep): FlowStorage {
  if (keep === "tab") return sessionStorage;
  if (keep === "browser") return localStorage;
  if (keep !== "memory") return keep;
  const values = new Map<string, string>();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => void values.set(key, value),
    removeItem: (key) => void values.delete(key),
  };
}
