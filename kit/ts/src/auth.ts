// SPDX-License-Identifier: MIT
// How requests to kernoid's data say who asks. A web app passes its `BrowserLogin`; a program with a fixed credential
// uses `basic` or `bearer`.

/** Gives the `Authorization` header, and may renew it. */
export interface Authorization {
  /** The header's value for the next request. */
  header(): string | Promise<string>;
  /** The server answered 401 to this value: true if there is a new one, and the request is worth repeating. */
  refused?(header: string): boolean | Promise<boolean>;
}

/** HTTP Basic with an address and an app password – for programs of one's own, not for web apps others log in to. */
export function basic(address: string, password: string): Authorization {
  let binary = "";
  for (const byte of new TextEncoder().encode(`${address}:${password}`)) binary += String.fromCharCode(byte);
  const value = `Basic ${btoa(binary)}`;
  return { header: () => value };
}

/** An access token, or a function that gives the current one. */
export function bearer(token: string | (() => string | Promise<string>)): Authorization {
  return { header: async () => `Bearer ${typeof token === "string" ? token : await token()}` };
}

/** Nobody is logged in, or the login has ended: send the person to log in. */
export class LoginRequiredError extends Error {
  /** @param cause What kernoid said when it ended the login, if it did. */
  constructor(message = "nobody is logged in", cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "LoginRequiredError";
  }
}
