// SPDX-License-Identifier: AGPL-3.0-or-later
// kernoid's errors in the page's words.

import { KernoidError } from "@kernoid/sdk";

import { type Key, t } from "./i18n.js";

const tooMany = (minutes: number): string =>
  minutes <= 1
    ? t("Too many failed attempts – try again in one minute.")
    : t("Too many failed attempts – try again in {minutes} minutes.", { minutes });

/** kernoid's error texts the page shows in its own words. */
const KNOWN: Record<string, Key> = {
  "the address or the password is wrong": "The address or the password is wrong.",
  "the code is not valid or was used already": "The code is not valid or was used already.",
  "the passkey was not accepted": "The passkey was not accepted.",
  "the account is deactivated": "The account is deactivated.",
  "the session is not valid": "The session is not valid.",
  "this needs a login with a second factor": "This needs a login with a second factor.",
  "log in again to do this": "Log in again to do this.",
  "registering is not possible here": "You cannot register here.",
  "this tenant does not use usernames": "Usernames are not used here.",
  "an account with this address exists already": "There is an account with this address already.",
  "the passkey exists already": "This passkey is set up already.",
  "the account has no passkey": "The account has no passkey.",
  "this way to log in is not allowed here; take another one": "Your organisation does not allow this way to log in. Take another one.",
  "the password is easy to guess: a name or address, something repeated or a plain sequence":
    "This password is easy to guess: it is a name or an address, repeats itself or is a plain sequence.",
  "the password is in a list of leaked passwords": "This password is in a list of leaked passwords. Take another one.",
  "too much at once, try again later": "This was too much at once – try again later.",
};

/** The same for texts with something in them. */
const PATTERNS: [RegExp, Key][] = [
  [/^a password has at least (?<count>\d+) characters/, "A password has at least {count} characters."],
  [/^passkeys are not available here/, "Passkeys cannot be used here."],
];

/** Why a login at an identity provider failed, as kernoid says it in the address it sends the browser to. Anybody can make
 * such an address: only what kernoid says is shown, never the text itself. */
const FAILED: readonly Key[] = [
  "This login was not started in this browser, or it has expired. Please start again.",
  "The login was cancelled.",
  "The identity provider refused the login.",
  "The identity provider's answer is incomplete.",
  "The identity provider's answer was not accepted.",
  "The identity provider's answer does not name its issuer (iss, RFC 9207), although the provider announces that it does. An administrator can correct this at the provider – in Keycloak by switching off “Exclude Issuer From Authentication Response” for this client.",
  "The identity provider could not be reached or answered unexpectedly.",
  "The identity provider is switched off.",
  "This login is linked to another account already.",
  "There is no kernoid account for this login. Ask your administrator.",
  "Log in to the account with this address to link it.",
  "This login was started to link it to an account.",
  "Registering is not possible here.",
  "The account is deactivated.",
];

export function whyFailed(said: string | null): string {
  const known = FAILED.find((key) => key === said);
  return t(known ?? "The login could not be completed.");
}

export function describe(error: unknown): string {
  // The browser's words are English, and about its API.
  if (error instanceof DOMException) return error.name === "InvalidStateError" ? t("This device has a passkey for the account already.") : t("The passkey was not used.");
  if (error instanceof KernoidError) {
    if (error.kind === "too-many-attempts") {
      return tooMany(Math.ceil((error.retryAfter ?? 60) / 60));
    }
    if (error.kind === "unavailable") return t("{product} cannot be reached right now.");
    const known = KNOWN[error.message];
    if (known) return t(known);
    for (const [words, key] of PATTERNS) {
      const found = words.exec(error.message);
      if (found) return t(key, found.groups ?? {});
    }
    return error.message;
  }
  if (error instanceof Error) return error.message;
  return String(error);
}
