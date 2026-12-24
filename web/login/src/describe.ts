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
  "log in again to change how you log in": "Log in again to change how you log in.",
  "registering is not possible here": "You cannot register here.",
  "this tenant does not use usernames": "Usernames are not used here.",
  "an account with this address exists already": "There is an account with this address already.",
  "the passkey exists already": "This passkey is set up already.",
  "the account has no passkey": "The account has no passkey.",
  "too much at once, try again later": "This was too much at once – try again later.",
};

/** The same for texts with something in them. */
const PATTERNS: [RegExp, Key][] = [
  [/^a password has at least (?<count>\d+) characters/, "A password has at least {count} characters."],
  [/^passkeys are not available here/, "Passkeys cannot be used here."],
];

export function describe(error: unknown): string {
  // The browser's words are English, and about its API.
  if (error instanceof DOMException) return error.name === "InvalidStateError" ? t("This device has a passkey for the account already.") : t("The passkey was not used.");
  if (error instanceof KernoidError) {
    if (error.kind === "too-many-attempts") {
      return tooMany(Math.ceil((error.retryAfter ?? 60) / 60));
    }
    if (error.kind === "unavailable") return t("kernoid cannot be reached right now.");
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
