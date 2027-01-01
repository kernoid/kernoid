// SPDX-License-Identifier: AGPL-3.0-or-later
// What the server refused, in the person's language: the types of its problems (KPR 0024, 10.5) and of JMAP's errors
// (RFC 8620, 3.6 and 5.3; RFC 8621; kernoid's own) that someone at this app can meet. The server's own words, in
// English, stay beside it where they say more. A type that is not here is told in the server's words alone.

import { KernoidError } from "@kernoid/sdk";

import { t } from "./i18n.js";

/** How kernoid's words begin where a hold refuses a deletion (KPR 0020, 5.2): not a matter of permissions. */
const HELD = "a hold is in force";

/** What the server says of attachments and pictures (KPR 0004, 20), by its words: the types are those of anything else. */
const ATTACHED: [RegExp, string][] = [
  [/^links: an object has at most/, "At most 20 files can be attached."],
  [/^attachments go with an invitation/, "Who is invited elsewhere gets the files with the invitation: at most 5 MB in all. Attach less, or a link."],
  [/^media: .* is not a picture/, "This is not a picture a contact can have: take a PNG, JPEG, GIF, WebP, AVIF or HEIC."],
  [/^the content contains malware/, "The virus scan found something in the file: it is not kept."],
  [/^the content could not be checked for malware/, "The virus scan cannot be reached right now, and without it no file is taken. Try again later."],
];

/** What the account page's calls are refused with, by the server's words: their types are those of anything else. */
const ACCOUNT: [RegExp, string][] = [
  [/^the code is not valid or was used already/, "The code is not valid, or was used already."],
  [/^the address or the password is wrong/, "The password is wrong."],
  [/^the passkey was not accepted/, "The passkey was not accepted."],
  [/^the passkey exists already/, "This passkey is set up already."],
  [/^passkeys are not available here/, "Passkeys cannot be used here."],
  [/^a password has at least/, "The password is too short or too long: it needs at least 12 characters."],
  [/^the password is in a list of leaked/, "This password is in a list of leaked passwords. Take another one."],
  [/^an account has at most \d+ app passwords/, "You have as many app passwords as an account can have. Remove one first."],
  [/^the account has no address to confirm/, "There is no address to confirm."],
];

/** An error of a JMAP call, or one of this app in the same form. */
export class JmapError extends Error {
  constructor(
    readonly type: string,
    readonly description?: string,
    /** The rule of the administration that does not allow it (KPR 0027). */
    readonly policy?: string,
  ) {
    super(description ? `${type}: ${description}` : type);
  }
}

/** Some of several objects were not deleted: why the first of them was not, and which are still there. */
export class NotDestroyed extends JmapError {
  constructor(
    type: string,
    description: string | undefined,
    readonly ids: string[],
  ) {
    super(type, description);
  }
}

/** Whether a deletion was refused because a hold is in force (KPR 0020, 5.2). */
export const isHeld = (failure: unknown): boolean => failure instanceof JmapError && failure.type === "forbidden" && !!failure.description?.startsWith(HELD);

/** kernoid's problem details (RFC 9457) as an error. */
export class ProblemError extends Error {
  /** After `urn:kernoid:problem:`; of another server's answer, nothing. */
  readonly type: string | undefined;
  readonly detail: string | undefined;
  /** The rule of the administration that does not allow it (KPR 0027). */
  readonly policy: string | undefined;

  constructor(
    readonly status: number,
    problem: unknown,
  ) {
    const { type, title, detail, policy } = (typeof problem === "object" && problem ? problem : {}) as { type?: string; title?: string; detail?: string; policy?: string };
    super(detail ?? title ?? `${status}`);
    this.type = type?.startsWith(PREFIX) ? type.slice(PREFIX.length) : undefined;
    this.detail = detail;
    this.policy = policy;
  }
}

/** How the browser ends a passkey's request (WebAuthn). */
const PASSKEY = ["NotAllowedError", "InvalidStateError", "SecurityError"];

const PREFIX = "urn:kernoid:problem:";

/** A meaning, and whether the server's words say more: which value, which rule, which permission. */
type Meaning = [text: string, more?: "more"];

const NOT_ALLOWED: Meaning = ["You are not allowed to do this.", "more"];
const NOT_VALID: Meaning = ["The server does not accept this.", "more"];
const GONE: Meaning = ["This does not exist any more, or you have no access to it."];
const CHANGED: Meaning = ["Somebody else changed this in the meantime. Load it again."];
const FULL: Meaning = ["There is no room left for it."];
const TOO_LARGE: Meaning = ["This is too large.", "more"];
const TOO_MANY: Meaning = ["Too many attempts – try again later."];
const FAILED: Meaning = ["Something went wrong on the server. Try again later."];

const PROBLEMS: Record<string, Meaning> = {
  invalid: NOT_VALID,
  refused: ["This is not possible as things are.", "more"],
  "verification-failed": ["The proof was not found.", "more"],
  malformed: NOT_VALID,
  unauthenticated: ["You are not logged in any more. Log in again."],
  "login-required": ["Log in again first."],
  "mfa-required": ["This needs a second factor."],
  forbidden: NOT_ALLOWED,
  "own-erasure-off": ["Your organisation does not let its people ask for this themselves. Its administrators can."],
  "account-deactivated": ["This account is deactivated."],
  "not-found": ["This does not exist, or you have no access to it.", "more"],
  "service-off": ["This server does not offer this.", "more"],
  timeout: ["The server took too long. Try again."],
  exists: ["This exists already, or the name is taken.", "more"],
  "idempotency-in-progress": ["This is still being worked on."],
  changed: CHANGED,
  "too-large": TOO_LARGE,
  "too-many-attempts": TOO_MANY,
  internal: FAILED,
  unavailable: ["The server cannot reach its data right now. Try again later."],
};

/** What a rule of the administration does not allow (KPR 0027), by the rule; `{count}` is the number in the server's words. */
const POLICIES: Record<string, Meaning> = {
  "links.allowed": ["Your organisation does not allow public links here."],
  "links.expiry_required": ["Your organisation wants every link to have an end. Choose a date."],
  "links.max_days": ["Your organisation does not let a link last that long. Choose an earlier date."],
  "links.password_required": ["Your organisation wants every link to have a password."],
  "links.download": ["Your organisation does not let people save files from links."],
  "links.drop_box": ["Your organisation does not let people add files through links."],
  "uploads.max_bytes": ["The file is larger than your organisation allows.", "more"],
  "uploads.blocked_types": ["Your organisation does not take files of this type.", "more"],
  "login.methods": ["Your organisation does not allow this way to log in."],
  "app_passwords.allowed": ["Your organisation does not allow app passwords."],
  "passwords.min_length": ["The password is too short: your organisation wants at least {count} characters."],
  "passwords.refuse_guessable": ["This password is easy to guess: it is a name or an address, repeats itself or is a plain sequence."],
};
const POLICY: Meaning = ["A rule of your organisation does not allow this.", "more"];

/** Where an answer has no type, or one that is new: by its status (KPR 0024, 10.5). */
const STATUSES: Record<number, Meaning> = {
  403: NOT_ALLOWED,
  404: PROBLEMS["not-found"]!,
  409: PROBLEMS.exists!,
  412: CHANGED,
  413: TOO_LARGE,
  429: TOO_MANY,
  500: FAILED,
  503: PROBLEMS.unavailable!,
  507: FULL,
};

const REFUSALS: Record<string, Meaning> = {
  // Of any object (RFC 8620, 3.6.2 and 5.3).
  forbidden: NOT_ALLOWED,
  invalidProperties: NOT_VALID,
  invalidPatch: NOT_VALID,
  notFound: GONE,
  accountNotFound: GONE,
  blobNotFound: GONE,
  alreadyExists: ["This exists already.", "more"],
  stateMismatch: CHANGED,
  overQuota: FULL,
  tooLarge: TOO_LARGE,
  requestTooLarge: TOO_LARGE,
  rateLimit: ["This is more than is allowed in this time. Try again later.", "more"],
  serverFail: FAILED,
  // Of what takes a recent login with the second factor (KPR 0006, 4.3).
  loginRequired: PROBLEMS["login-required"]!,
  mfaRequired: PROBLEMS["mfa-required"]!,
  // Of what still holds something.
  mailboxHasEmail: ["The folder still has mail in it."],
  mailboxHasChild: ["The folder still has folders in it."],
  nodeHasChildren: ["The folder is not empty."],
  calendarHasEvent: ["The calendar still has events in it."],
  taskListHasTask: ["The list still has tasks in it."],
  addressBookHasContents: ["The address book still has contacts in it."],
  // Of sending (RFC 8621, 7.5).
  noRecipients: ["The mail has no recipients."],
  invalidRecipients: ["The server does not accept a recipient's address.", "more"],
  forbiddenFrom: ["You may not send from this address.", "more"],
  forbiddenMailFrom: ["You may not send from this address.", "more"],
  forbiddenToSend: ["You may not send mail.", "more"],
  cannotUnsend: ["The mail has been sent already."],
  // Of this app.
  locked: ["Unlock your key on the account page first"],
  noKey: ["Nobody has given you the key for this yet."],
  uploadFailed: ["The file could not be uploaded.", "more"],
  downloadFailed: ["The file could not be downloaded.", "more"],
};

/** A failure for the person: what it means in their language, and what the server said, in English, if that is more. */
export function explain(failure: unknown): { text: string; detail?: string } {
  const rule = refusedBy(failure);
  if (rule) {
    const [text, more] = POLICIES[rule.policy] ?? POLICY;
    const told = t(text, { count: /\d+/.exec(rule.said ?? "")?.[0] ?? "" });
    return more && rule.said ? { text: told, detail: rule.said } : { text: told };
  }
  if (failure instanceof JmapError) return said(REFUSALS[failure.type], failure.description, failure.message);
  if (failure instanceof ProblemError) return said(PROBLEMS[failure.type ?? ""] ?? STATUSES[failure.status], failure.detail, failure.message);
  if (failure instanceof KernoidError) {
    const { type, detail } = failure.problem;
    const known = ACCOUNT.find(([words]) => words.test(failure.message));
    return known ? { text: t(known[1]) } : said(PROBLEMS[type.startsWith(PREFIX) ? type.slice(PREFIX.length) : ""] ?? STATUSES[failure.status], detail, failure.message);
  }
  // The browser's, about a passkey: its words are English, and about its API.
  if (failure instanceof DOMException && PASSKEY.includes(failure.name)) {
    return { text: failure.name === "InvalidStateError" ? t("This device has a passkey for the account already.") : t("The passkey was not used.") };
  }
  // Of this app, or its OpenPGP: those someone can meet have a text.
  return { text: t(failure instanceof Error ? failure.message : String(failure)) };
}

/** The rule of the administration that refused something, and the server's words. */
function refusedBy(failure: unknown): { policy: string; said: string | undefined } | undefined {
  if (failure instanceof JmapError) return failure.policy ? { policy: failure.policy, said: failure.description } : undefined;
  if (failure instanceof ProblemError) return failure.policy ? { policy: failure.policy, said: failure.detail } : undefined;
  if (failure instanceof KernoidError) return failure.problem.policy ? { policy: failure.problem.policy, said: failure.problem.detail } : undefined;
  return undefined;
}

function said(meaning: Meaning | undefined, detail: string | undefined, otherwise: string): { text: string; detail?: string } {
  if (meaning === NOT_ALLOWED && detail?.startsWith(HELD)) {
    return { text: t("Your organisation has to keep this for now: a hold is in force. It cannot be deleted for good.") };
  }
  const known = ATTACHED.find(([words]) => detail && words.test(detail));
  if (known) return { text: t(known[1]) };
  if (!meaning) return { text: otherwise };
  return meaning[1] && detail ? { text: t(meaning[0]), detail } : { text: t(meaning[0]) };
}

/** A failure as one line of text. */
export function message(failure: unknown): string {
  const { text, detail } = explain(failure);
  return detail ? `${text} (${detail})` : text;
}

/** The problem in the text of an answer, or its status alone. */
export function problemOf(status: number, body: string): ProblemError {
  let problem: unknown;
  try {
    problem = JSON.parse(body);
  } catch {
    // No problem details: the status says it.
  }
  return new ProblemError(status, problem);
}
